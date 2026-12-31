"""Failed approval targets retire only after verified native idle state.

Standard-library unittest keeps this Codex-owned root module compatible
with the repository's dependency guard. No real server or home is used.
"""

import queue
import threading
import unittest
from unittest.mock import patch

from codex_approvals import ApprovalHub, ApprovalSync
from watch_relay import CardQueue


class NativeWire:
    """Only the native messages needed for a refused-attachment recovery."""

    def __init__(self, loaded=()):
        self.incoming = queue.Queue()
        self.sent = []
        self.loaded = list(loaded)
        self.statuses = {}

    def send(self, message):
        self.sent.append(message)
        method = message.get('method')
        if method == 'initialize':
            result = {'userAgent': 'isolated-test'}
        elif method == 'thread/loaded/list':
            result = {'data': self.loaded, 'nextCursor': None}
        elif method == 'thread/items/list':
            result = {'data': [], 'nextCursor': None}
        elif method == 'thread/read':
            sid = message['params']['threadId']
            result = {'thread': {'id': sid, 'status': self.statuses.get(sid, {'type': 'idle'})}}
        elif method == 'thread/resume':
            self.incoming.put({'id': message['id'], 'error': {
                'code': -32000, 'message': 'attachment unavailable'}})
            return
        else:
            return
        self.incoming.put({'id': message['id'], 'result': result})

    def receive(self):
        message = self.incoming.get(timeout=5)
        if message is None:
            raise EOFError()
        return message

    def close(self):
        self.incoming.put(None)


class TestIdleRecovery(unittest.TestCase):
    def setUp(self):
        self.wires = {'desktop': NativeWire(), 'default': NativeWire()}
        self.events = []
        def make(cards, socket_path=None, **kwargs):
            return ApprovalSync(cards, socket_path=socket_path,
                                connect=lambda: self.wires[socket_path], **kwargs)
        factory = patch('codex_approvals.ApprovalSync', make)
        factory.start()
        self.addCleanup(factory.stop)
        self.hub = ApprovalHub(CardQueue(), paths=lambda: list(self.wires), status=self.events.append)
        self.addCleanup(self.hub.stop)

    def failed_then_idle(self):
        first = NativeWire(['target'])
        first.statuses['target'] = {'type': 'active', 'activeFlags': ['waitingOnApproval']}
        self.wires['desktop'] = first
        self.assertFalse(self.hub.attach('target'))
        self.assertTrue(self.hub.last_error)
        idle = NativeWire(['target'])
        self.wires['desktop'] = idle
        for sync in self.hub._syncs.values():
            sync.reconcile()
        return idle

    def test_idle_failed_chat_stops_retrying_without_a_resume(self):
        idle = self.failed_then_idle()
        self.hub._retry_targets()
        self.assertFalse(any(row.get('method') == 'thread/resume' for row in idle.sent))
        for sync in self.hub._syncs.values():
            sync.reconcile()
        self.assertIsNone(self.events[-1])
        self.assertIsNone(self.hub.last_error)
        self.assertNotIn('target', self.hub._target_errors)
        self.assertFalse(self.hub.queue.pending())

    def test_idle_target_does_not_clear_another_server_failure(self):
        self.failed_then_idle()
        self.hub._syncs['default']._report_failure(OSError('other server unavailable'), 'test')
        self.hub._retry_targets()
        self.hub._syncs['desktop'].reconcile()
        self.assertNotIn('target', self.hub._target_errors)
        self.assertEqual(self.events[-1], 'other server unavailable')

    def test_idle_target_is_rechecked_after_a_newer_failure(self):
        self.hub._clock = lambda: 1000.0  # equal timestamps must not hide a new failure
        self.failed_then_idle()
        owner = self.hub._syncs['desktop']
        retire = owner._retire_idle
        def fail_again(sid):
            result = retire(sid)
            self.hub._problem(sid, [], True)
            return result
        with patch.object(owner, '_retire_idle', fail_again):
            self.hub._retry_targets()
        self.assertIn('target', self.hub._target_errors)
        self.assertIn('ownership', self.hub._target_errors['target'])

    def test_uncertain_second_owner_cannot_retire_idle_target(self):
        idle = self.failed_then_idle()
        with patch.object(self.hub._syncs['default'], 'owns', side_effect=TimeoutError('unverified')):
            self.hub._retry_targets()
        self.assertIn('target', self.hub._target_errors)
        self.assertFalse(any(row.get('method') == 'thread/resume' for row in idle.sent))

    def test_duplicate_owner_cannot_retire_idle_target(self):
        self.failed_then_idle()
        self.wires['default'].loaded = ['target']
        self.hub._retry_targets()
        self.assertIn('target', self.hub._target_errors)

    def test_idle_target_does_not_retire_another_failed_chat(self):
        self.failed_then_idle()
        self.hub._problem('another-chat', [], False)
        self.hub._retry_targets()
        self.assertNotIn('target', self.hub._target_errors)
        self.assertIn('another-chat', self.hub._target_errors)

    def test_only_unambiguous_idle_retires_a_failed_attachment(self):
        idle = self.failed_then_idle()
        owner = self.hub._syncs['desktop']
        for status in (
                {'type': 'active', 'activeFlags': ['waitingOnApproval']},
                {'type': 'active', 'activeFlags': []}, {'type': 'notLoaded'},
                {'type': 'systemError'}, {}, None,
                {'type': 'idle', 'activeFlags': ['waitingOnApproval']},
                {'type': 'idle', 'activeFlags': None},
                {'type': 'idle', 'activeFlags': ''}, {'type': 'idle', 'activeFlags': {}}):
            with self.subTest(status=status):
                idle.statuses['target'] = status
                self.assertFalse(owner._retire_idle('target'))
                self.assertIn('target', owner._failed_attachments)
                self.assertIn('target', self.hub._target_errors)

    def test_malformed_or_wrong_chat_read_cannot_retire(self):
        self.failed_then_idle()
        owner = self.hub._syncs['desktop']
        for reply in ({}, None, [], {'thread': None},
                      {'thread': {'id': 'another-chat', 'status': {'type': 'idle'}}},
                      {'thread': {'status': {'type': 'idle'}}}):
            with self.subTest(reply=reply), patch.object(owner, '_rpc', return_value=reply):
                self.assertFalse(owner._retire_idle('target'))
                self.assertIn('target', owner._failed_attachments)

    def test_failed_read_cannot_retire(self):
        self.failed_then_idle()
        owner = self.hub._syncs['desktop']
        for error in (OSError, EOFError, TimeoutError, ValueError):
            with self.subTest(error=error), patch.object(owner, '_rpc', side_effect=error('unavailable')):
                self.assertFalse(owner._retire_idle('target'))
                self.assertIn('target', owner._failed_attachments)

    def assert_lease_survives(self, when, lease):
        self.failed_then_idle()
        owner = self.hub._syncs['desktop']
        done = threading.Event()
        def add_lease():
            if lease == 'attached':
                owner._attached.add('target')
            else:
                owner._pending[('target', 10)] = (done, 'turn')
        original = owner._rpc
        def read(*args, **kwargs):
            result = original(*args, **kwargs)
            add_lease()
            return result
        if when == 'before':
            add_lease()
        with patch.object(owner, '_rpc', read if when == 'during' else original):
            self.assertFalse(owner._retire_idle('target'))
        self.assertIn('target', owner._failed_attachments)
        self.assertFalse(done.is_set())
        if lease == 'attached':
            self.assertIn('target', owner._attached)
        else:
            self.assertIn(('target', 10), owner._pending)

    def test_subscription_before_idle_read_survives(self):
        self.assert_lease_survives('before', 'attached')

    def test_subscription_during_idle_read_survives(self):
        self.assert_lease_survives('during', 'attached')

    def test_card_before_idle_read_survives(self):
        self.assert_lease_survives('before', 'pending')

    def test_card_during_idle_read_survives(self):
        self.assert_lease_survives('during', 'pending')

    def test_disconnect_during_idle_read_cannot_retire(self):
        self.failed_then_idle()
        owner = self.hub._syncs['desktop']
        original = owner._rpc
        def read(*args, **kwargs):
            result = original(*args, **kwargs)
            owner.close()
            return result
        with patch.object(owner, '_rpc', read):
            self.assertFalse(owner._retire_idle('target'))
        self.assertIn('target', owner._failed_attachments)

    def test_replaced_server_cannot_clear_target(self):
        self.failed_then_idle()
        owner = self.hub._syncs['desktop']
        retire = owner._retire_idle
        def replace(sid):
            result = retire(sid)
            old = self.wires.pop('desktop')
            self.hub._refresh()
            self.wires['desktop'] = old
            self.hub._refresh()
            return result
        with patch.object(owner, '_retire_idle', replace):
            self.hub._retry_targets()
        self.assertIn('target', self.hub._target_errors)

    def test_healthy_server_poll_is_still_required(self):
        self.failed_then_idle()
        self.hub._retry_targets()
        self.assertNotIn('target', self.hub._target_errors)
        self.assertTrue(self.events[-1], 'retiring a target must not dismiss its server error')
        self.hub._syncs['desktop'].reconcile()
        self.assertIsNone(self.events[-1])

    def test_failure_tokens_follow_the_bounded_target_lifecycle(self):
        for index in range(self.hub.TARGET_ERRORS_MAX * 3):
            self.hub._problem('chat-%d' % index, [], False)
        self.assertEqual(self.hub._target_tokens.keys(), self.hub._target_errors.keys())
        self.assertEqual(len(self.hub._target_tokens), self.hub.TARGET_ERRORS_MAX)
        for sid in list(self.hub._target_errors):
            self.hub._forget_target(sid)
        self.assertFalse(self.hub._target_tokens)

    def test_stopped_sync_does_not_read_or_retire(self):
        self.failed_then_idle()
        owner = self.hub._syncs['desktop']
        owner.stop()
        with patch.object(owner, '_rpc', side_effect=AssertionError('stopped')):
            self.assertFalse(owner._retire_idle('target'))
        self.assertIn('target', owner._failed_attachments)


if __name__ == '__main__':
    unittest.main()
