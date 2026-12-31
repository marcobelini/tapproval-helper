"""Structured approval failures remain compatible with existing relays."""

import io
import queue
from contextlib import contextmanager, redirect_stderr
import unittest
from unittest.mock import patch

from codex_approvals import ApprovalHub, ApprovalSync
from watch_relay import CardQueue


class NativeWire:
    def __init__(self):
        self.incoming = queue.Queue()
        self.loaded = ['target']
        self.name = 'Fix the welcome screen'
        self.preview = 'A prompt is not a verified chat title'
        self.status = {'type': 'active', 'activeFlags': ['waitingOnApproval']}
        self.refuse = True
        self.sent = []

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
            result = {'thread': {'id': message['params']['threadId'], 'name': self.name,
                                 'preview': self.preview, 'status': self.status}}
        elif method == 'thread/resume':
            if self.refuse:
                self.incoming.put({'id': message['id'], 'error': {
                    'code': -32000, 'message': 'attachment unavailable'}})
                return
            result = {'thread': {'id': message['params']['threadId'], 'name': self.name}}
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


class TestStatusContext(unittest.TestCase):
    def setUp(self):
        self.wires = {'desktop': NativeWire()}
        self.events = []
        def make(cards, socket_path=None, **kwargs):
            def connect():
                wire = self.wires[socket_path]
                if isinstance(wire, Exception):
                    raise wire
                return wire
            return ApprovalSync(cards, socket_path=socket_path, connect=connect, **kwargs)
        factory = patch('codex_approvals.ApprovalSync', make)
        factory.start()
        self.addCleanup(factory.stop)
        self.hubs = []
        self.addCleanup(lambda: [hub.stop() for hub in self.hubs])

    def hub(self, callback=None):
        def status(error, scope=None, title=None):
            self.events.append((error, scope, title))
        hub = ApprovalHub(CardQueue(), paths=lambda: list(self.wires), status=callback or status)
        self.hubs.append(hub)
        return hub

    def test_refused_chat_attachment_has_chat_scope_and_verified_title(self):
        hub = self.hub()
        hub._refresh()[0].reconcile()
        self.assertTrue(hub.last_error)
        self.assertEqual(self.events[-1][1:], ('chat', 'Fix the welcome screen'))
        self.assertFalse(hub.queue.pending())

    def test_existing_one_argument_callback_still_receives_error_and_recovery(self):
        events = []
        hub = self.hub(events.append)
        hub._refresh()[0].reconcile()
        self.assertIsInstance(events[-1], str)
        fresh = NativeWire()
        fresh.loaded = []
        self.wires['desktop'] = fresh
        hub._syncs['desktop'].reconcile()
        self.assertIsNone(events[-1])

    def test_keyword_only_detailed_callback_gets_context(self):
        events = []
        def status(error, *, scope=None, title=None):
            events.append((error, scope, title))
        self.hub(status)._refresh()[0].reconcile()
        self.assertEqual(events[-1][1:], ('chat', 'Fix the welcome screen'))

    def test_callback_internal_type_error_is_not_retried_as_legacy(self):
        calls = []
        def status(error, scope=None, title=None):
            calls.append((error, scope, title))
            raise TypeError('inside the callback')
        hub = self.hub(status)
        with self.assertRaisesRegex(TypeError, 'inside the callback'):
            hub._problem('target', [], False)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1:], ('chat', None))

    def test_uninspectable_callback_uses_one_argument(self):
        class Legacy:
            __signature__ = 'not a signature'
            def __call__(self, error):
                self.error = error
        callback = Legacy()
        self.hub(callback)._problem('target', [], False)
        self.assertIsInstance(callback.error, str)

    def test_server_failure_takes_precedence_over_chat_failure(self):
        hub = self.hub()
        hub._refresh()[0].reconcile()
        self.wires['default'] = NativeWire()
        hub._refresh()
        hub._syncs['default']._report_failure(OSError('server down'), 'receive')
        self.assertEqual(self.events[-1], ('server down', 'server', None))
        self.assertEqual(hub.last_error, 'server down')

    def test_server_recovery_reveals_remaining_chat_context(self):
        hub = self.hub()
        hub._refresh()[0].reconcile()
        self.wires['default'] = NativeWire()
        hub._refresh()
        other = hub._syncs['default']
        other._report_failure(OSError('server down'), 'receive')
        self.wires['default'].loaded = []
        other.reconcile()
        self.assertEqual(self.events[-1][1:], ('chat', 'Fix the welcome screen'))

    def test_connection_failure_during_attachment_is_server_scope(self):
        hub = self.hub()
        observer = hub._refresh()[0]
        self.wires['desktop'] = PermissionError('server unavailable')
        self.assertFalse(observer.attach('target'))
        self.assertEqual(self.events[-1][1:], ('server', None))

    def test_missing_target_is_chat_scope_without_a_guessed_title(self):
        hub = self.hub()
        observer = hub._refresh()[0]
        self.wires['desktop'].loaded = []
        self.assertFalse(observer.attach('target'))
        self.assertEqual(self.events[-1][1:], ('chat', None))

    def test_native_preview_is_not_used_as_a_title(self):
        self.wires['desktop'].name = None
        self.hub()._refresh()[0].reconcile()
        self.assertEqual(self.events[-1][1:], ('chat', None))
        self.assertNotIn(self.wires['desktop'].preview, repr(self.events))

    def test_title_is_bounded_and_control_characters_are_removed(self):
        self.wires['desktop'].name = '  Welcome\n\tScreen\x00  ' + 'x' * 1000
        self.hub()._refresh()[0].reconcile()
        title = self.events[-1][2]
        self.assertTrue(title.startswith('Welcome Screen '))
        self.assertEqual(len(title), 160)
        self.assertTrue(title.isprintable())

    def test_complete_recovery_clears_scope_and_title(self):
        hub = self.hub()
        hub._refresh()[0].reconcile()
        fresh = NativeWire()
        fresh.loaded = []
        self.wires['desktop'] = fresh
        hub._syncs['desktop'].reconcile()
        self.assertEqual(self.events[-1], (None, None, None))

    def test_stale_server_callback_cannot_replace_current_context(self):
        hub = self.hub()
        hub._refresh()[0].reconcile()
        before = list(self.events)
        hub._state('desktop', object(), 'stale server', 'server', 'Wrong title')
        self.assertEqual(self.events, before)

    def test_same_error_with_different_title_is_reported_again(self):
        hub = self.hub()
        hub._refresh()
        token = hub._tokens['desktop']
        hub._state('desktop', token, 'chat unavailable', 'chat', 'First chat')
        hub._state('desktop', token, 'chat unavailable', 'chat', 'Second chat')
        self.assertEqual([row[2] for row in self.events], ['First chat', 'Second chat'])
        hub._state('desktop', token, 'chat unavailable', 'chat', 'Second chat')
        self.assertEqual(len(self.events), 2)

    def test_ambiguous_owner_does_not_name_one_candidates_chat(self):
        self.wires['default'] = NativeWire()
        self.wires['default'].name = 'A different chat on another server'
        self.hub()._refresh()[0].reconcile()
        self.assertEqual(self.events[-1][1:], ('chat', None))

    def test_native_titles_are_not_written_to_diagnostic_logs(self):
        text = io.StringIO()
        with redirect_stderr(text):
            self.hub()._refresh()[0].reconcile()
        self.assertNotIn(self.wires['desktop'].name, text.getvalue())
        self.assertNotIn(self.wires['desktop'].preview, text.getvalue())

    def test_title_cache_is_bounded_and_cleared_with_native_membership(self):
        hub = self.hub()
        observer = hub._refresh()[0]
        self.wires['desktop'].loaded = []
        observer.reconcile()
        for number in range(300):
            sid = 'chat-%d' % number
            observer._remember_title(sid, {'thread': {'id': sid, 'name': sid}})
        self.assertEqual(len(observer._titles), 256)
        observer.reconcile()
        self.assertFalse(observer._titles)

    def test_target_title_bookkeeping_follows_bounded_error_lifecycle(self):
        hub = self.hub()
        for number in range(100):
            hub._problem('chat-%d' % number, [], False)
        self.assertEqual(hub._target_context.keys(), hub._target_errors.keys())
        self.assertEqual(len(hub._target_context), hub.TARGET_ERRORS_MAX)
        for sid in list(hub._target_errors):
            hub._forget_target(sid)
        self.assertFalse(hub._target_context)

    def test_removed_server_cannot_leave_title_context_behind(self):
        hub = self.hub()
        hub._refresh()[0].reconcile()
        self.wires.clear()
        hub._refresh()
        self.assertFalse(hub._state_context)

    def test_finished_thread_forgets_its_title(self):
        hub = self.hub()
        observer = hub._refresh()[0]
        observer.reconcile()
        self.assertIn('target', observer._titles)
        with observer._lock:
            observer._finish_thread('target')
        self.assertNotIn('target', observer._titles)

    def test_wrong_native_identity_does_not_keep_or_replace_old_title(self):
        observer = self.hub()._refresh()[0]
        observer._remember_title('target', {'thread': {'id': 'target', 'name': 'Old name'}})
        observer._remember_title('target', {'thread': {'id': 'another-chat', 'name': 'Wrong name'}})
        self.assertNotIn('target', observer._titles)

    def test_native_title_removal_forgets_old_name(self):
        observer = self.hub()._refresh()[0]
        observer._remember_title('target', {'thread': {'id': 'target', 'name': 'Old name'}})
        observer._remember_title('target', {'thread': {'id': 'target', 'name': None, 'preview': 'Prompt'}})
        self.assertNotIn('target', observer._titles)

    def test_unknown_scope_is_conservatively_server_without_title(self):
        hub = self.hub()
        hub._refresh()
        hub._state('desktop', hub._tokens['desktop'], 'unknown failure', 'new-kind', 'Do not guess')
        self.assertEqual(self.events[-1], ('unknown failure', 'server', None))

    def test_replaced_owner_cannot_supply_a_stale_title(self):
        hub = self.hub()
        old = hub._refresh()[0]
        old.reconcile()
        del self.wires['desktop']
        hub._refresh()
        self.wires['desktop'] = NativeWire()
        hub._refresh()
        hub._problem('target', [('desktop', old)], False)
        self.assertEqual(self.events[-1][1:], ('chat', None))

    def test_new_native_instance_cannot_supply_previous_instances_title(self):
        hub = self.hub()
        owner = hub._refresh()[0]
        owner.reconcile()
        original = hub._lock
        @contextmanager
        def changed_before_publish():
            owner._instance = 'new-native-instance'
            with original:
                yield
        with patch.object(hub, '_lock', changed_before_publish()):
            hub._problem('target', [('desktop', owner)], False)
        self.assertEqual(self.events[-1][1:], ('chat', None))

    def test_retained_target_failure_cannot_name_a_disappeared_owner(self):
        hub = self.hub()
        owner = hub._refresh()[0]
        owner.reconcile()
        hub._problem('target', [('desktop', owner)], False)
        self.assertEqual(self.events[-1][2], 'Fix the welcome screen')
        self.wires.clear()
        hub._refresh()
        with hub._lock:
            hub._publish()
        self.assertEqual(self.events[-1][1:], ('chat', None))


if __name__ == '__main__':
    unittest.main()
