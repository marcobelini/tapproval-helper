"""Reconnect uses a fresh native poll without answering or reconfiguring chats."""

import queue
import threading
import time
import unittest
from unittest.mock import patch

from codex_approvals import ApprovalHub, ApprovalSync
from codex_status_test import NativeWire as StatusWire
from watch_relay import CardQueue


class NativeWire:
    def __init__(self, loaded=()):
        self.incoming = queue.Queue()
        self.sent = []
        self.loaded = list(loaded)
        self.statuses = {}
        self.closed = False
        self.replay = []
        self.before = lambda message: None

    def send(self, message):
        self.sent.append(message)
        self.before(message)
        method = message.get('method')
        if method == 'initialize':
            result = {'userAgent': 'isolated-test'}
        elif method == 'thread/loaded/list':
            result = {'data': self.loaded, 'nextCursor': None}
        elif method == 'thread/read':
            sid = message['params']['threadId']
            result = {'thread': {'id': sid, 'status': self.statuses.get(sid, {'type': 'idle'})}}
        elif method == 'thread/resume':
            result = {'thread': {'id': message['params']['threadId']}}
            for event in self.replay:
                self.incoming.put(event)
        else:
            return
        self.incoming.put({'id': message['id'], 'result': result})

    def receive(self):
        message = self.incoming.get(timeout=5)
        if message is None:
            raise EOFError()
        return message

    def close(self):
        self.closed = True
        self.incoming.put(None)


class TestReconnect(unittest.TestCase):
    def setUp(self):
        self.wires = {'desktop': NativeWire(['target'])}
        self.events = []
        self.connections = []
        def make(cards, socket_path=None, **kwargs):
            def connect():
                self.connections.append(socket_path)
                wire = self.wires[socket_path]
                if isinstance(wire, Exception):
                    raise wire
                return wire
            return ApprovalSync(cards, socket_path=socket_path, connect=connect, **kwargs)
        factory = patch('codex_approvals.ApprovalSync', make)
        factory.start()
        self.addCleanup(factory.stop)
        self.cards = CardQueue()
        self.hub = ApprovalHub(self.cards, paths=lambda: list(self.wires), status=self.events.append)
        self.addCleanup(self.cleanup_hub)

    def cleanup_hub(self):
        self.hub.stop()
        if self.hub._monitor is not None:
            self.hub._monitor.join(3)
            self.assertFalse(self.hub._monitor.is_alive())

    def until(self, predicate):
        deadline = time.monotonic() + 2
        while not predicate():
            self.assertLess(time.monotonic(), deadline, 'synchronization did not settle')
            threading.Event().wait(.005)

    def test_idle_failure_recovers_only_after_a_fresh_complete_poll(self):
        self.assertTrue(self.hub.attach('target'))
        old = self.wires['desktop']
        owner = self.hub._syncs['desktop']
        owner._failed_attachments.add('target')
        owner._report_failure(OSError('attachment failed'), 'test')
        self.hub._problem('target', [], False)
        fresh = NativeWire(['target'])
        self.wires['desktop'] = fresh
        self.assertEqual(self.hub.reconnect(), {'ok': True})
        self.assertTrue(old.closed)
        self.assertIsNone(self.hub.last_error)
        self.assertIsNone(self.events[-1])
        methods = [row.get('method') for row in fresh.sent]
        self.assertIn('initialize', methods)
        self.assertIn('thread/loaded/list', methods)
        self.assertIn('thread/read', methods)
        self.assertNotIn('thread/resume', methods)
        self.assertFalse(self.cards.pending())

    def test_no_server_is_not_success(self):
        self.wires.clear()
        result = self.hub.reconnect()
        self.assertFalse(result['ok'])
        self.assertTrue(result['reason'])
        self.assertTrue(self.hub.last_error)

    def test_absent_optional_socket_does_not_hide_healthy_desktop(self):
        self.wires['default'] = FileNotFoundError('optional socket')
        self.assertEqual(self.hub.reconnect(), {'ok': True})

    def test_inaccessible_second_server_is_not_success(self):
        self.wires['default'] = PermissionError('private path must not reach the wrist')
        result = self.hub.reconnect()
        self.assertFalse(result['ok'])
        self.assertNotIn('private path', result['reason'])
        self.assertTrue(self.hub.last_error)

    def test_disappeared_previously_connected_server_is_not_success(self):
        self.hub._refresh()[0].reconcile()
        self.wires['desktop'] = FileNotFoundError('previous server gone')
        self.assertFalse(self.hub.reconnect()['ok'])
        self.assertTrue(self.hub.last_error)

    def test_duplicate_owners_do_not_resume_or_report_success(self):
        self.wires['default'] = NativeWire(['target'])
        for wire in self.wires.values():
            wire.statuses['target'] = {'type': 'active', 'activeFlags': ['waitingOnApproval']}
        self.assertFalse(self.hub.reconnect()['ok'])
        self.assertTrue(self.hub.last_error)
        for wire in self.wires.values():
            self.assertFalse(any(row.get('method') == 'thread/resume' for row in wire.sent))

    def test_complete_poll_required_after_handshake(self):
        self.hub._problem('target', [], False)
        def fail_read(message):
            if message.get('method') == 'thread/read':
                raise OSError('poll unavailable')
        self.wires['desktop'].before = fail_read
        self.assertFalse(self.hub.reconnect()['ok'])
        self.assertIsNotNone(self.hub.last_error)
        self.assertNotIn(None, self.events)

    def test_repeated_taps_share_one_attempt_and_timeout_without_success(self):
        entered, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)
        def block_read(message):
            if message.get('method') == 'thread/read':
                entered.set()
                if not release.wait(2):
                    raise TimeoutError('test did not release its read')
        self.wires['desktop'].before = block_read
        self.hub.RECONNECT_WAIT_SECONDS = .03
        first = self.hub.reconnect()
        self.assertTrue(entered.wait(1))
        attempt = self.hub._reconnect_request
        monitor = self.hub._monitor
        second = self.hub.reconnect()
        self.assertFalse(first['ok'])
        self.assertEqual(first, second)
        self.assertIs(self.hub._reconnect_request, attempt)
        self.assertIs(self.hub._monitor, monitor)
        self.assertEqual(self.connections, ['desktop'])
        release.set()
        self.assertTrue(attempt['done'].wait(2))
        self.assertEqual(attempt['result'], {'ok': True})

    def test_stop_releases_waiting_reconnect_without_success(self):
        entered, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)
        def block_read(message):
            if message.get('method') == 'thread/read':
                entered.set()
                release.wait(2)
        self.wires['desktop'].before = block_read
        results = []
        caller = threading.Thread(target=lambda: results.append(self.hub.reconnect()))
        caller.start()
        self.assertTrue(entered.wait(1))
        self.hub.stop()
        caller.join(1)
        release.set()
        self.assertFalse(caller.is_alive())
        self.assertFalse(results[0]['ok'])
        self.assertEqual(results[0]['reason'], self.hub.RECONNECT_STOPPED)
        self.assertFalse(self.hub.reconnect()['ok'])

    def test_discovery_failure_is_reported_without_raising(self):
        def fail():
            raise RuntimeError('private discovery details')
        self.hub.paths = fail
        self.assertFalse(self.hub.reconnect()['ok'])
        self.assertTrue(self.hub.last_error)
        self.assertNotIn('private discovery', self.hub.last_error)

    def test_old_warning_stays_while_other_server_is_unverified(self):
        self.hub._problem('target', [], False)
        self.wires['default'] = NativeWire()
        entered, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)
        def block(message):
            if message.get('method') == 'thread/loaded/list':
                entered.set()
                release.wait(2)
        self.wires['default'].before = block
        self.hub.RECONNECT_WAIT_SECONDS = .03
        self.assertFalse(self.hub.reconnect()['ok'])
        self.assertTrue(entered.wait(1))
        self.assertTrue(self.hub.last_error)
        self.assertNotIn(None, self.events)
        attempt = self.hub._reconnect_request
        release.set()
        self.assertTrue(attempt['done'].wait(2))
        self.until(lambda: self.hub.last_error is None)

    def test_resolved_request_tombstones_survive_reset(self):
        self.assertTrue(self.hub.attach('target'))
        owner = self.hub._syncs['desktop']
        owner._finished[('target', 10)] = None
        self.wires['desktop'] = NativeWire(['target'])
        self.assertEqual(self.hub.reconnect(), {'ok': True})
        self.assertIs(self.hub._syncs['desktop'], owner)
        self.assertIn(('target', 10), owner._finished)

    def test_pending_card_is_recovered_without_an_automatic_answer(self):
        event = {'id': 10, 'method': 'item/commandExecution/requestApproval', 'params': {
            'threadId': 'target', 'turnId': 'turn', 'itemId': 'item',
            'command': 'rm -r build', 'cwd': '/isolated'}}
        old = self.wires['desktop']
        self.assertTrue(self.hub.attach('target'))
        old.incoming.put(event)
        self.until(lambda: len(self.cards.pending()) == 1)
        card_id = self.cards.pending()[0]['id']
        fresh = NativeWire(['target'])
        fresh.statuses['target'] = {'type': 'active', 'activeFlags': ['waitingOnApproval']}
        fresh.replay = [event]
        self.wires['desktop'] = fresh
        self.assertEqual(self.hub.reconnect(), {'ok': True})
        self.until(lambda: len(self.cards.pending()) == 1)
        self.assertEqual(self.cards.pending()[0]['id'], card_id)
        self.assertFalse(any('result' in row for row in old.sent + fresh.sent))
        resumes = [row for row in fresh.sent if row.get('method') == 'thread/resume']
        self.assertEqual([row['params'] for row in resumes],
                         [{'threadId': 'target', 'excludeTurns': True}])
        self.assertFalse(any(row.get('method') in ('thread/start', 'turn/start', 'config/write')
                             for row in old.sent + fresh.sent))

    def test_failed_attempt_can_recover_on_next_complete_poll(self):
        self.wires['desktop'] = FileNotFoundError('missing')
        self.assertFalse(self.hub.reconnect()['ok'])
        self.assertTrue(self.hub.last_error)
        self.wires['desktop'] = NativeWire(['target'])
        self.until(lambda: self.hub.last_error is None)

    def test_failed_thread_start_does_not_leave_future_taps_stuck(self):
        with patch.object(threading.Thread, 'start', side_effect=RuntimeError('cannot start')):
            self.assertFalse(self.hub.reconnect()['ok'])
        self.assertEqual(self.hub.reconnect(), {'ok': True})

    def test_malformed_native_status_never_reports_recovered(self):
        self.wires['desktop'].statuses['target'] = {}
        self.assertFalse(self.hub.reconnect()['ok'])

    def assert_reconnected_answer(self, answer, expected):
        wire = self.wires['desktop']
        wire.statuses['target'] = {'type': 'active', 'activeFlags': ['waitingOnApproval']}
        wire.replay = [{'id': 42, 'method': 'item/commandExecution/requestApproval', 'params': {
            'threadId': 'target', 'turnId': 'turn', 'itemId': 'item',
            'command': 'rm -r build', 'cwd': '/isolated'}}]
        with patch.object(ApprovalSync, '_audit_answer'):
            self.assertEqual(self.hub.reconnect(), {'ok': True})
            self.until(lambda: len(self.cards.pending()) == 1)
            self.assertFalse(any('result' in row for row in wire.sent))
            self.assertTrue(self.cards.decide(self.cards.pending()[0]['id'], answer))
            self.until(lambda: any('result' in row for row in wire.sent))
            self.assertEqual([row for row in wire.sent if 'result' in row],
                             [{'id': 42, 'result': {'decision': expected}}])
            wire.incoming.put({'method': 'serverRequest/resolved',
                               'params': {'threadId': 'target', 'requestId': 42}})
            self.until(lambda: not self.cards.pending())

    def test_explicit_allow_still_reaches_native_request_after_reconnect(self):
        self.assert_reconnected_answer('allow', 'accept')

    def test_explicit_deny_still_reaches_native_request_after_reconnect(self):
        self.assert_reconnected_answer('deny', 'decline')

    def test_invalid_or_contradictory_status_is_never_success(self):
        for status in (None, [], 'idle', {}, {'type': 'unknown'}, {'type': 'systemError'},
                       {'type': 'notLoaded'}, {'type': 'idle', 'activeFlags': ['waitingOnApproval']},
                       {'type': 'active', 'activeFlags': None},
                       {'type': 'active', 'activeFlags': 'waitingOnApproval'},
                       {'type': 'active', 'activeFlags': [10]}):
            with self.subTest(status=status):
                fresh = NativeWire(['target'])
                fresh.statuses['target'] = status
                self.wires['desktop'] = fresh
                self.assertFalse(self.hub.reconnect()['ok'])
        self.wires['desktop'] = NativeWire(['target'])
        self.assertEqual(self.hub.reconnect(), {'ok': True})

    def test_resolved_request_replay_cannot_recreate_card(self):
        self.assertTrue(self.hub.attach('target'))
        owner = self.hub._syncs['desktop']
        owner._finished[('target', 10)] = None
        fresh = NativeWire(['target'])
        fresh.statuses['target'] = {'type': 'active', 'activeFlags': ['waitingOnApproval']}
        fresh.replay = [{'id': 10, 'method': 'item/commandExecution/requestApproval', 'params': {
            'threadId': 'target', 'turnId': 'turn', 'itemId': 'item',
            'command': 'rm -r build', 'cwd': '/isolated'}}]
        self.wires['desktop'] = fresh
        self.assertEqual(self.hub.reconnect(), {'ok': True})
        self.assertFalse(self.cards.pending())
        self.assertFalse(any('result' in row for row in fresh.sent))

    def test_disconnect_before_poll_completion_cannot_report_success(self):
        self.hub._refresh()
        owner = self.hub._syncs['desktop']
        read = owner._rpc
        def disconnect(method, params):
            result = read(method, params)
            if method == 'thread/read':
                owner.close()
            return result
        with patch.object(owner, '_rpc', disconnect):
            self.assertFalse(self.hub.reconnect()['ok'])

    def test_waiting_for_discovery_lock_is_also_bounded(self):
        entered, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)
        def paths():
            entered.set()
            release.wait(2)
            return list(self.wires)
        self.hub.paths = paths
        self.hub.RECONNECT_WAIT_SECONDS = .03
        self.assertFalse(self.hub.reconnect()['ok'])
        self.assertTrue(entered.wait(1))
        started = time.monotonic()
        self.assertFalse(self.hub.reconnect()['ok'])
        self.assertLess(time.monotonic() - started, .5)
        release.set()

    def test_new_failure_is_reported_even_while_reconnect_waits(self):
        entered, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)
        def block(message):
            if message.get('method') == 'thread/read':
                entered.set()
                release.wait(2)
        self.wires['desktop'].before = block
        self.hub.RECONNECT_WAIT_SECONDS = .03
        self.assertFalse(self.hub.reconnect()['ok'])
        self.assertTrue(entered.wait(1))
        self.hub._problem('another-chat', [], True)
        self.assertTrue(self.hub.last_error)
        self.assertTrue(self.events[-1])
        release.set()

    def test_new_failure_after_poll_cannot_return_success(self):
        poll = self.hub._poll_once
        def fail_after_poll():
            healthy = poll()
            if healthy:
                self.hub._syncs['desktop']._report_failure(OSError('disconnected after poll'), 'test')
            return healthy
        with patch.object(self.hub, '_poll_once', fail_after_poll):
            result = self.hub.reconnect()
        self.assertFalse(result['ok'])
        self.assertTrue(any(self.events))

    def test_new_unpolled_server_before_reply_cannot_return_success(self):
        poll = self.hub._poll_once
        def discover_after_poll():
            healthy = poll()
            if healthy:
                self.wires['new-server'] = NativeWire()
                self.hub._refresh()
            return healthy
        with patch.object(self.hub, '_poll_once', discover_after_poll):
            self.assertFalse(self.hub.reconnect()['ok'])


class TestRecoveryIntegration(unittest.TestCase):
    def setUp(self):
        self.idle = False
        self.wires = []
        self.events = []
        def make(cards, socket_path=None, **kwargs):
            def connect():
                wire = StatusWire()
                if self.idle:
                    wire.status = {'type': 'idle'}
                self.wires.append(wire)
                return wire
            return ApprovalSync(cards, socket_path=socket_path, connect=connect, **kwargs)
        factory = patch('codex_approvals.ApprovalSync', make)
        factory.start()
        self.addCleanup(factory.stop)
        self.hub = ApprovalHub(CardQueue(), paths=lambda: ['desktop'], status=self.status)
        self.addCleanup(self.cleanup_hub)

    def status(self, error, scope=None, title=None):
        self.events.append((error, scope, title))

    def cleanup_hub(self):
        self.hub.stop()
        if self.hub._monitor is not None:
            self.hub._monitor.join(3)
            self.assertFalse(self.hub._monitor.is_alive())

    def seed_failed_chat(self):
        owner = self.hub._refresh()[0]
        owner.reconcile()
        self.assertFalse(self.hub.attach('target'))
        self.assertIn('target', self.hub._target_errors)
        self.assertIn('target', self.hub._target_tokens)
        self.assertIn('target', self.hub._target_context)
        self.assertEqual(self.events[-1][1:], ('chat', 'Fix the welcome screen'))
        return owner

    def assert_recovery_is_complete(self):
        self.assertFalse(self.hub._target_errors)
        self.assertFalse(self.hub._target_tokens)
        self.assertFalse(self.hub._target_context)
        self.assertEqual(self.events[-1], (None, None, None))
        self.assertFalse(self.hub.queue.pending())
        self.assertFalse(any('result' in row for wire in self.wires for row in wire.sent))

    def test_failed_reconnect_keeps_specific_chat_scope_and_title(self):
        result = self.hub.reconnect()
        self.assertFalse(result['ok'])
        self.assertEqual(self.events[-1][1:], ('chat', 'Fix the welcome screen'))
        self.assertFalse(self.hub.queue.pending())

    def test_idle_expiry_clears_failure_identity_and_title_context(self):
        owner = self.seed_failed_chat()
        self.idle = True
        owner.reconcile()
        self.hub._retry_targets()
        owner.reconcile()
        self.assert_recovery_is_complete()
        self.assertFalse(any(row.get('method') == 'thread/resume'
                             for row in self.wires[-1].sent))

    def test_reconnect_clears_all_failed_target_bookkeeping_when_idle(self):
        self.seed_failed_chat()
        self.idle = True
        self.assertEqual(self.hub.reconnect(), {'ok': True})
        self.assert_recovery_is_complete()


class TestTerminalSharedStart(unittest.TestCase):
    """The ordinary interactive launcher must expose native approval ownership."""

    def setUp(self):
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        import codex_desktop as desktop
        self.desktop = desktop
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.cli = Path(folder.name) / 'codex'
        self.cli.touch()
        self.calls = []
        patches = [
            patch('codex_desktop.host.native_windows', return_value=False),
            patch('codex_desktop.sys.stdin.isatty', return_value=True),
            patch('codex_desktop.sys.stdout.isatty', return_value=True),
            patch('codex_desktop.subprocess.run', return_value=SimpleNamespace(
                returncode=0, stdout='  --remote <ADDR>\n', stderr='')),
            patch('codex_desktop.subprocess.call', side_effect=lambda argv, **kw:
                  self.calls.append((argv, kw)) or 7),
            patch('codex_talk._shared_client'),
            patch('codex_talk.shared_socket', return_value='/private/test socket/rpc.sock'),
        ]
        self.mocks = []
        for item in patches:
            self.mocks.append(item.start())
            self.addCleanup(item.stop)
        self.probe, self.shared = self.mocks[3], self.mocks[5]

    def run_args(self, args):
        self.calls.clear()
        self.probe.reset_mock()
        self.shared.reset_mock()
        original = list(args)
        self.assertEqual(self.desktop.run(str(self.cli), args), 7)
        self.assertEqual(args, original)
        return self.calls[-1][0][1:]

    def test_normal_terminal_and_resume_join_shared_server_preserving_policy(self):
        for args in ([], ['Explain this project'], ['hello'], ['resume', 'id'],
                     ['fork', '--last'], ['agents'],
                     ['-c', 'approvals_reviewer="user"', '-a', 'on-request'],
                     ['resume', 'id', '-s', 'workspace-write', '-a', 'on-request'],
                     ['-C', '/folder with spaces', 'resume', '--last']):
            with self.subTest(args=args):
                self.assertEqual(self.run_args(args),
                                 list(args) + ['--remote', 'unix:///private/test socket/rpc.sock'])
                self.shared.assert_called_once()
                self.shared.return_value.close.assert_called()

    def test_user_route_and_noninteractive_commands_are_passed_through(self):
        for args in (['--remote', 'wss://chosen'], ['resume', 'id', '--remote=unix:///chosen'],
                     ['--remote-auth-token-env', 'MY_TOKEN'], ['--no-daemon'],
                     ['--cloud'], ['resume', 'id', '--env', 'cloud-id'],
                     ['exec', 'prompt'], ['e', 'prompt'], ['review'], ['queue', '--thread', 'id'],
                     ['login'], ['logout'], ['update'], ['doctor'], ['help'], ['--help'],
                     ['resume', '--help'], ['--version'], ['features', 'list'],
                     ['app-server', 'daemon', 'start'], ['--future-unknown-option'],
                     ['-m'], ['--model='], ['-c']):
            with self.subTest(args=args):
                self.assertEqual(self.run_args(args), list(args))
                self.shared.assert_not_called()
                self.probe.assert_not_called()

    def test_option_values_are_not_reinterpreted_as_commands_or_route_switches(self):
        for args in (['-m', 'exec'], ['-p', '--remote'], ['--model=exec'],
                     ['-c', 'notice="--no-daemon"'], ['--cd', '--help'],
                     ['-mexec'], ['--', '--remote']):
            with self.subTest(args=args):
                offset = args.index('--') if '--' in args else len(args)
                expected = args[:offset] + ['--remote', 'unix:///private/test socket/rpc.sock'] + args[offset:]
                self.assertEqual(self.run_args(args), expected)
                self.shared.assert_called_once()

    def test_double_dash_option_value_is_not_a_literal_input_separator(self):
        args = ['-p', '--', 'hello']
        self.assertEqual(self.run_args(args),
                         args + ['--remote', 'unix:///private/test socket/rpc.sock'])
        args = ['-p', '--', '--', '--remote']
        self.assertEqual(self.run_args(args), args[:2] + [
            '--remote', 'unix:///private/test socket/rpc.sock'] + args[2:])

    def test_capability_probe_timeout_does_not_prevent_native_launch(self):
        import subprocess
        self.probe.side_effect = subprocess.TimeoutExpired('codex --help', 5)
        self.assertEqual(self.run_args(['resume', 'id']), ['resume', 'id'])
        self.shared.assert_not_called()

    def test_redirected_io_and_windows_do_not_start_a_shared_server(self):
        for target in ('codex_desktop.sys.stdin.isatty', 'codex_desktop.sys.stdout.isatty'):
            with self.subTest(target=target), patch(target, return_value=False):
                self.assertEqual(self.run_args([]), [])
                self.shared.assert_not_called()
        with patch('codex_desktop.host.native_windows', return_value=True):
            self.assertEqual(self.run_args([]), [])
            self.shared.assert_not_called()

    def test_missing_native_remote_support_keeps_original_launch(self):
        self.probe.return_value.stdout = 'Older CLI help'
        self.assertEqual(self.run_args(['resume', 'id']), ['resume', 'id'])
        self.shared.assert_not_called()

    def test_failed_preflight_keeps_original_launch_and_explains_watch_unavailable(self):
        import io
        from contextlib import redirect_stderr
        self.shared.side_effect = OSError('unreachable')
        output = io.StringIO()
        with redirect_stderr(output):
            self.assertEqual(self.run_args(['resume', 'id']), ['resume', 'id'])
        self.assertIn('watch', output.getvalue().lower())
        self.assertEqual(len(self.calls), 1)

    def test_daemon_start_does_not_inherit_desktop_bindings(self):
        import os
        with patch.dict(os.environ, {'TAPPROVAL_CODEX_REAL_CLI': 'wrapper',
                                    'CODEX_APP_TOOLS_PIPE_PATH': 'desktop-only'}):
            self.run_args([])
        service = self.shared.call_args.kwargs['env']
        self.assertNotIn('TAPPROVAL_CODEX_REAL_CLI', service)
        self.assertNotIn('CODEX_APP_TOOLS_PIPE_PATH', service)
        self.assertEqual(service['CODEX_CLI_PATH'], str(self.cli.resolve()))


if __name__ == '__main__':
    unittest.main()
