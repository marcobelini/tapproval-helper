"""Reconnect uses a fresh native poll without answering or reconfiguring chats."""

import os
import queue
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import watch_relay
from codex_approvals import ApprovalHub, ApprovalSync
from codex_sessions import stored_thread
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
        elif method == 'thread/items/list':
            result = {'data': [], 'nextCursor': None}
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
        # Silence is not a disconnect. RPC waits have their own deadlines;
        # close() wakes this reader when the fixture connection actually ends.
        message = self.incoming.get()
        if message is None:
            raise EOFError()
        return message

    def close(self):
        self.closed = True
        self.incoming.put(None)


class HubCase(unittest.TestCase):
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


class TestReconnect(HubCase):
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


class SilentWire(NativeWire):
    """A Codex where some chats never answer. 2026-12-17: a chat nobody had
    ever used went silent on the owner's Mac, and every Codex approval
    stayed off the watch for ten hours."""

    def __init__(self, loaded=()):
        super().__init__(loaded)
        self.silent = {'quiet'}
        self.deaf = False

    def send(self, message):
        sid = (message.get('params') or {}).get('threadId')
        if message.get('method') != 'initialize' and (self.deaf or sid in self.silent):
            self.sent.append(message)
            return
        super().send(message)


class TestOneSilentChat(HubCase):
    def setUp(self):
        super().setUp()
        # Only a question to a silent chat is cut short. One shared short
        # wait also failed the chat that answers, whenever the reader thread
        # waited for a core on a loaded Mac (#1066, 2026-12-18).
        asked = ApprovalSync._rpc

        def rpc(sync, method, params, timeout=None):
            wire = sync._socket
            silent = method != 'initialize' and (getattr(wire, 'deaf', False) or
                                                 (params or {}).get('threadId') in getattr(wire, 'silent', ()))
            return asked(sync, method, params, timeout if timeout is not None else .25 if silent else 30)
        for name, value in (('_rpc', rpc), ('SILENT_AGAIN_SECONDS', .05)):
            change = patch.object(ApprovalSync, name, value)
            change.start()
            self.addCleanup(change.stop)
        self.record = {'name': 'Fix the welcome screen'}
        stored = patch('codex_approvals.stored_thread', lambda _sid: self.look())
        stored.start()
        self.addCleanup(stored.stop)
        self.wire = self.wires['desktop'] = SilentWire(['asking', 'quiet'])
        self.wire.statuses['asking'] = {'type': 'active', 'activeFlags': ['waitingOnApproval']}
        self.wire.replay = [{'id': 7, 'method': 'item/commandExecution/requestApproval',
                             'params': {'threadId': 'asking', 'turnId': 't', 'itemId': 'i',
                                        'command': 'npm test', 'cwd': '/tmp/acme'}}]
        self.said = []
        self.hub.status = lambda error, scope=None, title=None: self.said.append((error, scope, title))

    def look(self):
        if isinstance(self.record, Exception):
            raise self.record
        return self.record

    def wait_for(self, check, seconds=3):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if check():
                return True
            time.sleep(.01)
        return check()

    def test_another_chats_card_stays_up_on_the_same_connection(self):
        for _ in range(4):
            self.hub._poll_once()
            self.assertTrue(self.wait_for(self.cards.pending))
        self.assertEqual(self.connections, ['desktop'])
        self.assertFalse(self.wire.closed)

    def test_a_chat_codex_has_on_record_is_named_as_one_chat(self):
        self.hub._poll_once()
        error, scope, title = self.said[-1]
        self.assertTrue(error.startswith('Thread is not answering'))
        self.assertEqual((scope, title), ('chat', 'Fix the welcome screen'))

    def test_a_chat_never_used_says_nothing_on_the_watch(self):
        self.record = None
        self.assertTrue(self.hub._poll_once())
        self.assertIsNone(self.hub.last_error)

    def test_a_record_that_cannot_be_read_is_said_not_assumed_empty(self):
        self.record = OSError('Codex catalog is unavailable')
        self.hub._poll_once()
        self.assertEqual(self.said[-1][1:], ('chat', None))

    def test_the_warning_leaves_when_the_chat_answers_again(self):
        self.hub._poll_once()
        self.assertTrue(self.hub.last_error)
        self.wire.silent.clear()
        # Asked until its pause is over, never after a counted sleep: the
        # Windows clock moves in steps of 16 ms, and 60 slept read as 47.
        self.assertTrue(self.wait_for(self.hub._poll_once))
        self.assertIsNone(self.hub.last_error)
        self.assertEqual(self.said[-1], (None, None, None))

    def test_a_silent_chat_is_not_asked_again_at_every_look(self):
        ApprovalSync.SILENT_AGAIN_SECONDS = 60
        for _ in range(4):
            self.hub._poll_once()
        asked = [m for m in self.wire.sent if m.get('method') == 'thread/read'
                 and m['params']['threadId'] == 'quiet']
        self.assertEqual(len(asked), 1)

    def test_a_tap_on_repair_asks_the_silent_chat_at_once(self):
        ApprovalSync.SILENT_AGAIN_SECONDS = 60
        self.hub._poll_once()
        self.wire.silent.clear()
        fresh = self.wires['desktop'] = SilentWire(['quiet'])
        fresh.silent.clear()
        self.assertEqual(self.hub.reconnect(), {'ok': True})
        self.assertIsNone(self.hub.last_error)

    def test_a_codex_that_answers_nothing_is_still_codex_itself(self):
        self.hub._poll_once()
        self.wire.deaf = True
        self.hub._poll_once()
        self.assertEqual(self.said[-1][1], 'server')

    def test_joining_a_chat_that_falls_silent_keeps_the_other_card(self):
        self.hub._poll_once()
        self.assertTrue(self.wait_for(self.cards.pending))
        self.assertFalse(self.hub.attach('quiet', {'session_id': 'quiet'}))
        self.assertTrue(self.cards.pending())
        self.assertEqual(self.connections, ['desktop'])


class TestStoredThread(unittest.TestCase):
    """Whether Codex has a chat on record, from a database of its shape."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = folder.name
        env = patch.dict(os.environ, {'CODEX_HOME': self.home})
        env.start()
        self.addCleanup(env.stop)

    def fill(self, *statements):
        db = sqlite3.connect(os.path.join(self.home, 'state_5.sqlite'))
        for words in statements:
            db.execute(*words)
        db.commit()
        db.close()

    def test_a_chat_on_record_comes_with_its_name_and_a_blank_one_does_not(self):
        self.fill(('CREATE TABLE threads (id TEXT, name TEXT)',),
                  ('INSERT INTO threads VALUES (?, ?)', ('used', 'Welcome screen')))
        self.assertEqual(stored_thread('used'), {'name': 'Welcome screen'})
        self.assertIsNone(stored_thread('blank'))

    def test_no_readable_record_is_an_error_never_a_blank_chat(self):
        with self.assertRaises(OSError):
            stored_thread('blank')
        self.fill(('CREATE TABLE other (x TEXT)',))
        with self.assertRaises(OSError):
            stored_thread('blank')


class TestRepairFromTheWatch(unittest.TestCase):
    """One tap on Repair, the Codex half: what it runs and what it leaves."""

    def setUp(self):
        self.calls = []
        self.answers = [{'ok': True}]
        self.sync = type('Sync', (), {'RECONNECT_WAITING': ApprovalHub.RECONNECT_WAITING,
                                      'last_error': None})()
        self.sync.reconnect = self.reconnect
        for target, value in (('watch_relay.codex_approval_sync', lambda _q: self.sync),
                              ('codex_talk.ensure_shared_service', self.service),
                              ('codex_sessions.catalog_reread', lambda: self.listed)):
            change = patch(target, value)
            change.start()
            self.addCleanup(change.stop)
        self.listed, self.down = 'ready', None
        self.addCleanup(self.clear)
        self.clear()

    def clear(self):
        for key in watch_relay._CODEX_REPAIRS:
            watch_relay.clear_condition(key)

    def service(self):
        self.calls.append('service')
        if self.down:
            raise self.down

    def reconnect(self):
        self.calls.append('reconnect')
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]

    def rows(self):
        return {c['key']: c for c in watch_relay.conditions()}

    def test_every_codex_trouble_offers_repair(self):
        watch_relay._codex_sync_status('gone')
        watch_relay._codex_catalog_status('unavailable')
        for key in ('codex_sync', 'codex_sessions'):
            self.assertTrue(self.rows()[key]['repair'])

    def test_a_chat_is_named_when_codex_gave_it_a_name(self):
        watch_relay._codex_sync_status('anything', scope='chat', title='Fix the  welcome screen')
        self.assertIn('\u201cFix the welcome screen\u201d', self.rows()['codex_sync']['detail'])
        watch_relay._codex_sync_status('anything', scope='chat', title='x' * 90)
        self.assertLess(len(self.rows()['codex_sync']['detail']), 130)

    def test_a_repair_that_works_takes_the_warning_away(self):
        for key in watch_relay._CODEX_REPAIRS:
            with self.subTest(key=key):
                self.answers = [{'ok': False, 'reason': ApprovalHub.RECONNECT_WAITING}, {'ok': True}]
                watch_relay.note_condition(key, 'before', repair='before')
                watch_relay._repair_codex(key, None)
                self.assertNotIn(key, self.rows())

    def test_one_that_does_not_leaves_other_words_and_another_try(self):
        self.answers = [{'ok': False, 'reason': ApprovalHub.RECONNECT_UNAVAILABLE}]
        self.listed = 'unavailable'
        for key in ('codex_sync', 'codex_sessions'):
            with self.subTest(key=key):
                watch_relay.note_condition(key, 'before', repair='before')
                watch_relay._repair_codex(key, None)
                row = self.rows()[key]
                self.assertIn('Open Codex', row['detail'])
                self.assertEqual(row['repair'], row['detail'])
                # Each failure reads differently from the one before: the
                # watch takes the same words for a repair still at work.
                for _ in range(2):
                    before = self.rows()[key]['detail']
                    watch_relay._repair_codex(key, None)
                    self.assertNotEqual(self.rows()[key]['detail'], before)
        # The list's next look does not talk over the repair's own words.
        watch_relay._codex_catalog_status('unavailable')
        self.assertIn('Open Codex', self.rows()['codex_sessions']['detail'])

    def test_one_chat_that_stays_silent_says_what_to_do(self):
        self.answers = [{'ok': False, 'reason': ApprovalHub.RECONNECT_UNAVAILABLE}]
        self.sync.last_error = 'Thread is not answering on this Codex server'
        watch_relay.note_condition('codex_sync', 'before', repair='before')
        watch_relay._repair_codex('codex_sync', None)
        self.assertIn('Quit Codex', self.rows()['codex_sync']['detail'])

    def test_a_service_that_will_not_start_is_said(self):
        self.down = ValueError('not installed')
        watch_relay.note_condition('codex_shared_service', 'before', repair='before')
        watch_relay._repair_codex('codex_shared_service', None)
        self.assertEqual(self.calls, ['service'])
        self.assertIn('Open Codex', self.rows()['codex_shared_service']['detail'])

    def test_it_never_restarts_codex(self):
        """2026-12-17: a restart left the ChatGPT app on an engine of its
        own, whose chats cannot ask on the watch."""
        import inspect
        import codex_talk
        self.assertIn('"daemon", "start"', inspect.getsource(codex_talk._start_shared_service))
        for source in (codex_talk, watch_relay):
            self.assertNotIn('"daemon", "restart"', inspect.getsource(source))

    def test_the_button_starts_it_once_and_only_when_offered(self):
        self.assertEqual(watch_relay.start_repair('codex_sync', object()),
                         (200, {'ok': True, 'status': 'fine'}))
        gate = threading.Event()
        with patch('watch_relay._repair_codex', lambda *_: (self.calls.append('run'), gate.wait(3))):
            watch_relay.note_condition('codex_sync', 'before', repair='before')
            for _ in range(2):
                self.assertEqual(watch_relay.start_repair('codex_sync', object()),
                                 (200, {'ok': True, 'status': 'repairing'}))
            gate.set()
            for _ in range(200):
                if not watch_relay._CODEX_REPAIRING.locked():
                    break
                time.sleep(.01)
        self.assertEqual(self.calls, ['run'])


if __name__ == '__main__':
    unittest.main()
