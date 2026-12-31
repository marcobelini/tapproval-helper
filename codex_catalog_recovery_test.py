"""A transient worker-start failure must not strand the chat list."""

import contextlib
import io
import os
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import codex_sessions as cx
from codex_sessions import SessionCatalog


class TestCatalogArchiveRefresh(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        timer = patch('codex_sessions.time')
        clock = timer.start()
        clock.monotonic.side_effect = lambda: self.now
        self.addCleanup(timer.stop)
        stderr = contextlib.redirect_stderr(io.StringIO())
        stderr.__enter__()
        self.addCleanup(stderr.__exit__, None, None, None)
        self.archived = {'session_id': 'archived-chat', 'can_send': False}
        self.other = {'session_id': 'other-chat', 'can_send': True}
        self.rows = [self.archived, self.other]
        self.paths = {'archived-chat': os.path.realpath('synthetic/archived.jsonl'),
                      'other-chat': os.path.realpath('synthetic/other.jsonl')}
        self.catalog = SessionCatalog(lambda: (list(self.rows), dict(self.paths)))
        self.catalog.refresh()

    def assert_archived_absent(self):
        self.assertEqual(self.catalog.snapshot(),
                         {'sessions': [self.other], 'status': 'ready'})
        self.assertEqual(self.catalog.paths, {'other-chat': self.paths['other-chat']})
        with self.catalog.lock:
            self.assertIsNone(self.catalog.row_at(self.paths['archived-chat']))
        self.assertFalse(self.catalog.busy)
        self.assertEqual(self.catalog.checked, self.now)

    def test_archive_during_slow_read_cannot_restore_old_row_or_path(self):
        # Prime the lookup cache before the archive invalidates it.
        with self.catalog.lock:
            self.assertEqual(self.catalog.row_at(self.paths['archived-chat']), self.archived)
        def read():
            self.now = 101.0
            self.catalog.forget('archived-chat')
            self.now = 132.0
            return list(self.rows), dict(self.paths)
        self.catalog.reader = read
        self.catalog.refresh()
        self.assert_archived_absent()

    def test_read_started_within_grace_keeps_archive_when_it_finishes_late(self):
        self.catalog.forget('archived-chat')
        self.now = 129.0
        def read():
            self.now = 131.0
            return list(self.rows), dict(self.paths)
        self.catalog.reader = read
        self.catalog.refresh()
        self.assert_archived_absent()
        # A subsequent read starts after expiry and can trust Codex again.
        self.catalog.refresh()
        self.assertEqual(self.catalog.rows, self.rows)
        self.assertEqual(self.catalog.paths, self.paths)
        self.assertEqual(self.catalog.forgotten, {})

    def test_new_read_at_grace_boundary_trusts_current_native_rows(self):
        self.catalog.forget('archived-chat')
        self.now = 130.0
        self.catalog.refresh()
        self.assertEqual(self.catalog.rows, self.rows)
        self.assertEqual(self.catalog.paths, self.paths)
        self.assertEqual(self.catalog.forgotten, {})

    def test_explicit_restore_during_read_allows_row_and_path_again(self):
        self.catalog.forget('archived-chat')
        self.now = 101.0
        def read():
            self.catalog.recall('archived-chat')
            self.now = 102.0
            return list(self.rows), dict(self.paths)
        self.catalog.reader = read
        self.catalog.refresh()
        self.assertEqual(self.catalog.rows, self.rows)
        self.assertEqual(self.catalog.paths, self.paths)
        self.assertEqual(self.catalog.forgotten, {})


class TestCatalogRefreshOrdering(unittest.TestCase):
    def test_explicit_reread_does_not_also_schedule_a_background_read(self):
        catalog = SessionCatalog(lambda: ([], {}))
        with patch.object(cx, '_CATALOG', catalog), \
             patch.object(cx, '_CATALOG_HOME', cx._home()), \
             patch.object(cx.os.path, 'isdir', return_value=True), \
             patch.object(threading.Thread, 'start') as start:
            self.assertEqual(cx.catalog_reread(), 'ready')
        start.assert_not_called()
        self.assertFalse(catalog.busy)

    def test_explicit_refresh_is_busy_while_reading(self):
        catalog = SessionCatalog()
        def read():
            self.assertTrue(catalog.busy)
            catalog.snapshot()
            return [], {}
        catalog.reader = read
        with patch.object(threading.Thread, 'start') as start:
            catalog.refresh()
        start.assert_not_called()
        self.assertFalse(catalog.busy)

    def test_older_completion_does_not_clear_a_newer_reads_busy_state(self):
        entered = [threading.Event(), threading.Event()]
        release = [threading.Event(), threading.Event()]
        def read(index):
            entered[index].set()
            if not release[index].wait(5):
                raise AssertionError('catalog fixture was not released')
            return [], {}
        catalog = SessionCatalog(lambda: read(0))
        older = threading.Thread(target=catalog.refresh)
        newer = threading.Thread(target=catalog.refresh)
        older.start()
        try:
            self.assertTrue(entered[0].wait(5))
            catalog.reader = lambda: read(1)
            newer.start()
            self.assertTrue(entered[1].wait(5))
            release[0].set()
            older.join(5)
            self.assertFalse(older.is_alive())
            self.assertTrue(catalog.busy)
            with patch.object(threading.Thread, 'start') as start:
                catalog.snapshot()
            start.assert_not_called()
        finally:
            for event in release:
                event.set()
            older.join(5)
            if newer.ident is not None:
                newer.join(5)
        self.assertFalse(newer.is_alive())
        self.assertFalse(catalog.busy)

    def test_older_completion_cannot_replace_the_newer_snapshot_or_readiness(self):
        for older_fails in (False, True):
            for newer_fails in (False, True):
                with self.subTest(older_fails=older_fails, newer_fails=newer_fails):
                    self.assert_newest_read_wins(older_fails, newer_fails)

    def assert_newest_read_wins(self, older_fails, newer_fails):
        clock = [100.0]
        old_entered, release_old = threading.Event(), threading.Event()
        stable = {'session_id': 'stable-chat', 'can_send': True}
        catalog = SessionCatalog(lambda: ([stable], {'stable-chat': '/stable'}))
        with patch.object(cx.time, 'monotonic', side_effect=lambda: clock[0]):
            catalog.refresh()
            def older():
                old_entered.set()
                if not release_old.wait(5):
                    raise AssertionError('older fixture was not released')
                if older_fails:
                    raise OSError('older read failed')
                return [{'session_id': 'old-chat', 'can_send': True}], {'old-chat': '/old'}
            catalog.reader = older
            worker = threading.Thread(target=catalog.refresh)
            worker.start()
            try:
                self.assertTrue(old_entered.wait(5))
                def newer():
                    if newer_fails:
                        raise OSError('newer read failed')
                    return [{'session_id': 'new-chat', 'can_send': True}], {'new-chat': '/new'}
                catalog.reader = newer
                clock[0] = 200.0
                catalog.refresh()
                expected = (list(catalog.rows), dict(catalog.paths), catalog.status, catalog.checked)
                clock[0] = 300.0
            finally:
                release_old.set()
                worker.join(5)
            self.assertFalse(worker.is_alive())
            self.assertEqual((catalog.rows, catalog.paths, catalog.status, catalog.checked), expected)
            self.assertFalse(catalog.busy)


class TestCatalogWorkerRecovery(unittest.TestCase):
    def setUp(self):
        self.clock = 100.0
        self.log = io.StringIO()
        timer = patch('codex_sessions.time.monotonic', side_effect=lambda: self.clock)
        timer.start()
        self.addCleanup(timer.stop)
        stderr = contextlib.redirect_stderr(self.log)
        stderr.__enter__()
        self.addCleanup(stderr.__exit__, None, None, None)

    def fail_start(self, catalog):
        with patch('codex_sessions.threading.Thread.start',
                   side_effect=RuntimeError('private worker failure detail')):
            return catalog.snapshot()

    def test_initial_start_failure_reports_unavailable_and_retries(self):
        catalog = SessionCatalog(lambda: ([], {}))
        self.assertEqual(self.fail_start(catalog), {'sessions': [], 'status': 'unavailable'})
        self.assertFalse(catalog.busy)
        self.clock += 4
        with patch('codex_sessions.threading.Thread.start') as start:
            catalog.snapshot()
        start.assert_called_once()
        self.assertNotIn('private worker failure detail', self.log.getvalue())

    def test_failed_refresh_keeps_rows_but_disables_sending(self):
        row = {'session_id': 'example-chat', 'title': 'Saved chat', 'can_send': True}
        catalog = SessionCatalog(lambda: ([row], {'example-chat': '/synthetic/rollout'}))
        catalog.refresh()
        self.clock += 4
        self.assertEqual(self.fail_start(catalog), {
            'sessions': [dict(row, can_send=False)], 'status': 'unavailable'})
        self.assertTrue(row['can_send'])
        self.assertEqual(catalog.paths, {'example-chat': '/synthetic/rollout'})

    def test_failed_starts_use_normal_retry_delay_and_log_only_transition(self):
        catalog = SessionCatalog(lambda: ([], {}))
        self.fail_start(catalog)
        with patch('codex_sessions.threading.Thread.start') as start:
            for elapsed in (0, 1, 3.999):
                self.clock = 100 + elapsed
                self.assertEqual(catalog.snapshot()['status'], 'unavailable')
            start.assert_not_called()
        self.clock = 104
        self.fail_start(catalog)
        self.assertEqual(self.log.getvalue().splitlines(), [
            'relay: codex catalog loading -> unavailable (0 rows)'])
        self.clock = 107.999
        with patch('codex_sessions.threading.Thread.start') as start:
            catalog.snapshot()
            start.assert_not_called()
        self.clock = 108
        with patch('codex_sessions.threading.Thread.start') as start:
            catalog.snapshot()
            start.assert_called_once()

    def test_actual_worker_recovers_after_failure_and_remains_single(self):
        entered, release = threading.Event(), threading.Event()
        workers = []
        actual_start = threading.Thread.start
        row = {'session_id': 'recovered-chat', 'can_send': True}
        def read():
            entered.set()
            if not release.wait(3):
                raise OSError('test reader not released')
            return [row], {}
        def start(worker):
            workers.append(worker)
            actual_start(worker)
        catalog = SessionCatalog(read)
        self.fail_start(catalog)
        self.clock += 4
        try:
            with patch('codex_sessions.threading.Thread.start', start):
                self.assertEqual(catalog.snapshot()['status'], 'unavailable')
                self.assertTrue(entered.wait(3))
                for _ in range(10):
                    catalog.snapshot()
                self.assertEqual(len(workers), 1)
        finally:
            release.set()
            for worker in workers:
                worker.join(3)
                self.assertFalse(worker.is_alive())
        self.assertEqual(catalog.snapshot(), {'sessions': [row], 'status': 'ready'})
        self.assertFalse(catalog.busy)

    def test_closed_log_does_not_prevent_later_recovery(self):
        catalog = SessionCatalog(lambda: ([], {}))
        closed = io.StringIO()
        closed.close()
        with contextlib.redirect_stderr(closed):
            self.assertEqual(self.fail_start(catalog)['status'], 'unavailable')
        self.clock += 4
        with patch('codex_sessions.threading.Thread.start') as start:
            catalog.snapshot()
            start.assert_called_once()

    def test_worker_construction_failure_also_allows_retry(self):
        catalog = SessionCatalog(lambda: ([], {}))
        with patch('codex_sessions.threading.Thread', side_effect=RuntimeError('unavailable')):
            self.assertEqual(catalog.snapshot()['status'], 'unavailable')
        self.clock += 4
        with patch('codex_sessions.threading.Thread.start') as start:
            catalog.snapshot()
            start.assert_called_once()


class TestCatalogBackgroundBudget(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        self.calls = []
        self.closed = []
        self.clients = []
        timer = patch.object(cx, 'time', SimpleNamespace(
            monotonic=lambda: self.now, time=lambda: 100.0))
        timer.start()
        self.addCleanup(timer.stop)
        reported = patch.object(cx, '_BACKGROUND_UNAVAILABLE_REPORTED', False)
        reported.start()
        self.addCleanup(reported.stop)
        stderr = contextlib.redirect_stderr(io.StringIO())
        stderr.__enter__()
        self.addCleanup(stderr.__exit__, None, None, None)

    @staticmethod
    def row(number, state='idle'):
        return {'id': 'catalog-%04d' % number, 'cwd': '/synthetic',
                'updatedAt': number, 'status': {'type': state}}

    def read(self, pages, background_delays=()):
        fixture = self
        delays = iter(background_delays)

        class Client:
            def __init__(self, **_kwargs):
                fixture.clients.append(self)

            def rpc(self, method, params):
                fixture.calls.append((method, dict(params), fixture.now))
                if method == 'thread/list':
                    index = int(params['cursor']) if params['cursor'] else 0
                    delay, rows = pages[index]
                    fixture.now += delay
                    return {'data': rows,
                            'nextCursor': str(index + 1) if index + 1 < len(pages) else None}
                fixture.assertEqual(method, 'thread/backgroundTerminals/list')
                fixture.now += next(delays, 0.0)
                return {'data': [{'processId': 'task-' + params['threadId'],
                                  'command': 'sleep 30'}]}

            def close(self):
                fixture.closed.append(self)

        try:
            rows, _paths = cx._read_catalog(client_factory=Client, endpoints=['fixture'],
                                            open_paths=set())
            return {row['session_id']: row for row in rows}
        finally:
            self.assertEqual(self.closed, self.clients)

    def background_calls(self):
        return [call for call in self.calls if call[0] == 'thread/backgroundTerminals/list']

    def test_slow_catalog_pages_do_not_spend_background_allowance(self):
        rows = self.read([(2.6, [self.row(1, 'active')]), (2.6, [self.row(2)])])
        self.assertEqual(rows['catalog-0002']['state_reason'], 'tasks')
        self.assertEqual(rows['catalog-0002']['running_tasks'], 1)
        self.assertEqual(len(self.background_calls()), 1)

    def test_list_time_between_background_queries_does_not_consume_their_budget(self):
        rows = self.read([(2.0, [self.row(1)]), (2.5, [self.row(2)])], [1.0, 1.0])
        self.assertEqual([rows[sid]['running_tasks'] for sid in sorted(rows)], [1, 1])
        self.assertEqual(len(self.background_calls()), 2)

    def test_background_budget_is_shared_across_rows_after_a_slow_list(self):
        rows = self.read([(2.6, [self.row(1, 'active')]),
                          (2.6, [self.row(2), self.row(3), self.row(4)])], [3.0, 3.0])
        self.assertEqual([rows['catalog-%04d' % n]['running_tasks'] for n in (2, 3, 4)],
                         [1, 1, 0])
        self.assertEqual(len(self.background_calls()), 2)

    def test_exhausted_allowance_does_not_reset_on_the_next_catalog_page(self):
        rows = self.read([(0.0, [self.row(1), self.row(2)]),
                          (2.0, [self.row(3)])], [3.0, 3.0])
        self.assertEqual([rows[sid]['running_tasks'] for sid in sorted(rows)], [1, 1, 0])
        self.assertEqual(len(self.background_calls()), 2)

    def test_catalog_page_time_still_obeys_its_own_bound(self):
        with self.assertRaisesRegex(ValueError, 'time bound'):
            self.read([(8.0, [self.row(1, 'active')]),
                       (8.0, [self.row(2, 'active')]), (0.0, [self.row(3)])])
        self.assertEqual(len(self.calls), 2)

    def test_background_time_does_not_spend_the_catalog_page_allowance(self):
        rows = self.read([(7.0, [self.row(1)]), (7.0, [self.row(2, 'active')]),
                          (0.0, [self.row(3, 'active')])], [3.0])
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows['catalog-0001']['running_tasks'], 1)
        self.assertEqual(len(self.calls), 4)


if __name__ == '__main__':
    unittest.main()
