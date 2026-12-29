# -*- coding: utf-8 -*-
"""Codex in the helper: its catalog, threads, plugin and hooks. Codex's lane (CLAUDE.md).

Moved verbatim from test_claude_risk_classifier.py (2026-12-18); the
shared helpers and fixtures are in tests_common.py.
"""
# ruff: noqa: F403, F405
from tests_common import *


class TestCodexActiveSessions:
    """Codex rollouts are durable history; only an open one belongs on wrist."""

    def _rollout(self, tmp_path, session_id="cx-1", originator="codex-tui",
                 cwd="/work/Example"):
        path = tmp_path / "sessions" / "2026" / "10" / "26" / ("rollout-" + session_id + ".jsonl")
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({
            "type": "session_meta",
            "payload": {"id": session_id, "cwd": cwd, "originator": originator},
        }) + "\n", encoding="utf-8")
        return path

    def test_an_open_rollout_becomes_a_codex_row(self, tmp_path):
        import codex_sessions
        rollout = self._rollout(tmp_path, originator="Codex Desktop")
        index = tmp_path / "session_index.jsonl"
        index.write_text(json.dumps({"id": "cx-1", "thread_name": "Repair session list"}) + "\n")
        [row] = codex_sessions.active_sessions(
            sessions_dir=str(tmp_path / "sessions"), index_path=str(index),
            open_paths={str(rollout)})
        assert row["agent"] == "codex"
        assert row["title"] == "Repair session list"
        assert row["project"] == "Example"
        assert row["status"] == "Desktop"
        assert row["state"] == "running" and row["live"] is True

    def test_a_saved_rollout_is_not_an_active_session(self, tmp_path):
        import codex_sessions
        self._rollout(tmp_path)
        assert codex_sessions.active_sessions(
            sessions_dir=str(tmp_path / "sessions"), open_paths=set()) == []

    def test_a_bad_rollout_is_ignored_without_hiding_a_good_one(self, tmp_path):
        import codex_sessions
        good = self._rollout(tmp_path, session_id="cx-good")
        bad = tmp_path / "sessions" / "2026" / "10" / "26" / "rollout-bad.jsonl"
        bad.write_text("not json\n", encoding="utf-8")
        rows = codex_sessions.active_sessions(
            sessions_dir=str(tmp_path / "sessions"), open_paths={str(good), str(bad)})
        assert [row["session_id"] for row in rows] == ["cx-good"]

    def test_the_combined_list_is_unchanged_without_codex(self, tmp_path, monkeypatch):
        import watch_dashboard as wd
        claude = [{"session_id": "cc-1", "modified": 100, "agent": None}]
        monkeypatch.setattr(wd, "recent_sessions", lambda **_kwargs: claude)
        assert wd.active_sessions(codex_rows=[]) is claude

    def test_the_combined_list_merges_by_recency_and_keeps_a_waiting_claude_row(self,
                                                                                  tmp_path, monkeypatch):
        import watch_dashboard as wd
        claude = [
            {"session_id": "cc-new", "modified": 100, "agent": None},
            {"session_id": "cc-wait", "modified": 1, "agent": None},
        ]
        codex = [{"session_id": "cx-new", "modified": 200, "agent": "codex"}]
        monkeypatch.setattr(wd, "recent_sessions", lambda **_kwargs: claude)
        rows = wd.active_sessions(limit=2, waiting={"cc-wait-full"}, codex_rows=codex)
        assert [row["session_id"] for row in rows] == ["cx-new", "cc-new", "cc-wait"]


class TestCodexCatalog:
    @staticmethod
    def _comparison():
        # Product-only validation tool: the public helper omits it. Load
        # it only in private_layout tests, as the login-item tests do.
        return importlib.import_module("codex_catalog_check")

    def test_a_rollouts_identity_is_read_once_per_file(self, tmp_path, monkeypatch):
        """Every catalog row asks its rollout's identity every 4 s; Codex
        writes it once, so the same file is not opened again for it. A file
        replaced, or cut short and written anew, is read again."""
        import builtins
        import codex_sessions as cx

        def meta(sid, cwd="/garden"):
            return json.dumps({"type": "session_meta", "payload": {
                "id": sid, "cwd": cwd, "originator": "codex_cli_rs"}}) + "\n"
        path = tmp_path / "rollout-a.jsonl"
        path.write_text(meta("catalog-0001"))
        opened = []
        real_open = builtins.open

        def counting_open(file, *args, **kwargs):
            opened.append(str(file))
            return real_open(file, *args, **kwargs)
        monkeypatch.setattr(builtins, "open", counting_open)
        first = cx._rollout_meta(str(path))
        assert first["session_id"] == "catalog-0001" and first["cwd"] == "/garden"
        with real_open(path, "a") as handle:
            handle.write(json.dumps({"type": "event_msg", "payload": {}}) + "\n")
        first["cwd"] = "changed by a caller"
        assert cx._rollout_meta(str(path)) == {"session_id": "catalog-0001", "cwd": "/garden",
                                               "originator": "codex_cli_rs"}
        assert len(opened) == 1, "an unchanged identity was read again"
        fresh = tmp_path / "fresh.jsonl"
        fresh.write_text(meta("catalog-0002"))
        os.replace(fresh, path)
        assert cx._rollout_meta(str(path))["session_id"] == "catalog-0002"
        with real_open(path, "w") as handle:
            handle.write(meta("cat-3", "/"))
        assert cx._rollout_meta(str(path))["session_id"] == "cat-3"
        empty = tmp_path / "rollout-b.jsonl"
        empty.write_text("")
        assert cx._rollout_meta(str(empty)) is None
        with real_open(empty, "a") as handle:
            handle.write(meta("catalog-0004"))
        assert cx._rollout_meta(str(empty))["session_id"] == "catalog-0004"
        assert cx._rollout_meta(str(tmp_path / "gone.jsonl")) is None

    def test_status_transitions_are_logged_once_without_session_details(self, capsys):
        import codex_sessions as cx
        row = {"session_id": "private-session-id", "title": "private user text", "can_send": True}
        catalog = cx.SessionCatalog(lambda: ([row], {}))
        catalog.refresh()
        catalog.refresh()
        def fail():
            raise OSError("private connection detail")
        catalog.reader = fail
        catalog.refresh()
        catalog.refresh()
        assert catalog.snapshot() == {"sessions": [dict(row, can_send=False)], "status": "unavailable"}
        catalog.reader = lambda: ([], {})
        catalog.refresh()
        catalog.refresh()
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err.splitlines() == [
            "relay: codex catalog loading -> ready (1 rows)",
            "relay: codex catalog ready -> unavailable (1 rows)",
            "relay: codex catalog unavailable -> ready (0 rows)",
        ]
        assert catalog.snapshot() == {"sessions": [], "status": "ready"}

    def test_failed_initial_catalog_read_logs_loading_to_unavailable(self, capsys):
        import codex_sessions as cx
        def fail():
            raise ValueError("private invalid page")
        catalog = cx.SessionCatalog(fail)
        catalog.refresh()
        catalog.refresh()
        assert capsys.readouterr().err == "relay: codex catalog loading -> unavailable (0 rows)\n"

    def test_closed_catalog_log_does_not_discard_a_healthy_snapshot(self, monkeypatch):
        import codex_sessions as cx
        class ClosedLog:
            def write(self, _text):
                raise OSError("closed")
        row = {"session_id": "catalog-0001", "can_send": True}
        catalog = cx.SessionCatalog(lambda: ([row], {}))
        monkeypatch.setattr(cx.sys, "stderr", ClosedLog())
        catalog.refresh()
        assert catalog.snapshot() == {"sessions": [row], "status": "ready"}

    def test_a_closed_stderr_stream_does_not_break_catalog_recovery(self, monkeypatch):
        import io
        import codex_sessions as cx
        stream = io.StringIO()
        stream.close()
        monkeypatch.setattr(cx.sys, "stderr", stream)
        row = {"session_id": "catalog-0001", "can_send": True}
        catalog = cx.SessionCatalog(lambda: ([row], {}))
        catalog.refresh()
        assert catalog.snapshot() == {"sessions": [row], "status": "ready"}
        def fail():
            raise OSError("disconnected")
        catalog.reader = fail
        catalog.refresh()
        assert catalog.snapshot() == {"sessions": [dict(row, can_send=False)], "status": "unavailable"}
        catalog.reader = lambda: ([], {})
        catalog.refresh()
        assert catalog.snapshot() == {"sessions": [], "status": "ready"}

    @pytest.mark.parametrize("broken", [([None], {}), ([], None)])
    def test_malformed_refresh_keeps_the_last_snapshot_unavailable(self, broken):
        import codex_sessions as cx
        row = {"session_id": "catalog-0001", "can_send": True}
        catalog = cx.SessionCatalog(lambda: ([row], {}))
        catalog.refresh()
        catalog.reader = lambda: broken
        catalog.refresh()
        assert catalog.snapshot() == {"sessions": [dict(row, can_send=False)], "status": "unavailable"}

    def test_logging_preserves_archive_during_an_inflight_refresh(self, capsys):
        import threading
        import codex_sessions as cx
        row = {"session_id": "catalog-0001", "title": "Private name", "can_send": True}
        sid = row["session_id"]
        catalog = cx.SessionCatalog(lambda: ([row], {sid: "/private/transcript"}))
        catalog.refresh()
        entered, release = threading.Event(), threading.Event()
        def delayed():
            entered.set()
            assert release.wait(5), "test reader was not released"
            return [row], {sid: "/private/transcript"}
        catalog.reader = delayed
        worker = threading.Thread(target=catalog.refresh)
        worker.start()
        try:
            assert entered.wait(5), "test reader did not start"
            catalog.forget(sid)
        finally:
            release.set()
            worker.join(5)
        assert not worker.is_alive()
        assert catalog.snapshot() == {"sessions": [], "status": "ready"}
        assert catalog.paths == {}
        catalog.recall(sid)
        catalog.refresh()
        assert catalog.snapshot() == {"sessions": [row], "status": "ready"}
        assert catalog.paths == {sid: "/private/transcript"}
        assert capsys.readouterr().err == "relay: codex catalog loading -> ready (1 rows)\n"

    @pytest.mark.private_layout
    def test_native_comparison_capture_reads_every_page_without_mutations(self):
        check = self._comparison()
        capture_native, native_rows = check.capture_native, check.native_rows
        responses = iter([
            {"data": [self.row()], "nextCursor": "older"},
            {"data": [self.row("catalog-0002", name="Older"),
                      self.row("catalog-0003", source="exec")], "nextCursor": None},
        ])
        cursors = []
        def rpc(method, params):
            assert method == "thread/list"
            assert params["archived"] is False and params["useStateDbOnly"] is True
            cursors.append(params["cursor"])
            return next(responses)
        assert native_rows(capture_native(rpc)) == {"catalog-0001": "Phone name", "catalog-0002": "Older"}
        assert cursors == [None, "older"]

    @pytest.mark.private_layout
    def test_native_comparison_capture_refuses_cyclic_paging(self):
        capture_native = self._comparison().capture_native
        calls = []
        def rpc(method, params):
            calls.append(method)
            return {"data": [], "nextCursor": "same"}
        with pytest.raises(ValueError):
            capture_native(rpc)
        assert calls == ["thread/list", "thread/list"]

    @pytest.mark.private_layout
    def test_comparison_catches_missing_extra_and_renamed_chats(self):
        compare = self._comparison().compare
        native = {"archived": False, "pages": [
            {"cursor": None, "data": [self.row()], "nextCursor": "older"},
            {"cursor": "older", "data": [self.row("catalog-0002", name="Older")], "nextCursor": None},
        ]}
        helper = {"pages": [{"cursor": None, "next_cursor": None, "codex_status": "ready",
            "sessions": [{"agent": "claude", "session_id": "cc", "title": "Claude"},
                         {"agent": "codex", "session_id": "catalog-0001", "title": "Old name"},
                         {"agent": "codex", "session_id": "catalog-0003", "title": "Archived"}]}]}
        assert compare(native, helper) == {
            "match": False, "native_count": 2, "helper_count": 2,
            "missing": ["catalog-0002"], "extra": ["catalog-0003"],
            "title_mismatch": ["catalog-0001"],
        }
        helper["pages"][0]["sessions"] = [
            {"agent": "codex", "session_id": "catalog-0002", "title": "Older"}]
        helper["pages"][0]["next_cursor"] = "rest"
        helper["pages"].append({"cursor": "rest", "next_cursor": None, "codex_status": "ready",
            "sessions": [{"agent": "codex", "session_id": "catalog-0001", "title": "Phone name"}]})
        assert compare(native, helper)["match"] is True

    @pytest.mark.private_layout
    @pytest.mark.parametrize("source,problem", [
        ("native", "open"), ("helper", "open"),
        ("native", "disconnected"), ("helper", "disconnected"),
        ("native", "cycle"), ("helper", "cycle"),
        ("native", "missing-terminal"), ("helper", "missing-terminal"),
        ("native", "after-terminal"), ("helper", "after-terminal"),
    ])
    def test_comparison_rejects_incomplete_or_invalid_pagination(self, source, problem):
        compare = self._comparison().compare
        native = {"archived": False, "pages": [{"cursor": None, "data": [], "nextCursor": None}]}
        helper = {"pages": [{"cursor": None, "sessions": [], "next_cursor": None, "codex_status": "ready"}]}
        capture = native if source == "native" else helper
        key = "nextCursor" if source == "native" else "next_cursor"
        page = capture["pages"][0]
        if problem == "open":
            page[key] = "more"
        elif problem == "missing-terminal":
            del page[key]
        elif problem == "disconnected":
            page["cursor"] = "skipped-first-page"
        elif problem == "cycle":
            page[key] = "same"
            capture["pages"].append(dict(page, cursor="same"))
        else:
            capture["pages"].append(dict(page))
        with pytest.raises(ValueError):
            compare(native, helper)

    @pytest.mark.private_layout
    @pytest.mark.parametrize("problem", ["loading", "unavailable", "duplicate", "invalid-id", "archived", "unknown-agent"])
    def test_comparison_never_calls_unavailable_or_malformed_data_a_match(self, problem):
        compare = self._comparison().compare
        native = {"archived": False, "pages": [{"cursor": None, "data": [self.row()], "nextCursor": None}]}
        row = {"agent": "codex", "session_id": "catalog-0001", "title": "Phone name"}
        page = {"cursor": None, "sessions": [row], "next_cursor": None, "codex_status": "ready"}
        if problem in ("loading", "unavailable"):
            page["codex_status"] = problem
        elif problem == "duplicate":
            page["sessions"].append(dict(row))
        elif problem == "invalid-id":
            row["session_id"] = None
        elif problem == "unknown-agent":
            row["agent"] = "unsupported"
        else:
            native["pages"][0]["data"][0]["archived"] = True
        with pytest.raises(ValueError):
            compare(native, {"pages": [page]})

    @pytest.mark.private_layout
    def test_comparison_is_offline_and_omits_private_ids_by_default(self, tmp_path, monkeypatch, capsys):
        check = self._comparison()
        import codex_sessions as cx
        def no_discovery(row):
            assert row["path"] is None
            return None
        monkeypatch.setattr(cx, "_catalog_delivery_path", no_discovery)
        native = {"archived": False, "pages": [{"cursor": None, "data": [self.row(
            path="/private/transcript")], "nextCursor": None}]}
        helper = {"pages": [{"cursor": None, "sessions": [], "next_cursor": None, "codex_status": "ready"}]}
        native_file, helper_file = tmp_path / "native.json", tmp_path / "helper.json"
        native_file.write_text(json.dumps(native))
        helper_file.write_text(json.dumps(helper))
        before = native_file.read_bytes(), helper_file.read_bytes()
        args = ["--native", str(native_file), "--helper", str(helper_file)]
        assert check.main(args) == 1
        out = capsys.readouterr().out
        assert "catalog-0001" not in out and json.loads(out)["missing"] == 1
        assert check.main(args + ["--details"]) == 1
        assert json.loads(capsys.readouterr().out)["missing"] == ["catalog-0001"]
        assert before == (native_file.read_bytes(), helper_file.read_bytes())
        helper_file.write_text("invalid JSON containing private text")
        assert check.main(args) == 2
        out, err = capsys.readouterr()
        assert out == "" and "private text" not in err

    @staticmethod
    def database(tmp_path):
        import sqlite3
        path = tmp_path / "state_5.sqlite"
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE threads (id TEXT PRIMARY KEY, cwd TEXT, rollout_path TEXT, "
                       "source TEXT, title TEXT, name TEXT, preview TEXT, updated_at INTEGER, "
                       "recency_at_ms INTEGER, archived INTEGER, attached_thread_parent_id TEXT)")
            db.execute("CREATE TABLE thread_spawn_edges (parent_thread_id TEXT, child_thread_id TEXT)")
        return path

    def test_native_database_lists_unloaded_chats_without_a_control_socket(self, tmp_path, monkeypatch):
        import sqlite3
        import codex_sessions as cx
        monkeypatch.setenv("CODEX_HOME", str(tmp_path))
        path = self.database(tmp_path)
        with sqlite3.connect(path) as db:
            for sid, source, archived, parent, name, recency in [
                ("catalog-0001", "cli", 0, None, "Renamed on phone", 200001),
                ("catalog-0002", "vscode", 0, None, None, 200000),
                ("catalog-0003", "cli", 1, None, "Archived", 300000),
                ("catalog-0004", "exec", 0, None, "Background", 300000),
                ("catalog-0005", '{"subagent":{"other":"guardian"}}', 0, None, "Review", 300000),
                ("catalog-0006", "cli", 0, "catalog-0001", "Child", 300000)]:
                db.execute("INSERT INTO threads VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                           (sid, str(tmp_path), None, source, "Original title", name, "Preview",
                            100, recency, archived, parent))
        before = path.read_bytes()
        rows, paths = cx._read_database_catalog(open_paths=set())
        assert [row["session_id"] for row in rows] == ["catalog-0001", "catalog-0002"]
        assert [row["title"] for row in rows] == ["Renamed on phone", "Preview"]
        assert all(row["can_send"] is False for row in rows)
        assert paths == {} and path.read_bytes() == before
        # A new snapshot sees archive removal; it never reconstructs rows from history.
        with sqlite3.connect(path) as db:
            db.execute("UPDATE threads SET archived=1")
        assert cx._read_database_catalog(open_paths=set()) == ([], {})

    @staticmethod
    def refuse_plain_read_only(monkeypatch):
        """What the owner's Mac did: the read-only open is refused."""
        import sqlite3
        opened, real = [], sqlite3.connect

        def connect(address, *args, **options):
            if isinstance(address, str) and address.startswith("file:"):
                opened.append(address)
                if "immutable" not in address:
                    raise sqlite3.OperationalError("unable to open database file")
            return real(address, *args, **options)
        monkeypatch.setattr(sqlite3, "connect", connect)
        return opened

    def test_a_database_codex_has_closed_is_still_read(self, tmp_path, monkeypatch):
        """2026-11-16, the owner's Mac: with Codex not holding its catalog
        open, the read-only open failed and the wrist said "Codex chats are
        unavailable" for three days. The file is whole once its side files
        are gone, and reading it that way creates nothing."""
        import sqlite3
        import codex_sessions as cx
        home = tmp_path / "codex-home"
        home.mkdir()
        monkeypatch.setenv("CODEX_HOME", str(home))
        path = self.database(home)
        with sqlite3.connect(path) as db:
            db.execute("INSERT INTO threads VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                       ("catalog-0001", str(home), None, "cli", "Title", None, "Preview",
                        100, 200000, 0, None))
        before = path.read_bytes()
        opened = self.refuse_plain_read_only(monkeypatch)
        rows, _ = cx._read_database_catalog(open_paths=set())
        assert [row["session_id"] for row in rows] == ["catalog-0001"]
        assert len(opened) == 2 and "immutable=1" in opened[1] and "mode=ro" in opened[1]
        assert path.read_bytes() == before, "read, never written"
        assert [item.name for item in home.iterdir()] == ["state_5.sqlite"]

    @pytest.mark.parametrize("side", ["-wal", "-shm"])
    def test_a_database_codex_is_writing_is_not_read_around_its_log(self, tmp_path, monkeypatch, side):
        """With a side file there, what is in it may not have reached the
        main file: reading that alone would show an old list as new."""
        import codex_sessions as cx
        monkeypatch.setenv("CODEX_HOME", str(tmp_path))
        self.database(tmp_path)
        (tmp_path / ("state_5.sqlite" + side)).write_bytes(b"")
        opened = self.refuse_plain_read_only(monkeypatch)
        with pytest.raises(OSError):
            cx._read_database_catalog(open_paths=set())
        assert opened and not any("immutable" in address for address in opened)

    def test_missing_or_newer_incompatible_catalog_never_becomes_an_empty_success(self, tmp_path, monkeypatch):
        import codex_sessions as cx
        monkeypatch.setenv("CODEX_HOME", str(tmp_path))
        with pytest.raises(OSError):
            cx._read_database_catalog(open_paths=set())
        self.database(tmp_path)
        (tmp_path / "state_6.sqlite").write_bytes(b"unsupported database")
        with pytest.raises(OSError):
            cx._read_database_catalog(open_paths=set())

    @pytest.mark.parametrize("failure", ["setup", "probe", "fallback", "progress"])
    def test_failed_catalog_open_closes_its_connection(self, tmp_path, monkeypatch, failure):
        import sqlite3
        import codex_sessions as cx
        monkeypatch.setenv("CODEX_HOME", str(tmp_path))
        self.database(tmp_path)
        opened, connect = [], sqlite3.connect

        class FailingConnection(sqlite3.Connection):
            def execute(self, query, *args, **kwargs):
                if ((failure in ("setup", "fallback") and query == "PRAGMA query_only=ON")
                        or (failure == "probe" and query == "PRAGMA table_info(threads)")):
                    raise sqlite3.DatabaseError("synthetic initialization failure")
                return super().execute(query, *args, **kwargs)

            def set_progress_handler(self, *args):
                if failure == "progress":
                    raise sqlite3.DatabaseError("synthetic initialization failure")
                return super().set_progress_handler(*args)

        def failing_connect(address, **kwargs):
            if failure == "fallback" and "immutable=1" not in address:
                raise sqlite3.OperationalError("unable to open database file")
            connection = connect(address, factory=FailingConnection, **kwargs)
            opened.append(connection)
            return connection

        monkeypatch.setattr(sqlite3, "connect", failing_connect)
        try:
            with pytest.raises(sqlite3.DatabaseError, match="synthetic initialization failure"):
                cx._open_database()
            assert len(opened) == 1
            with pytest.raises(sqlite3.ProgrammingError, match="closed database"):
                opened[0].execute("SELECT 1")
        finally:
            for connection in opened:
                connection.close()

    def test_disconnected_native_transport_can_read_the_native_database(self):
        import codex_sessions as cx
        class MissingClient:
            def __init__(self, **_kwargs):
                raise FileNotFoundError("no control socket")
        expected = ([{"session_id": "catalog-0001", "can_send": False}], {})
        assert cx._read_catalog(MissingClient, ["missing"], database_reader=lambda: expected) == expected

    def test_native_read_failure_discards_partial_pages_before_database_recovery(self):
        import codex_sessions as cx
        closed = []
        class BrokenClient:
            def __init__(self, **_kwargs):
                self.first = True
            def rpc(self, _method, _params):
                if self.first:
                    self.first = False
                    return {"data": [TestCodexCatalog.row()], "nextCursor": "next"}
                raise OSError("connection lost")
            def close(self):
                closed.append(True)
        expected = ([{"session_id": "catalog-complete", "can_send": False}], {})
        assert cx._read_catalog(BrokenClient, ["fixture"], database_reader=lambda: expected) == expected
        assert closed == [True]

    @staticmethod
    def row(sid="catalog-0001", **changes):
        return dict({"id": sid, "cwd": "/work/Example", "name": "Phone name",
                     "updatedAt": 100, "recencyAt": 200, "source": "appServer",
                     "status": {"type": "notLoaded"}, "canAcceptDirectInput": None}, **changes)

    def read(self, pages, open_paths=frozenset()):
        import codex_sessions as cx
        calls, closed = [], []

        class Client:
            def __init__(self, **_kwargs):
                self.pages = iter(pages)

            def rpc(self, method, params):
                if method == "thread/backgroundTerminals/list":
                    return {"data": []}
                calls.append((method, params))
                return next(self.pages)

            def close(self):
                closed.append(True)

        rows, paths = cx._read_catalog(Client, ["fixture"], open_paths=open_paths)
        assert closed == [True]
        assert all(method == "thread/list" and params["useStateDbOnly"]
                   and params["archived"] is False for method, params in calls)
        return rows, paths, calls

    def test_unloaded_chat_is_visible_without_an_open_rollout(self):
        rows, _, _ = self.read([{"data": [self.row()]}])
        assert rows[0]["title"] == "Phone name"
        assert rows[0]["state"] == "idle" and rows[0]["can_send"] is False

    def desktop_chat(self, tmp_path, **changes):
        """A chat the shared server lists but does not hold: Desktop's own."""
        path = TestCodexActiveSessions()._rollout(tmp_path, session_id="catalog-0001")
        return path, self.row(path=str(path), source="vscode", **changes)

    def test_a_chat_open_in_desktop_is_open_on_the_wrist(self, tmp_path):
        """2026-11-18, the owner's wrist: a chat busy in Codex Desktop wore
        the moon, because Desktop opened the ordinary way keeps its chats
        on a server of its own and the shared one calls them not loaded."""
        path, thread = self.desktop_chat(tmp_path)
        asleep, _, _ = self.read([{"data": [thread]}])
        assert asleep[0]["live"] is False, "listed, and nothing holds it open"
        rows, _, _ = self.read([{"data": [thread]}], open_paths={str(path)})
        assert rows[0]["live"] is True and rows[0]["status"] == "Desktop"
        assert rows[0]["state"] in ("idle", "running", "asking")
        assert rows[0]["can_send"] == asleep[0]["can_send"], "seeing is not sending"

    def test_a_chat_the_server_holds_is_not_read_from_its_file(self, tmp_path, monkeypatch):
        import codex_sessions as cx
        path, thread = self.desktop_chat(tmp_path, status={"type": "idle"})
        monkeypatch.setattr(cx, "thread_info", lambda *_a, **_k: pytest.fail("read"))
        rows, _, _ = self.read([{"data": [thread]}], open_paths={str(path)})
        assert rows[0]["live"] is True and rows[0]["state"] == "idle"

    def test_no_sleeping_chat_means_no_look_at_other_programs(self, tmp_path, monkeypatch):
        import codex_sessions as cx
        _, thread = self.desktop_chat(tmp_path, status={"type": "idle"})
        monkeypatch.setattr(cx, "_inspect_open", lambda _paths: pytest.fail("asked"))
        self.read([{"data": [thread, self.row("catalog-0002")]}], open_paths=None)

    def test_only_sleeping_chats_are_asked_about_newest_first(self, tmp_path, monkeypatch):
        import codex_sessions as cx
        path, thread = self.desktop_chat(tmp_path)
        asked = []
        monkeypatch.setattr(cx, "_inspect_open", lambda paths: (asked.append(paths) or set(), True))
        many = [self.row("catalog-%04d" % number, path="/gone/%d.jsonl" % number, recencyAt=number)
                for number in range(1000, 1200)]
        rows, _, _ = self.read([{"data": [thread] + many}], open_paths=None)
        assert len(asked) == 1 and len(asked[0]) == 128
        assert asked[0][0] == "/gone/1199.jsonl" and str(path) not in asked[0]
        assert not any(row["live"] for row in rows)

    def test_a_look_that_got_no_answer_keeps_the_last_one(self, tmp_path, monkeypatch):
        """2026-11-19, the owner's Mac, busy with a build: three looks in
        twelve ran out of time, and each read an open chat as asleep."""
        import codex_sessions as cx
        path, thread = self.desktop_chat(tmp_path)
        monkeypatch.setattr(cx, "_OPEN_SEEN", {"at": None, "paths": frozenset()})
        answers = [({str(path)}, True), (set(), False), (set(), True), (set(), False)]
        monkeypatch.setattr(cx, "_inspect_open", lambda _paths: answers.pop(0))
        seen = [self.read([{"data": [thread]}], open_paths=None)[0][0]["live"] for _ in range(4)]
        # open; no answer, so still open; answered closed; no answer, so still closed
        assert seen == [True, True, False, False]

    def test_the_last_answer_does_not_stand_for_ever(self, tmp_path, monkeypatch):
        import codex_sessions as cx
        path, thread = self.desktop_chat(tmp_path)
        monkeypatch.setattr(cx, "_OPEN_SEEN", {
            "at": time.monotonic() - cx.OPEN_HELD_SECONDS - 1, "paths": frozenset({str(path)})})
        monkeypatch.setattr(cx, "_inspect_open", lambda _paths: (set(), False))
        rows, _, _ = self.read([{"data": [thread]}], open_paths=None)
        assert rows[0]["live"] is False

    def test_a_look_with_no_way_to_look_is_not_an_answer(self, monkeypatch):
        import codex_sessions as cx
        monkeypatch.setattr(cx, "_lsof_query", lambda _paths: None)
        monkeypatch.setattr(cx, "_proc_open_paths", lambda _paths: set())
        monkeypatch.setattr(cx, "_proc_listable", lambda: False)
        assert cx._inspect_open(["/gone.jsonl"]) == (set(), False)
        monkeypatch.setattr(cx, "_proc_listable", lambda: True)
        assert cx._inspect_open(["/gone.jsonl"]) == (set(), True)

    def test_untitled_chat_uses_native_preview_like_the_phone(self):
        import codex_sessions as cx
        row = cx._catalog_row(self.row(name=None, preview="Check the garden"))
        assert row["title"] == "Check the garden"

    @pytest.mark.parametrize("status,direct", [({"type": "notLoaded"}, None),
        ({"type": "idle"}, False)])
    def test_local_queue_and_resume_routes_keep_reply_controls(self, tmp_path, monkeypatch, status, direct):
        import codex_sessions as cx
        monkeypatch.setenv("CODEX_HOME", str(tmp_path))
        workspace = tmp_path / "work"
        workspace.mkdir()
        path = TestCodexActiveSessions()._rollout(tmp_path, session_id="catalog-0001", cwd=str(workspace))
        thread = self.row(cwd=str(workspace), path=str(path), status=status, canAcceptDirectInput=direct)
        rows, _, _ = self.read([{"data": [thread]}])
        assert rows[0]["can_send"] is True
        # A catalog row without a matching local transcript is not enough.
        thread["id"] = "catalog-other"
        assert cx._catalog_row(thread)["can_send"] is False
        thread.update(id="catalog-0001", path=str(tmp_path / "outside.jsonl"))
        assert cx._catalog_row(thread)["can_send"] is False

    def test_pagination_preserves_old_chats_and_deduplicates(self):
        rows, _, calls = self.read([
            {"data": [self.row()], "nextCursor": "older"},
            {"data": [self.row(), self.row("catalog-0002", name="Older", recencyAt=1)]}])
        assert [row["title"] for row in rows] == ["Phone name", "Older"]
        assert calls[1][1]["cursor"] == "older"

    def test_background_reviews_and_ephemeral_threads_are_not_phone_chats(self):
        rows, _, _ = self.read([{"data": [self.row(),
            self.row("catalog-0002", parentThreadId="catalog-0001"),
            self.row("catalog-0003", ephemeral=True),
            self.row("catalog-0004", source={"subAgent": "review"})]}])
        assert len(rows) == 1

    def test_shared_history_keeps_runtime_owner_but_duplicate_owners_disable_sends(self):
        import codex_sessions as cx
        values = {
            "history": self.row(),
            "owner": self.row(status={"type": "active", "activeFlags": []}, canAcceptDirectInput=True),
            "duplicate": self.row(status={"type": "idle"}, canAcceptDirectInput=True)}
        class Client:
            def __init__(self, socket_path):
                self.endpoint = socket_path
            def rpc(self, _method, _params):
                return {"data": [values[self.endpoint]]}
            def close(self):
                pass
        for endpoints in (["history", "owner"], ["owner", "history"]):
            rows, _ = cx._read_catalog(Client, endpoints)
            assert len(rows) == 1 and rows[0]["state"] == "running" and rows[0]["can_send"]
        rows, _ = cx._read_catalog(Client, ["owner", "duplicate"])
        assert len(rows) == 1 and rows[0]["can_send"] is False

    @pytest.mark.parametrize("status,expected,reason", [
        ({"type": "active", "activeFlags": []}, "running", "turn"),
        ({"type": "active", "activeFlags": ["waitingOnApproval"]}, "asking", "terminal"),
        ({"type": "active", "activeFlags": ["waitingOnUserInput"]}, "asking", "terminal"),
        ({"type": "idle"}, "idle", ""),
        ({"type": "notLoaded"}, "idle", "")])
    def test_runtime_state_comes_from_native_metadata(self, status, expected, reason):
        import codex_sessions as cx
        row = cx._catalog_row(self.row(status=status))
        assert (row["state"], row["state_reason"]) == (expected, reason)

    @pytest.mark.parametrize("pages", [
        [{"data": "bad"}],
        [{"data": [{}]}],
        [{"data": [], "nextCursor": "same"}, {"data": [], "nextCursor": "same"}],
        [{"data": [], "nextCursor": 2}],
        [{"data": [{"id": "catalog-0001", "cwd": "/work", "updatedAt": 1,
                    "status": {"type": "invented"}}]}]])
    def test_malformed_or_cyclic_catalog_is_rejected(self, pages):
        with pytest.raises(ValueError):
            self.read(pages)

    def test_failed_refresh_keeps_snapshot_and_disables_sends_then_recovers(self):
        import codex_sessions as cx
        row = cx._catalog_row(self.row(status={"type": "idle"}, canAcceptDirectInput=True))
        catalog = cx.SessionCatalog(lambda: ([row], {}))
        catalog.refresh()
        assert catalog.snapshot()["status"] == "ready"
        def fail():
            raise OSError("lost connection")
        catalog.reader = fail
        catalog.refresh()
        snapshot = catalog.snapshot()
        assert snapshot["status"] == "unavailable"
        assert snapshot["sessions"][0]["session_id"] == row["session_id"]
        assert snapshot["sessions"][0]["can_send"] is False
        catalog.reader = lambda: ([], {})  # successful empty/archived result removes it
        catalog.refresh()
        assert catalog.snapshot() == {"sessions": [], "status": "ready"}

    def test_an_archived_chat_leaves_the_snapshot_at_once(self):
        """archive-e2e.sh (#1170, 2026-11-02): the watch asks for the list
        the moment Codex says archived, and the snapshot, up to two
        refreshes old, still had the chat: it came back on the wrist for
        seconds, as if the archive had failed. A refresh already reading
        Codex when the archive lands must not bring it back either."""
        import codex_sessions as cx
        row = cx._catalog_row(self.row(status={"type": "idle"}))
        sid = row["session_id"]
        catalog = cx.SessionCatalog(lambda: ([row], {sid: "/x.jsonl"}))
        catalog.refresh()
        catalog.forget(sid)
        assert catalog.snapshot()["sessions"] == []
        assert sid not in catalog.paths
        catalog.refresh()                       # began before the archive
        assert catalog.snapshot()["sessions"] == []
        catalog.recall(sid)                     # restored: Codex's word again
        assert catalog.checked is None, "a restore asks Codex again at once"
        catalog.refresh()
        assert [r["session_id"] for r in catalog.snapshot()["sessions"]] == [sid]

    def test_a_forgotten_chat_returns_when_codex_still_lists_it_later(self, monkeypatch):
        import codex_sessions as cx
        row = cx._catalog_row(self.row(status={"type": "idle"}))
        catalog = cx.SessionCatalog(lambda: ([row], {}))
        clock = [100.0]
        monkeypatch.setattr(cx.time, "monotonic", lambda: clock[0])
        catalog.forget(row["session_id"])
        clock[0] += cx.FORGET_SECONDS + 1
        catalog.refresh()
        assert [r["session_id"] for r in catalog.snapshot()["sessions"]] == [row["session_id"]]

    def test_transcript_beyond_recent_window_uses_validated_catalog_path(self, tmp_path, monkeypatch):
        import codex_sessions as cx
        monkeypatch.setenv("CODEX_HOME", str(tmp_path))
        path = TestCodexActiveSessions()._rollout(tmp_path, session_id="catalog-0001")
        catalog = cx.SessionCatalog()
        catalog.paths["catalog-0001"] = str(path)
        monkeypatch.setattr(cx, "_CATALOG", catalog)
        monkeypatch.setattr(cx, "_CATALOG_HOME", str(tmp_path))
        monkeypatch.setattr(cx, "_rollouts", lambda _root: [])
        assert cx.find_rollout("catalog-0001") == str(path)
        catalog.paths["catalog-0001"] = str(tmp_path / "outside.jsonl")
        assert cx.find_rollout("catalog-0001") is None


class TestCodexThreads:
    """Codex's stored conversation feeds the existing watch thread wire."""

    @staticmethod
    def _line(kind, payload):
        return json.dumps({"type": kind, "payload": payload,
                           "timestamp": "2026-10-14T08:00:00Z"}) + "\n"

    @classmethod
    def _message(cls, role, text):
        return cls._line("response_item", {"type": "message", "role": role,
                         "content": [{"type": "input_text" if role == "user"
                                      else "output_text", "text": text}]})

    @pytest.mark.parametrize("brief", [True, False])
    def test_wrist_context_is_hidden_without_rewriting_the_rollout(self, tmp_path, brief):
        import codex_sessions as cx
        from codex_talk import message
        path = tmp_path / "rollout.jsonl"
        encoded = message('Say Kiwi', brief=brief)
        original = self._message('user', encoded) + self._message('assistant', 'Kiwi')
        path.write_text(original)
        first = cx.thread_info(str(path), 0)
        assert [t['text'] for t in first['turns']] == ['Say Kiwi', 'Kiwi']
        assert first['turns'][0]['n'] == 0
        assert path.read_text() == original
        with path.open('a') as handle:
            handle.write(self._message('user', message('Say pear', brief=brief)))
        assert [t['text'] for t in cx.thread_info(str(path), first['mark'])['turns']] == ['Say pear']

    def test_unmarked_history_and_assistant_wording_are_not_guessed_away(self, tmp_path):
        import codex_sessions as cx
        from codex_talk import message
        path = tmp_path / 'rollout.jsonl'
        legacy = 'Say Kiwi\n\nReply concisely for the watch.'
        quoted = 'Keep this sentence:\n\nReply concisely for the watch.'
        assistant = message('Discuss the transport format')
        path.write_text(self._message('user', legacy) + self._message('user', quoted)
                        + self._message('assistant', assistant))
        turns = cx.thread_info(str(path), 0)['turns']
        assert turns[0]['text'] == legacy and turns[1]['text'] == quoted
        assert 'Reply concisely for the watch.' in turns[2]['text']
        assert turns[2]['text'] != 'Discuss the transport format'

    @pytest.mark.parametrize('brief', [True, False])
    @pytest.mark.parametrize('text', [
        'Say Kiwi',
        'Explain the phrase "Reply concisely for the watch."',
        'Preserve this paragraph:\n\nReply concisely for the watch.',
        'First line\n\n⌚ say "Hej" \\path </tapproval-watch-message>',
    ])
    def test_wrist_words_preserve_dictation_quotes_and_delimiters(self, brief, text):
        from tapproval_wire import codex_wrist_message, codex_wrist_words
        encoded = codex_wrist_message(text, brief)
        assert codex_wrist_words(encoded) == text
        assert encoded.endswith('Reply concisely for the watch.') is brief
        nested = codex_wrist_message(encoded, brief)
        assert codex_wrist_words(nested) == encoded  # unwrap exactly one layer

    @pytest.mark.parametrize('body', ['not JSON', '[]', '{"text":3}',
                                      '{"text":"Kiwi","other":true}'])
    def test_invalid_wrist_envelopes_are_left_alone(self, body):
        from tapproval_wire import codex_wrist_message, codex_wrist_words
        encoded = codex_wrist_message('Kiwi').replace('{"text": "Kiwi"}', body)
        assert codex_wrist_words(encoded) is None

    @pytest.mark.parametrize('brief', [True, False])
    def test_a_deferred_restart_can_keep_its_cached_old_wire_module(self, tmp_path, monkeypatch, brief):
        import codex_sessions as cx
        import codex_talk as talk
        import tapproval_wire as wire
        monkeypatch.delattr(wire, 'codex_wrist_message')
        monkeypatch.delattr(wire, 'codex_wrist_words')
        text = talk.message('Say Kiwi', brief)
        expected = 'Say Kiwi' + ('\n\nReply concisely for the watch.' if brief else '')
        assert text == expected
        path = tmp_path / 'rollout.jsonl'
        path.write_text(self._message('user', text))
        assert cx.thread_info(str(path), 0)['turns'][0]['text'] == expected

    def test_only_conversation_is_shown_and_markdown_is_kept(self, tmp_path):
        import codex_sessions as cx
        path = tmp_path / "rollout.jsonl"
        path.write_text(
            self._message("developer", "Private instructions")
            + self._message("user", "<environment_context>private paths</environment_context>")
            + self._message("user", "# AGENTS.md instructions for /private/project")
            + self._message("user", "Fix **the bug**")
            + self._line("response_item", {"type": "reasoning", "summary": "private"})
            + self._message("assistant", "Done.\n\n```python\nprint('ok')\n```")
            + self._line("event_msg", {"type": "item_completed",
                "item": {"type": "message", "role": "assistant", "text": "Done."}}))
        info = cx.thread_info(str(path), 0)
        assert [t["text"] for t in info["turns"]] == ["Fix the bug", "Done.\n\n[code]"]
        assert info["turns"][1]["blocks"][-1] == {
            "kind": "code", "text": "print('ok')", "lang": "python"}
        assert info["reset"] is True and info["mark"] == path.stat().st_size

    @pytest.mark.parametrize("channel", ["analysis", "summary"])
    @pytest.mark.parametrize("warm", [False, True], ids=["cold", "incremental"])
    def test_private_channels_never_become_conversation_turns(self, tmp_path, channel, warm):
        import codex_sessions as cx
        path = tmp_path / "rollout.jsonl"
        path.write_text(self._message("user", "Keep this visible"))
        mark = cx.thread_info(str(path), 0)["mark"] if warm else 0
        with path.open("a") as handle:
            handle.write(self._line("response_item", {
                "type": "message", "role": "assistant", "channel": channel,
                "content": [{"type": "output_text", "text": "Hidden fixture message"}]}))
            for public in (None, "commentary", "final"):
                handle.write(self._line("response_item", {
                    "type": "message", "role": "assistant", "channel": public,
                    "content": [{"type": "output_text", "text": "Visible " + str(public)}]}))
        info = cx.thread_info(str(path), mark)
        expected = [] if warm else ["Keep this visible"]
        expected.extend(["Visible None", "Visible commentary", "Visible final"])
        assert [turn["text"] for turn in info["turns"]] == expected
        assert info["mark"] == path.stat().st_size

    @staticmethod
    def _memory_citation(body="MEMORY.md:10-12|note=[fixture provenance]"):
        return ("<oai-mem-citation>\n<citation_entries>\n" + body
                + "\n</citation_entries>\n<rollout_ids>\nfixture-rollout-id\n"
                "</rollout_ids>\n</oai-mem-citation>")

    @pytest.mark.parametrize("channel", [None, "final", "commentary"])
    @pytest.mark.parametrize("closed", [True, False])
    @pytest.mark.parametrize("newline", ["\n", "\r\n"], ids=["lf", "crlf"])
    def test_memory_citations_are_hidden_in_text_blocks_and_completion_preview(
            self, tmp_path, monkeypatch, channel, closed, newline):
        import codex_sessions as cx
        citation = self._memory_citation()
        if not closed:
            citation = citation.removesuffix("</oai-mem-citation>")
        visible = "Fixed **the connection**.\n\n- Watch works\n- Phone clears"
        message = {"type": "message", "role": "assistant", "channel": channel,
                   "content": [{"type": "output_text", "text": visible},
                               {"type": "output_text", "text": citation}]}
        path = tmp_path / "rollout.jsonl"
        original = self._message("user", "Status") + self._line("response_item", message)
        original_bytes = original.replace("\n", newline).encode("utf-8")
        path.write_bytes(original_bytes)
        actual = cx.thread_info(str(path), 0, use_catalog=False)
        expected = tmp_path / "visible.jsonl"
        expected_text = self._message("user", "Status") + self._message("assistant", visible)
        expected.write_bytes(expected_text.replace("\n", newline).encode("utf-8"))
        wanted = cx.thread_info(str(expected), 0, use_catalog=False)
        assert actual["turns"] == wanted["turns"]
        assert actual["mark"] == len(original_bytes)
        assert path.read_bytes() == original_bytes
        from wrist_turns import _codex_read, answered
        monkeypatch.setattr(cx, "_catalog_runtime", lambda _path: None)
        monkeypatch.setattr(cx, "find_rollout", lambda _sid: str(path))
        completion_turns, _over, _path = _codex_read("fixture-session")
        assert "fixture provenance" not in answered(completion_turns, True, 0)[1]

    def test_memory_citation_only_message_is_not_a_blank_turn_or_a_tool_boundary(self, tmp_path):
        import codex_sessions as cx
        path = tmp_path / "rollout.jsonl"
        path.write_text(self._message("assistant", self._memory_citation()))
        info = cx.thread_info(str(path), 0, use_catalog=False)
        assert info["turns"] == []
        assert info["mark"] == path.stat().st_size

    def test_memory_citations_do_not_attach_images_or_clip_the_visible_tail(self, tmp_path, monkeypatch):
        import codex_sessions as cx
        citation = self._memory_citation("![hidden](secret.png)\n" + "private fixture " * 3000)
        raw = "Visible before.\n\n" + citation + "\n\nVisible after."
        seen = []
        monkeypatch.setattr(cx, "_reply_images", lambda raw, cwd: seen.append(raw) or [])
        path = tmp_path / "rollout.jsonl"
        path.write_text(self._message("assistant", raw))
        turn = cx.thread_info(str(path), 0, use_catalog=False)["turns"][0]
        assert turn["text"] == "Visible before.\n\nVisible after."
        assert "images" not in turn
        assert "secret.png" not in seen[0] and "private fixture" not in seen[0]
        assert "Visible after." in seen[0]

    def test_memory_citation_filter_preserves_user_messages_and_literal_examples(self, tmp_path):
        import codex_sessions as cx
        from watch_dashboard import plain_text
        citation = self._memory_citation()
        examples = [
            "Read MEMORY.md:10-12 and explain it.",
            "An inline `<oai-mem-citation>` example is not metadata.",
            "> <oai-mem-citation>\n> quoted example\n> </oai-mem-citation>",
            "```xml\n" + citation + "\n```",
            "~~~~xml\n" + citation + "\n~~~\nstill code\n~~~~",
            "    <oai-mem-citation>\n    indented code\n    </oai-mem-citation>",
            "<different-tag>keep this content</different-tag>",
        ]
        path = tmp_path / "rollout.jsonl"
        path.write_text(self._message("user", citation)
                        + "".join(self._message("assistant", example) for example in examples))
        turns = cx.thread_info(str(path), 0, limit=30, use_catalog=False)["turns"]
        assert turns[0]["text"] == plain_text(citation)
        assert [turn["text"] for turn in turns[1:]] == [plain_text(example) for example in examples]

    def test_memory_citations_are_hidden_on_cold_reads_and_incremental_polls(self, tmp_path):
        import codex_sessions as cx
        path = tmp_path / "rollout.jsonl"
        path.write_text(self._message("assistant", "First."))
        before = cx.thread_info(str(path), 0, use_catalog=False)
        raw = ("Second.\n" + self._memory_citation("```text\nhidden code\n```")
               + "\n" + self._memory_citation() + "\nThird.")
        added = self._message("assistant", raw).encode("utf-8")
        with path.open("ab") as handle:
            handle.write(added[:-1])
        assert cx.thread_info(str(path), before["mark"], use_catalog=False)["turns"] == []
        with path.open("ab") as handle:
            handle.write(added[-1:])
        delta = cx.thread_info(str(path), before["mark"], use_catalog=False)
        assert [turn["text"] for turn in delta["turns"]] == ["Second.\nThird."]
        assert delta["turns"][0]["n"] == before["mark"]
        cx._THREADS.pop(str(path))
        cold = cx.thread_info(str(path), before["mark"], use_catalog=False)
        assert cold["reset"] is True
        assert cold["turns"][-1] == delta["turns"][0]

    def test_complete_lines_catch_up_once_with_stable_numbers(self, tmp_path):
        import codex_sessions as cx
        path = tmp_path / "rollout.jsonl"
        path.write_text(self._message("user", "Hello"))
        first = cx.thread_info(str(path), 0)
        pending = self._message("assistant", "Héllo").encode("utf-8")
        with path.open("ab") as handle:
            handle.write(pending[:-2])
        assert cx.thread_info(str(path), first["mark"])["turns"] == []
        with path.open("ab") as handle:
            handle.write(pending[-2:])
        second = cx.thread_info(str(path), first["mark"])
        assert [t["text"] for t in second["turns"]] == ["Héllo"]
        assert second["turns"][0]["n"] == first["mark"]
        assert second["reset"] is False
        assert cx.thread_info(str(path), second["mark"])["turns"] == []
        cx._THREADS.pop(str(path))
        # A relay that has just started answers with a fresh start (#1425);
        # the turns keep the numbers they had.
        after_restart = cx.thread_info(str(path), first["mark"])
        assert after_restart["reset"] is True
        assert after_restart["turns"][-1] == second["turns"][0]
        assert [t["text"] for t in after_restart["turns"]] == ["Hello", "Héllo"]

    def test_a_relay_just_started_has_each_watch_start_over_once(self, tmp_path):
        import codex_sessions as cx
        path = tmp_path / "rollout.jsonl"
        path.write_text(self._message("user", "Hello") + self._message("assistant", "Hi"))
        mark = cx.thread_info(str(path), 0, caller="watch-a")["mark"]
        assert cx.thread_info(str(path), mark, caller="watch-a")["reset"] is False
        cx._THREADS.pop(str(path))                           # the relay restarts
        fresh = cx.thread_info(str(path), mark, caller="watch-a")
        assert fresh["reset"] is True and [t["text"] for t in fresh["turns"]] == ["Hello", "Hi"]
        again = cx.thread_info(str(path), mark, caller="watch-a")
        assert again["reset"] is False and again["turns"] == []
        assert cx.thread_info(str(path), mark, caller="watch-b")["reset"] is True
        assert cx.thread_info(str(path), mark, caller="watch-b")["reset"] is False

    def test_tool_receipts_and_turn_end_control_activity(self, tmp_path):
        import codex_sessions as cx
        path = tmp_path / "rollout.jsonl"
        path.write_text(self._line("event_msg", {"type": "task_started"})
                        + self._line("response_item", {"type": "function_call",
                            "call_id": "a", "name": "exec_command", "arguments": "secret"})
                        + self._line("response_item", {"type": "custom_tool_call",
                            "call_id": "b", "name": "apply_patch", "input": "secret"})
                        + self._line("response_item", {"type": "function_call_output",
                            "call_id": "a", "output": "secret"}))
        old = time.time() - 300
        os.utime(path, (old, old))
        info = cx.thread_info(str(path))
        assert info["state"] == "running" and info["running_tool"] == "Editing files"
        assert "secret" not in json.dumps(info)
        with path.open("a") as handle:
            handle.write(self._line("event_msg", {"type": "task_complete"}))
        done = cx.thread_info(str(path))
        assert done["state"] == "idle" and done["running_tool"] is None
        assert cx.thread_info(str(path), card_waiting=True)["state"] == "asking"

    def test_a_replaced_file_resets_and_bad_lines_do_not_hide_good_ones(self, tmp_path):
        import codex_sessions as cx
        path = tmp_path / "rollout.jsonl"
        path.write_text(self._message("user", "A long old conversation " * 50))
        old = cx.thread_info(str(path), 0)
        path.write_text("bad json\n" + self._line("response_item", ["not an object"])
                        + self._message("assistant", "New"))
        new = cx.thread_info(str(path), old["mark"])
        assert new["reset"] is True
        assert [t["text"] for t in new["turns"]] == ["New"]
        # Replace rather than append: no old turns survive a changed inode.
        replacement = tmp_path / "replacement"
        replacement.write_text(self._message("assistant", "Fresh"))
        replacement.replace(path)
        fresh = cx.thread_info(str(path), new["mark"])
        assert fresh["reset"] is True
        assert [t["text"] for t in fresh["turns"]] == ["Fresh"]

    @classmethod
    def _call(cls, name, call_id, **extra):
        return cls._line("response_item", dict(type="function_call", name=name,
                                              call_id=call_id, **extra))

    def test_equivalent_tools_use_claudes_summary_and_keep_one_identity(self, tmp_path):
        import codex_sessions as cx
        path = tmp_path / "rollout.jsonl"
        path.write_text(self._message("user", "Check it")
                        + self._call("exec_command", "a"))
        first = cx.thread_info(str(path), 0)
        original = dict(first["turns"][-1])
        assert original["text"] == "Ran a command"
        with path.open("a") as handle:
            handle.write(self._call("functions.exec_command", "b")
                         + self._call("shell_command", "c")
                         + self._call("shell", "d")
                         + self._call("apply_patch", "e"))
        news = cx.thread_info(str(path), first["mark"])
        claude = watch_dashboard._merge_tool_runs([
            {"role": "assistant", "kind": "tool", "text": name}
            for name in ["Bash"] * 4 + ["Edit"]])
        assert [t["text"] for t in news["turns"]] == [claude[0]["text"]]
        assert news["turns"][0]["text"] == "Ran 4 commands, edited a file"
        assert news["turns"][0]["n"] == original["n"]
        assert first["turns"][-1] == original, "old poll snapshots must not mutate"
        assert news["reset"] is False
        assert cx.thread_info(str(path), news["mark"])["turns"] == []
        cx._THREADS.pop(str(path))
        # A relay that has just started answers with a fresh start (#1425);
        # the merged row is the same row, under the number it had.
        after_restart = cx.thread_info(str(path), first["mark"])
        assert after_restart["reset"] is True
        assert after_restart["turns"][-1:] == news["turns"]

    def test_unknown_and_wrapper_calls_share_one_private_counted_summary(self, tmp_path):
        import codex_sessions as cx
        path = tmp_path / "rollout.jsonl"
        names = ["exec", "functions.exec", "wait", "sleep", "new_tool", "js", None]
        path.write_text("".join(self._call(name, str(i),
                             arguments='{"secret":"do not show"}', input="apply_patch(secret)")
                                for i, name in enumerate(names)))
        info = cx.thread_info(str(path))
        assert [t["text"] for t in info["turns"]] == ["Used tools 7 times"]
        assert info["state"] == "running" and info["state_reason"] == "tool"
        assert info["running_tool"] is None, "opaque wrapper must not be called a command"
        assert "secret" not in json.dumps(info)
        assert set(info["turns"][0]) == {"role", "kind", "text", "at", "n"}

    @pytest.mark.parametrize("name,namespace,text,activity", [
        ("read_file", None, "Read a file", "Reading a file"),
        ("grep", None, "Searched the code", "Searching the code"),
        ("glob", None, "Searched the code", "Searching the code"),
        ("web_search", None, "Searched the web", "Searching the web"),
        ("write_stdin", None, "Sent input to a terminal", "Sending input to terminal"),
        ("js", "mcp__cua_repl", "Used the computer", "Using the computer"),
        ("mcp__cua_repl__js", None, "Used the computer", "Using the computer"),
        ("exec_command", "custom_server", "Used a tool", None),
        ([], None, "Used a tool", None),
    ])
    def test_friendly_tool_labels_do_not_expose_raw_names(self, tmp_path, name, namespace,
                                                         text, activity):
        import codex_sessions as cx
        path = tmp_path / "rollout.jsonl"
        path.write_text(self._call(name, "a", namespace=namespace))
        info = cx.thread_info(str(path))
        assert info["turns"][0]["text"] == text
        assert info["running_tool"] == activity

    @pytest.mark.parametrize("boundary", ["assistant", "user", "task_complete", "turn_aborted",
                                          "task_started"])
    def test_messages_and_turn_boundaries_end_a_group_even_between_polls(self, tmp_path,
                                                                       boundary):
        import codex_sessions as cx
        path = tmp_path / "rollout.jsonl"
        path.write_text(self._call("exec_command", "a"))
        first = cx.thread_info(str(path), 0)
        between = (self._message(boundary, "Next") if boundary in ("user", "assistant")
                   else self._line("event_msg", {"type": boundary}))
        with path.open("a") as handle:
            handle.write(self._call("exec_command", "b") + between
                         + self._call("exec_command", "c"))
        info = cx.thread_info(str(path), first["mark"])
        tools = [t for t in info["turns"] if t["kind"] == "tool"]
        assert [t["text"] for t in tools] == ["Ran 2 commands", "Ran a command"]
        assert tools[0]["n"] == first["turns"][0]["n"]
        assert tools[1]["n"] > tools[0]["n"]

    def test_a_long_tool_burst_stays_bounded_without_losing_counts_or_question(self, tmp_path):
        import codex_sessions as cx
        path = tmp_path / "rollout.jsonl"
        path.write_text(self._message("user", "The question") + self._call("exec", "0"))
        first = cx.thread_info(str(path), 0)
        with path.open("a") as handle:
            handle.write("".join(self._call("unknown-%d" % i, str(i)) for i in range(1, 700)))
        info = cx.thread_info(str(path), first["mark"])
        assert info["reset"] is False
        assert [t["text"] for t in info["turns"]] == ["Used tools 700 times"]
        assert info["turns"][0]["n"] == first["turns"][-1]["n"]
        assert [t["text"] for t in cx.thread_info(str(path))["turns"]] == [
            "The question", "Used tools 700 times"]
        state = cx._THREADS[str(path)]
        assert len(state["turns"]) == 2
        assert len(state["tool_run"].counts) == 1
        assert len(state["seen_calls"]) <= 512 and len(state["calls"]) <= 64

    def test_parallel_receipts_and_repeated_records_do_not_duplicate_or_complete_work(self,
                                                                                       tmp_path):
        import codex_sessions as cx
        path = tmp_path / "rollout.jsonl"
        first_call = self._call("exec_command", "a")
        path.write_text(self._line("event_msg", {"type": "task_started"}) + first_call
                        + self._call("apply_patch", "b")
                        + self._line("response_item", {"type": "function_call_output",
                                                       "call_id": "a", "output": "private"})
                        + first_call)
        info = cx.thread_info(str(path), 0)
        assert info["turns"][0]["text"] == "Ran a command, edited a file"
        assert info["running_tool"] == "Editing files"
        assert info["state"] == "running"
        assert cx.thread_info(str(path), card_waiting=True)["state"] == "asking"
        with path.open("a") as handle:
            handle.write(self._line("response_item", {"type": "custom_tool_call_output",
                                                       "call_id": "b", "output": "private"}))
        receipt = cx.thread_info(str(path), info["mark"])
        assert receipt["turns"] == [] and receipt["running_tool"] is None
        assert receipt["state"] == "running", "tool receipt is not turn completion"
        with path.open("a") as handle:
            handle.write(self._line("event_msg", {"type": "turn_aborted"}))
        assert cx.thread_info(str(path))["state"] == "idle"

    @pytest.mark.parametrize("channel", ["analysis", "summary"])
    def test_private_and_malformed_records_do_not_break_a_run_and_replacement_resets_it(self,
                                                                                      tmp_path, channel):
        import codex_sessions as cx
        path = tmp_path / "rollout.jsonl"
        path.write_text(self._call("exec_command", "a"))
        first = cx.thread_info(str(path), 0)
        with path.open("a") as handle:
            handle.write("bad json\n" + self._line("response_item", {"type": "reasoning"})
                         + self._line("response_item", {"type": "message", "role": "assistant",
                             "channel": channel, "content": [{"type": "output_text",
                                                                     "text": "secret"}]})
                         + self._call("exec_command", "b"))
        assert cx.thread_info(str(path), first["mark"])["turns"][0]["text"] == "Ran 2 commands"
        replacement = tmp_path / "replacement"
        replacement.write_text(self._call("apply_patch", "a"))
        replacement.replace(path)
        fresh = cx.thread_info(str(path), first["mark"])
        assert fresh["reset"] is True
        assert [t["text"] for t in fresh["turns"]] == ["Edited a file"]

    def test_resolution_is_unambiguous_and_respects_the_profile(self, tmp_path, monkeypatch):
        import codex_sessions as cx
        monkeypatch.setenv("CODEX_HOME", str(tmp_path))
        root = tmp_path / "sessions"
        root.mkdir()
        for sid in ("shared00-one", "shared00-two"):
            (root / ("rollout-" + sid + ".jsonl")).write_text(
                self._line("session_meta", {"id": sid}))
        assert cx.find_rollout("shared00") is None
        assert cx.find_rollout("shared00-one").endswith("rollout-shared00-one.jsonl")
        for bad in ("", "../rollout", "*", "shared"):
            assert cx.find_rollout(bad) is None

    def test_file_selection_requires_both_the_user_and_the_path(self, monkeypatch):
        import codex_sessions as cx
        rollout = os.path.abspath("/test/rollout.jsonl")    # D:\\test\\… on Windows

        def run(command, **kwargs):
            assert "-a" in command and "-u" in command
            return subprocess.CompletedProcess(command, 0, stdout="n%s\n" % rollout)
        monkeypatch.setattr(cx.subprocess, "run", run)
        assert cx._lsof_open_paths([rollout]) == {rollout}

    def test_a_long_thread_keeps_the_question_and_bounds_catch_up(self, tmp_path):
        import codex_sessions as cx
        path = tmp_path / "rollout.jsonl"
        path.write_text(self._message("user", "The question"))
        first = cx.thread_info(str(path), 0)
        with path.open("a") as handle:
            handle.write("".join(self._message("assistant", "Answer %d" % i)
                                 for i in range(200)))
        news = cx.thread_info(str(path), first["mark"])
        assert news["reset"] is True and len(news["turns"]) <= 60
        assert news["turns"][0]["text"] == "The question"
        assert news["turns"][-1]["text"] == "Answer 199"
        assert len(cx._THREADS[str(path)]["turns"]) <= 160
        assert cx.thread_info(str(path), news["mark"])["turns"] == []


class TestCodexAgent:
    """One hook for both agents, the decision object identical, the layout
    on the wrist identical: a Codex card is a normal card with `agent`."""

    PATCH = ("*** Begin Patch\n*** Update File: src/app.py\n@@\n-a\n+b\n"
             "*** End Patch")

    def test_an_argv_list_command_is_judged_like_its_string(self):
        """A list used to raise in classify_bash, and the hook escalated with
        no card on the wrist at all."""
        listed = crc.classify({"tool_name": "Bash",
                               "tool_input": {"command": ["git", "push", "--force"]}})
        written = crc.classify({"tool_name": "Bash",
                                "tool_input": {"command": "git push --force"}})
        assert listed["risk"] == written["risk"]
        assert listed["tool_input"]["command"] == "git push --force"
        response, audit, card = crc.build_response(
            {"tool_name": "Bash", "tool_input": {"command": ["ls", "-la"]}},
            dict(crc.DEFAULT_POLICY))
        assert card["headline"] and card["detail"] == "ls -la"

    def test_a_patch_is_judged_by_the_files_it_touches(self):
        safe = crc.classify({"tool_name": "apply_patch", "cwd": "/repo",
                             "tool_input": {"command": self.PATCH}})
        env = crc.classify({"tool_name": "apply_patch", "cwd": "/repo",
                            "tool_input": {"command": self.PATCH.replace("src/app.py", ".env")}})
        assert env["risk"] > safe["risk"], "a secret file outranks a source file"
        assert env["risk"] == crc.classify_path(".env", "/repo")[0]

    def test_deleting_a_file_in_a_patch_is_judged_as_rm(self):
        patch = "*** Begin Patch\n*** Delete File: src/app.py\n*** End Patch"
        got = crc.classify({"tool_name": "apply_patch", "cwd": "/repo",
                            "tool_input": {"command": patch}})
        assert got["risk"] >= crc.classify_bash("rm -- src/app.py")[0]

    def test_a_destructive_statement_inside_a_patch_still_escalates(self):
        patch = ("*** Begin Patch\n*** Add File: migrate.sql\n+DROP TABLE users;\n"
                 "*** End Patch")
        got = crc.classify({"tool_name": "apply_patch", "cwd": "/repo",
                            "tool_input": {"command": patch}})
        assert got["risk"] == crc.Risk.CRITICAL and "sql-destructive" in got["rules"]

    def test_a_patch_that_names_no_file_is_not_called_safe(self):
        got = crc.classify({"tool_name": "apply_patch", "tool_input": {"command": "garbage"}})
        assert got["risk"] == crc.Risk.MEDIUM and got["rules"] == ["patch-unparsed"]

    def test_a_patch_card_reads_like_an_edit_card(self):
        card = crc.wrist_card("apply_patch", {"command": self.PATCH}, crc.Risk.LOW)
        assert card["headline"] == "Edit app.py"
        two = self.PATCH.replace("*** End Patch", "*** Add File: b.txt\n+x\n*** End Patch")
        assert crc.wrist_card("apply_patch", {"command": two}, crc.Risk.LOW)["headline"] == "Edit 2 files"

    def test_a_codex_card_says_so_and_a_claude_card_is_unchanged(self):
        event = {"tool_name": "Bash", "tool_input": {"command": "ls"}, "session_id": "s"}
        _, _, claude = crc.build_response(event, dict(crc.DEFAULT_POLICY))
        _, _, codex = crc.build_response(event, dict(crc.DEFAULT_POLICY), agent="codex")
        assert "agent" not in claude, "a Claude card must not change by a byte"
        assert codex.pop("agent") == "codex"
        codex.pop("allow_label"), codex.pop("deny_label")
        assert codex == claude, "otherwise the very same card: identical layout"

    def test_a_codex_card_answers_in_codexs_own_words(self):
        """2026-10-14, the owner: a Codex prompt's buttons must say what
        Codex's own prompt says. These are the two rows of Codex's approval
        list a hook can answer: allow, and deny (which lets the turn go on)."""
        event = {"tool_name": "Bash", "tool_input": {"command": "ls"}, "session_id": "s"}
        _, _, claude = crc.build_response(event, dict(crc.DEFAULT_POLICY))
        _, _, codex = crc.build_response(event, dict(crc.DEFAULT_POLICY), agent="codex")
        assert codex["allow_label"] == "Yes, proceed"
        assert codex["deny_label"] == "No, continue without running it"
        assert "allow_label" not in claude and "deny_label" not in claude, \
            "Claude's cards keep the watch's own Allow/Deny"

    def test_a_question_from_codex_keeps_its_options(self):
        """Labels name an allow/deny pair; a question's answers are its options."""
        event = {"tool_name": "AskUserQuestion", "session_id": "s", "tool_input": {
            "questions": [{"question": "Which?", "options": [
                {"label": "One"}, {"label": "Two"}]}]}}
        _, _, codex = crc.build_response(event, dict(crc.DEFAULT_POLICY), agent="codex")
        assert codex["kind"] == "question" and "allow_label" not in codex

    def test_codex_leaves_the_decision_with_its_native_approval_flow(self, monkeypatch, tmp_path):
        """Shared classifier labels must not override Codex's own reviewer."""
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "settings.json"))
        (tmp_path / "settings.json").write_text(json.dumps(
            {"env": {"CLAUDE_RISK_MODE": "enforce", "CLAUDE_RISK_AUTO_ALLOW": "SAFE"}}))
        out = io.StringIO()
        crc.run_hook(stdin=io.StringIO(json.dumps({
            "hook_event_name": "PermissionRequest", "tool_name": "Bash",
            "tool_input": {"command": "ls"}, "session_id": "x", "cwd": str(tmp_path)})),
            stdout=out, agent="codex")
        decision = json.loads(out.getvalue())["hookSpecificOutput"]
        assert decision["hookEventName"] == "PermissionRequest"
        assert "decision" not in decision

    def test_the_installer_wires_codex_only_where_codex_is_used(self, tmp_path, monkeypatch):
        settings = tmp_path / "settings.json"
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(settings))
        codex = tmp_path / "codex-home"
        monkeypatch.setenv("CODEX_HOME", str(codex))
        assert crc.run_install() == 0
        assert not codex.exists(), "no ~/.codex, nothing written for Codex"
        codex.mkdir()
        probe = {"hooks": {"PermissionRequest": [{"hooks": [
            {"type": "command", "command": "python3 probe.py", "timeout": 5}]}]}}
        (codex / "hooks.json").write_text(json.dumps(probe))
        assert crc.run_install() == 0
        wired = json.loads((codex / "hooks.json").read_text())
        commands = [h["command"] for e in wired["hooks"]["PermissionRequest"] for h in e["hooks"]]
        assert "python3 probe.py" in commands, "someone else's hook is left alone"
        ours = [c for c in commands if "ClaudeRiskClassifier.py" in c]
        assert len(ours) == 1 and ours[0].endswith("--agent codex")
        assert crc.run_install() == 0
        again = json.loads((codex / "hooks.json").read_text())
        assert again == wired, "a second install changes nothing"
        assert crc.run_uninstall() == 0
        left = json.loads((codex / "hooks.json").read_text())
        assert left == probe, "uninstall takes ours and only ours"

    def test_codex_is_found_inside_the_chatgpt_app(self, monkeypatch):
        monkeypatch.setattr(crc.shutil if hasattr(crc, "shutil") else __import__("shutil"),
                            "which", lambda name: None)
        monkeypatch.setattr(crc.os, "access", lambda path, mode: path == crc.CODEX_APP_BINARIES[0])
        assert crc.ensure_codex_on_path() == crc.CODEX_APP_BINARIES[0]

    # What Codex 0.162 actually sent on 2026-10-14 (M0 of #390), the user's
    # paths replaced by /repo. The CLI and the ChatGPT app sent the same shape.
    M0_BASH = {"hook_event_name": "PermissionRequest", "tool_name": "Bash",
               "tool_input": {"command": "/usr/bin/curl -sI https://example.com",
                              "description": "Do you want to allow the requested "
                                             "network-only curl probe to example.com?"},
               "session_id": "01a13960-b12c-7cf2-8f03-6a854e64ad66",
               "turn_id": "t1", "cwd": "/repo", "model": "gpt-5.6",
               "permission_mode": "default",
               "transcript_path": "/repo/.codex/sessions/rollout.jsonl"}
    M0_PATCH = {"hook_event_name": "PreToolUse", "tool_name": "apply_patch",
                "tool_input": {"command": "*** Begin Patch\n*** Add File: /repo/README.md\n"
                                          "+Tapproval Codex hook probe\n*** End Patch\n"},
                "session_id": "s", "turn_id": "t2", "cwd": "/repo",
                "permission_mode": "default"}
    M0_MCP = {"hook_event_name": "PreToolUse", "tool_name": "mcp__cua_repl__js",
              "tool_input": {"title": "Read available MCP surface state",
                             "code": "await cua.getState();"},
              "session_id": "s", "turn_id": "t3", "cwd": "/repo",
              "permission_mode": "default"}

    @staticmethod
    def _hook(event, monkeypatch, tmp_path, mode="shadow"):
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "settings.json"))
        (tmp_path / "settings.json").write_text(json.dumps(
            {"env": {"CLAUDE_RISK_MODE": mode}}))
        for name in ("CLAUDE_RISK_MODE", "CLAUDE_RISK_RELAY", "CLAUDE_RISK_RELAY_WAIT"):
            monkeypatch.delenv(name, raising=False)
        out = io.StringIO()
        assert crc.run_hook(stdin=io.StringIO(json.dumps(event)), stdout=out,
                            agent="codex") == 0
        return out.getvalue()

    def test_a_real_codex_request_escalates_in_the_shape_codex_reads(self, monkeypatch, tmp_path):
        """Escalating is saying nothing: no decision key, so Codex asks as usual."""
        said = json.loads(self._hook(self.M0_BASH, monkeypatch, tmp_path, mode="enforce"))
        assert said == {"hookSpecificOutput": {"hookEventName": "PermissionRequest"}}

    def test_a_codex_event_that_is_not_a_permission_request_says_nothing(self, monkeypatch, tmp_path):
        """Codex fires PreToolUse for every call, its own memory job included.
        Only a PermissionRequest is a question; anything else gets no card
        and no answer, and an empty stdout is Codex's "no decision"."""
        for event in (self.M0_PATCH, self.M0_MCP):
            assert self._hook(event, monkeypatch, tmp_path, mode="enforce") == ""

    def test_a_claude_event_without_an_event_name_is_still_answered(self, monkeypatch, tmp_path):
        """The filter is Codex's alone: Claude Code's events are untouched."""
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "settings.json"))
        out = io.StringIO()
        crc.run_hook(stdin=io.StringIO(json.dumps({"tool_name": "Bash",
                                                    "tool_input": {"command": "ls"}})),
                     stdout=out)
        assert json.loads(out.getvalue())["hookSpecificOutput"]["hookEventName"] == "PermissionRequest"

    def test_a_codex_card_is_headed_by_its_command_not_its_question(self):
        """Codex's description is the question it puts to the person ("Do you
        want to allow …?"), not Claude's short imperative. The wrist names
        the command instead; a Claude card keeps its description."""
        _, _, codex = crc.build_response(self.M0_BASH, dict(crc.DEFAULT_POLICY), agent="codex")
        bare = crc.wrist_card("Bash", {"command": self.M0_BASH["tool_input"]["command"]},
                              crc.Risk.LOW)
        assert codex["headline"] == bare["headline"] == "Fetch https://example.com"
        _, _, claude = crc.build_response(
            {"tool_name": "Bash", "tool_input": {"command": "gh pr list",
                                                 "description": "List open PRs"}},
            dict(crc.DEFAULT_POLICY))
        assert claude["headline"] == "List open PRs"

    def test_codex_is_found_where_the_chatgpt_app_keeps_it_today(self, monkeypatch):
        """0.162 lives in Resources/codex-cli/bin/codex; the first guess,
        Resources/codex, was never there."""
        today = "/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex"
        assert today in crc.CODEX_APP_BINARIES
        monkeypatch.setattr(__import__("shutil"), "which", lambda name: None)
        monkeypatch.setattr(crc.os, "access", lambda path, mode: path == today)
        assert crc.ensure_codex_on_path() == today

    def test_the_installer_describes_the_screen_codex_shows(self, capsys):
        crc._say_codex("installed")
        said = capsys.readouterr().out
        assert "Trust all and continue" in said and "/hooks" not in said
        # The ChatGPT app (Codex's desktop app since 2026-07) has its own
        # place: Settings, Hooks, Trust all; a chat shows no "Review hooks"
        # button (seen in the real app, 2026-11-28).
        assert "Settings, Hooks" in said and "Review hooks" not in said


class TestTheCodexPluginFolderChangesOnlyOnPurpose:
    """Codex hashes every file of a plugin's folder into its trust, and a
    changed folder is "modified": its hooks stop until the person trusts
    them again (seen 2026-11-26, Codex 0.169). So a change to
    codex-plugin/ asks every Codex user to trust Tapproval once more. If
    that is what you mean: move the version in its plugin.json, say so in
    the release notes, and record the new pair here."""

    VERSION = "1.1.0"
    FINGERPRINT = "5712b100386e764396867dd3f90ac339de3d35f227cfded461bc8ef3d5f52a19"

    def test_the_folder_is_the_one_recorded_with_its_version(self):
        with open(os.path.join(CODEX_PLUGIN_DIR, ".codex-plugin", "plugin.json"),
                  encoding="utf-8") as handle:
            version = json.load(handle)["version"]
        assert (version, _codex_plugin_fingerprint(CODEX_PLUGIN_DIR)) == (
            self.VERSION, self.FINGERPRINT), self.__doc__

    def test_the_fingerprint_sees_a_one_byte_change(self, tmp_path):
        copy = tmp_path / "codex-plugin"
        shutil.copytree(CODEX_PLUGIN_DIR, copy)
        before = _codex_plugin_fingerprint(str(copy))
        with open(copy / "tapproval.py", "a", encoding="utf-8") as handle:
            handle.write(" ")
        assert _codex_plugin_fingerprint(str(copy)) != before


class TestCodexPlugin:
    """The Codex plugin: a small folder whose two hooks hand over to the
    helper in ~/.tapproval, and the marketplace file Codex reads."""

    def _manifest(self, *parts):
        with open(os.path.join(HELPER_DIR, *parts), encoding="utf-8") as handle:
            return json.load(handle)

    def test_the_marketplace_points_codex_at_the_small_folder(self):
        market = self._manifest(".agents", "plugins", "marketplace.json")
        assert market["name"] == "tapproval"
        entry, = market["plugins"]
        assert entry["name"] == crc.CODEX_PLUGIN.split("@")[0]
        assert entry["source"] == {"source": "local", "path": "./codex-plugin"}
        assert crc.CODEX_PLUGIN == "%s@%s" % (entry["name"], market["name"])

    def test_the_manifest_names_its_hooks(self):
        plugin = self._manifest("codex-plugin", ".codex-plugin", "plugin.json")
        assert plugin["name"] == crc.CODEX_PLUGIN.split("@")[0]
        assert plugin["hooks"] == "./hooks/hooks.json"
        assert crc.CODEX_PLUGIN_HOOK_KEY.split(":")[1] == "hooks/hooks.json"

    def test_two_hooks_a_session_start_and_a_question(self):
        hooks = self._manifest("codex-plugin", "hooks", "hooks.json")["hooks"]
        assert set(hooks) == {"SessionStart", "PermissionRequest"}
        start, = hooks["SessionStart"][0]["hooks"]
        ask, = hooks["PermissionRequest"][0]["hooks"]
        assert start["command"].endswith('/tapproval.py" session-start')
        assert ask["command"].endswith('/tapproval.py" permission')
        assert ask["timeout"] == crc.WATCH_HOOK_TIMEOUT
        assert hooks["PermissionRequest"][0]["matcher"] == "*"

    def test_it_looks_like_tapproval_in_the_chatgpt_app(self):
        """ChatGPT reads `interface`, not `homepage`: without it the plugin
        showed a placeholder icon, "Tapproval Helper" and "Website:
        Unavailable" (2026-11-28)."""
        face = self._manifest("codex-plugin", ".codex-plugin", "plugin.json")["interface"]
        assert face["displayName"] == "Tapproval" == face["developerName"]
        for key in ("websiteURL", "privacyPolicyURL"):
            assert face[key].startswith("https://tapproval.thoughtfulsteward.org/"), key
        for key in ("logo", "composerIcon"):
            path = os.path.join(CODEX_PLUGIN_DIR, face[key])
            with open(path, "rb") as handle:
                assert handle.read(8) == b"\x89PNG\r\n\x1a\n", key
        words = face["longDescription"]
        assert "Base" not in words and "helper" not in words.lower()
        assert "not affiliated with OpenAI" in words and "computer where Codex runs" in words

    def test_the_script_switches_the_wrist_on_as_the_claude_plugin_does(self):
        assert _codex_plugin_script().WRIST == crc.WATCH_ENV

    def test_claude_codes_plugin_hooks_stay_claude_codes(self):
        text = json.dumps(self._manifest("hooks", "hooks.json"))
        assert "--agent codex" not in text and "codex-plugin" not in text

    def test_a_missing_helper_leaves_codex_asking(self, tmp_path, monkeypatch, capsys):
        script = _codex_plugin_script()
        monkeypatch.setattr(script, "HELPER", str(tmp_path / "nothing.py"))
        assert script.main(["tapproval.py", "permission"]) == 0
        assert capsys.readouterr().out == ""

    def test_a_failed_download_says_why_and_never_blocks(self, tmp_path, monkeypatch, capsys):
        script = _codex_plugin_script()
        monkeypatch.setattr(script, "HELPER", str(tmp_path / "nothing.py"))
        monkeypatch.setattr(script, "fetch", lambda: False)
        assert script.main(["tapproval.py", "session-start"]) == 0
        out = capsys.readouterr()
        assert json.loads(out.out) == {} and "could not download" in out.err

    @pytest.mark.parametrize("knows", [True, False])
    def test_an_older_helper_gets_the_commands_it_has(self, knows, tmp_path, monkeypatch):
        script = _codex_plugin_script()
        helper = tmp_path / "ClaudeRiskClassifier.py"
        helper.write_text("# --codex-plugin-start\n" if knows else "# old\n")
        monkeypatch.setattr(script, "HELPER", str(helper))
        calls = []
        monkeypatch.setattr(script.subprocess, "call", lambda argv, **kw: calls.append(argv) or 0)
        script.main(["tapproval.py", "permission"])
        assert ("--from-codex-plugin" in calls[0]) is knows


class TestCodexPluginInTheHelper:
    """What the helper does for the Codex plugin: read its trust, stand
    its question down beside a trusted terminal hook, start the relay and
    say once that Base is set up, and take it out on --uninstall."""

    @pytest.fixture(autouse=True)
    def _home(self, tmp_path, monkeypatch):
        self.home = tmp_path / "codex"
        self.home.mkdir()
        monkeypatch.setenv("CODEX_HOME", str(self.home))
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("USERPROFILE", str(tmp_path))
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / ".claude" / "settings.json"))

    def _config(self, enabled=True, trusted=False):
        lines = ['[plugins."%s"]' % crc.CODEX_PLUGIN, "enabled = %s" % str(enabled).lower()]
        if trusted:
            lines += ['[hooks.state."%s"]' % crc.CODEX_PLUGIN_HOOK_KEY,
                      'trusted_hash = "sha256:aa"', 'trusted_content_hash = "sha256:bb"']
        (self.home / "config.toml").write_text("\n".join(lines) + "\n")

    def test_the_plugin_untrusted_is_said(self):
        self._config()
        assert crc.codex_plugin_enabled() and crc.codex_hook_trusted() is False

    def test_the_plugin_trusted_is_trusted(self):
        self._config(trusted=True)
        assert crc.codex_hook_trusted() is True

    def test_a_disabled_plugin_is_nothing_to_trust(self):
        self._config(enabled=False, trusted=True)
        assert not crc.codex_plugin_enabled() and crc.codex_hook_trusted() is None

    def test_half_a_trust_entry_is_not_trust(self):
        self._config()
        with open(self.home / "config.toml", "a") as handle:
            handle.write('[hooks.state."%s"]\ntrusted_hash = "sha256:aa"\n' % crc.CODEX_PLUGIN_HOOK_KEY)
        assert crc.codex_hook_trusted() is False

    def test_status_says_the_plugin_and_its_trust(self, capsys):
        self._config()
        crc.run_status()
        said = capsys.readouterr().out
        assert "Codex         : the Codex plugin, not trusted yet" in said
        # Trust is on the plugin's own page in the ChatGPT app, and its hooks
        # run only in a chat started after that (2026-11-28, the real app).
        assert "Plugins, Tapproval, \"Trust all\"" in said and "new chat" in said
        self._config(trusted=True)
        crc.run_status()
        assert "Codex         : the Codex plugin, trusted" in capsys.readouterr().out

    @pytest.mark.parametrize("terminal_trusted", [True, False])
    def test_the_question_stands_down_only_beside_a_trusted_terminal_hook(
            self, terminal_trusted, monkeypatch):
        monkeypatch.setattr(crc, "_codex_hooks_json_trusted", lambda: terminal_trusted)
        ran = []
        monkeypatch.setattr(crc, "run_hook", lambda **kw: ran.append(kw) or 0)
        out = io.StringIO()
        assert crc.run_codex_plugin_hook(stdin=io.StringIO("{}"), stdout=out) == 0
        assert out.getvalue() == ""
        assert bool(ran) is not terminal_trusted
        if ran:
            assert ran[0]["agent"] == "codex"

    def test_main_routes_the_plugins_two_commands(self, monkeypatch):
        seen = []
        monkeypatch.setattr(crc, "run_codex_plugin_hook", lambda: seen.append("ask") or 0)
        monkeypatch.setattr(crc, "run_codex_plugin_start", lambda: seen.append("start") or 0)
        crc.main(["--agent", "codex", "--from-codex-plugin"])
        crc.main(["--codex-plugin-start"])
        assert seen == ["ask", "start"]

    @pytest.mark.parametrize("claude_waits", [True, False])
    def test_the_first_start_says_it_once_and_offers_claude_code_only_if_it_waits(
            self, claude_waits, monkeypatch):
        import subprocess
        started = []
        monkeypatch.setattr(subprocess, "run", lambda argv, **kw: started.append(argv))
        monkeypatch.setattr(crc, "_claude_code_waiting", lambda: claude_waits)
        first, second = io.StringIO(), io.StringIO()
        crc.run_codex_plugin_start(stdin=io.StringIO("{}"), stdout=first)
        crc.run_codex_plugin_start(stdin=io.StringIO("{}"), stdout=second)
        said = json.loads(first.getvalue())
        assert "set up for Codex" in said["systemMessage"]
        assert ("Claude Code too" in said["systemMessage"]) is claude_waits
        assert said["hookSpecificOutput"]["additionalContext"] == said["systemMessage"]
        assert json.loads(second.getvalue()) == {}
        assert all(argv[-1] == "--ensure" for argv in started) and len(started) == 2

    def test_uninstall_takes_the_plugin_out_through_codex(self, monkeypatch):
        import subprocess
        self._config()
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: "/bin/codex-standin")
        removed = []

        def codex(argv, **kw):
            removed.append(argv)
            self._config(enabled=False)
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        monkeypatch.setattr(subprocess, "run", codex)
        assert crc.remove_codex_plugin() == "removed"
        assert removed == [["/bin/codex-standin", "plugin", "remove", crc.CODEX_PLUGIN]]

    def test_taking_the_plugin_out_never_reads_the_uninstallers_input(self, monkeypatch):
        """Under `curl | bash` this process's input is the rest of
        uninstall.sh; Codex must not be handed it (review 2026-12-19)."""
        import subprocess
        self._config()
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: "/bin/codex-standin")
        given = []

        def codex(argv, **kw):
            given.append(kw)
            self._config(enabled=False)
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        monkeypatch.setattr(subprocess, "run", codex)
        assert crc.remove_codex_plugin() == "removed"
        assert given[0].get("stdin") == subprocess.DEVNULL

    def test_uninstall_without_codex_to_ask_says_how(self, monkeypatch):
        self._config()
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: None)
        assert crc.remove_codex_plugin() == "manual"

    def test_no_plugin_nothing_to_remove(self):
        assert crc.remove_codex_plugin() is None


class TestCodexHookTrust:
    """Codex runs a hook only once the person has trusted it, at the CLI's
    "Hooks need review" screen; the ChatGPT app has no such screen. Until
    then every question stays at the computer, and the wrist should say so.
    Codex keeps the trust in config.toml as
    [hooks.state."<hooks.json>:permission_request:<entry>:<hook>"]
    with a trusted_hash (seen 2026-10-14, Codex 0.162)."""

    @pytest.fixture(autouse=True)
    def _home(self, tmp_path, monkeypatch):
        self.home = tmp_path / "codex"
        monkeypatch.setenv("CODEX_HOME", str(self.home))
        watch_relay.clear_condition("codex")
        yield
        watch_relay.clear_condition("codex")

    def _wire(self, ours_at=1):
        self.home.mkdir(exist_ok=True)
        entries = [{"hooks": [{"type": "command", "command": "python3 probe.py"}]}]
        entries.insert(ours_at, {"hooks": [{"type": "command",
                                            "command": crc._codex_command()}]})
        (self.home / "hooks.json").write_text(json.dumps(
            {"hooks": {"PermissionRequest": entries}}))
        return "%s:permission_request:%d:0" % (crc._codex_hooks_path(), ours_at)

    def _trust(self, *keys, hashed=None):
        """Trust each key with the hash Codex would store for our hook as
        it stands in hooks.json now, or with `hashed` when given."""
        wired = json.loads((self.home / "hooks.json").read_text())["hooks"]["PermissionRequest"]
        lines = ['model = "x"', "", "[hooks.state]", ""]
        for key in keys:
            i, j = (int(n) for n in key.rsplit(":", 2)[1:])
            entry = wired[i]
            value = hashed or crc._codex_hook_hash(
                "permission_request", entry.get("matcher"), entry["hooks"][j])
            lines += ['[hooks.state."%s"]' % key, 'trusted_hash = "%s"' % value, ""]
        (self.home / "config.toml").write_text("\n".join(lines))

    def test_the_hash_is_codexs_own(self):
        """Codex's identity for a hook: event label, matcher, the normalized
        handler, as sorted compact JSON, SHA-256. The same recipe matched
        three real trusted_hash values from Codex 0.162 on 2026-10-14."""
        handler = {"type": "command", "command": "python3 probe.py", "timeout": 5}
        expected = "sha256:" + hashlib.sha256(json.dumps(
            {"event_name": "permission_request",
             "hooks": [{"async": False, "command": "python3 probe.py",
                        "timeout": 5, "type": "command"}]},
            sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        assert crc._codex_hook_hash("permission_request", None, handler) == expected
        assert crc._codex_hook_hash("permission_request", "*", handler) != expected, \
            "the matcher is part of the identity"
        assert (crc._codex_hook_hash("permission_request", None, {"command": "x"})
                == crc._codex_hook_hash("permission_request", None,
                                        {"command": "x", "timeout": 600})), \
            "an unset timeout is Codex's 600"

    def test_a_hook_changed_since_it_was_trusted_is_not_trusted(self):
        """Codex calls it "modified" and skips it until trusted again."""
        key = self._wire()
        self._trust(key, hashed="sha256:" + "0" * 64)
        assert crc.codex_hook_trusted() is False

    def test_the_installer_keeps_asking_until_codex_trusts_it(self, capsys):
        key = self._wire()
        crc._say_codex("current")
        assert "Trust all and continue" in capsys.readouterr().out
        self._trust(key)
        crc._say_codex("current")
        said = capsys.readouterr().out
        assert "trusted" in said and "Trust all and continue" not in said

    @pytest.mark.parametrize("trust", ["missing", "modified", "trusted"])
    def test_status_reports_current_codex_hook_trust(self, trust, capsys):
        key = self._wire()
        if trust != "missing":
            self._trust(key, hashed="sha256:" + "0" * 64 if trust == "modified" else None)
        assert crc.run_status() == 0
        said = capsys.readouterr().out
        if trust == "trusted":
            assert "Codex         : wired and trusted" in said
        else:
            assert "Codex         : wired, not trusted yet" in said
            assert "Trust all and continue" in said

    def test_no_codex_is_nothing_to_trust(self):
        assert crc.codex_hook_trusted() is None

    def test_codex_without_our_hook_is_nothing_to_trust(self):
        self.home.mkdir()
        (self.home / "hooks.json").write_text(json.dumps({"hooks": {}}))
        assert crc.codex_hook_trusted() is None

    def test_our_hook_untrusted_is_said(self):
        self._wire()
        self._trust("%s:permission_request:0:0" % crc._codex_hooks_path())  # the probe's only
        assert crc.codex_hook_trusted() is False

    def test_our_hook_trusted_is_found_at_its_own_index(self):
        self._trust(self._wire(ours_at=1))
        assert crc.codex_hook_trusted() is True
        self._trust(self._wire(ours_at=0))
        assert crc.codex_hook_trusted() is True

    def test_an_unreadable_config_is_never_trust(self):
        self._wire()
        (self.home / "config.toml").write_bytes(b"\xff\xfe\x00garbage")
        assert crc.codex_hook_trusted() is False
        (self.home / "config.toml").unlink()
        assert crc.codex_hook_trusted() is False

    def test_the_relay_says_it_on_the_wrist_and_clears_it(self):
        key = self._wire()
        assert watch_relay.check_codex_hook() is False
        said = [c for c in watch_relay.conditions() if c["key"] == "codex"]
        assert said and "Trust all and continue" in said[0]["detail"], said
        assert "Settings, Hooks, Trust all" in said[0]["detail"]
        assert "Review hooks" not in said[0]["detail"]
        assert "new chat" in said[0]["detail"], said   # setup runs only in the next chat
        self._trust(key)
        assert watch_relay.check_codex_hook() is True
        assert not [c for c in watch_relay.conditions() if c["key"] == "codex"]


class TestTheChatGPTAppJoinsTheSharedEngine:
    """Every launch of the ChatGPT app goes through Tapproval's adapter, so
    its chats can ask on the watch; a plain launch kept a private engine the
    watch could not reach (2026-11-27, #1010)."""

    def test_the_relay_hands_over_whether_codex_has_our_hook(self, monkeypatch, capsys):
        import codex_desktop
        seen = []
        monkeypatch.setattr(crc, "codex_hook_trusted", lambda: False)
        monkeypatch.setattr(codex_desktop, "keep_every_launch",
                            lambda wired: seen.append(wired) or "it changed")
        assert watch_relay.keep_codex_desktop_shared() == "it changed"
        monkeypatch.setattr(crc, "codex_hook_trusted", lambda: None)
        assert watch_relay.keep_codex_desktop_shared() == "it changed"
        assert seen == [True, False]
        assert capsys.readouterr().err.count("relay: it changed") == 2

    def test_a_failure_is_said_and_the_relay_goes_on(self, monkeypatch, capsys):
        import codex_desktop
        def broken(wired):
            raise RuntimeError("boom")
        monkeypatch.setattr(codex_desktop, "keep_every_launch", broken)
        said = watch_relay.keep_codex_desktop_shared()
        assert "could not set up the ChatGPT app" in said and "boom" in said
        assert "could not set up" in capsys.readouterr().err

    def test_the_relay_does_it_as_it_starts(self):
        source = Path(watch_relay.__file__).read_text()
        start = source.index("    check_codex_hook()\n    keep_codex_desktop_shared()")
        assert start < source.index("server, queue = serve(args.host")

    def test_uninstall_takes_the_setting_back(self, monkeypatch, capsys):
        import codex_desktop
        monkeypatch.setattr(codex_desktop, "forget_every_launch", lambda: True)
        assert crc._forget_codex_desktop_launch() is True
        def broken():
            raise OSError("no launchctl")
        monkeypatch.setattr(codex_desktop, "forget_every_launch", broken)
        assert crc._forget_codex_desktop_launch() is False
        assert "no launchctl" in capsys.readouterr().err
        source = Path(crc.__file__).read_text()
        body = source[source.index("def run_uninstall():"):]
        assert "_forget_codex_desktop_launch()" in body[:body.index("_settings_or_explain()")]


class TestCodexBackgroundTerminals:
    @staticmethod
    def read(terminals, status="idle"):
        import codex_sessions as cx
        calls = []
        class Client:
            def __init__(self, **_kwargs):
                pass
            def rpc(self, method, params, **_kwargs):
                calls.append(method)
                if method == "thread/list":
                    return {"data": [TestCodexCatalog.row(status={"type": status})]}
                assert method == "thread/backgroundTerminals/list"
                if isinstance(terminals, Exception):
                    raise terminals
                return {"data": terminals}
            def close(self):
                pass
        rows, _paths = cx._read_catalog(client_factory=Client, endpoints=["fixture"])
        return rows[0], calls

    def test_idle_thread_with_terminal_is_background(self):
        row, _calls = self.read([{"processId": "p1", "itemId": "i1", "command": "sleep 30", "cwd": "/garden"}])
        assert (row["state"], row["state_reason"], row["running_tasks"]) == ("running", "tasks", 1)
        assert row["running_label"] == "sleep 30"

    @pytest.mark.parametrize("status", ["active", "notLoaded", "systemError"])
    def test_only_live_idle_threads_query_background_terminals(self, status):
        row, calls = self.read([], status=status)
        assert calls == ["thread/list"]
        assert row["state"] == ("running" if status == "active" else "idle")
        assert row["live"] is (status == "active")

    def test_empty_or_unsupported_terminal_list_stays_idle(self):
        for terminals in ([], ValueError("unsupported method")):
            row, _calls = self.read(terminals)
            assert row["state"] == "idle" and row["running_tasks"] == 0

    @pytest.mark.parametrize("alias", [False, True])
    def test_native_catalog_runtime_overrides_stale_transcript(self, tmp_path, monkeypatch, alias):
        import codex_sessions as cx
        path = tmp_path / "rollout-catalog-0001.jsonl"
        path.write_text(json.dumps({"type": "session_meta", "payload": {
            "id": "catalog-0001", "cwd": "/garden"}}) + "\n" + json.dumps({
            "type": "event_msg", "payload": {"type": "task_started"}}) + "\n")
        row = cx._catalog_row(TestCodexCatalog.row(status={"type": "idle"}))
        row.update(state="running", state_reason="tasks", running_tasks=2, running_label="sleep 30")
        catalog_path = path
        if alias:
            (tmp_path / "alias").mkdir()
            catalog_path = tmp_path / "alias" / ".." / path.name
        catalog = cx.SessionCatalog(lambda: ([row], {row["session_id"]: str(catalog_path)}))
        catalog.refresh()
        monkeypatch.setattr(cx, "_CATALOG", catalog)
        monkeypatch.setattr(cx, "_CATALOG_HOME", cx._home())
        info = cx.thread_info(str(path))
        assert (info["state"], info["state_reason"], info["running_tasks"]) == ("running", "tasks", 2)
        row.update(state="idle", state_reason="", running_tasks=0, running_label=None)
        catalog.refresh()
        assert cx.thread_info(str(path))["state"] == "idle"
        assert cx.thread_info(str(path), card_waiting=True)["state"] == "asking"


    def test_open_desktop_refresh_ignores_previous_catalog_runtime(self, tmp_path, monkeypatch):
        import codex_sessions as cx
        path = tmp_path / "rollout-catalog-0001.jsonl"
        path.write_text(json.dumps({"type": "session_meta", "payload": {
            "id": "catalog-0001", "cwd": "/garden"}}) + "\n" + json.dumps({
            "type": "event_msg", "payload": {"type": "task_started"}}) + "\n")
        old = cx._catalog_row(TestCodexCatalog.row(status={"type": "idle"}))
        catalog = cx.SessionCatalog(lambda: ([old], {old["session_id"]: str(path)}))
        catalog.refresh()
        monkeypatch.setattr(cx, "_CATALOG", catalog)
        monkeypatch.setattr(cx, "_CATALOG_HOME", cx._home())
        row = cx._catalog_row(TestCodexCatalog.row())
        cx._mark_open([row], {row["session_id"]: str(path)}, {str(path)})
        assert row["live"] is True
        assert (row["state"], row["state_reason"]) == ("running", "turn")
        assert row["can_send"] is False

    def test_unavailable_background_status_logs_once_without_details(self, monkeypatch, capsys):
        import codex_sessions as cx
        monkeypatch.setattr(cx, "_BACKGROUND_UNAVAILABLE_REPORTED", False)
        for _ in range(2):
            self.read(ValueError("private command and server details"))
        assert capsys.readouterr().err == "relay: Codex background terminal status unavailable\n"

    @pytest.mark.parametrize("cycle", [False, True])
    def test_background_pages_are_complete_or_discarded(self, cycle):
        import codex_sessions as cx
        row = cx._catalog_row(TestCodexCatalog.row(status={"type": "idle"}))
        calls = []
        class Client:
            def rpc(self, method, params):
                assert method == "thread/backgroundTerminals/list"
                calls.append(params["cursor"])
                n = len(calls)
                return {"data": [{"processId": "p%d" % n, "command": "sleep 30"}],
                        "nextCursor": "next" if n == 1 or cycle else None}
        cx._background_runtime(Client(), row, time.monotonic() + 3)
        assert calls == [None, "next"]
        assert row["running_tasks"] == (0 if cycle else 2)
        assert row["state"] == ("idle" if cycle else "running")

    def test_background_lookup_obeys_catalog_budget(self):
        import codex_sessions as cx
        row = cx._catalog_row(TestCodexCatalog.row(status={"type": "idle"}))
        class Client:
            def rpc(self, *_args):
                pytest.fail("an expired refresh must not issue another request")
        cx._background_runtime(Client(), row, time.monotonic() - 1)
        assert row["running_tasks"] == 0


class TestReview20261121CodexBackgroundLookup:
    """Review 2026-11-21 (R6): the background-terminal lookup shared the
    chat list's time budget, kept using a connection after a timeout, and
    said it was unavailable only once per relay."""

    @staticmethod
    def _idle(n):
        return [TestCodexCatalog.row(sid="catalog-%04d" % i, status={"type": "idle"})
                for i in range(n)]

    def test_slow_background_lookups_do_not_lose_the_chat_list(self, monkeypatch):
        import codex_sessions as cx
        now = [0.0]
        monkeypatch.setattr(cx.time, "monotonic", lambda: now[0])
        pages = [{"data": self._idle(6), "nextCursor": "two"}, {"data": self._idle(6)[:2]}]

        class Client:
            def __init__(self, **_kwargs):
                self.pages = iter(pages)
            def rpc(self, method, params, **_kwargs):
                if method == "thread/list":
                    return next(self.pages)
                now[0] += 4.0          # each background lookup is slow
                return {"data": []}
            def close(self):
                pass
        rows, _paths = cx._read_catalog(client_factory=Client, endpoints=["fixture"])
        assert len(rows) == 6, "the list was lost to the background lookups' time"

    def test_a_timed_out_connection_is_not_used_again(self, monkeypatch):
        import codex_sessions as cx
        monkeypatch.setattr(cx, "_BACKGROUND_UNAVAILABLE_REPORTED", False)
        made, used_after = [], []

        class Client:
            def __init__(self, **_kwargs):
                self.broken = False
                made.append(self)
                self.pages = {None: {"data": self._rows(), "nextCursor": "two"},
                              "two": {"data": []}}
            @staticmethod
            def _rows():
                return TestReview20261121CodexBackgroundLookup._idle(1)
            def rpc(self, method, params, **_kwargs):
                if self.broken:
                    used_after.append(method)
                if method == "thread/list":
                    return self.pages[params["cursor"]]
                self.broken = True
                raise TimeoutError("a frame half read")
            def close(self):
                pass
        cx._read_catalog(client_factory=Client, endpoints=["fixture"])
        assert not used_after, "a connection that timed out mid-frame was used again"
        assert len(made) == 2

    def test_unavailable_is_said_again_after_it_recovered(self, monkeypatch, capsys):
        import codex_sessions as cx
        monkeypatch.setattr(cx, "_BACKGROUND_UNAVAILABLE_REPORTED", True)
        row = cx._catalog_row(TestCodexCatalog.row(status={"type": "idle"}))

        class Client:
            def rpc(self, *_args):
                return {"data": []}
        cx._background_runtime(Client(), row, time.monotonic() + 3)
        assert cx._BACKGROUND_UNAVAILABLE_REPORTED is False


class TestAmbiguousCodexRouting:
    @pytest.mark.parametrize("operation", ["say", "archive"])
    def test_ambiguous_codex_prefix_never_falls_through_to_claude(
            self, tmp_path, monkeypatch, operation):
        home = tmp_path / "codex"
        root = home / "sessions"
        root.mkdir(parents=True)
        monkeypatch.setenv("CODEX_HOME", str(home))
        for sid in ("shared00-one", "shared00-two"):
            (root / ("rollout-" + sid + ".jsonl")).write_text(json.dumps({
                "type": "session_meta", "payload": {"id": sid}}) + "\n")
        monkeypatch.setattr(watch_relay, "session_registry",
                            lambda: pytest.fail("ambiguous Codex prefix reached Claude"))
        monkeypatch.setattr(watch_relay, "_archive_claude",
                            lambda *a: pytest.fail("ambiguous Codex prefix archived Claude"))
        if operation == "say":
            result = watch_relay.say_to_session("shared00", "Check the garden")
        else:
            result = watch_relay.archive_session("shared00")
        assert result == "unknown session"
