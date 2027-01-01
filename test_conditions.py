# -*- coding: utf-8 -*-
"""What the helper says when something is wrong: conditions, crash reports, logs.

Moved verbatim from test_claude_risk_classifier.py (2026-12-18); the
shared helpers and fixtures are in tests_common.py.
"""
# ruff: noqa: F403, F405
from tests_common import *


class TestTheRelayLogCarriesTheTime:
    """2026-09-30: a quick send took long to show and the relay log could
    not say how long — it had no times. Every line now starts with one, and
    each send says which way it went and how long starting it took."""

    def test_every_line_starts_with_the_time(self):
        import io
        sink = io.StringIO()
        stamped = watch_relay._StampedStream(sink, clock=lambda: "10:20:30")
        stamped.write("relay: one\nrelay: tw")
        stamped.write("o\n")
        assert sink.getvalue() == "10:20:30 relay: one\n10:20:30 relay: two\n"

    def test_the_relay_stamps_its_stderr(self):
        import inspect
        assert "_StampedStream" in inspect.getsource(watch_relay.main)

    class _FullDisk:
        """A log file on a full disk, until ``room`` is set."""

        def __init__(self):
            import io
            self.room = False
            self.kept = io.StringIO()

        def write(self, text):
            import errno
            if not self.room:
                raise OSError(errno.ENOSPC, "No space left on device")
            return self.kept.write(text)

        def flush(self):
            if not self.room:
                raise OSError(28, "No space left on device")

    def test_a_full_disk_never_raises_past_the_log(self):
        # 2026-12-04: the disk filled overnight, a log line could not be
        # written, and the OSError killed the Codex Desktop watcher thread
        # for the rest of the relay's life.
        sink = self._FullDisk()
        stamped = watch_relay._StampedStream(sink, clock=lambda: "00:48:31")
        assert stamped.write("codex observer: lost\n") == len("codex observer: lost\n")
        stamped.flush()
        sink.room = True
        stamped.write("relay: back\n")
        assert sink.kept.getvalue() == "00:48:31 relay: back\n"

    def test_a_closed_log_never_raises_past_it(self):
        import io
        sink = io.StringIO()
        stamped = watch_relay._StampedStream(sink)
        sink.close()
        stamped.write("relay: after close\n")
        stamped.flush()

    def test_the_codex_watcher_survives_a_log_it_cannot_write(self, monkeypatch):
        import codex_approvals
        sink = self._FullDisk()
        monkeypatch.setattr(sys, "stderr", watch_relay._StampedStream(sink))
        sync = codex_approvals.ApprovalSync(watch_relay.CardQueue(), connect=lambda: None,
                                            socket_path="unused")
        sync._report_failure(codex_approvals._RpcError("initialize", None), "observe")
        assert sync.last_error == "Codex did not accept initialize"

    def test_a_send_logs_its_path(self, monkeypatch, capsys):
        monkeypatch.setattr(watch_relay, "session_registry", lambda: {})
        monkeypatch.setattr(watch_relay, "resolve_session",
                            lambda prefix, projects, registry=None: ("abcdef1234", "/tmp"))
        monkeypatch.setattr(watch_relay, "say_guard", lambda *a, **k: None)
        monkeypatch.setattr(watch_relay, "ensure_claude_on_path", lambda: True)
        monkeypatch.setattr(watch_relay, "signed_in", lambda *a, **k: True)
        monkeypatch.setattr(watch_relay, "_spawn_detached", lambda *a, **k: None)
        assert watch_relay.say_to_session("abcdef", "What's left?") == "sent"
        assert "say abcdef12 headless" in capsys.readouterr().err


class TestAuditLogRotates:
    """The audit log is the user's own record of what was decided for them,
    so it is rotated rather than trimmed — the README promises they can read
    it, and cutting the middle out of a record is not reading."""

    def test_an_oversized_log_is_moved_aside_not_cut(self, tmp_path):
        path = tmp_path / "audit.jsonl"
        path.write_text("old entry\n" * 500, encoding="utf-8")
        before = path.read_text(encoding="utf-8")
        policy = dict(crc.DEFAULT_POLICY, audit_log=str(path))
        assert crc._roll_audit(str(path), limit=100) is True
        crc.write_audit({"tier": "HIGH"}, policy)
        # Nothing lost: the old entries are one file over.
        assert (tmp_path / "audit.jsonl.1").read_text(encoding="utf-8") == before
        assert "HIGH" in path.read_text(encoding="utf-8")

    def test_a_normal_log_is_untouched(self, tmp_path):
        path = tmp_path / "audit.jsonl"
        path.write_text("entry\n", encoding="utf-8")
        assert crc._roll_audit(str(path)) is False
        assert not (tmp_path / "audit.jsonl.1").exists()


class TestLogsDoNotGrowForever:
    """The relay runs for weeks; nothing used to trim what it writes."""

    def test_a_large_log_is_trimmed_to_its_tail(self, tmp_path):
        path = tmp_path / "relay.log"
        path.write_text("x" * 40 + "\n" + ("line\n" * 5000), encoding="utf-8")
        before = path.stat().st_size
        assert watch_relay._rotate_log(str(path), limit=2000) is True
        after = path.read_text(encoding="utf-8")
        assert path.stat().st_size < before
        assert after.startswith("[earlier entries trimmed]")
        # Never start mid-line: a truncated first line reads as corruption.
        assert "\nline\n" in after

    def test_a_small_log_is_left_alone(self, tmp_path):
        path = tmp_path / "relay.log"
        path.write_text("still short\n", encoding="utf-8")
        assert watch_relay._rotate_log(str(path), limit=2000) is False
        assert path.read_text(encoding="utf-8") == "still short\n"

    def test_a_missing_log_is_not_an_error(self, tmp_path):
        assert watch_relay._rotate_log(str(tmp_path / "nope.log")) is False


class TestASilentTaskOfALiveSessionStillRuns:
    """A wait that sends its output to /dev/null writes nothing until it
    ends, so its output file goes stale while it runs. The wrist called a
    Remote Control session idle 36 minutes into "gh run watch … >/dev/null"
    while the phone showed one running task (2026-10-14). A stale file with
    no exit marker is running when the session's live process was already
    started when the file was born; a dead owner or an older file is not."""

    SID = "quiet01"

    def _registry(self, tmp_path, monkeypatch, started_at, alive=True):
        import watch_dashboard
        sessions = tmp_path / "sessions"
        sessions.mkdir(exist_ok=True)
        pid = os.getpid() if alive else 2 ** 22 + 7
        (sessions / "1.json").write_text(json.dumps({
            "pid": pid, "sessionId": self.SID, "entrypoint": "cli",
            "startedAt": int(started_at * 1000)}), encoding="utf-8")
        monkeypatch.setattr(watch_dashboard, "CLAUDE_SESSIONS", str(sessions))

    def _quiet_file(self, tmp_path, monkeypatch, born, text=""):
        import watch_dashboard
        tasks = tmp_path / "tmp" / "claude-1" / "proj" / self.SID / "tasks"
        tasks.mkdir(parents=True, exist_ok=True)
        out = tasks / "bquiet.output"
        out.write_text(text, encoding="utf-8")
        os.utime(out, (born, born))                 # quiet since it was born
        monkeypatch.setenv("TMPDIR", str(tmp_path / "tmp"))
        monkeypatch.setattr(watch_dashboard, "_born", lambda path: born)
        return out

    def test_registry_carries_when_the_process_started(self, tmp_path, monkeypatch):
        import watch_dashboard
        self._registry(tmp_path, monkeypatch, 1700000000.5)
        entry = watch_dashboard.session_registry()[self.SID]
        assert entry["started_at"] == 1700000000.5

    def test_a_quiet_task_of_a_live_process_is_running(self, tmp_path, monkeypatch):
        import watch_dashboard
        now = time.time()
        self._registry(tmp_path, monkeypatch, now - 7200)
        self._quiet_file(tmp_path, monkeypatch, now - 3600)
        assert watch_dashboard._task_state(self.SID, "bquiet") == "running"

    def test_a_dead_owner_leaves_it_unknown(self, tmp_path, monkeypatch):
        import watch_dashboard
        now = time.time()
        self._registry(tmp_path, monkeypatch, now - 7200, alive=False)
        self._quiet_file(tmp_path, monkeypatch, now - 3600)
        assert watch_dashboard._task_state(self.SID, "bquiet") == "unknown"

    def test_a_file_older_than_the_live_process_is_unknown(self, tmp_path, monkeypatch):
        import watch_dashboard
        now = time.time()
        # Born under an earlier process (before a --resume or a restart).
        self._registry(tmp_path, monkeypatch, now - 600)
        self._quiet_file(tmp_path, monkeypatch, now - 3600)
        assert watch_dashboard._task_state(self.SID, "bquiet") == "unknown"

    def test_the_exit_marker_still_wins(self, tmp_path, monkeypatch):
        import watch_dashboard
        now = time.time()
        self._registry(tmp_path, monkeypatch, now - 7200)
        self._quiet_file(tmp_path, monkeypatch, now - 3600,
                         text="x\n[exited with code 0]\n")
        assert watch_dashboard._task_state(self.SID, "bquiet") == "done"

    def test_the_session_reads_running_not_idle(self, tmp_path, monkeypatch):
        import watch_dashboard
        now = time.time()
        self._registry(tmp_path, monkeypatch, now - 7200)
        self._quiet_file(tmp_path, monkeypatch, now - 3600)
        path = _write_transcript(tmp_path, "-p", self.SID + ".jsonl", [
            {"message": {"role": "assistant", "content": [
                {"type": "tool_use", "id": "toolu_q1", "name": "Bash",
                 "input": {"description": "Wait for both model evals to finish",
                           "command": "gh run watch 1 >/dev/null 2>&1",
                           "run_in_background": True}}]}},
            {"message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_q1", "content":
                 "Command running in background with ID: bquiet. Output is "
                 "being written to: /x/bquiet.output"}]}},
        ])
        watch_dashboard._THREAD_STATE.pop(str(path), None)
        _, running, tool = watch_dashboard._parse_thread(str(path), 14)
        assert running == 1
        assert watch_dashboard._THREAD_STATE[str(path)]["running_label"] == \
            "Wait for both model evals to finish"
        assert watch_dashboard.session_state(2160, tool, running, False, False) \
            == ("running", "tasks")


class TestTheHelperReportsItsOwnCrashes:
    """Pantri shipped to TestFlight with only the push half of this and the
    owner sent crash reports for weeks that reached nobody — the absence of
    reports looks exactly like the absence of crashes. So: written down
    first, shown on the wrist second, e-mailed third, and every failure in
    the chain says which."""

    @pytest.fixture(autouse=True)
    def _fresh(self):
        crash_report._reset_for_tests()
        yield
        crash_report._reset_for_tests()

    SETTINGS = ("key", "to@example.org", "from@example.org")

    class _Post:
        """A stand-in for Resend that records what it was handed."""
        def __init__(self, status=200):
            self.status, self.calls = status, []

        def __call__(self, request, timeout=None):
            self.calls.append(json.loads(request.data.decode("utf-8")))
            outer = self

            class Reply:
                status = outer.status
                def __enter__(self_inner): return self_inner
                def __exit__(self_inner, *a): return False
            return Reply()

    def test_the_same_crash_from_the_same_place_is_one_report(self):
        a = crash_report.fingerprint("ValueError: boom",
                                     '  File "relay.py", line 9, in serve')
        b = crash_report.fingerprint("ValueError: boom",
                                     '  File "relay.py", line 9, in serve')
        c = crash_report.fingerprint("ValueError: boom",
                                     '  File "other.py", line 3, in advertise')
        assert a == b and a != c

    def test_it_is_written_down_before_anything_is_sent(self, tmp_path):
        """The file is the record; e-mail is only the push. A crash with no
        network, or one that kills the process first, must still be findable."""
        log = tmp_path / "crashes.jsonl"
        reason, _ = crash_report.report("ValueError: boom", 'File "a.py", line 1',
                                        path=str(log),
                                        settings=(None, None, None))
        assert reason == "mail_not_configured"
        written = json.loads(log.read_text().strip())
        assert written["message"] == "ValueError: boom"
        assert written["source"] == "process" and written["at"]
        assert _owner_only(log)

    def test_a_machine_with_no_key_says_so_rather_than_pretending(self, tmp_path):
        reason, _ = crash_report.report("boom", "stack", path=str(tmp_path / "c"),
                                        settings=(None, "to@x", "from@x"))
        assert reason == "mail_not_configured"

    def test_the_same_crash_on_two_threads_at_once_is_one_mail(self, tmp_path):
        """#1371: the check for "already mailed" and the mark came either side
        of the send, outside one lock, so two request threads crashing the
        same way together both mailed. The first claims it; the second is a
        duplicate while the first is still sending."""
        gate, started, calls = threading.Event(), threading.Event(), []

        class SlowPost(self._Post):
            def __call__(self, request, timeout=None):
                calls.append(1)
                started.set()
                gate.wait(5)
                return super().__call__(request, timeout)
        post, log, results = SlowPost(), str(tmp_path / "c"), []

        def crash():
            results.append(crash_report.report(
                "ValueError: boom", 'File "a.py", line 1', path=log,
                settings=self.SETTINGS, opener=post)[0])
        first = threading.Thread(target=crash)
        first.start()
        assert started.wait(5)
        second = threading.Thread(target=crash)
        second.start()
        second.join(1)
        gate.set()
        first.join(5)
        second.join(5)
        assert len(calls) == 1, "one crash, two mails"
        assert sorted(results) == ["duplicate", "sent"], results

    def test_a_configured_machine_sends_one_and_counts_the_rest(self, tmp_path):
        post = self._Post()
        log = str(tmp_path / "c")
        first, _ = crash_report.report("ValueError: boom", 'File "a.py", line 1',
                                       helper="1.1.3", path=log,
                                       settings=self.SETTINGS, opener=post)
        again, _ = crash_report.report("ValueError: boom", 'File "a.py", line 1',
                                       helper="1.1.3", path=log,
                                       settings=self.SETTINGS, opener=post)
        assert (first, again) == ("sent", "duplicate")
        assert len(post.calls) == 1, "the second identical crash is counted, not sent"
        sent = post.calls[0]
        assert sent["to"] == ["to@example.org"] and sent["from"] == "from@example.org"
        assert "Tapproval helper 1.1.3" in sent["subject"] and "boom" in sent["subject"]
        assert 'File "a.py"' in sent["text"], "the stack is the whole point"
        # Both crashes are on disk even though one e-mail went.
        assert len(log_lines(log)) == 2

    def test_a_crash_loop_cannot_send_a_thousand_e_mails(self, tmp_path):
        post = self._Post()
        reasons = [crash_report.report("boom %d" % i, "File \"a.py\", line %d" % i,
                                       path=str(tmp_path / "c"),
                                       settings=self.SETTINGS, opener=post)[0]
                   for i in range(crash_report.MAX_SENDS_PER_WINDOW + 3)]
        assert reasons.count("sent") == crash_report.MAX_SENDS_PER_WINDOW
        assert reasons[-1] == "rate_limited"

    def test_a_send_that_keeps_failing_is_limited_too(self, tmp_path):
        tries = []

        def offline(request, timeout=None):
            tries.append(1)
            raise urllib.error.URLError("offline")
        reasons = [crash_report.report("boom", "stack", path=str(tmp_path / "c"),
                                       settings=self.SETTINGS, opener=offline)[0]
                   for _ in range(crash_report.MAX_SENDS_PER_WINDOW + 5)]
        assert len(tries) == crash_report.MAX_SENDS_PER_WINDOW, "every repeat was a new POST"
        assert reasons[-1] == "rate_limited"

    def test_a_refused_send_is_loud_rather_than_silent(self, tmp_path, capsys):
        """Resend refuses any from-address on a domain it has not verified,
        and a swallowed refusal looks exactly like "no crashes" — the state
        Pantri sat in with all three secrets correctly set."""
        def angry(request, timeout=None):
            raise urllib.error.HTTPError("u", 403, "Forbidden", {}, None)
        reason, _ = crash_report.report("boom", "stack", path=str(tmp_path / "c"),
                                        settings=self.SETTINGS, opener=angry)
        assert reason == "send_failed"
        assert "send failed" in capsys.readouterr().err

    def test_the_reporter_never_raises_into_a_crash(self, tmp_path):
        """A reporter that throws inside the crash path destroys the evidence
        it exists to preserve — so anything the send does, however unlikely,
        comes back as a reason."""
        def explode(request, timeout=None):
            raise RecursionError("something absurd, deep in urllib")
        reason, entry = crash_report.report("boom", "stack", path=str(tmp_path / "c"),
                                            settings=self.SETTINGS, opener=explode)
        assert reason == "send_failed"
        assert entry["message"] == "boom", "and the crash is still recorded"

    def test_the_last_line_of_defence_cannot_itself_raise(self, tmp_path, monkeypatch):
        """With stderr closed (the relay under launchd writes it to a file
        that can be full or gone) the final print raised out of report()
        into the crash path it exists to protect (2026-10-25 review)."""
        def broken(*args, **kwargs):
            raise RuntimeError("the record step is broken")
        monkeypatch.setattr(crash_report, "record", broken)
        closed = io.StringIO()
        closed.close()
        monkeypatch.setattr(sys, "stderr", closed)
        reason, entry = crash_report.report("boom", "stack", path=str(tmp_path / "c"),
                                            settings=self.SETTINGS)
        assert (reason, entry) == ("reporter_failed", {})

    def test_two_threads_crashing_at_once_write_whole_lines(self, tmp_path, monkeypatch):
        """One entry can exceed the text layer's 8 KiB buffer, so one write()
        became two and two request threads could interleave halves; the
        reader then skipped the torn line and the record was lost
        (2026-10-25 review). One os.write per line, and the file is made
        0600 rather than chmod'ed after."""
        path = tmp_path / "data" / "crashes.jsonl"
        entry = {"message": "m" * 500, "stack": "s" * 9000}
        monkeypatch.setattr(crash_report, "_rotate", lambda path: None)  # 300 × 9 KB

        def many():
            for _ in range(150):
                crash_report.record(entry, path=str(path))
        threads = [threading.Thread(target=many) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        lines = path.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 300, len(lines)
        for line in lines:
            assert json.loads(line)["stack"] == "s" * 9000
        assert _owner_only(path)

    def test_it_does_not_swallow_the_owner_pressing_ctrl_c(self, tmp_path):
        """The one thing it must NOT catch. `except Exception` is deliberate:
        a reporter that eats KeyboardInterrupt makes a hung send unkillable,
        which is a worse failure than a lost report."""
        def interrupted(request, timeout=None):
            raise KeyboardInterrupt
        with pytest.raises(KeyboardInterrupt):
            crash_report.report("boom", "stack", path=str(tmp_path / "c"),
                                settings=self.SETTINGS, opener=interrupted)
        assert log_lines(str(tmp_path / "c")), "written down before the send"

    def test_an_unwritable_log_is_reported_not_thrown(self, tmp_path, capsys):
        # A missing folder is made now (~/.tapproval/data on a new install);
        # a file where the folder should be cannot be.
        (tmp_path / "no").write_text("a file, not a folder")
        reason, _ = crash_report.report("boom", "stack",
                                        path=str(tmp_path / "no" / "such" / "c"),
                                        settings=(None, None, None))
        assert reason == "mail_not_configured"
        assert "could not write" in capsys.readouterr().err

    def test_the_key_is_stored_where_only_its_owner_can_read_it(self, tmp_path):
        target = tmp_path / "keys" / "resend-key"
        said = crash_report.install_key("re_abc123\n", path=str(target))
        assert "stored" in said and "re_abc123" not in said, "never echo the key"
        assert target.read_text().strip() == "re_abc123"
        assert _owner_only(target)

    def test_the_request_carries_a_user_agent(self):
        """Cloudflare fronts Resend and refuses urllib's default agent with
        a bare 403 and "error code: 1010" — nothing from Resend at all. So
        no key of any kind could send from here, and the failure looked
        exactly like a rejected key. Found 2026-09-10 against a live key,
        which then answered 401 restricted_api_key: through Cloudflare, and
        the right answer for a send-only key."""
        seen = {}
        class Reply:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): return False
        def opener(request, timeout=None):
            seen["headers"] = {k.lower(): v for k, v in request.header_items()}
            return Reply()
        crash_report.send({"at": "now", "message": "m", "stack": "s",
                           "source": "test", "helper": "h"}, 1,
                          settings=("re_k", "to@x", "from@x"), opener=opener)
        assert seen["headers"].get("User-agent".lower()), (
            "without a User-Agent Cloudflare answers 403 before Resend sees it")

    def test_a_refusal_carries_the_servers_own_words(self):
        """The selftest promised "the message above from Resend says why"
        and printed "HTTP Error 403: Forbidden" — a number and no reason,
        which sends the reader looking for an explanation never written."""
        class Refusal(urllib.error.HTTPError):
            def __init__(self):
                urllib.error.HTTPError.__init__(
                    self, "https://api.resend.com/emails", 401, "Unauthorized",
                    {}, None)
            def read(self):
                return b'{"statusCode":401,"name":"restricted_api_key"}'
        said = crash_report._why(Refusal())
        assert "401" in said and "restricted_api_key" in said, said

    def test_a_refusal_with_no_body_still_reads_as_an_error(self):
        said = crash_report._why(OSError("connection reset"))
        assert "connection reset" in said

    def test_a_pipe_is_read_and_a_person_is_asked(self):
        """Two ways in, because the clipboard is not always where the key
        is. Piped, it is read. On a terminal it is asked for — the old
        behaviour there was sys.stdin.read() against a tty: no prompt, no
        cursor, waiting for a Ctrl-D nobody had been told about, which
        looks exactly like a hang."""
        class Pipe:
            @staticmethod
            def isatty(): return False
            @staticmethod
            def read(): return "re_from_a_pipe\n"
        assert crash_report.key_from_stdin(Pipe()) == "re_from_a_pipe\n"

        class Terminal:
            @staticmethod
            def isatty(): return True
            @staticmethod
            def read(): raise AssertionError("a terminal must be asked, not read")
        asked = []
        def ask(prompt):
            asked.append(prompt)
            return "re_typed_by_hand"
        assert crash_report.key_from_stdin(Terminal(), ask=ask) == "re_typed_by_hand"
        assert asked and "press return" in asked[0], asked

    def test_the_typed_key_is_never_echoed(self):
        """It is asked for through getpass, so it does not reach the
        scrollback of a shared terminal or a screen recording."""
        import ast
        source = open(crash_report.__file__, encoding="utf-8").read()
        func = next(node for node in ast.walk(ast.parse(source))
                    if isinstance(node, ast.FunctionDef)
                    and node.name == "key_from_stdin")
        used = {ast.dump(n) for n in ast.walk(func) if isinstance(n, ast.Attribute)}
        assert any("getpass" in u for u in used), (
            "the terminal path must not echo the key — use getpass")
        calls_input = any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                          and n.func.id == "input" for n in ast.walk(func))
        assert not calls_input, "input() would echo it"

    def test_a_real_key_is_not_refused_for_its_capital_letter(self, tmp_path):
        """2026-09-10: the owner pasted a key beginning "Re_" and this
        refused it, insisting keys begin with "re_" — a validator turning
        away the exact thing it exists to accept, and saying the form it
        had just been handed. The prefix is here to catch a URL or a
        command pasted by mistake, not to police capitalisation."""
        target = tmp_path / "resend-key"
        said = crash_report.install_key("Re_BiYMaoUu_Ag8NP1", path=str(target))
        assert "stored" in said, said
        assert target.read_text().strip() == "Re_BiYMaoUu_Ag8NP1", (
            "the key is stored exactly as given — case included")

    @pytest.mark.parametrize("pasted, stored", [
        ('"re_quoted"', "re_quoted"),
        ("'re_quoted'", "re_quoted"),
        ("RESEND_API_KEY=re_from_a_dotenv", "re_from_a_dotenv"),
        ("export RESEND_API_KEY='re_from_a_shell_line'", "re_from_a_shell_line"),
        ("  re_with_space\n", "re_with_space"),
    ])
    def test_a_key_arrives_wearing_whatever_it_was_copied_from(
            self, tmp_path, pasted, stored):
        """Copying out of a dashboard, a .env or a shell export brings
        decoration along. None of that is the person making a mistake, and
        a key stored with its quotes still attached fails later, at Resend,
        where the reason is much harder to see."""
        target = tmp_path / "resend-key"
        assert "stored" in crash_report.install_key(pasted, path=str(target))
        assert target.read_text().strip() == stored

    def test_the_refusal_describes_what_arrived_without_printing_it(self, tmp_path):
        target = tmp_path / "resend-key"
        said = crash_report.install_key("re_a_real_looking_key", path=str(target))
        assert "stored" in said
        said = crash_report.install_key("https://resend.com/api-keys", path=str(target))
        assert "27 characters" in said and "'htt'" in said, said

    def test_something_that_is_not_a_key_is_refused_before_it_is_written(self, tmp_path):
        target = tmp_path / "resend-key"
        said = crash_report.install_key("https://resend.com/api-keys", path=str(target))
        assert "does not look like" in said
        assert not target.exists()
        assert "nothing on the clipboard" in crash_report.install_key("  ", path=str(target))

    def test_the_selftest_says_which_piece_is_missing(self, tmp_path):
        code, said = crash_report.selftest(settings=(None, "to@x", None),
                                           path=str(tmp_path / "c"))
        assert code == 1
        assert "a key" in said and "CRASH_REPORT_FROM" in said
        assert "on disk either way" in said

    def test_the_selftest_names_the_inbox_when_it_works(self, tmp_path):
        class Post:
            status = 200
            def __call__(self, request, timeout=None): return self
            def __enter__(self): return self
            def __exit__(self, *a): return False
        code, said = crash_report.selftest(
            settings=("key", "to@example.org", "from@example.org"),
            opener=Post(), path=str(tmp_path / "c"))
        assert code == 0 and "to@example.org" in said

    def test_the_key_is_read_from_a_file_outside_the_repository(self, tmp_path, monkeypatch):
        monkeypatch.delenv(crash_report.KEY_ENV, raising=False)
        assert crash_report.api_key(str(tmp_path / "absent")) is None
        key = tmp_path / "resend-key"
        key.write_text("re_secret\n")
        assert crash_report.api_key(str(key)) == "re_secret"

    def test_a_test_run_never_sends_real_mail(self, tmp_path, monkeypatch):
        """The owner got a crash report about a watch build that had not
        crashed. It was this suite's own fixture: a test posts to
        /diagnostic, the handler calls report() for real, and once a key
        existed the reporter did what it is for.

        The guard is about the process, not the caller. Injecting settings
        fixes the tests you thought of, and this was not one of them.
        """
        key = tmp_path / "resend-key"
        key.write_text("re_a_real_looking_key\n")
        monkeypatch.setattr(crash_report, "KEY_FILE", str(key))
        # No opener: without the guard this would reach api.resend.com.
        reason = crash_report.send(
            {"at": "now", "message": "m", "stack": "s",
             "source": "test", "helper": "h"}, 1)
        assert reason == "not_sent_in_tests", reason

    def test_an_injected_opener_still_exercises_the_send_path(self, tmp_path):
        """The guard must not make the send path untestable — an opener is
        a test saying which door to use, and that stays allowed."""
        class Post:
            status = 200
            def __call__(self, request, timeout=None): return self
            def __enter__(self): return self
            def __exit__(self, *a): return False
        assert crash_report.send(
            {"at": "now", "message": "m", "stack": "s",
             "source": "test", "helper": "h"}, 1,
            settings=("re_k", "to@x", "from@x"), opener=Post()) == "sent"

    def test_the_guard_reads_the_process_not_a_flag(self):
        assert crash_report.running_under_test(env={}, modules={"pytest": object()})
        assert crash_report.running_under_test(
            env={"PYTEST_CURRENT_TEST": "x"}, modules={})
        assert not crash_report.running_under_test(env={}, modules={})

    def test_a_sibling_apps_key_does_not_configure_this_one(self, tmp_path, monkeypatch):
        """Found on 2026-09-10, and the reason these names carry a prefix.

        `RESEND_API_KEY` is what every app that speaks to Resend calls its
        key, so a machine with one exported for other work was silently
        configuring this helper. On a stranger's computer that meant their
        crash — traceback and paths included — posted to Resend under their
        own account and addressed, by default, to the author. Resend
        refuses it, their account having verified no such domain, but the
        POST has already left. "Nothing reaches us" has to hold on a
        machine nobody configured.
        """
        monkeypatch.delenv(crash_report.KEY_ENV, raising=False)
        monkeypatch.setenv("RESEND_API_KEY", "re_someone_elses_key")
        assert crash_report.api_key(str(tmp_path / "absent")) is None

    def test_a_sibling_apps_inbox_does_not_redirect_this_one(self, tmp_path, monkeypatch):
        """The same collision on the addresses, which is how a `--test`
        could have reported success while sending through another app's
        account to another app's mailbox."""
        monkeypatch.setenv("CRASH_REPORT_TO", "someone-else@example.org")
        monkeypatch.setenv("CRASH_REPORT_FROM", "someone-else@send.example.org")
        _key, to, sender = crash_report.mail_settings(
            key_path=str(tmp_path / "absent"))
        assert to == crash_report.DEFAULT_TO
        assert sender == crash_report.DEFAULT_FROM

    def test_the_prefixed_names_still_configure_it(self, tmp_path, monkeypatch):
        """Overriding is allowed — it just has to be this app you mean."""
        monkeypatch.setenv(crash_report.TO_ENV, "mine@example.org")
        monkeypatch.setenv(crash_report.FROM_ENV, "mine@send.example.org")
        _key, to, sender = crash_report.mail_settings(
            key_path=str(tmp_path / "absent"))
        assert (to, sender) == ("mine@example.org", "mine@send.example.org")

    def test_the_key_file_beats_the_environment(self, tmp_path, monkeypatch):
        """`--install-key` writes the file, so the file has to win: a paste
        that appears to work and is then ignored by a variable exported
        months ago is the worst of both."""
        monkeypatch.setenv(crash_report.KEY_ENV, "re_from_the_environment")
        key = tmp_path / "resend-key"
        key.write_text("re_from_the_file\n")
        assert crash_report.api_key(str(key)) == "re_from_the_file"
        assert crash_report.key_and_source(str(key))[1] == "the key file"
        key.unlink()
        found, source = crash_report.key_and_source(str(key))
        assert found == "re_from_the_environment"
        assert source == "$" + crash_report.KEY_ENV
        # A key file that is not UTF-8 (a PowerShell redirect writes UTF-16)
        # raised out of functions that say they never do (2026-12-20).
        key.write_bytes(b"\xff\xfer\x00e\x00_\x00")
        assert crash_report.key_and_source(str(key)) == (found, source)

    def test_the_selftest_names_the_route_and_never_the_key(self, tmp_path):
        """A result that does not say where it went is not proof."""
        class Post:
            status = 200
            def __call__(self, request, timeout=None): return self
            def __enter__(self): return self
            def __exit__(self, *a): return False
        code, said = crash_report.selftest(
            settings=("re_never_print_me", "to@example.org", "from@example.org"),
            opener=Post(), path=str(tmp_path / "c"))
        assert code == 0
        assert "to@example.org" in said and "from@example.org" in said
        assert "re_never_print_me" not in said, "never echo the key"

    def test_no_key_lives_in_a_tracked_file(self):
        """A public clone records and shows crashes and sends nothing. That
        is only true while no key is committed."""
        for rel in _tracked_files(_ROOT):
            if not rel.endswith((".py", ".sh", ".json", ".md")):
                continue
            with open(os.path.join(_ROOT, rel), encoding="utf-8", errors="ignore") as handle:
                assert "re_" + "live_" not in handle.read(), rel

    def test_a_dead_thread_reaches_the_wrist(self, tmp_path, monkeypatch):
        """The crash worth catching: a thread dies, the relay keeps
        answering, and nothing looks wrong until something you needed did
        not happen. After it there is still a wrist to tell."""
        import threading
        monkeypatch.setattr(crash_report, "CRASH_LOG", str(tmp_path / "c"))
        monkeypatch.setattr(crash_report, "KEY_FILE", str(tmp_path / "no-key"))
        monkeypatch.delenv(crash_report.KEY_ENV, raising=False)
        chained = []
        monkeypatch.setattr(threading, "excepthook", lambda args: chained.append(args))
        monkeypatch.setattr(sys, "excepthook", sys.excepthook)
        assert watch_relay.install_crash_reporting() is True
        try:
            def angry():
                raise ValueError("the advertiser died")
            worker = threading.Thread(target=angry)
            worker.start()
            worker.join()
            keys = [c["key"] for c in watch_relay.conditions()]
            assert "crash" in keys, "the wrist must be told a thread died"
            said = [c["detail"] for c in watch_relay.conditions() if c["key"] == "crash"][0]
            # A thread stays dead until the helper starts again; restarting
            # Claude Code does not restart it (--ensure keeps a running
            # relay), so the row says what does (2026-11-21 review).
            assert "did not expect" in said and "restarting the computer" in said
            assert "Claude Code" not in said
            assert chained, "the hook that was already there must still run"
            assert json.loads(open(str(tmp_path / "c")).read().strip())["source"] == "thread"
        finally:
            watch_relay.clear_condition("crash")

    def test_a_request_crash_leaves_the_wrist_within_an_hour(self, tmp_path, monkeypatch):
        """Review 2026-11-21: one request that crashed a handler left the
        row for the life of the relay, saying a restart of Claude Code
        would clear it, which it did not. A request crash is over once
        answered: its row leaves an hour after the last one."""
        monkeypatch.setattr(crash_report, "CRASH_LOG", str(tmp_path / "c"))
        monkeypatch.setattr(crash_report, "KEY_FILE", str(tmp_path / "no-key"))
        monkeypatch.delenv(crash_report.KEY_ENV, raising=False)
        monkeypatch.setattr(threading, "excepthook", threading.excepthook)
        monkeypatch.setattr(sys, "excepthook", sys.excepthook)
        monkeypatch.setattr(watch_relay, "_ON_HANDLER_ERROR", None)
        clock = [1000.0]
        monkeypatch.setattr(watch_relay.time, "time", lambda: clock[0])
        assert watch_relay.install_crash_reporting() is True
        try:
            try:
                raise ValueError("one bad request")
            except ValueError as error:
                watch_relay._ON_HANDLER_ERROR(type(error), error, error.__traceback__)
            said = [c["detail"] for c in watch_relay.conditions() if c["key"] == "crash"]
            assert said and "within an hour" in said[0]
            clock[0] += 3500
            assert [c for c in watch_relay.conditions() if c["key"] == "crash"]
            clock[0] += 200
            assert not [c for c in watch_relay.conditions() if c["key"] == "crash"]
        finally:
            watch_relay.clear_condition("crash")

    def test_a_dead_thread_is_not_cleared_by_a_later_request_crash(self, monkeypatch):
        clock = [1000.0]
        monkeypatch.setattr(watch_relay.time, "time", lambda: clock[0])
        try:
            watch_relay.note_condition("crash", "a thread died")
            watch_relay.note_condition("crash", "a request failed", expires_in=3600)
            clock[0] += 7200
            said = [c["detail"] for c in watch_relay.conditions() if c["key"] == "crash"]
            assert said == ["a thread died"]
        finally:
            watch_relay.clear_condition("crash")

    def test_main_installs_it_before_serving(self):
        with open(watch_relay.__file__, encoding="utf-8") as handle:
            body = handle.read().split("def main(", 1)[1]
        assert body.index("install_crash_reporting()") < body.index("serve(args.host")


@pytest.mark.private_layout
class TestLogsAreTheOwners:
    @pytest.mark.skipif(os.name == "nt", reason="POSIX modes; Windows is restrict_to_owner's")
    def test_the_say_and_relay_logs_are_the_owners_alone(self, tmp_path, monkeypatch):
        """#1414: say.log holds Claude's replies to the wrist, relay.log the
        cards' headlines, and both were 0644 on the owner's Mac: any account
        on it could read them. A log is made 0600, and one made earlier is
        put right the next time it is opened."""
        import stat
        monkeypatch.setattr(watch_relay._host, "popen_detached", lambda *a, **k: None)
        fresh = tmp_path / "say.log"
        assert watch_relay._spawn_detached(["true"], str(fresh)) == ""
        assert stat.S_IMODE(os.stat(fresh).st_mode) == 0o600
        old = tmp_path / "relay.log"
        old.write_text("earlier\n")
        os.chmod(old, 0o644)
        assert watch_relay._spawn_detached(["true"], str(old)) == ""
        assert stat.S_IMODE(os.stat(old).st_mode) == 0o600
        assert old.read_text() == "earlier\n", "making it private emptied it"


class TestTheReportingItselfIsChecked:
    """Issue #38's other half: three of its cases were checks that could
    not fail — TEST BUILD SUCCEEDED with no test action in the scheme, a CI
    list read from a stale commit, a watcher whose regex could not match
    its own success. "A confident statement nobody has seen be false is not
    a check."

    Pieces one and two of that issue added reporting. These two hold the
    reporting to the same standard it was built to enforce, over the whole
    source rather than over chosen examples — the shape
    test_the_ontology_obeys_its_own_guardrails already uses.
    """

    # Every condition the relay can record. Adding a note_condition() with
    # a key that is not here fails the first test below, which is the
    # moment to also give it a test that fires it — the entries here are
    # exercised by a test that fires them, not merely declared.
    VOCABULARY = {"bonjour", "bridge", "bridge_install", "bridge_saves", "claude", "codex", "codex_sync", "codex_sessions", "codex_shared_service", "crash",
                  "dashboard", "helper", "icloud_off", "interaction_reports", "login_item_off", "no_tls", "outdated", "pairing",
                  "phone_login", "port", "signin", "signin_codex", "signin_expiring", "stuck", "tunnel",
                  "unsigned", "unverifiable", "update"}

    # A trouble the wrist shows and cannot fix, each with its reason. Any
    # other carries a Repair button, or Sign in (2026-12-17, the owner: the
    # same for Claude Code and Codex).
    NO_REPAIR = {
        "signin": "Sign in is its button", "signin_codex": "Sign in is its button",
        "signin_expiring": "a notice, days ahead",
        "phone_login": "a normal sign-in happens at the computer", "codex": "Codex asks for trust only on the computer",
        "bonjour": "the relay tries again by itself", "port": "another program holds the port",
        "no_tls": "openssl is missing there", "crash": "over once it happened",
        "pairing": "a click on the computer is the safeguard",
        "unsigned": "a person must look", "unverifiable": "git or ssh-keygen is missing there",
        "update": "in hand", "outdated": "the wearer turned updates off",
        "helper": "needs a reinstall", "dashboard": "needs a reinstall",
        "bridge": "macOS starts the bridge", "bridge_install": "tried again by itself",
        "bridge_saves": "iCloud's own trouble", "icloud_off": "an Apple Account setting",
        "login_item_off": "a System Settings switch",
        "interaction_reports": "the local report file needs attention on the computer",
    }

    def test_every_trouble_has_a_button_or_a_reason_it_cannot(self):
        offered = set()
        for tree in self._reporting_trees():
            for node in ast.walk(tree):
                if (self._is_note(node) and node.args
                        and isinstance(node.args[0], ast.Constant)
                        and any(word.arg == "repair" for word in node.keywords)):
                    offered.add(node.args[0].value)
        assert offered == self.VOCABULARY - set(self.NO_REPAIR), (
            offered ^ (self.VOCABULARY - set(self.NO_REPAIR)))
        assert {"claude", "codex_sync", "codex_shared_service"} <= offered, "both agents"

    def test_repair_looks_for_claude_code_again(self, monkeypatch):
        answer = [False]
        monkeypatch.setattr(watch_relay, "ensure_claude_on_path", lambda: answer[0])
        watch_relay.note_condition("claude", "gone", repair="gone")
        try:
            status, reply = watch_relay.start_repair("claude")
            assert (status, reply["ok"]) == (200, False) and "Claude Code" in reply["error"]
            answer[0] = True
            assert watch_relay.start_repair("claude") == (200, {"ok": True, "status": "fine"})
        finally:
            watch_relay.clear_condition("claude")

    @staticmethod
    def _module_source(name):
        with open(os.path.join(_ROOT, name), encoding="utf-8") as handle:
            return ast.parse(handle.read())

    @staticmethod
    def _reporting_modules(root=_ROOT):
        """Every file of the helper that names note_condition, found by
        looking: parts of the relay move to files of their own (ADR-1,
        #717), and a list kept by hand would miss the next one."""
        found = []
        for name in sorted(os.listdir(root)):
            if (not name.endswith(".py") or name.endswith("_test.py")
                    or name.startswith(("test_", "tests_", "e2e_", "conftest"))):
                continue
            with open(os.path.join(root, name), encoding="utf-8") as handle:
                if "note_condition(" in handle.read():
                    found.append(name)
        return found

    @classmethod
    def _reporting_trees(cls):
        return [cls._module_source(name) for name in cls._reporting_modules()]

    @staticmethod
    def _is_note(node):
        """A call to note_condition, by its own name or through a module."""
        return isinstance(node, ast.Call) and "note_condition" in (
            getattr(node.func, "id", None), getattr(node.func, "attr", None))

    def test_the_checks_read_every_file_that_reports(self, tmp_path):
        """A relay part in a file of its own, and a call through the module,
        are seen; a test that names note_condition is not the product."""
        for name in ("relay_part.py", "test_part.py", "part_test.py"):
            (tmp_path / name).write_text("def f():\n    state.note_condition('new', 'x')\n")
        (tmp_path / "quiet.py").write_text("x = 1\n")
        assert self._reporting_modules(str(tmp_path)) == ["relay_part.py"]
        assert self._note_keys(ast.parse((tmp_path / "relay_part.py").read_text())) == {"new"}
        assert "watch_relay.py" in self._reporting_modules()

    @classmethod
    def _note_keys(cls, tree):
        """Every literal key passed to note_condition() in this tree."""
        keys = set()
        for node in ast.walk(tree):
            if (cls._is_note(node)
                    and node.args
                    and isinstance(node.args[0], ast.Constant)):
                keys.add(node.args[0].value)
        return keys

    def test_every_condition_the_code_can_report_has_a_test_that_fires_it(self):
        """A reporting path nobody has seen fire is not a reporting path.

        The vocabulary above is the list the sibling class exercises one by
        one. A new note_condition() lands here first, before it can be
        believed."""
        found = set().union(*map(self._note_keys, self._reporting_trees()))
        assert found == self.VOCABULARY, (
            "condition keys in the code and keys with a test disagree: "
            "only in code %s, only in the test %s"
            % (sorted(found - self.VOCABULARY),
               sorted(self.VOCABULARY - found)))

    def test_a_function_that_reports_one_failure_reports_all_of_them(self):
        """The regression this cannot allow: a second `return None` added
        to a function that already knows its failures matter.

        advertise() had exactly that shape before — one path logged, one
        returned in silence — and the silent one was the case that actually
        happens on a machine without dns-sd. Scoped to functions that
        already call note_condition, so ordinary "no match found" helpers
        are not dragged in: returning None is not a fault, but reporting
        one failure and not its neighbour is."""
        silent = []
        for name in self._reporting_modules():
            for node in ast.walk(self._module_source(name)):
                if not isinstance(node, ast.FunctionDef):
                    continue
                if not self._note_keys(node):
                    continue                   # not a reporting function
                silent += ["%s %s:%d" % (name, node.name, line)
                           for line in _unreported_none_returns(node)]
        assert not silent, (
            "these return None with nothing said on the way out, in a "
            "function that reports its other failures: %s" % silent)


class TestConditionsCarryATone:
    """A condition says whether the person is asked for anything.
    "needs_you" (the default) is something only the person can fix, and
    the sentence says how; "in_hand" is news — the relay is already
    dealing with it, and the watch draws it quietly (grey, not amber).

    in_hand is the exception, so it is an explicit list: a condition that
    asks something of the person and is marked in_hand would be drawn as
    nothing to worry about. A new in_hand use fails the guard below until
    it is added here, deliberately."""

    # (key, how the sentence opens) for every note_condition(..., tone="in_hand").
    IN_HAND = {
        ("update", "A newer Tapproval is waiting to take over."),
        ("tunnel", "The away address changed."),
        ("tunnel", "Answering from away stopped. Reopening it"),
        # The watchdog tries again by itself, a few minutes later.
        ("tunnel", "Answering from away is not working: cloudflared did not start."),
        # cloudflared connects again by itself; the relay looks every minute.
        ("tunnel", "Your computer has no internet right now"),
        ("bonjour", "The network announcement stopped"),
        # A tip, not a fault: the old helper keeps working, and the owner
        # releases often, so this must never look like something broke.
        ("outdated", "A newer Tapproval is out."),
    }

    @staticmethod
    def _calls():
        """(key, sentence opening, tone or None, line) per note_condition(),
        however each argument is passed — by position or by name."""
        checks = TestTheReportingItselfIsChecked
        found = []
        for tree in checks._reporting_trees():
            for node in ast.walk(tree):
                if not checks._is_note(node):
                    continue
                names = ("key", "detail", "tone")
                given = {names[i]: arg for i, arg in enumerate(node.args[:len(names)])}
                given.update({k.arg: k.value for k in node.keywords})
                found.append(tuple(TestConditionsCarryATone._literal(given.get(name))
                                   for name in names) + (node.lineno,))
        return found

    @staticmethod
    def _literal(value):
        if isinstance(value, ast.BinOp):                    # "…%s…" % value
            value = value.left
        if value is None:
            return None
        return value.value if isinstance(value, ast.Constant) else "<not a literal>"

    def test_the_guard_sees_every_call(self):
        """The first cut of the guard below skipped a call whose sentence
        was passed by name, so tone="in_hand" there went unseen."""
        written = 0
        for name in TestTheReportingItselfIsChecked._reporting_modules():
            with open(os.path.join(_ROOT, name), encoding="utf-8") as handle:
                written += len(re.findall(r"(?<!def )\bnote_condition\(", handle.read()))
        assert len(self._calls()) == written

    def test_a_condition_asks_for_the_person_unless_told_otherwise(self):
        watch_relay.note_condition("port", "Another program is using the port.")
        said = watch_relay.conditions()
        assert [{k: v for k, v in c.items() if k != "since"} for c in said] == [
            {"key": "port", "detail": "Another program is using the port.",
             "tone": "needs_you"}]

    def test_a_condition_says_since_when(self, monkeypatch):
        """The first noting sets the time; the same key noted again, with
        the same words or new ones, keeps it; a clear starts it afresh."""
        clock = [1000.0]
        monkeypatch.setattr(watch_relay.time, "time", lambda: clock[0])
        watch_relay.note_condition("port", "Another program is using the port.")
        clock[0] = 2000.0
        watch_relay.note_condition("port", "Another program is using the port.")
        watch_relay.note_condition("port", "Still in use.")
        assert watch_relay.conditions()[0]["since"] == 1000
        watch_relay.clear_condition("port")
        clock[0] = 3000.0
        watch_relay.note_condition("port", "Another program is using the port.")
        assert watch_relay.conditions()[0]["since"] == 3000

    def test_in_hand_is_carried(self):
        watch_relay.note_condition("tunnel", "The away address changed.", tone="in_hand")
        assert watch_relay.conditions()[0]["tone"] == "in_hand"

    def test_a_tone_nobody_defined_asks_for_the_person(self):
        """Fail toward attention: a misspelt tone must not quieten a
        condition that may need the person."""
        watch_relay.note_condition("port", "Another program is using the port.",
                                   tone="in-hand")
        assert watch_relay.conditions()[0]["tone"] == "needs_you"

    def test_the_same_sentence_in_a_new_tone_is_a_new_tone(self):
        watch_relay.note_condition("bonjour", "Trying again.", tone="in_hand")
        watch_relay.note_condition("bonjour", "Trying again.")
        assert watch_relay.conditions()[0]["tone"] == "needs_you"

    def test_health_carries_the_tone(self, fresh_auth):
        watch_relay.note_condition("claude", "The helper cannot find Claude Code.")
        server, _queue = watch_relay.serve(port=0, auth=_known_watch(fresh_auth))
        _serve(server)
        try:
            base = "http://127.0.0.1:%d" % server.server_address[1]
            _status, body = relay_call(base + "/health", token="devicetoken")
            assert _no_since(body["conditions"]) == [
                {"key": "claude", "detail": "The helper cannot find Claude Code.",
                 "tone": "needs_you"}]
        finally:
            server.shutdown()
            server.server_close()

    def test_only_the_listed_conditions_are_in_hand(self):
        calls = self._calls()
        unreadable = [c for c in calls if c[2] not in (None, "needs_you", "in_hand")]
        assert not unreadable, (
            "a tone must be a literal this guard can read: %s" % unreadable)
        in_hand = [(key, opening, line) for key, opening, tone, line in calls
                   if tone == "in_hand"]
        unlisted = [(key, opening, line) for key, opening, line in in_hand
                    if opening is None or not any(
                        key == k and opening.startswith(start) for k, start in self.IN_HAND)]
        assert not unlisted, (
            "in_hand tells the watch nothing is asked of the person; add each "
            "of these to IN_HAND only if that is true: %s" % unlisted)

    def test_every_listed_in_hand_condition_is_still_in_hand(self):
        in_hand = [(key, opening) for key, opening, tone, _l in self._calls()
                   if tone == "in_hand"]
        for key, start in self.IN_HAND:
            assert any(k == key and o and o.startswith(start) for k, o in in_hand), (
                "listed as in_hand but no longer said that way: %s %r" % (key, start))



class TestSilentFailuresStayLoud:
    """#94 and #95, the two cases #38 deferred: an announcer that dies
    after startup, and an update held back by a pending card. Each used
    to be reported nowhere a person looks."""

    class _Alive:
        def __init__(self):
            self.terminated = False

        def poll(self):
            return None

        def terminate(self):
            self.terminated = True

    class _Dead:
        def poll(self):
            return 143                     # what SIGTERM leaves behind

        def terminate(self):
            pass                           # already gone; _republish may still ask

    def _advertiser(self, monkeypatch, first, *replacements):
        """A real _Advertiser whose announcer is ``first`` and whose later
        spawns — restarts and republishes alike — hand out ``replacements``
        in order (None = could not start). Built by the constructor, with
        its two seams stubbed — not by __new__ and three hand-set fields,
        which is the shape the fresh_auth fixture was written to end."""
        monkeypatch.setattr(relay_network, "advertise_txt", lambda _port: {})
        queue = [first, *replacements]
        monkeypatch.setattr(relay_network, "advertise",
                            lambda port, txt=None: queue.pop(0) if queue else None)
        return watch_relay._Advertiser(8977)

    def test_the_proof_holds_against_the_real_advertise(self, monkeypatch, capsys):
        """The first cut of this passed only in the stub: the real
        advertise() withdrew the condition itself on every successful
        exec, so a dns-sd that died fifty milliseconds later was noted,
        cleared and "restarted" every tick and /health never saw it. Run
        the real function, with only the spawn faked."""
        spawned = [self._Dead(), self._Alive()]
        monkeypatch.setattr(watch_relay.shutil, "which", lambda name: "/usr/bin/dns-sd")
        monkeypatch.setattr(watch_relay.subprocess, "Popen", lambda *a, **k: spawned.pop(0))
        monkeypatch.setattr(relay_network, "advertise_txt", lambda _port: {})
        adv = watch_relay._Advertiser(8977)
        assert watch_relay.conditions() == []                  # startup: fine
        assert adv.check_once() == "restarted"
        assert [c["key"] for c in watch_relay.conditions()] == ["bonjour"]   # still standing
        assert adv.check_once() == "fine"
        assert watch_relay.conditions() == []                  # proven, withdrawn

    def test_an_announcer_that_exits_is_said_restarted_and_only_then_cleared(self, monkeypatch, capsys):
        """dns-sd ran with both pipes to DEVNULL and nothing polled it;
        when it died the relay believed it was announced. And a restart
        is not a recovery: the condition is withdrawn only once the
        replacement is still alive at the next look."""
        adv = self._advertiser(monkeypatch, self._Dead(), self._Alive())
        assert adv.check_once() == "restarted"
        assert "announcement stopped" in capsys.readouterr().err
        assert [c["key"] for c in watch_relay.conditions()] == ["bonjour"]   # not yet
        assert watch_relay.conditions()[0]["tone"] == "in_hand"             # it is retrying
        assert adv.check_once() == "fine"
        assert watch_relay.conditions() == []                               # now
        assert "announcing again" in capsys.readouterr().err

    def test_an_announcer_that_keeps_dying_is_given_up_on_and_said_so(self, monkeypatch):
        """Restart forever is a fork bomb with good intentions. After
        MAX_RESTARTS in a row the relay stops and leaves a sentence that
        says what is true; the watchdog thread then has nothing to do."""
        deaths = [self._Dead() for _ in range(watch_relay._Advertiser.MAX_RESTARTS)]
        adv = self._advertiser(monkeypatch, self._Dead(), *deaths)
        for _ in range(watch_relay._Advertiser.MAX_RESTARTS):
            assert adv.check_once() == "restarted"
        assert adv.check_once() == "down"
        detail = watch_relay.conditions()[0]["detail"]
        assert "keeps stopping" in detail and "by hand" in detail
        assert watch_relay.conditions()[0]["tone"] == "needs_you", "it asks for an address"
        assert adv.process is None
        assert adv.check_once() == "none"              # nothing left to watch

    def test_an_announcer_that_cannot_be_restarted_stays_reported(self, monkeypatch):
        adv = self._advertiser(monkeypatch, self._Dead())      # no replacement at all
        # advertise() reports its own reason on that path; stand in for it.
        monkeypatch.setattr(relay_network, "advertise",
                            lambda port, txt=None: watch_relay.note_condition("bonjour", "no dns-sd") or None)
        assert adv.check_once() == "down"
        assert [c["key"] for c in watch_relay.conditions()] == ["bonjour"]
        assert adv.check_once() == "none"

    def test_a_deliberate_republish_is_not_a_death(self, monkeypatch, capsys):
        """The one false alarm that kept this out of #92: _republish
        terminates the announcer on purpose when the tunnel URL arrives.
        The swap happens under the watchdog's lock, so it never sees the
        process it would have blamed."""
        old = self._Alive()
        adv = self._advertiser(monkeypatch, old, self._Alive())
        monkeypatch.setattr(relay_tunnel, "TUNNEL_URL", "https://x.trycloudflare.com/t/tok")
        monkeypatch.setattr(watch_relay.time, "sleep", lambda seconds: None)
        monkeypatch.setattr(relay_network, "advertise_txt", lambda _port: {"ip": "10.0.0.9"})
        adv._republish()
        assert old.terminated
        assert adv.process is not old                          # the replacement, not the corpse
        assert adv.check_once() == "fine"
        assert watch_relay.conditions() == []
        assert "stopped" not in capsys.readouterr().err

    def test_a_new_network_address_is_announced(self, monkeypatch, capsys):
        """2026-11-15 review. The record's address was read when the
        announcer started and never again: a laptop carried from home to
        the office kept announcing the home address, the watch takes the
        record's address without resolving the service, and the nearest
        road went quiet with nothing said."""
        old, new = self._Alive(), self._Alive()
        adv = self._advertiser(monkeypatch, old, new)
        adv.txt = {"ip": "192.168.1.20", "port": "8977"}
        monkeypatch.setattr(relay_network, "lan_ips", lambda: ["10.0.4.7"])
        monkeypatch.setattr(relay_network, "advertise_txt",
                            lambda _port: {"ip": "10.0.4.7", "port": "8977"})
        assert adv.follow_address() is True
        assert old.terminated and adv.process is new
        assert adv.txt["ip"] == "10.0.4.7"
        assert adv.check_once() == "fine", "a deliberate swap is not a death"
        assert watch_relay.conditions() == []
        assert "10.0.4.7" in capsys.readouterr().err

    def test_the_same_address_is_left_alone(self, monkeypatch):
        """Announcing an identical record again can make the watch lose
        the computer for a moment (2026-10-05 review)."""
        only = self._Alive()
        adv = self._advertiser(monkeypatch, only, self._Alive())
        adv.txt = {"ip": "192.168.1.20", "port": "8977"}
        monkeypatch.setattr(relay_network, "lan_ips", lambda: ["192.168.1.20"])
        assert adv.follow_address() is False
        assert not only.terminated and adv.process is only

    def test_no_network_at_all_keeps_the_last_record(self, monkeypatch):
        """Between two networks there is no address. The record stays as
        it was until there is a new one to say."""
        only = self._Alive()
        adv = self._advertiser(monkeypatch, only, self._Alive())
        adv.txt = {"ip": "192.168.1.20", "port": "8977"}
        monkeypatch.setattr(relay_network, "lan_ips", lambda: [])
        assert adv.follow_address() is False
        assert not only.terminated and adv.process is only

    def test_an_announcer_already_given_up_is_not_revived_by_an_address(self, monkeypatch):
        adv = self._advertiser(monkeypatch, self._Alive())
        adv.terminate()
        adv.process = None
        monkeypatch.setattr(relay_network, "lan_ips", lambda: ["10.0.4.7"])
        assert adv.follow_address() is False and adv.process is None

    def test_the_watchdog_looks_at_the_address(self):
        import inspect
        assert "follow_address" in inspect.getsource(watch_relay._Advertiser._watch)

    def test_an_unchanged_record_is_not_published_again(self, monkeypatch):
        """The record no longer carries the away address, so the republish
        when the tunnel came up re-registered the same record — and the
        watch could lose the computer for a moment (2026-10-05 review)."""
        old = self._Alive()
        adv = self._advertiser(monkeypatch, old, self._Alive())
        monkeypatch.setattr(relay_tunnel, "TUNNEL_URL", "https://x.trycloudflare.com/t/tok")
        monkeypatch.setattr(watch_relay.time, "sleep", lambda seconds: None)
        adv._republish()
        assert not old.terminated and adv.process is old

    def test_a_republish_after_unproven_restarts_does_not_inherit_their_count(self, monkeypatch):
        """Three unproven restarts, then the tunnel comes up and
        _republish installs a fresh announcer. One later death must not
        be the fourth in a row — but the condition from the restarts
        stands until the republished process has lived a tick."""
        dead = [self._Dead() for _ in range(2)]
        adv = self._advertiser(monkeypatch, self._Dead(), *dead, self._Alive(), self._Alive())
        assert adv.check_once() == "restarted"
        assert adv.check_once() == "restarted"                 # two unproven
        monkeypatch.setattr(relay_tunnel, "TUNNEL_URL", "https://x.trycloudflare.com/t/tok")
        monkeypatch.setattr(watch_relay.time, "sleep", lambda seconds: None)
        monkeypatch.setattr(relay_network, "advertise_txt", lambda _port: {"ip": "10.0.0.9"})
        adv._republish()                                        # installs an _Alive
        assert [c["key"] for c in watch_relay.conditions()] == ["bonjour"]   # not yet proven
        assert adv.check_once() == "fine"
        assert watch_relay.conditions() == []
        assert adv._restarts == 0

    def test_a_deferred_update_is_recorded_on_the_relay_and_reaches_health(self, fresh_auth):
        """The launcher used to say 'update deferred' on stderr, in a log
        on a Mac nobody is looking at, and the machine ran yesterday's
        rules. The relay now records it about itself; /health carries it.
        The sentence says only what stays true after the card is answered."""
        server, _queue = watch_relay.serve(port=0, auth=_known_watch(fresh_auth))
        _serve(server)
        try:
            base = "http://127.0.0.1:%d" % server.server_address[1]
            status, body = relay_call(base + "/admin/update-deferred",
                                      token="bootstraptoken", method="POST")
            assert (status, body) == (200, {"ok": True})
            _status, body = relay_call(base + "/health", token="devicetoken")
            assert [c["key"] for c in body["conditions"]] == ["update"]
            assert "pending" not in body["conditions"][0]["detail"]
            assert body["conditions"][0]["tone"] == "in_hand", "it takes over by itself"
        finally:
            server.shutdown()
            server.server_close()

    def test_a_stuck_update_reaches_health_and_a_good_pull_withdraws_it(self, fresh_auth):
        """A clone that cannot fast-forward used to fail every hour in
        silence while the machine ran old rules. The updater now tells the
        relay, and the first pull that succeeds takes it back."""
        server, _queue = watch_relay.serve(port=0, auth=_known_watch(fresh_auth))
        _serve(server)
        try:
            base = "http://127.0.0.1:%d" % server.server_address[1]
            status, body = relay_call(base + "/admin/update-stuck",
                                      token="bootstraptoken", method="POST")
            assert (status, body) == (200, {"ok": True})
            _status, body = relay_call(base + "/health", token="devicetoken")
            assert [c["key"] for c in body["conditions"]] == ["stuck"]
            stuck = body["conditions"][0]
            assert stuck["tone"] == "needs_you", "it will not resolve by itself"
            assert "git" not in stuck["detail"].lower(), "written for the wrist"
            relay_call(base + "/admin/update-unstuck", token="bootstraptoken", method="POST")
            _status, body = relay_call(base + "/health", token="devicetoken")
            assert body["conditions"] == []
        finally:
            server.shutdown()
            server.server_close()

    def test_repair_is_offered_where_it_can_help_and_only_there(self, fresh_auth, monkeypatch):
        """The watch draws the button from the condition's `repair` words,
        so a helper too old for the route never shows one, and the route
        starts nothing on a helper that is fine."""
        watch_relay.LIMITS.reset()
        started = []
        monkeypatch.setattr(watch_relay, "_spawn_detached",
                            lambda command, log, cwd=None: started.append(command) or "")
        server, _queue = watch_relay.serve(port=0, auth=_known_watch(fresh_auth))
        _serve(server)
        base = "http://127.0.0.1:%d" % server.server_address[1]

        def say(path):
            assert relay_call(base + path, token="bootstraptoken", method="POST")[0] == 200
            listed = relay_call(base + "/health", token="devicetoken")[1]["conditions"]
            return [c for c in listed if c["key"] == "stuck"]

        def tap(token="devicetoken", **body):
            return relay_call(base + "/repair", token=token, method="POST", body=body)
        try:
            assert tap() == (200, {"ok": True, "status": "fine"})
            assert "repair" not in say("/admin/update-stuck")[0]
            assert tap()[1]["status"] == "fine"
            assert started == []
            stuck = say("/admin/update-repairable")[0]
            assert "reinstall" in stuck["detail"], "for a watch without the button"
            assert "reinstall" not in stuck["repair"]
            assert tap(token=None)[0] == 403, "a local process is not the wearer"
            assert tap() == (200, {"ok": True, "status": "repairing"})
            assert [c[-1] for c in started] == ["--repair"]
            assert "internet" in say("/admin/repair-offline")[0]["repair"]
            assert "repair" not in say("/admin/repair-failed")[0], "a second try would fail too"
            assert say("/admin/update-unstuck") == []
            # The watch names the row it was tapped on (2026-12-17).
            watch_relay.LIMITS.reset()
            monkeypatch.setattr(watch_relay, "_repair_codex",
                                lambda key, queue: started.append((key, queue)))
            assert tap(key="codex_sync")[1]["status"] == "fine", "nothing is wrong with Codex"
            watch_relay.note_condition("codex_sync", "gone", repair="gone")
            assert tap(key="codex_sync") == (200, {"ok": True, "status": "repairing"})
            _wait_until(lambda: len(started) == 2, what="the Codex repair")
            assert started[-1] == ("codex_sync", _queue)
            assert tap(key=["codex_sync"])[0] == 200, "a key of no known kind starts nothing"
            assert len(started) == 2
        finally:
            watch_relay.clear_condition("codex_sync")
            server.shutdown()
            server.server_close()

    @pytest.mark.parametrize("returncode, stderr, said", [
        (128, "fatal: Not possible to fast-forward, aborting.", "/admin/update-stuck"),
        (1, "error: Your local changes to the following files would be overwritten by merge:",
         "/admin/update-stuck"),
        (1, "fatal: unable to access 'https://github.com/x/y/': Could not resolve host: github.com",
         None),
        (128, "ssh: connect to host github.com port 22: Operation timed out", None),
        (0, "", "/admin/update-unstuck"),
    ])
    def test_the_updater_says_a_pull_that_will_keep_failing(self, monkeypatch, returncode,
                                                            stderr, said):
        # The plain pull of main ("report" mode); the signed path's own
        # stuck and quiet cases are in TestSignedHelperUpdates.
        monkeypatch.setattr(watch_relay, "UPDATE_SIGNATURES", "report")
        calls = []
        heads = iter(["aaa\n", "aaa\n"])

        def fake_run(command, **_kwargs):
            if "pull" in command:
                return subprocess.CompletedProcess(command, returncode, "", stderr)
            return subprocess.CompletedProcess(command, 0, next(heads), "")
        monkeypatch.setattr(watch_relay.subprocess, "run", fake_run)
        monkeypatch.setattr(watch_relay, "_admin_call",
                            lambda path, timeout=5: calls.append(path) or {"ok": True})
        assert watch_relay._pull_update() is False
        assert calls == ([said] if said else []), "a network blip is not news"

    def test_an_admin_path_the_handler_does_not_know_is_a_404(self, fresh_auth, monkeypatch):
        """The chain used to end in `else: rotate`, so a route added to
        ROUTES without a handler branch rotated the key and opened the
        pairing window. Add such a route; it must answer 404, and the
        key must be what it was."""
        monkeypatch.setitem(watch_relay.RelayHandler.ROUTES["POST"], "/admin/nope",
                            ("_post_admin", dict(local=True, admin=True, lan_only=True)))
        auth = _known_watch(fresh_auth)
        server, _queue = watch_relay.serve(port=0, auth=auth)
        _serve(server)
        try:
            base = "http://127.0.0.1:%d" % server.server_address[1]
            status, body = relay_call(base + "/admin/nope", token="bootstraptoken",
                                      method="POST")
            assert (status, body.get("error")) == (404, "unknown admin route")
            assert not auth.window_open()                       # no fall-through to rotate
        finally:
            server.shutdown()
            server.server_close()

    def test_ensure_running_tells_the_relay_it_is_being_held_back(self, monkeypatch):
        calls = []
        stopped = []
        monkeypatch.setattr(watch_relay, "_self_update", lambda: None)
        monkeypatch.setattr(watch_relay, "_admin_call",
                            lambda path, timeout=5: calls.append((path, timeout)) or {"ok": True})
        monkeypatch.setattr(watch_relay, "_stop_relay", lambda: stopped.append(True))
        health = {"version": watch_relay.RELAY_VERSION - 1, "pending": 2, "paired_ever": True}
        monkeypatch.setattr(watch_relay, "_probe_relay", lambda: health)
        assert watch_relay.ensure_running() == 0
        assert calls == [("/admin/update-deferred", 2)]     # the probe's bound, not the default 5
        assert stopped == []                            # a relay holding a card is holding an approval

class TestConditionsAreSaidOutLoud:
    """Issue #38: the relay knew several things were wrong and reported them
    only to a log file on a Mac nobody is looking at. These hold that each
    one now reaches /health, and so the wrist."""

    def test_a_condition_is_recorded_and_withdrawn(self):
        watch_relay.note_condition("tunnel", "off")
        assert _no_since(watch_relay.conditions()) == [{"key": "tunnel", "detail": "off",
                                             "tone": "needs_you"}]
        watch_relay.clear_condition("tunnel")
        assert watch_relay.conditions() == []

    def test_withdrawing_something_that_was_never_wrong_is_harmless(self):
        watch_relay.clear_condition("never-happened")
        assert watch_relay.conditions() == []

    def test_the_same_complaint_is_printed_once(self, capsys):
        """A warning that repeats on every retry teaches the reader to skip
        warnings — which is how a real one goes unread."""
        watch_relay.note_condition("tunnel", "off")
        watch_relay.note_condition("tunnel", "off")
        assert capsys.readouterr().err.count("off") == 1
        # A changed detail is news again.
        watch_relay.note_condition("tunnel", "off, differently")
        assert "off, differently" in capsys.readouterr().err

    def test_bonjour_that_cannot_be_had_at_all_is_not_silent(self, monkeypatch):
        """The exact hole: advertise() returned None with no log line, and
        its caller prints only on success, so "the watch cannot find this
        computer" was reported nowhere."""
        def taken(*a, **k):
            raise OSError("address in use")
        monkeypatch.setattr(watch_relay.shutil, "which", lambda _name: None)
        monkeypatch.setattr(watch_relay._host, "Announcer", taken)
        assert relay_network.advertise(8977, {}) is None
        (told,) = watch_relay.conditions()
        assert told["key"] == "bonjour" and "address by hand" in str(told)

    def test_a_successful_start_withdraws_the_complaint(self, monkeypatch):
        """At startup the announcer is withdrawn on exec — there is no
        earlier process whose death is being recovered from. advertise()
        itself no longer clears anything: a process that exec'd is not
        one that works, and the watchdog's proof depends on the clear
        being the caller's decision."""
        watch_relay.note_condition("bonjour", "stale complaint")
        monkeypatch.setattr(watch_relay.shutil, "which",
                            lambda name: "/usr/bin/dns-sd")
        # advertise_txt reaches for the LAN address through subprocess, and
        # a stubbed Popen would break that on the way past.
        monkeypatch.setattr(relay_network, "advertise_txt", lambda _port: {})
        monkeypatch.setattr(watch_relay.subprocess, "Popen",
                            lambda *a, **k: "a running dns-sd")
        assert relay_network.advertise(8977) is not None
        assert [c["key"] for c in watch_relay.conditions()] == ["bonjour"]   # not advertise's call
        watch_relay._Advertiser(8977)
        assert watch_relay.conditions() == []

    def test_a_missing_tunnel_binary_is_a_condition(self, monkeypatch):
        monkeypatch.setattr(relay_tunnel, "_cloudflared", lambda: None)
        assert watch_relay.start_tunnel(8978, "tok") is None
        detail = watch_relay.conditions()[0]["detail"]
        assert "cloudflared" in detail

    def test_a_stranger_is_not_told_what_is_weak_about_this_machine(
            self, fresh_auth):
        """The list names where this computer is soft — not announcing, no
        way in from away. That is the machine's business, not a passer-by's,
        so it rides the same credential as the rest of the detail."""
        watch_relay.LIMITS.reset()
        watch_relay.note_condition("bonjour", "not announcing")
        server, _queue = watch_relay.serve(port=0, auth=_known_watch(fresh_auth))
        real = server.get_request

        def spoofed():
            sock, addr = real()
            return sock, ("192.168.1.77", addr[1])

        server.get_request = spoofed
        _serve(server)
        try:
            base = "http://127.0.0.1:%d" % server.server_address[1]
            _status, body = relay_call(base + "/health")
            assert body == {"ok": True}
            _status, body = relay_call(base + "/health", token="devicetoken")
            assert _no_since(body["conditions"]) == [{"key": "bonjour",
                                           "detail": "not announcing",
                                           "tone": "needs_you"}]
        finally:
            server.shutdown()
            server.server_close()

    def test_a_relay_that_cannot_see_the_helper_says_so(self, monkeypatch):
        """The third key, and the one that was unreachable: it lived inline
        in main(), so nothing could fire it. It is also the explanation for
        the watch showing the helper version as "unknown"."""
        monkeypatch.setattr(watch_relay, "HELPER_VERSION", "unknown")
        assert watch_relay.check_helper_is_visible() is False
        assert [c["key"] for c in watch_relay.conditions()] == ["helper"]

    def test_a_relay_that_can_see_the_helper_withdraws_the_complaint(
            self, monkeypatch):
        watch_relay.note_condition("helper", "stale complaint")
        monkeypatch.setattr(watch_relay, "HELPER_VERSION", "1.1.1")
        assert watch_relay.check_helper_is_visible() is True
        assert watch_relay.conditions() == []

    def test_a_pairing_that_cannot_be_saved_says_so(self, tmp_path):
        """Auth.save printed to stderr and returned, so a watch paired then
        vanished at the next restart with nothing on the wrist to say why
        (2026-10-17 tech-debt review, item 2)."""
        missing = tmp_path / "no-such-folder" / "auth.json"
        auth = watch_relay.Auth(path=str(missing))
        assert auth.save() is False
        assert [c["key"] for c in watch_relay.conditions()] == ["pairing"]
        auth.path = str(tmp_path / "auth.json")
        assert auth.save() is True
        assert watch_relay.conditions() == []

    def test_a_broken_codex_check_is_said_not_read_as_no_codex(self, monkeypatch):
        """A bug inside codex_hook_trusted() was caught as "no helper" and
        cleared the codex condition in silence."""
        import ClaudeRiskClassifier

        def broken():
            raise RuntimeError("broken on purpose")
        monkeypatch.setattr(ClaudeRiskClassifier, "codex_hook_trusted", broken)
        watch_relay.clear_condition("codex")
        assert watch_relay.check_codex_hook() is False
        detail = {c["key"]: c["detail"] for c in watch_relay.conditions()}
        assert "could not check" in detail["codex"]
        assert watch_relay.wired_agents() == ["claude"]

    def test_a_broken_dashboard_leaves_approvals_working_and_says_so(self, tmp_path):
        """The relay imported the dashboard unguarded, so one error in the
        large, harmless module stopped the small, dangerous one and every
        approval fell back to the terminal (2026-10-17 tech-debt review).
        A relay beside a dashboard that raises on import must still load,
        keep the card path's answers, and say what is missing."""
        (tmp_path / "watch_dashboard.py").write_text("raise RuntimeError('broken on purpose')\n")
        probe = (
            "import json, watch_relay as r\n"
            "card = {'id': 'c1', 'session_id': 's1'}\n"
            "try:\n"
            "    r.recent_sessions()\n"
            "    raised = None\n"
            "except OSError as e:\n"
            "    raised = type(e).__name__\n"
            "print(json.dumps({'loaded': r.check_dashboard_is_loaded(),\n"
            "    'keys': [c['key'] for c in r.conditions()],\n"
            "    'title': r.card_session_title('s1'), 'live': r.session_registry(),\n"
            "    'card': r.with_session_title(card) == card, 'raised': raised,\n"
            "    'limit': r.THREAD_TURN_LIMIT}))\n")
        env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(tmp_path), _ROOT]),
                   HOME=str(tmp_path))
        for name in ("CLAUDE_RISK_MODE", "CLAUDE_RISK_RELAY", "CLAUDE_RISK_RELAY_WAIT"):
            env.pop(name, None)
        run = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True,
                             env=env, cwd=str(tmp_path), timeout=60)
        assert run.returncode == 0, run.stderr
        out = json.loads(run.stdout.strip().splitlines()[-1])
        assert out == {"loaded": False, "keys": ["dashboard"], "title": None, "live": {},
                       "card": True, "raised": "DashboardUnavailable", "limit": 14}

    def test_a_loaded_dashboard_withdraws_the_complaint(self):
        watch_relay.note_condition("dashboard", "stale complaint")
        assert watch_relay.check_dashboard_is_loaded() is True
        assert watch_relay.conditions() == []

    def test_the_relays_fallback_turn_limit_is_the_dashboards(self):
        import watch_dashboard
        assert watch_relay.THREAD_TURN_LIMIT == watch_dashboard.THREAD_TURN_LIMIT == 14

    def test_health_carries_conditions_to_a_credentialed_caller(self, fresh_auth):
        watch_relay.note_condition("bonjour", "not announcing")
        server, _queue = watch_relay.serve(port=0, auth=_known_watch(fresh_auth))
        _serve(server)
        try:
            base = "http://127.0.0.1:%d" % server.server_address[1]
            # A paired caller: a raw loopback /health carries no conditions
            # since the 2026-10-25 review.
            _status, body = relay_call(base + "/health", token="devicetoken")
            assert _no_since(body["conditions"]) == [{"key": "bonjour",
                                           "detail": "not announcing",
                                           "tone": "needs_you"}]
        finally:
            server.shutdown()
            server.server_close()


class TestALineThatIsNotAnObject:
    """2026-09-25 review: every transcript reader parsed a line and called
    .get on it, so a line that is JSON but not an object raised inside
    functions documented never to raise."""

    ODD = ["[]", '"a string"', "5", "null", '{"message": "not an object"}']

    def _transcript(self, tmp_path):
        good = json.dumps({"cwd": "/x/proj", "timestamp": "2026-09-25T06:00:00Z",
                           "message": {"role": "user", "content": "Ship it"}})
        reply = json.dumps({"timestamp": "2026-09-25T06:00:01Z", "message": {
            "role": "assistant", "model": "m", "content": [{"type": "text", "text": "Done"}],
            "usage": {"input_tokens": 1, "output_tokens": 2}}})
        path = tmp_path / "-p" / "odd.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(self.ODD + [good] + self.ODD + [reply]) + "\n")
        return path

    def test_every_reader_skips_it(self, tmp_path):
        path = str(self._transcript(tmp_path))
        watch_dashboard._THREAD_STATE.pop(path, None)
        turns, _, _ = watch_dashboard._parse_thread(path, 14)
        assert [t["text"] for t in turns] == ["Ship it", "Done"]
        assert watch_dashboard.session_meta(path)[:2] == ("/x/proj", "Ship it")
        assert watch_dashboard.transcript_origin(path)[0] == "/x/proj"
        watch_dashboard._USAGE_FILES.pop(path, None)
        assert [e[2] for e in watch_dashboard._usage_entries(path)] == [2]

    def test_the_audit_log_skips_it(self, tmp_path):
        log = tmp_path / "audit.jsonl"
        not_objects = [line for line in self.ODD if not line.startswith("{")]
        log.write_text("\n".join(not_objects + [json.dumps({"tier": "LOW", "ts": "2026-09-25"})]) + "\n")
        assert crc.read_audit({"audit_log": str(log)}) == [{"tier": "LOW", "ts": "2026-09-25"}]



class TestIssue400:
    """Relay and dashboard findings from the 2026-10-05 review."""

    # -- New Session finds the project from its git folder ---------------

    @staticmethod
    def _repo(root):
        (root / ".git" / "worktrees").mkdir(parents=True)
        return root

    def test_a_subfolder_belongs_to_its_repository(self, tmp_path):
        repo = self._repo(tmp_path / "proj")
        (repo / "ios").mkdir()
        assert watch_dashboard.project_root(str(repo / "ios")) == str(repo)

    def test_a_worktree_elsewhere_belongs_to_its_repository(self, tmp_path):
        repo = self._repo(tmp_path / "code" / "proj")
        tree = tmp_path / "elsewhere" / "wt-push"
        tree.mkdir(parents=True)
        (tree / ".git").write_text("gitdir: %s/.git/worktrees/wt-push\n" % repo)
        assert watch_dashboard.project_root(str(tree)) == str(repo)

    def test_a_relative_gitdir_is_followed(self, tmp_path):
        repo = self._repo(tmp_path / "proj")
        tree = tmp_path / "wt"
        tree.mkdir()
        (tree / ".git").write_text("gitdir: ../proj/.git/worktrees/wt\n")
        assert watch_dashboard.project_root(str(tree)) == str(repo)

    def test_a_folder_outside_git_is_its_own_project(self, tmp_path):
        plain = tmp_path / "notes"
        plain.mkdir()
        assert watch_dashboard.project_root(str(plain)) == str(plain)

    def test_the_card_still_names_the_repository(self, tmp_path):
        repo = self._repo(tmp_path / "proj")
        (repo / "ios").mkdir()
        assert crc.repository_name(str(repo / "ios")) == "proj"

    # -- A repeated send is answered, not run twice ------------------------

    @pytest.fixture
    def relay(self, fresh_auth, monkeypatch):
        watch_relay.LIMITS.reset()
        ran = []
        monkeypatch.setattr(watch_relay, "start_session",
                            lambda path, text: ran.append((path, text)) or "started")
        server, _queue = watch_relay.serve(port=0, auth=_known_watch(fresh_auth))
        _serve(server)
        yield "http://127.0.0.1:%d" % server.server_address[1], ran
        server.shutdown()
        server.server_close()

    def _new(self, base, text="go"):
        return relay_call(base + "/new", token="bootstraptoken", method="POST",
                          body={"path": "/p", "text": text})

    def test_the_same_send_twice_runs_once(self, relay):
        base, ran = relay
        first = self._new(base)
        second = self._new(base)
        assert ran == [("/p", "go")]
        assert first == (200, {"ok": True, "status": "started"})
        assert second == (200, {"ok": True, "status": "started", "repeat": True})

    def test_new_receipt_survives_the_short_repeat_window(self, relay, monkeypatch):
        base, ran = relay
        body = {"path": "/p", "text": "go", "request_id": "1" * 32}
        first = relay_call(base + "/new", token="bootstraptoken", method="POST", body=body)
        monkeypatch.setattr(watch_relay, "_send_clock", lambda: float("inf"))
        receipt = relay_call(base + "/new-receipt?id=" + body["request_id"], token="bootstraptoken")
        second = relay_call(base + "/new", token="bootstraptoken", method="POST", body=body)
        assert first[1] == receipt[1] == second[1] == {"ok": True, "status": "started"}
        assert ran == [("/p", "go")]

    def test_explicit_agent_is_delivered_once_and_pinned_by_the_receipt(self, relay, monkeypatch):
        base, ran = relay
        monkeypatch.setattr(watch_relay, "start_session",
                            lambda path, text, agent=None: ran.append((path, text, agent)) or "started")
        body = {"path": "/p", "text": "go", "agent": "codex", "request_id": "a" * 32}
        first = relay_call(base + "/new-agent", token="bootstraptoken", method="POST", body=body)
        again = relay_call(base + "/new-agent", token="bootstraptoken", method="POST", body=body)
        assert first == again == (200, {"ok": True, "status": "started"})
        changed = relay_call(base + "/new-agent", token="bootstraptoken", method="POST",
                             body=dict(body, agent="claude"))
        assert changed[0] == 409
        assert ran == [("/p", "go", "codex")]

    @pytest.mark.parametrize("agent", [None, "", "other", ["codex"]])
    def test_explicit_agent_route_requires_a_valid_choice(self, relay, agent):
        base, ran = relay
        answer = relay_call(base + "/new-agent", token="bootstraptoken", method="POST",
                            body={"path": "/p", "text": "go", "agent": agent})
        assert answer[0] == 400
        assert answer[1]["retry_safe"] is True
        assert ran == []

    def test_new_receipt_cannot_be_reused_for_other_words_or_read_by_another_device(self, relay):
        base, ran = relay
        body = {"path": "/p", "text": "go", "request_id": "2" * 32}
        assert relay_call(base + "/new", token="bootstraptoken", method="POST", body=body)[1]["ok"]
        status, _ = relay_call(base + "/new", token="bootstraptoken", method="POST",
                               body=dict(body, text="other"))
        assert status == 409
        status, _ = relay_call(base + "/new-receipt?id=" + body["request_id"], token="devicetoken")
        assert status == 404
        assert ran == [("/p", "go")]

    def test_new_claim_is_durable_before_launch_and_reopens_as_pending(self, tmp_path):
        store = watch_relay.NewReceipts(str(tmp_path / "new.sqlite3"))
        key, fingerprint = "device-request-hash", "body-hash"
        assert store.claim(key, fingerprint) is None
        reopened = watch_relay.NewReceipts(str(tmp_path / "new.sqlite3"))
        assert reopened.claim(key, fingerprint) == {"ok": False, "status": "pending"}
        answer = {"ok": True, "status": "started"}
        reopened.finish(key, answer)
        assert store.read(key) == answer

    def test_new_receipt_recovers_after_the_client_socket_times_out(self, relay, monkeypatch):
        import socket
        import threading
        base, ran = relay
        entered, release = threading.Event(), threading.Event()
        def delayed(path, text):
            ran.append((path, text))
            entered.set()
            assert release.wait(5)
            return "started"
        monkeypatch.setattr(watch_relay, "start_session", delayed)
        body = {"path": "/p", "text": "go", "request_id": "4" * 32}
        failures = []
        def lost_reply():
            request = urllib.request.Request(base + "/new", method="POST",
                data=json.dumps(body).encode(), headers={"X-Tapproval-Token": "bootstraptoken",
                                                        "Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(request, timeout=0.2) as response:
                    response.read()
            except socket.timeout as error:
                failures.append(error)
        client = threading.Thread(target=lost_reply)
        client.start()
        try:
            assert entered.wait(3)
            client.join(2)
            assert not client.is_alive() and len(failures) == 1
            url = base + "/new-receipt?id=" + body["request_id"]
            assert relay_call(url, token="bootstraptoken")[1]["status"] == "pending"
            # Even a second POST in this isolated test cannot launch again.
            assert relay_call(base + "/new", token="bootstraptoken", method="POST", body=body)[1]["status"] == "pending"
        finally:
            release.set()
            client.join(3)
        for _ in range(100):
            receipt = relay_call(url, token="bootstraptoken")[1]
            if receipt.get("status") == "started":
                break
            time.sleep(0.01)
        assert receipt == {"ok": True, "status": "started"}
        assert ran == [("/p", "go")]

    def test_concurrent_new_claims_have_one_owner(self, tmp_path):
        import concurrent.futures
        path = str(tmp_path / "claims.sqlite3")
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            answers = list(pool.map(lambda _: watch_relay.NewReceipts(path).claim("one", "body"), range(4)))
        assert answers.count(None) == 1
        assert answers.count({"ok": False, "status": "pending"}) == 3

    def test_failed_receipt_storage_never_launches_a_session(self, relay, monkeypatch):
        base, ran = relay
        def broken(*_args):
            raise OSError("disk full")
        monkeypatch.setattr(watch_relay.NewReceipts, "claim", broken)
        status, _ = relay_call(base + "/new", token="bootstraptoken", method="POST",
                               body={"path": "/p", "text": "go", "request_id": "3" * 32})
        assert status == 503
        assert not ran

    @pytest.mark.parametrize("status,safe", [("unknown project", True),
        (watch_relay.AWAITS_TRUST, False), ("unknown", False),
        ("could not open Terminal: timed out", False)])
    def test_only_prelaunch_failures_authorise_another_new_submission(self, relay, monkeypatch, status, safe):
        base, ran = relay
        monkeypatch.setattr(watch_relay, "start_session", lambda path, text: ran.append(1) or status)
        body = {"path": "/p", "text": "go", "request_id": "6" * 32}
        answer = relay_call(base + "/new", token="bootstraptoken", method="POST", body=body)[1]
        assert answer == {"ok": False, "status": status, "retry_safe": safe}
        assert relay_call(base + "/new", token="bootstraptoken", method="POST", body=body)[1] == answer
        assert ran == [1]

    def test_the_same_send_over_the_other_route_runs_once(self, fresh_auth, monkeypatch):
        """2026-10-19 review: the repeat key took the raw path, and through
        the tunnel that carries /t/<secret>, so a send retried over the
        other route was a new one and opened a second Terminal."""
        watch_relay.LIMITS.reset()
        ran = []
        monkeypatch.setattr(watch_relay, "start_session",
                            lambda path, text: ran.append((path, text)) or "started")
        auth = _known_watch(fresh_auth)
        lan, _ = watch_relay.serve(port=0, auth=auth)
        tunnel, _ = watch_relay.serve(port=0, auth=auth, token="tunnelsecret")
        _serve(lan)
        _serve(tunnel)
        try:
            body = {"path": "/p", "text": "go"}
            first = relay_call("http://127.0.0.1:%d/new" % lan.server_address[1],
                               token="devicetoken", method="POST", body=body)
            second = relay_call("http://127.0.0.1:%d/t/tunnelsecret/new"
                                % tunnel.server_address[1],
                                token="devicetoken", method="POST", body=body)
        finally:
            for server in (lan, tunnel):
                server.shutdown()
                server.server_close()
        assert first[1].get("status") == "started", first
        assert second[1].get("repeat") is True, second
        assert ran == [("/p", "go")]

    def test_different_words_are_a_different_send(self, relay):
        base, ran = relay
        self._new(base, "one")
        self._new(base, "two")
        assert len(ran) == 2

    def test_after_the_window_it_runs_again(self, relay, monkeypatch):
        base, ran = relay
        clock = [1000.0]
        monkeypatch.setattr(watch_relay, "_send_clock", lambda: clock[0])
        self._new(base)
        clock[0] += watch_relay.SEND_REPEAT_SECONDS + 1
        self._new(base)
        assert len(ran) == 2

    def test_a_refusal_is_not_remembered(self, relay, monkeypatch):
        base, ran = relay
        monkeypatch.setattr(watch_relay, "start_session",
                            lambda path, text: ran.append(1) or "signed out")
        self._new(base)
        self._new(base)
        assert len(ran) == 2, "a refusal is worth trying again"

    # -- Dashboard reads and caches ----------------------------------------

    def test_the_small_caches_survive_many_threads(self, monkeypatch):
        import sys as _sys
        errors = []
        monkeypatch.setattr(watch_dashboard, "_REPO_SLUG_MAX", 4)
        import subprocess as _sp
        # A cache miss asks git; here it answers at once.
        monkeypatch.setattr(watch_dashboard.subprocess, "run", lambda *a, **k:
                            _sp.CompletedProcess(a, 0, "git@github.com:o/r.git\n", ""))
        def hammer(n):
            try:
                for i in range(3000):
                    key = "/p%d" % ((n * 7 + i) % 12)
                    watch_dashboard._remember_repo_slug(key, "o/r")
                    watch_dashboard.repo_slug(key)
            except Exception as exc:          # noqa: BLE001 — the point
                errors.append(exc)
        # Switch threads as often as the interpreter allows, so a move and
        # a trim from two threads meet within the test's run.
        old = _sys.getswitchinterval()
        _sys.setswitchinterval(1e-6)
        try:
            threads = [threading.Thread(target=hammer, args=(n,)) for n in range(16)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(30)
        finally:
            _sys.setswitchinterval(old)
        assert errors == [], errors[:3]
        assert len(watch_dashboard._REPO_SLUG_CACHE) <= watch_dashboard._REPO_SLUG_MAX

    def test_remembered_transcript_paths_are_bounded(self, tmp_path, monkeypatch):
        project = tmp_path / "-p"
        project.mkdir()
        for i in range(12):
            (project / ("s%02d.jsonl" % i)).write_text("{}\n")
        monkeypatch.setattr(watch_dashboard, "CLAUDE_PROJECTS", str(tmp_path))
        monkeypatch.setattr(watch_dashboard, "_TRANSCRIPT_PATHS", {})
        monkeypatch.setattr(watch_dashboard, "_TRANSCRIPT_PATHS_MAX", 5)
        for i in range(12):
            assert watch_dashboard._find_transcript("s%02d" % i)
        assert len(watch_dashboard._TRANSCRIPT_PATHS) == 5

    def test_usage_keeps_only_a_day(self, tmp_path):
        path = tmp_path / "t.jsonl"
        def line(stamp, out):
            return json.dumps({"timestamp": stamp, "message": {
                "role": "assistant", "model": "m",
                "usage": {"input_tokens": 1, "output_tokens": out}}}) + "\n"
        path.write_text(line("2026-10-01T10:00:00Z", 1) + line("2026-10-05T10:00:00Z", 2))
        watch_dashboard._USAGE_FILES.pop(str(path), None)
        horizon = watch_dashboard._parse_stamp("2026-10-04T12:00:00Z")
        kept = watch_dashboard._usage_entries(str(path), horizon)
        assert [e[2] for e in kept] == [2]
        assert [e[2] for e in watch_dashboard._USAGE_FILES[str(path)]["entries"]] == [2]

    def test_appended_lines_stop_at_a_half_written_one(self, tmp_path):
        path = tmp_path / "audit.jsonl"
        path.write_bytes(b'{"a": 1}\n{"b": 2}\n{"c": ')
        lines, offset, shrunk = watch_dashboard._read_appended(str(path), 0)
        assert lines == ['{"a": 1}', '{"b": 2}'] and offset == 18 and not shrunk


class TestIssue402:
    """Shapes of command that read lower than what they do (2026-10-05
    review). Each tier here was measured on main first; every change may
    only raise one."""

    @pytest.mark.parametrize("command,tier", [
        # Process substitution runs its own command.
        ("diff <(rm -rf ~) a", Risk.CRITICAL),
        ("tee >(rm -rf ~) < a", Risk.CRITICAL),
        ("cat <(security find-generic-password -s x -w)", Risk.HIGH),
        # The shell drops quotes and expands $IFS; the name is still rm.
        ('"rm" -rf ~', Risk.CRITICAL),
        ("'rm' -rf ~", Risk.CRITICAL),
        ('r"m" -rf ~', Risk.CRITICAL),
        ("\\rm -rf ~", Risk.CRITICAL),
        ("rm${IFS}-rf${IFS}~", Risk.CRITICAL),
        ("rm$IFS-rf$IFS~", Risk.CRITICAL),
        # The home directory itself is the machine's reach.
        ("find ~ -delete", Risk.CRITICAL),
        ("find $HOME -delete", Risk.CRITICAL),
        ("find ${HOME}/ -delete", Risk.CRITICAL),
        # xargs runs what follows it.
        ("xargs rm -rf ~", Risk.CRITICAL),
        ("echo x | xargs -0 -n 1 rm -rf ~", Risk.CRITICAL),
        ("ls | xargs rm -rf", Risk.HIGH),
        ("echo x | xargs git push --force origin main", Risk.CRITICAL),
        ("echo x | xargs -n 1 -P 4 git push --force origin main", Risk.CRITICAL),
        # Keychain reads in their joined-flag spellings.
        ("security find-generic-password -ga x", Risk.HIGH),
        ("security find-generic-password -wa x", Risk.HIGH),
        ("security find-internet-password -s h -aw", Risk.HIGH),
    ])
    def test_it_reads_what_it_does(self, command, tier):
        assert crc.classify_bash(command)[0] == tier, crc.classify_bash(command)

    @pytest.mark.parametrize("command,ceiling", [
        ("diff <(ls) <(ls)", Risk.MEDIUM),     # the substitution floor, as $(ls)
        ("find . -delete", Risk.HIGH),          # the project, not the home
        ("rm -rf ~/proj/build", Risk.HIGH),
        ("find ~ -name '*.log'", Risk.SAFE),
        ("du -sh ~", Risk.SAFE),
        ("security find-generic-password -s x", Risk.MEDIUM),
        ('echo "rm"', Risk.SAFE),
        ("ls | xargs wc -l", Risk.MEDIUM),
    ])
    def test_it_does_not_raise_what_it_should_not(self, command, ceiling):
        assert crc.classify_bash(command)[0] <= ceiling, crc.classify_bash(command)

    def test_the_phone_does_not_forgive_a_process_substitution(self):
        for command in ("diff <(rm -rf ~) a", "cat >(ls)"):
            assert crc.phone_would_auto_allow("Bash", {"command": command}) is False

    PATCH = "*** Begin Patch\n*** Update File: src/a.py\n@@\n-x\n+y\n*** End Patch"

    def test_a_patch_with_nowhere_to_land_is_high(self):
        assert crc.classify({"tool_name": "apply_patch",
                             "tool_input": {"command": self.PATCH}})["risk"] == Risk.HIGH
        project = os.path.dirname(os.path.abspath(crc.__file__))
        assert crc.classify({"tool_name": "apply_patch", "cwd": project,
                             "tool_input": {"command": self.PATCH}})["risk"] == Risk.MEDIUM

    @pytest.mark.parametrize("path, tier", [
        ("src/a.py", Risk.MEDIUM), ("docs/notes.md", Risk.LOW),
        ("../other/a.py", Risk.HIGH)])
    def test_a_patch_is_judged_from_its_project_not_from_where_the_hook_runs(
            self, tmp_path, monkeypatch, path, tier):
        """#549: a relative path was measured from the folder the hook
        happened to run in, so the same patch read HIGH or MEDIUM."""
        project, elsewhere = tmp_path / "project", tmp_path / "elsewhere"
        project.mkdir()
        elsewhere.mkdir()
        # The system's temp folder is scratch, which is another rule.
        monkeypatch.setattr(risk_reading, "TEMP_ROOT", re.compile(r"(?!)"))
        event = {"tool_name": "apply_patch", "cwd": str(project), "tool_input": {
            "command": self.PATCH.replace("src/a.py", path)}}
        for folder in (project, elsewhere):
            monkeypatch.chdir(folder)
            assert crc.classify(event)["risk"] == tier, folder


class TestOneOddLineBreaksNothing:
    """Functions documented "never raises" raised on a transcript line of a
    shape nobody expected, and the relay's request died with no answer: one
    such line blanked /usage until the file aged out, and lost the rest of
    a thread's batch for good (2026-09-30 review)."""

    def test_usage_skips_a_usage_block_that_is_not_numbers(self, tmp_path):
        import watch_dashboard as wd
        now = time.time()
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(now - 60))
        _write_transcript(tmp_path, "-p", "odd1.jsonl", [
            {"timestamp": stamp, "message": {"role": "assistant", "model": "m",
                                             "usage": {"input_tokens": "lots"}}},
            {"timestamp": stamp, "message": {"role": "assistant", "model": "m",
                                             "usage": ["not", "a", "dict"]}},
            {"timestamp": stamp, "message": {"role": "assistant", "model": "m",
                                             "usage": {"input_tokens": 7, "output_tokens": 3}}},
        ])
        wd._USAGE_FILES.clear()
        totals = wd.usage_summary(projects_dir=str(tmp_path), now=now)
        assert totals["window_input"] == 7 and totals["window_output"] == 3

    def test_a_thread_keeps_going_past_an_odd_tool_call(self, tmp_path):
        import watch_dashboard as wd
        _write_transcript(tmp_path, "-p", "odd2.jsonl", [
            {"cwd": "/x", "message": {"role": "user", "content": "Go"}},
            {"message": {"role": "assistant", "content": [
                {"type": "tool_use", "name": "Bash", "input": "not an object"}]}},
            {"message": {"role": "assistant",
                         "content": [{"type": "text", "text": "Done after that."}]}},
        ])
        turns = wd.session_thread("odd2", projects_dir=str(tmp_path))
        assert any("Done after that." in t.get("text", "") for t in turns)

    def test_the_session_list_reads_no_further_than_it_says(self, tmp_path, monkeypatch):
        """A session driven only by slash commands never found an opening,
        so every /sessions read the whole transcript: 0.4 s a call for a
        128 MB one."""
        import watch_dashboard as wd
        rows = [{"cwd": "/x", "message": {"role": "user",
                                          "content": "<command-name>/loop</command-name>"}}] * 500
        path = _write_transcript(tmp_path, "-p", "slash.jsonl", rows)
        seen = []
        real = wd._json_object
        monkeypatch.setattr(wd, "_json_object", lambda line: seen.append(1) or real(line))
        wd._session_meta(str(path), scan_lines=40)
        assert len(seen) <= 40

    def test_the_session_list_survives_a_text_or_folder_that_is_not_a_string(self, tmp_path):
        # session_meta's fold had no catch of its own: one such line in a
        # live transcript's first 600 failed /sessions on every poll.
        import watch_dashboard as wd
        path = _write_transcript(tmp_path, "-p", "odd3.jsonl", [
            {"cwd": 5, "message": {"role": "user",
                                   "content": [{"type": "text", "text": None},
                                               {"type": "text", "text": {"no": 1}}]}},
            {"cwd": "/real", "message": {"role": "user", "content": "Fix the build"}},
        ])
        cwd, opening, turns = wd._session_meta(str(path))
        assert cwd == "/real" and opening == "Fix the build" and turns == 2

    def test_a_session_file_that_is_not_an_object_is_skipped(self, tmp_path):
        import watch_dashboard as wd
        (tmp_path / "a.json").write_text("[]")
        (tmp_path / "b.json").write_text("null")
        assert wd.session_registry(sessions_dir=str(tmp_path)) == {}

    def test_a_line_nested_past_the_parser_is_no_line(self):
        import watch_dashboard as wd
        assert wd._json_object("[" * 100000) is None


class TestReview20261121RelayAndCrashLog:
    """The 2026-11-21 review's relay and crash-log findings."""

    def test_the_crash_log_rotates_under_the_same_lock_it_writes_under(self, tmp_path,
                                                                       monkeypatch):
        """Two threads crashing together over the size limit: the second's
        rename moved the first's fresh one-line file over the rotated
        history, which was lost."""
        held = []
        real = crash_report._rotate

        def watching(path, *args, **kwargs):
            held.append(crash_report._RECORD_LOCK.locked())
            return real(path, *args, **kwargs)
        monkeypatch.setattr(crash_report, "_rotate", watching)
        assert crash_report.record({"message": "x"}, path=str(tmp_path / "c.jsonl"))
        assert held == [True]

    def test_a_helper_half_updated_still_records_the_crash(self, tmp_path, monkeypatch):
        """The first write to a fresh log imports tapproval_host; when that
        failed, the record was written and then reported as lost."""
        monkeypatch.setitem(sys.modules, "tapproval_host", None)
        path = tmp_path / "fresh.jsonl"
        assert crash_report.record({"message": "x"}, path=str(path)) is True
        assert path.read_text().strip()


class TestSignedUpdateConditions:
    def test_unsigned_and_unverifiable_reach_health_and_a_good_check_withdraws_them(
            self, fresh_auth):
        server, _queue = watch_relay.serve(port=0, auth=_known_watch(fresh_auth))
        _serve(server)
        try:
            base = "http://127.0.0.1:%d" % server.server_address[1]
            for path in ("/admin/update-unsigned", "/admin/update-unverifiable"):
                status, body = relay_call(base + path, token="bootstraptoken", method="POST")
                assert (status, body) == (200, {"ok": True})
            _status, body = relay_call(base + "/health", token="devicetoken")
            found = {c["key"]: c for c in body["conditions"]}
            assert set(found) == {"unsigned", "unverifiable"}
            for condition in found.values():
                assert condition["tone"] == "needs_you"
                assert "reinstall" not in condition["detail"].lower(), (
                    "reinstalling fetches from the repository in doubt")
            relay_call(base + "/admin/update-verified", token="bootstraptoken", method="POST")
            _status, body = relay_call(base + "/health", token="devicetoken")
            assert body["conditions"] == []
        finally:
            server.shutdown()
            server.server_close()

    def test_enforcement_never_ships_without_a_key(self):
        """"enforce" with an empty allowed_signers would stop every
        update on every Mac. The switch needs the key first."""
        if watch_relay.UPDATE_SIGNATURES == "report":
            return
        assert watch_relay.UPDATE_SIGNATURES == "enforce"
        for candidate in ("helper/allowed_signers", "allowed_signers"):
            path = os.path.join(_ROOT, candidate)
            if os.path.isfile(path):
                with open(path, encoding="utf-8") as handle:
                    keys = [line for line in handle
                            if line.strip() and not line.startswith("#")]
                assert keys, "%s has no key, and UPDATE_SIGNATURES is enforce" % candidate
                return
        raise AssertionError("no allowed_signers file beside the relay")

    def test_the_mode_is_one_of_two(self):
        assert watch_relay.UPDATE_SIGNATURES in ("report", "enforce")
