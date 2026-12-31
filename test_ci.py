# -*- coding: utf-8 -*-
"""CI and the local fallback: what runs, on which simulators, and when.

Moved verbatim from test_claude_risk_classifier.py (2026-12-18); the
shared helpers and fixtures are in tests_common.py.
"""
# ruff: noqa: F403, F405
from tests_common import *


class TestHostRoundtripRelayIsolation:
    """The host check redirects the plugin before launching any hook."""

    def test_live_relay_cannot_be_the_replacement(self):
        import e2e_host_roundtrip as host
        with pytest.raises(SystemExit, match="refusing to reach the live relay"):
            host.plugin_hook(host.LIVE_RELAY)

    @pytest.mark.parametrize("port", [38977, 48977, 58977])
    @pytest.mark.parametrize("exec_form", [False, True])
    def test_owned_port_containing_live_port_digits_is_redirected(
            self, tmp_path, monkeypatch, port, exec_form):
        import e2e_host_roundtrip as host
        command = "CLAUDE_RISK_RELAY=%s python3 hook.py" % host.LIVE_RELAY
        hook = {"type": "command", "command": command, "timeout": 86460}
        if exec_form:
            hook.update(command="python3", args=["hook.py", "--relay", host.LIVE_RELAY])
        folder = tmp_path / "hooks"
        folder.mkdir()
        (folder / "hooks.json").write_text(json.dumps({"hooks": {
            "PermissionRequest": [{"hooks": [hook]}]}}), encoding="utf-8")
        monkeypatch.setattr(host, "ROOT", str(tmp_path))
        base = "http://127.0.0.1:%d" % port
        redirected = host.plugin_hook(base)
        expected = dict(hook)
        if exec_form:
            expected["args"] = ["hook.py", "--relay", base]
        else:
            expected["command"] = command.replace(host.LIVE_RELAY, base)
        assert redirected == expected

    @pytest.mark.parametrize("endpoint", [
        "http://localhost:8977", "http://[::1]:8977", "127.0.0.1:8977",
    ])
    @pytest.mark.parametrize("exec_form", [False, True])
    def test_unrewritable_live_port_is_refused_even_beside_rewritable_url(
            self, tmp_path, monkeypatch, endpoint, exec_form):
        import e2e_host_roundtrip as host
        command = "probe %s %s" % (host.LIVE_RELAY, endpoint)
        hook = {"type": "command", "command": command}
        if exec_form:
            hook.update(command="probe", args=[host.LIVE_RELAY, endpoint])
        folder = tmp_path / "hooks"
        folder.mkdir()
        (folder / "hooks.json").write_text(json.dumps({"hooks": {
            "PermissionRequest": [{"hooks": [hook]}]}}), encoding="utf-8")
        monkeypatch.setattr(host, "ROOT", str(tmp_path))
        with pytest.raises(SystemExit, match="refusing to reach the live relay"):
            host.plugin_hook("http://127.0.0.1:38977")


class TestHostRoundtripWaitsOutASpell:
    """2026-12-25: a Mac out of free ports for a moment ("Can't assign
    requested address") ended an hour's CI run at the first look."""

    def looks(self, monkeypatch, *answers):
        import e2e_host_roundtrip as host
        left = list(answers)

        def get(url, token):
            answer = left.pop(0) if len(left) > 1 else left[0]
            if isinstance(answer, Exception):
                raise answer
            return {"cards": answer}
        monkeypatch.setattr(host, "get", get)
        monkeypatch.setattr(host.time, "sleep", lambda s: None)
        return host

    def test_a_look_that_could_not_be_made_is_made_again(self, monkeypatch):
        host = self.looks(monkeypatch, urllib.error.URLError(OSError(49, "no address")), [{"id": "mine"}])
        assert host.wait_for_card("http://127.0.0.1:1", "t", "mine") == {"id": "mine"}

    def test_a_relay_that_never_answers_is_still_a_failure(self, monkeypatch):
        host = self.looks(monkeypatch, urllib.error.URLError("gone"))
        with pytest.raises(urllib.error.URLError):
            host.wait_for_card("http://127.0.0.1:1", "t", "mine", seconds=0.05)

    def test_a_refusal_ends_it_at_once(self, monkeypatch):
        refused = urllib.error.HTTPError("http://127.0.0.1:1", 401, "no", {}, None)
        host = self.looks(monkeypatch, refused, [{"id": "mine"}])
        with pytest.raises(urllib.error.HTTPError):
            host.wait_for_card("http://127.0.0.1:1", "t", "mine")


class TestTestsNeverReachTheRealLaunchd:
    """2026-09-23: an installer test run as a subprocess replaced the
    owner's login job `com.tapproval.relay` with one pointing at a pytest
    temp file. The in-process launchctl stub did not reach the subprocess;
    CI runs on the owner's Mac, so every CI run did it."""

    def _fake_launchctl(self, tmp_path):
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        log = tmp_path / "launchctl.calls"
        fake = bin_dir / "launchctl"
        fake.write_text("#!/bin/sh\necho \"$@\" >> %s\n" % log)
        fake.chmod(0o755)
        return bin_dir, log

    @pytest.mark.skipif(sys.platform != "darwin", reason="launchd is macOS")
    def test_an_install_with_a_test_path_never_calls_launchctl(self, tmp_path):
        bin_dir, log = self._fake_launchctl(tmp_path)
        env = dict(os.environ,
                   PATH=str(bin_dir) + os.pathsep + os.environ["PATH"],
                   CLAUDE_SETTINGS_PATH=str(tmp_path / "settings.json"),
                   CLAUDE_RISK_AUDIT_LOG=str(tmp_path / "audit.jsonl"),
                   CLAUDE_LAUNCH_AGENT_PATH=str(tmp_path / "agent.plist"))
        for args in (["--install"], ["--uninstall"]):
            subprocess.run([sys.executable, os.path.join(_ROOT, "ClaudeRiskClassifier.py")]
                           + args, capture_output=True, text=True, env=env, timeout=60)
        calls = log.read_text() if log.exists() else ""
        assert calls == "", "a test install reached launchd: %s" % calls

    def test_the_real_path_still_registers_with_launchd(self, monkeypatch):
        """The guard must not stop the real install from working."""
        monkeypatch.delenv("CLAUDE_LAUNCH_AGENT_PATH", raising=False)
        assert crc._launch_agent_is_real()
        monkeypatch.setenv("CLAUDE_LAUNCH_AGENT_PATH", "/tmp/x.plist")
        assert not crc._launch_agent_is_real()


@pytest.mark.private_layout
class TestAnE2EReportNamesEachVerdict:
    """#1192: xcodebuild words a test's end one way with cloned simulators
    and another without, and the report knew only the first: a face that
    passed printed its heading and no verdict."""

    @pytest.mark.parametrize("line", [
        "Test case 'PillUITests.testS1()' passed on 'Clone 1 of Watch - Runner (170)' (12.1 seconds)",
        "Test Case '-[TapprovalUITests.PillUITests testS1]' passed (211.123 seconds).",
        "Test Case '-[TapprovalUITests.PillUITests testS1]' failed (3.0 seconds).",
    ])
    def test_both_wordings_are_printed(self, tmp_path, line):
        library = os.path.join(_ROOT, "WatchApp", "e2e-lib.sh")
        if not os.path.isfile(library):
            pytest.skip("no e2e library in this layout")
        log = tmp_path / "face.log"
        log.write_text("Test Case '-[TapprovalUITests.PillUITests testS1]' started.\n%s\n" % line)
        run = subprocess.run(["bash", "-c", '. "$1"; e2e_report_face 40mm "$2" 0 20', "-",
                              library, str(log)], cwd=os.path.dirname(library),
                             capture_output=True, text=True, timeout=60)
        assert run.stdout.splitlines() == ["==> 40mm", line], run.stdout + run.stderr


@pytest.mark.private_layout
class TestAnE2ERunRefusesATakenPort:
    """Each e2e script starts a relay of its own on a port of its own.
    pill-e2e.sh and place-e2e.sh first ask whether something already answers
    there and stop if it does; tls-, encryption- and auto-update-e2e.sh
    started theirs regardless, so a relay already on the port made the
    "is it up yet" wait succeed at once and the run tested the wrong relay
    (2026-10-25 review). Since the pieces they share moved into e2e-lib.sh,
    the asking is e2e_refuse_taken_port and the starting e2e_start_relay;
    each script still asks every port it names before it starts."""

    def _scripts(self):
        scripts = sorted(glob.glob(os.path.join(_ROOT, "WatchApp", "*-e2e.sh")))
        if not scripts:
            pytest.skip("no e2e scripts in this layout")
        return scripts

    def _library(self):
        path = os.path.join(_ROOT, "WatchApp", "e2e-lib.sh")
        if not os.path.isfile(path):
            pytest.skip("no e2e library in this layout")
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    def test_the_library_asks_health_and_is_the_one_place_a_relay_starts(self):
        lib = self._library()
        asks = re.search(r"^e2e_refuse_taken_port\(\) \{\n(.*?)^\}", lib, re.M | re.S).group(1)
        assert "e2e_port_taken" in asks and "something already answers on" in asks
        assert "return 1" in asks and "exit" not in asks, "the caller decides to stop"
        taken = re.search(r"^e2e_port_taken\(\) \{\n(.*?)^\}", lib, re.M | re.S).group(1)
        assert taken.count("curl") == 2 and taken.count("/health") == 2, "plain and encrypted"
        starts = [m.start() for m in re.finditer(r"watch_relay\.py", lib)]
        body = re.search(r"^e2e_start_relay\(\) \{\n(.*?)^\}", lib, re.M | re.S)
        assert len(starts) == 1 and body.start() < starts[0] < body.end()
        assert "E2E_RELAY_PID=$!" in body.group(1), "the pid, never a name, for the stop"
        assert "-u CLAUDE_RISK_RELAY " in body.group(1), "never the session's own relay"

    def test_every_e2e_script_asks_its_ports_before_starting_its_relay(self):
        for path in self._scripts():
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
            # A lookahead for the ";": "PLAIN=18994; TLS=18995" is two ports.
            ports = re.findall(r"(?:^|;)\s*([A-Z_]+)=(\d{4,5})\s*(?=;|$)", text, re.M)
            assert ports, "%s names no port" % path
            # question-e2e.sh runs a Python beside the repo's own that holds
            # the relay in its own process.
            starts = [i for i in (text.find("\ne2e_start_relay "), text.find("watch_relay.py --"),
                                  text.find('python3 "$E2E_ROOT/e2e_'))
                      if i > 0]
            assert starts, "%s starts no relay" % path
            before = text[:min(starts)]
            guard = re.search(r"^e2e_refuse_taken_port [^\n]*$", before, re.M)
            assert guard, "%s starts its relay without asking the port" % path
            assert guard.group(0).endswith(" || exit 1"), path
            for name, _ in ports:
                assert '"$%s"' % name in guard.group(0), (
                    "%s: the guard does not ask port %s" % (path, name))

    def test_the_scripts_and_the_library_cannot_drift_apart(self):
        """Every e2e_* name a script uses is a function the library defines,
        and every function the library defines is used by a script (or by
        the library itself): a rename on one side fails here, not at the
        next hand run."""
        lib = self._library()
        defined = set(re.findall(r"^(e2e_[a-z_]+)\(\) \{", lib, re.M))

        # The Python beside the scripts (e2e_fixture.py, which a heredoc
        # imports) or at the root: a module's name, never a shell function.
        modules = {os.path.basename(path)[:-3] for folder in ("WatchApp", "")
                   for path in glob.glob(os.path.join(_ROOT, folder, "e2e_*.py"))}

        def calls(text):
            # Code only: a comment naming a function is not a call, nor is
            # the name in front of "()" in its own definition (one-liners too).
            code = re.sub(r"^\s*#[^\n]*$", "", text, flags=re.M)
            code = re.sub(r"^e2e_[a-z_]+\(\)", "", code, flags=re.M)
            return set(re.findall(r"\b(e2e_[a-z_]+)\b", code)) - modules

        sourcing, used = [], calls(lib)
        for path in self._scripts():
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
            if "e2e-lib.sh" not in text:
                continue
            sourcing.append(os.path.basename(path))
            assert '. "$(dirname "$0")/e2e-lib.sh" || exit 1\n' in text, path
            assert text.index('. "$(dirname "$0")/e2e-lib.sh"') < text.index('cd "$(dirname "$0")"'), (
                "%s: sourced before the cd, while $0's folder still resolves" % path)
            names = calls(text)
            assert names - defined == set(), "%s calls what the library lacks" % path
            used |= names
        assert {"pill-e2e.sh", "place-e2e.sh"} <= set(sourcing), sourcing
        assert defined - used == set(), "the library defines what nothing calls"

    def test_the_wait_for_a_sibling_run_names_this_folder_not_a_checkout(self):
        """pill-e2e.sh waited for another simulator run by the name of the
        release checkout's folder, which anywhere else matched nothing."""
        for path in glob.glob(os.path.join(_ROOT, "WatchApp", "*.sh")):
            with open(path, encoding="utf-8") as handle:
                assert "ClaudeWatch-ship" not in handle.read(), path
        with open(os.path.join(_ROOT, "WatchApp", "pill-e2e.sh"), encoding="utf-8") as handle:
            pill = handle.read()
        assert 'pgrep -f "$WATCHAPP/"' in pill, "the sibling pattern is the script's own folder"
        assert 'WATCHAPP=$(pwd)' in pill and 'cd "$(dirname "$0")"' in pill



class TestParityCheckIsHonestAboutItsScope:
    """`phone_would_auto_allow` answers "would Claude Code itself stay
    silent?". It used to say yes for every non-Bash tool — Write, Edit,
    every mcp__* call — and was safe only because its one caller checks the
    SAFE tier first. That invariant lived in another function."""

    @pytest.mark.parametrize("tool", ["Read", "Glob", "Grep", "NotebookRead"])
    def test_read_tools_are_silent(self, tool):
        assert crc.phone_would_auto_allow(tool, {})

    @pytest.mark.parametrize("tool", [
        "Write", "Edit", "MultiEdit", "NotebookEdit", "mcp__github__create_pr",
        "WebFetch", "Task",
    ])
    def test_everything_else_is_not(self, tool):
        assert not crc.phone_would_auto_allow(tool, {"file_path": "/tmp/x"})


class TestRunningToolChip:
    """The phone's grey "Running" chip, derived honestly: a tool_use with
    no tool_result after it is the command running right now."""

    def test_unfinished_tool_is_running(self, tmp_path):
        lines = [
            {"cwd": "/x", "message": {"role": "user", "content": "go"}},
            {"message": {"role": "assistant", "content": [
                {"type": "tool_use", "name": "Bash",
                 "input": {"command": "sleep 99",
                           "description": "Long build step"}}]}},
        ]
        _write_transcript(tmp_path, "-p", "runtool1.jsonl", lines)
        path = watch_relay._find_transcript("runtool1",
                                            projects_dir=str(tmp_path))
        _, _, running_tool = watch_relay._parse_thread(path, 14)
        assert running_tool == "Long build step"

    def test_finished_tool_is_not(self, tmp_path):
        lines = [
            {"cwd": "/x", "message": {"role": "user", "content": "go"}},
            {"message": {"role": "assistant", "content": [
                {"type": "tool_use", "name": "Bash",
                 "input": {"description": "Quick check"}}]}},
            {"message": {"role": "user", "content": [
                {"type": "tool_result", "content": "ok"}]}},
        ]
        _write_transcript(tmp_path, "-p", "runtool2.jsonl", lines)
        path = watch_relay._find_transcript("runtool2",
                                            projects_dir=str(tmp_path))
        _, _, running_tool = watch_relay._parse_thread(path, 14)
        assert running_tool is None


@pytest.mark.private_layout
class TestPluginInstallHarnessAimsAwayFromTheLiveRelay:
    """e2e_plugin_install.py rewrites the live port out of a copy of the
    tree before any agent installs it. A rewrite that no longer finds its
    line must stop that run, and a source change that moves the line must
    fail here first, not in CI's install run."""

    def _tree(self, tmp_path):
        tree = tmp_path / "tree"
        (tree / "hooks").mkdir(parents=True)
        for name in ("ClaudeRiskClassifier.py", "watch_relay.py"):
            shutil.copy(os.path.join(os.path.dirname(os.path.abspath(__file__)), name), tree / name)
        shutil.copy(os.path.join(HELPER_DIR, "hooks", "hooks.json"), tree / "hooks" / "hooks.json")
        return tree

    def test_every_rewrite_finds_its_line_and_8977_is_gone(self, tmp_path):
        import e2e_plugin_install as harness
        tree = self._tree(tmp_path)
        harness.aim(str(tree), 41001, 41002, 41003)
        assert "8977" not in (tree / "hooks" / "hooks.json").read_text(encoding="utf-8")
        assert "RELAY_PORT = 41001\n" in (tree / "ClaudeRiskClassifier.py").read_text(encoding="utf-8")
        relay = (tree / "watch_relay.py").read_text(encoding="utf-8")
        assert "DEFAULT_PORT = 41001 " in relay
        assert '"--host", "0.0.0.0", "--tunnel"]' not in relay

    def test_a_rewrite_that_finds_nothing_stops_the_run(self, tmp_path):
        import e2e_plugin_install as harness
        tree = self._tree(tmp_path)
        source = tree / "ClaudeRiskClassifier.py"
        source.write_text(source.read_text(encoding="utf-8").replace(
            "RELAY_PORT = 8977\n", "RELAY_PORT = int('8977')\n"), encoding="utf-8")
        with pytest.raises(SystemExit):
            harness.aim(str(tree), 41001, 41002, 41003)

    def test_shadow_fault_covers_the_form_hook_without_reaching_the_live_relay(self, tmp_path):
        import e2e_plugin_install as harness
        tree = self._tree(tmp_path)
        harness.aim(str(tree), 41001, 41002, 41003, sabotage=harness.NEGATIVES["A"][0])
        hooks = json.loads((tree / "hooks" / "hooks.json").read_text(encoding="utf-8"))["hooks"]
        for event in ("PermissionRequest", "Elicitation", "ElicitationResult", "PreToolUse", "UserPromptSubmit"):
            command = hooks[event][0]["hooks"][0]["command"]
            assert "CLAUDE_RISK_MODE=enforce" not in command
            assert "CLAUDE_RISK_RELAY=http://127.0.0.1:41001 " in command
            assert "CLAUDE_RISK_RELAY_WAIT=%d " % harness.UNANSWERED_WAIT in command
        assert "8977" not in json.dumps(hooks)


class TestTheRelayRefusesASimulator:
    """2026-09-27: a tap in the watch Simulator, pointed at the owner's live
    relay, allowed a real HIGH card when the list re-flowed under it. A
    Simulator build tags every request; the live relay refuses a tagged
    answer, and only a relay started with --allow-simulator takes one. The
    tag is a reason to refuse and never proof of anything: a real watch
    simply does not send it."""

    GUARDED = [
        ("/decision", {"id": "ghost", "decision": "allow"}),
        ("/say", {"session_id": "x", "text": "hi"}),
        ("/new", {"path": "/x", "text": "hi"}),
        ("/new-agent", {"path": "/x", "text": "hi", "agent": "codex"}),
        ("/end", {"session_id": "x"}),
        ("/archive", {"session_id": "x"}),
        ("/stop", {"session_id": "x"}),
        ("/restore", {"session_id": "x", "agent": "codex"}),
        # A simulator's tap must not change the owner's Claude Code settings.
        ("/auto-update", {"on": True}),
        # Nor open a sign-in page on the owner's computer.
        ("/signin", {"agent": "claude"}),
        # Nor move the owner's helper to another version.
        ("/repair", {}),
    ]

    @pytest.fixture
    def relay(self, fresh_auth, monkeypatch, request):
        watch_relay.LIMITS.reset()
        ran = []
        monkeypatch.setattr(watch_relay, "say_to_session",
                            lambda *a, **k: ran.append("say") or "sent")
        monkeypatch.setattr(watch_relay, "end_session",
                            lambda *a, **k: ran.append("end") or "ended")
        monkeypatch.setattr(watch_relay, "archive_session",
                            lambda *a, **k: ran.append("archive") or "archived")
        monkeypatch.setattr(watch_relay, "stop_session",
                            lambda *a, **k: ran.append("stop") or "stopped")
        monkeypatch.setattr(watch_relay, "restore_session",
                            lambda *a, **k: ran.append("restore") or "restored")
        monkeypatch.setattr(watch_relay, "start_session",
                            lambda *a, **k: ran.append("new") or "started")
        monkeypatch.setattr(watch_relay, "_plugin_install", lambda here=None: True)
        monkeypatch.setattr(watch_relay, "set_auto_update",
                            lambda on: ran.append("auto-update") or (on, None))
        monkeypatch.setattr(watch_relay, "start_signin",
                            lambda agent, **k: ran.append("signin") or {"ok": True, "status": "opened"})
        monkeypatch.setattr(watch_relay, "start_repair",
                            lambda key, queue: ran.append("repair") or (200, {"ok": True}))
        allow = getattr(request, "param", False)
        server, _ = watch_relay.serve(port=0, auth=_known_watch(fresh_auth),
                                      allow_simulator=allow)
        _serve(server)
        yield "http://127.0.0.1:%d" % server.server_address[1], ran
        server.shutdown()
        server.server_close()

    @staticmethod
    def _post(url, body, simulator="1", token="devicetoken"):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["X-Tapproval-Token"] = token
        if simulator:
            headers["X-Tapproval-Simulator"] = simulator
        if "text" in body:
            # Unique words per call: /say and /new answer a repeat from memory.
            body = dict(body, text="%s %s" % (body["text"], uuid.uuid4().hex))
        request = urllib.request.Request(url, data=json.dumps(body).encode(),
                                         headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=5) as reply:
                return reply.status, json.loads(reply.read() or b"{}")
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read() or b"{}")

    @pytest.mark.parametrize("body", [{"agent": []}, {"agent": {"a": 1}}, []])
    def test_a_sign_in_for_no_named_agent_is_answered_400(self, relay, monkeypatch, body):
        """2026-11-09 review: an unhashable agent raised out of /signin and
        the connection dropped with no answer at all."""
        monkeypatch.setattr(watch_relay, "start_signin", self._real_start_signin)
        base, ran = relay
        request = urllib.request.Request(
            base + "/signin", data=json.dumps(body).encode(), method="POST",
            headers={"Content-Type": "application/json", "X-Tapproval-Token": "devicetoken"})
        try:
            with urllib.request.urlopen(request, timeout=5) as reply:
                status, answer = reply.status, json.loads(reply.read() or b"{}")
        except urllib.error.HTTPError as error:
            status, answer = error.code, json.loads(error.read() or b"{}")
        assert status == 400 and answer == {"ok": False, "status": "unknown agent"}

    _real_start_signin = staticmethod(watch_relay.start_signin)

    def test_a_sign_in_on_the_computer_is_passed_on_and_nothing_else_is(self, relay, monkeypatch):
        """"where": "computer" reaches start_signin; anything else is the
        code, as before (2026-11-20)."""
        asked = []
        monkeypatch.setattr(watch_relay, "start_signin",
                            lambda agent, where=None: asked.append((agent, where))
                            or {"ok": True, "status": "opened"})
        base, _ = relay
        for body in ({"agent": "codex", "where": "computer"}, {"agent": "codex"}):
            assert self._post(base + "/signin", body, simulator=None)[0] == 200
        assert asked == [("codex", "computer"), ("codex", None)]

    def test_a_code_goes_to_the_waiting_sign_in_not_a_new_one(self, relay, monkeypatch):
        """2026-12-10: the code a phone's page gave comes back on /signin."""
        typed = []
        monkeypatch.setattr(watch_relay, "start_signin",
                            lambda *a, **k: pytest.fail("a new sign-in"))
        monkeypatch.setattr(watch_relay, "send_signin_code",
                            lambda agent, code: typed.append((agent, code))
                            or {"ok": True, "status": "signed_in"})
        base, _ = relay
        status, answer = self._post(base + "/signin", {"agent": "claude", "code": "a#b"},
                                    simulator=None)
        assert (status, answer) == (200, {"ok": True, "status": "signed_in"})
        assert typed == [("claude", "a#b")]

    def test_the_answering_routes_carry_the_rule(self):
        post = watch_relay.RelayHandler.ROUTES["POST"]
        guarded = {p for p, (_, rules) in post.items() if rules.get("no_simulator")}
        assert guarded == {"/decision", "/say", "/new", "/new-agent", "/end", "/archive",
                           "/stop", "/restore", "/auto-update", "/signin", "/repair"}

    @pytest.mark.parametrize("tag", ["1", "yes"])
    @pytest.mark.parametrize("path,body", GUARDED)
    def test_a_simulator_cannot_answer_the_live_relay(self, relay, path, body, tag):
        base, ran = relay
        status, reply = self._post(base + path, body, simulator=tag)
        assert status == 403 and reply.get("error") == "simulator", reply
        assert "--allow-simulator" in reply.get("message", "")
        assert ran == [], "nothing may run behind the refusal"

    @pytest.mark.parametrize("relay", [True], indirect=True)
    @pytest.mark.parametrize("path,body", GUARDED)
    def test_a_test_relay_started_for_it_takes_the_simulator(self, relay, path, body):
        base, _ = relay
        status, reply = self._post(base + path, body)
        assert status == 200 and reply.get("error") != "simulator", (status, reply)

    @pytest.mark.parametrize("path,body", GUARDED)
    def test_a_real_watch_is_unaffected(self, relay, path, body):
        base, _ = relay
        status, reply = self._post(base + path, body, simulator=None)
        assert status == 200, (status, reply)

    @pytest.mark.parametrize("relay", [True], indirect=True)
    @pytest.mark.parametrize("path,body", GUARDED)
    def test_the_tag_does_not_stand_in_for_a_key(self, relay, path, body):
        base, ran = relay
        status, reply = self._post(base + path, body, token=None)
        assert status == 403 and reply.get("error") != "simulator", reply
        assert ran == []

    def test_reading_is_not_answering(self, relay):
        base, _ = relay
        request = urllib.request.Request(
            base + "/pending", method="GET",
            headers={"X-Tapproval-Token": "devicetoken", "X-Tapproval-Simulator": "1"})
        with urllib.request.urlopen(request, timeout=5) as reply:
            assert reply.status == 200 and "cards" in json.loads(reply.read())

    def test_the_flag_parses_and_is_off_by_default(self):
        parser = watch_relay._build_parser()
        assert parser.parse_args([]).allow_simulator is False
        assert parser.parse_args(["--allow-simulator"]).allow_simulator is True

    def test_both_listeners_hear_the_flag(self):
        import inspect
        assert "allow_simulator=args.allow_simulator" in inspect.getsource(watch_relay.main)
        assert "allow_simulator=allow_simulator" in inspect.getsource(watch_relay._start_tunnel)


class TestMergeToolRuns:
    """Consecutive tool turns read as one phrase, the way the phone words
    them; a spoken turn ends the run."""

    def test_one_described_call_is_named_by_its_purpose(self):
        import watch_dashboard as wd
        turns = [{"kind": "tool", "text": "Bash", "desc": "the tests", "at": "t1"}]
        merged = wd._merge_tool_runs(turns)
        assert merged == [{"role": "assistant", "kind": "tool", "at": "t1", "text": "Ran the tests"}]

    def test_several_calls_collapse_into_counts_and_keep_order(self):
        import watch_dashboard as wd
        turns = [{"kind": "tool", "text": "Bash", "desc": "", "at": "1"},
                 {"kind": "tool", "text": "Bash", "desc": "", "at": "2"},
                 {"kind": "tool", "text": "Edit", "desc": "", "at": "3"},
                 {"kind": "text", "role": "assistant", "text": "Done.", "at": "4"},
                 {"kind": "tool", "text": "Read", "desc": "", "at": "5"}]
        merged = wd._merge_tool_runs(turns)
        assert [m["kind"] for m in merged] == ["tool", "text", "tool"]
        assert merged[0]["at"] == "3" and "Bash" not in merged[0]["text"]
        assert merged[1]["text"] == "Done."

    def test_no_tools_means_the_turns_come_back_as_they_were(self):
        import watch_dashboard as wd
        turns = [{"kind": "text", "role": "user", "text": "hi", "at": "1"}]
        assert wd._merge_tool_runs(turns) == turns

    @staticmethod
    def _run(*names, start=0):
        return [{"kind": "tool", "text": name, "desc": "", "at": str(start + i),
                 "n": start + i} for i, name in enumerate(names)]

    def test_different_unnamed_tools_are_named_not_repeated(self):
        # 2026-11-01: the wrist read "Used a tool, used a tool, used a tool".
        import watch_dashboard as wd
        merged = wd._merge_tool_runs(self._run("Artifact", "AskUserQuestion", "LSP"))
        assert merged[0]["text"] == "Published a page, asked you a question, used LSP"
        assert "a tool" not in merged[0]["text"]

    def test_connector_calls_are_counted_by_their_server(self):
        import watch_dashboard as wd
        merged = wd._merge_tool_runs(self._run(
            "mcp__github__create_pull_request", "mcp__github__merge_pull_request",
            "mcp__github__get_me", "mcp__Claude_Browser__navigate",
            "mcp__scheduled-tasks__update_scheduled_task",
            "mcp__1a59c906-04da-521d-bda7-7f71b9f9e01c__read",
            "mcp__ccd_host__get_storage_usage"))
        assert merged[0]["text"] == ("Used GitHub 3 times, used the browser, "
                                     "used scheduled tasks, used a connector, "
                                     "used the Claude app")

    def test_one_kind_is_counted_once_whatever_its_names(self):
        import watch_dashboard as wd
        merged = wd._merge_tool_runs(self._run("TaskStop", "KillShell", "LSP", "LSP"))
        assert merged[0]["text"] == "Stopped 2 tasks, used LSP 2 times"

    def test_housekeeping_stays_off_the_wrist(self):
        import watch_dashboard as wd
        quiet = self._run("ToolSearch", "mcp__ccd_turn__update_plan", "TodoWrite",
                          "mcp__ccd_session__mark_chapter", "TaskUpdate")
        assert wd._merge_tool_runs(quiet) == []
        said = [{"kind": "text", "role": "assistant", "text": "Done.", "at": "9", "n": 9}]
        assert wd._merge_tool_runs(quiet + said) == said

    def test_a_run_that_opens_with_housekeeping_keeps_one_number(self):
        import watch_dashboard as wd
        first = self._run("ToolSearch", "Bash")
        assert wd._merge_tool_runs(first)[0]["n"] == 1
        grown = wd._merge_tool_runs(first + self._run("Bash", start=2))
        assert grown == [{"role": "assistant", "kind": "tool", "at": "2", "n": 1,
                          "text": "Ran 2 commands"}]

    def test_a_described_task_is_launched_not_ran(self):
        import watch_dashboard as wd
        turns = [{"kind": "tool", "text": "Agent", "desc": "Find the bug", "at": "1"}]
        assert wd._merge_tool_runs(turns)[0]["text"] == "Launched Find the bug"

    def test_codexs_private_bin_still_reads_as_a_tool(self):
        import watch_dashboard as wd
        assert wd._tool_phrase("tool") == "used a tool"
        assert wd._tool_phrase("tool", 7) == "used tools 7 times"


@pytest.mark.private_layout
class TestEveryCiVerdictCarriesItsTime:
    """CI took sixteen minutes on 2026-10-15 and its summary said nothing
    about where. Every verdict now carries the wall time since the one
    before it, and the summary its total."""

    def _record_functions(self):
        (local,) = _ci_files("ci-local.sh")
        start = local.index("LAST_MARK=$SECONDS")
        end = local.index("\n}\n", local.index("record() {")) + 3
        return local, local[start:end]

    def test_a_verdict_says_how_long_it_took(self):
        import subprocess
        _, functions = self._record_functions()
        script = (functions + "\nPASSED=(); FAILED=()\n"
                  "SECONDS=0; LAST_MARK=0; SECONDS=125; record 0 'watch flows'\n"
                  "SECONDS=130; record 1 'ruff'\n")
        out = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                             timeout=30).stdout.splitlines()
        assert out[0] == "    PASS watch flows 2m05s", out
        assert out[1] == "    FAIL ruff 0m05s", out

    def test_no_verdict_bypasses_the_clock(self):
        local, functions = self._record_functions()
        rest = local.replace(functions, "")
        assert "PASSED+=(" not in rest and "FAILED+=(" not in rest, (
            "a verdict recorded outside record() would carry no time")

    def test_the_summary_gives_the_total(self):
        local, _ = self._record_functions()
        assert re.search(r'say "Summary \(\$\(\(SECONDS / 60\)\)m', local)


@pytest.mark.private_layout
class TestSupersededRunsAreCancelled:
    """CI runs on one Mac, and every push used to queue a full run behind
    every other: 87 runs on 2026-10-14, results 2-4 hours after a push.
    A run a newer commit on the same ref has replaced is cancelled; a
    release branch keeps every run."""

    def _block(self):
        (workflow,) = _ci_files(".github/workflows/tests.yml")
        block = re.search(r"^concurrency:\n((?:  .*\n)+)", workflow, re.MULTILINE)
        assert block, "no workflow-level concurrency block"
        return block.group(1)

    def _evaluate(self, key, event_name, ref, pr=None):
        """The block's expression for `key`, evaluated for one event.

        GitHub's `&&` and `||` return an operand, as Python's `and` and
        `or` do, so the expression is translated rather than re-implemented
        and nothing is checked by reading it with the eye."""
        line = re.search(r"^  %s: (.+)$" % key, self._block(), re.MULTILINE).group(1)

        class Ctx:
            def __init__(self, **fields):
                self.__dict__.update(fields)

            def __getattr__(self, name):   # a field the event lacks is null,
                return Ctx()               # and so is anything read through it

            def __bool__(self):
                return bool(self.__dict__)

            def __str__(self):
                return ""

        github = Ctx(event_name=event_name, ref=ref,
                     event=Ctx(pull_request=Ctx(number=pr) if pr else Ctx()))

        def value(expr):
            py = (expr.replace("&&", " and ").replace("||", " or ")
                  .replace("!startsWith(", " not startsWith("))
            return eval(py, {"__builtins__": {}}, {
                "github": github,
                "startsWith": lambda a, b: str(a or "").startswith(b),
                "format": lambda fmt, *args: fmt.format(*args)})

        return re.sub(r"\$\{\{(.+?)\}\}", lambda m: str(value(m.group(1))), line)

    def test_one_run_per_ref(self):
        main = self._evaluate("group", "push", "refs/heads/main")
        assert main == "tests-refs/heads/main"
        open_pr = self._evaluate("group", "pull_request", "refs/pull/568/merge", 568)
        assert open_pr == "tests-refs/pull/568/merge", "one group per PR"
        other = self._evaluate("group", "pull_request", "refs/pull/569/merge", 569)
        assert other != open_pr

    def test_a_merged_pr_never_joins_its_base_branchs_group(self):
        """When a PR merges, GitHub gives its `closed` run the base branch's
        ref. Keyed on github.ref, that run cancelled main's run for the
        merge itself, at every merge from 12:39 to 17:34 on 2026-10-15,
        and the merged PR's own waiting run ran anyway."""
        opened = self._evaluate("group", "pull_request", "refs/pull/568/merge", 568)
        for base in ("refs/heads/main", "refs/heads/release/2-0"):
            closed = self._evaluate("group", "pull_request", base, 568)
            assert closed == opened, "the closing run must find the PR's own run"
            assert closed != self._evaluate("group", "push", base), (
                "a merge would cancel the base branch's run")
            assert self._evaluate("cancel-in-progress", "pull_request", base, 568) == "True"

    def test_a_newer_commit_cancels_the_older_run(self):
        cancel = re.search(r"^  cancel-in-progress: (.+)$", self._block(), re.MULTILINE)
        assert cancel, "superseded runs would still queue and run in full"
        assert cancel.group(1) != "false"

    def test_a_release_branch_keeps_every_run(self):
        cancel = re.search(r"^  cancel-in-progress: (.+)$", self._block(), re.MULTILINE)
        assert cancel and "refs/heads/release/" in cancel.group(1), (
            "a release build that may ship must never be cancelled")
        assert self._evaluate("cancel-in-progress", "push", "refs/heads/release/2-0") == "False"
        assert self._evaluate("cancel-in-progress", "push", "refs/heads/main") == "True"

    def test_a_pr_that_closes_cancels_its_waiting_run(self):
        """A merged PR never gets a newer push, so its queued run used to
        wait its turn and then test code main was already testing: five of
        nine queued runs on 2026-10-15. Its `closed` event joins the group
        and cancels it; the default types must stay, or no PR is tested."""
        (workflow,) = _ci_files(".github/workflows/tests.yml")
        on = workflow.split("\non:\n", 1)[1].split("\n\n", 1)[0]
        types = re.search(r"^    types: \[([^\]]+)\]$", on, re.MULTILINE)
        assert types, "pull_request lists no types; closed would not start a run"
        listed = {t.strip() for t in types.group(1).split(",")}
        assert listed == {"opened", "synchronize", "reopened", "closed"}, listed

    def test_the_closing_run_takes_no_runner(self):
        (workflow,) = _ci_files(".github/workflows/tests.yml")
        jobs = re.findall(r"^  (\w[\w-]*):\n((?:    .*\n|\n)*)",
                          workflow.split("\njobs:\n", 1)[1], re.MULTILINE)
        assert len(jobs) >= 4, [name for name, _ in jobs]
        for name, body in jobs:
            guard = re.search(r"^    if: (.+)$", body, re.MULTILINE)
            assert guard and "github.event.action != 'closed'" in guard.group(1), (
                "%s would run for a PR that has already closed" % name)


@pytest.mark.private_layout
class TestCiRunsWhatTheChangeCanBreak:
    """The local compatibility scope preserves full checks for shared code,
    app and CI changes. Known documentation and rendering-only changes omit
    unrelated Watch flows; uncertain history runs everything."""

    def _scope(self, tmp_path, changed, event="pull_request", merge=True,
               ref="refs/pull/1/merge"):
        import shutil
        import subprocess
        _ci_files("ci_plan.py")
        repo = tmp_path / "repo"
        repo.mkdir(parents=True)
        shutil.copy(os.path.join(_ROOT, "ci_plan.py"), repo / "ci_plan.py")
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")

        def git(*args):
            subprocess.run(["git", "-c", "init.defaultBranch=main", *args], cwd=repo,
                           env=env, check=True, capture_output=True)

        git("init", "-q")
        (repo / "README.md").write_text("base\n")
        git("add", "-A")
        git("commit", "-qm", "base")
        git("checkout", "-qb", "pr")
        for path in changed:
            target = repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            # Appended, not replaced: ci_plan.py changing itself must still run.
            with open(target, "a", encoding="utf-8") as handle:
                handle.write("\n# changed\n")
        git("add", "-A")
        git("commit", "-qm", "pr")
        if merge:
            git("checkout", "-q", "main")
            (repo / "other.txt").write_text("main moved on\n")
            git("add", "-A")
            git("commit", "-qm", "main")
            git("merge", "-q", "--no-ff", "pr", "-m", "merge")
        run_env = {k: v for k, v in env.items() if not k.startswith("GITHUB_")}
        if event:
            run_env["GITHUB_EVENT_NAME"] = event
            run_env["GITHUB_REF"] = ref
        done = subprocess.run([sys.executable, str(repo / "ci_plan.py"), "scope"], cwd=repo, env=run_env,
                              capture_output=True, text=True, timeout=30)
        assert done.returncode == 0, done.stderr
        return done.stdout.strip(), done.stderr

    def test_a_python_only_change_is_light(self, tmp_path):
        scope, why = self._scope(tmp_path, ["render_page.py", "test_x.py"])
        assert scope == "light", why
        assert "not needed" in why

    def test_a_docs_only_change_is_light(self, tmp_path):
        assert self._scope(tmp_path, ["README.md", "helper/docs/index.html"])[0] == "light"

    def test_a_watch_change_runs_everything(self, tmp_path):
        scope, why = self._scope(tmp_path, ["watch_relay.py", "WatchApp/Tapproval/X.swift"])
        assert scope == "full" and "WatchApp/Tapproval/X.swift" in why

    def test_a_change_to_ci_itself_runs_everything(self, tmp_path):
        for path in ("ci-local.sh", "ci_plan.py", ".github/workflows/tests.yml"):
            assert self._scope(tmp_path / path.replace("/", "_"), [path])[0] == "full", path

    def test_a_merge_to_main_is_judged_like_its_pr(self, tmp_path):
        """It re-ran the full flows on what its PR had just passed, ten
        minutes a merge (2026-10-24)."""
        assert self._scope(tmp_path, ["render_page.py"], event="push",
                           ref="refs/heads/main")[0] == "light"
        assert self._scope(tmp_path / "w", ["WatchApp/Tapproval/X.swift"], event="push",
                           ref="refs/heads/main")[0] == "full"

    def test_a_release_branch_runs_everything(self, tmp_path):
        assert self._scope(tmp_path, ["watch_relay.py"], event="push",
                           ref="refs/heads/release/2.2")[0] == "full"

    def test_a_push_that_is_not_a_merge_runs_everything(self, tmp_path):
        scope, why = self._scope(tmp_path, ["watch_relay.py"], event="push",
                                 ref="refs/heads/main", merge=False)
        assert scope == "full" and "merge commit" in why

    @pytest.mark.parametrize("path", [
        "WatchApp/asc/desk.py", "WatchApp/BUILD_NUMBER", "WatchApp/NOTES.md",
        "APP_STORE.md", "design/x/y.md"])
    def test_what_the_flows_cannot_see_is_light(self, tmp_path, path):
        """A "Ship build N" PR ran the full ten minutes for one digit."""
        assert self._scope(tmp_path, [path])[0] == "light", path

    def test_the_tree_record_counts_as_ci(self, tmp_path):
        assert self._scope(tmp_path, ["ci-tree-cache.sh"])[0] == "full"

    def test_a_run_by_hand_runs_everything(self, tmp_path):
        assert self._scope(tmp_path, ["watch_relay.py"], event=None)[0] == "full"

    def test_no_merge_commit_runs_everything(self, tmp_path):
        """A shallow or odd checkout cannot say what the PR changed."""
        scope, why = self._scope(tmp_path, ["watch_relay.py"], merge=False)
        assert scope == "full" and "merge commit" in why

    # -- the tree record (ci-tree-cache.sh) ----------------------------------

    def _tree_repo(self, tmp_path):
        import shutil
        import subprocess
        _ci_files("ci-tree-cache.sh")
        repo = tmp_path / "repo"
        repo.mkdir(parents=True)
        shutil.copy(os.path.join(_ROOT, "ci-tree-cache.sh"), repo / "ci-tree-cache.sh")
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid",
                   GIT_CONFIG_GLOBAL=os.devnull)
        for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "x"]):
            subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True)
        state = tmp_path / "state"

        def run(action, scope, ci=True, run_id="7", part=None, event=None):
            run_env = {k: v for k, v in env.items() if not k.startswith("GITHUB_")}
            run_env["TAPPROVAL_CI_STATE"] = str(state)
            if ci:
                run_env.update(GITHUB_ACTIONS="true", GITHUB_RUN_ID=run_id)
            if event:
                run_env["GITHUB_EVENT_NAME"] = event
            extra = [part] if part else []
            return subprocess.run(["bash", str(repo / "ci-tree-cache.sh"), action, scope, *extra],
                                  cwd=repo, env=run_env, capture_output=True, text=True,
                                  timeout=30)
        return run, state

    def test_a_tree_that_passed_is_not_tested_again(self, tmp_path):
        run, _ = self._tree_repo(tmp_path)
        assert run("check", "full").returncode == 1, "nothing recorded yet"
        assert run("record", "full", run_id="41").returncode == 0
        again = run("check", "full")
        assert again.returncode == 0 and "run 41" in again.stdout
        assert run("check", "light").returncode == 0, "a full pass covers a light run"

    def test_a_light_pass_does_not_excuse_a_full_run(self, tmp_path):
        run, _ = self._tree_repo(tmp_path)
        run("record", "light")
        assert run("check", "light").returncode == 0
        assert run("check", "full").returncode == 1

    def test_a_run_by_hand_never_skips_and_never_records(self, tmp_path):
        """Its working copy may hold changes HEAD's tree does not."""
        run, state = self._tree_repo(tmp_path)
        assert run("record", "full", ci=False).returncode == 1
        assert not (state / "passed-trees").exists()
        run("record", "full")
        assert run("check", "full", ci=False).returncode == 1

    def test_the_record_stays_short(self, tmp_path):
        run, state = self._tree_repo(tmp_path)
        state.mkdir()
        (state / "passed-trees").write_text("".join("%040d full 1 x\n" % i for i in range(300)))
        run("record", "full")
        assert len((state / "passed-trees").read_text().splitlines()) == 200

    def test_an_old_one_face_pass_never_excuses_a_full_run(self, tmp_path):
        """From 2026-12-09 to 2026-12-17 a pull request ran the watch flows
        on the smallest face only and recorded "full-smallest". The list
        still holds such lines, and the largest face was never run there."""
        run, state = self._tree_repo(tmp_path)
        assert run("record", "full", run_id="70", part="native").returncode == 0
        passed = state / "passed-trees"
        passed.write_text(passed.read_text().replace("native:full ", "native:full-smallest "))
        assert run("check", "full", part="native").returncode == 1
        assert run("record", "full-smallest", part="native").returncode == 1, "nothing writes it now"

    def test_ci_local_runs_both_faces_on_a_pull_request_and_nothing_again_at_the_merge(self):
        """Both faces run side by side, so the second costs under a minute
        (19.9 against 19.6, 63 runs, 2026-12-17), while a run of its own at
        the merge took a median of 24 and a place in the line."""
        (local,) = _ci_files("ci-local.sh")
        assert "FLOW_FACES" not in local and "RECORD_SCOPE" not in local, "a pull request leaves a face out"
        assert "WHICH=flows" not in local, "the merge owes a face its pull request could have run"
        assert "Watch flows (smallest and largest face)" in local
        assert "if wants all native watch purchase; then" in local, "the flows still wait their turn"

    def test_a_native_pass_lets_its_merge_skip_but_never_excuses_everything(self, tmp_path):
        """Whole-repo review, 2026-12-02 (E1): the Mac mini runs `native`,
        and only `all` asked or recorded, so a merge to main re-ran the
        whole native job on the one simulator. A native pass excuses a
        native run of the same tree; it never excuses `all`, which also
        buys in the purchase tests."""
        run, _ = self._tree_repo(tmp_path)
        assert run("check", "full", part="native").returncode == 1, "nothing recorded yet"
        assert run("record", "full", run_id="52", part="native").returncode == 0
        again = run("check", "full", part="native")
        assert again.returncode == 0 and "run 52" in again.stdout
        assert run("check", "light", part="native").returncode == 0
        assert run("check", "full").returncode == 1, "native never stands in for all"
        assert run("check", "light").returncode == 1

    def test_an_all_pass_covers_a_native_run(self, tmp_path):
        run, _ = self._tree_repo(tmp_path)
        run("record", "full")
        assert run("check", "full", part="native").returncode == 0

    def test_a_light_native_pass_does_not_excuse_a_full_native_run(self, tmp_path):
        run, _ = self._tree_repo(tmp_path)
        run("record", "light", part="native")
        assert run("check", "light", part="native").returncode == 0
        assert run("check", "full", part="native").returncode == 1

    def test_the_weekly_and_manual_runs_never_skip_a_passed_tree(self, tmp_path):
        """The weekly run is the complete integration proof. On 2026-12-07
        it found its tree in the list and ended in 0.1 minutes, proving
        nothing; a push or a pull request still may skip."""
        run, _ = self._tree_repo(tmp_path)
        run("record", "full", run_id="60", part="native")
        for event in ("schedule", "workflow_dispatch"):
            again = run("check", "full", part="native", event=event)
            assert again.returncode == 1 and "proves the tree again" in again.stdout, event
            assert run("check", "full", event=event).returncode == 1, event
        assert run("check", "full", part="native", event="push").returncode == 0
        assert run("check", "full", part="native", event="pull_request").returncode == 0
        assert run("record", "full", run_id="61", event="schedule").returncode == 0
        assert run("check", "full", event="push").returncode == 0, "a weekly pass is still recorded"

    def test_an_unknown_part_is_refused(self, tmp_path):
        run, state = self._tree_repo(tmp_path)
        assert run("record", "full", part="helper").returncode == 1
        assert not (state / "passed-trees").exists()

    def test_ci_local_asks_before_testing_and_records_after(self):
        (local,) = _ci_files("ci-local.sh")
        ask = local.index('./ci-tree-cache.sh check "$SCOPE" "$CACHE_PART"')
        assert ask < local.index("uvx --quiet --python"), "asked before any work"
        assert ('[ -n "$CACHE_PART" ] && [ "${#SKIPPED[@]}" -eq 0 ] '
                '&& ./ci-tree-cache.sh record "$SCOPE" "$CACHE_PART"') in local
        # The Mac mini's job runs `native` (tests.yml); `all` and `native`
        # are the two that ask, and nothing else does.
        assert 'all) CACHE_PART=all ;;' in local and 'native) CACHE_PART=native ;;' in local

    def _ci_local_ends(self, tmp_path, skipped):
        """ci-local.sh from its summary on, after a run of everything in
        which nothing failed, beside a stand-in ci-tree-cache.sh."""
        import subprocess
        (local,) = _ci_files("ci-local.sh")
        wants = next(line for line in local.splitlines() if line.startswith("wants() {"))
        tmp_path.mkdir(parents=True, exist_ok=True)
        (tmp_path / "ci-tree-cache.sh").write_text('#!/bin/bash\necho "$@" >> recorded\n')
        os.chmod(tmp_path / "ci-tree-cache.sh", 0o755)
        script = ('set -uo pipefail\nsay() { echo "$@"; }\n%s\n'
                  'WHICH=all CACHE_PART=all SCOPE=full PURCHASES_PROVEN=0\n'
                  'PASSED=(pytest) FAILED=() NOT_NEEDED=() SKIPPED=(%s)\n%s'
                  % (wants, skipped, local[local.index('say "Summary'):]))
        run = subprocess.run(["bash", "-c", script], cwd=tmp_path, capture_output=True,
                             text=True, timeout=30)
        recorded = tmp_path / "recorded"
        return run, recorded.read_text() if recorded.exists() else ""

    def test_a_run_with_a_part_that_could_not_run_is_not_recorded(self, tmp_path):
        """2026-11-14 review: "no iPhone simulator could be made" is a SKIP,
        not a failure, and the tree was still written down as passed, so
        its merge to main was left untested as "already passed"."""
        run, recorded = self._ci_local_ends(
            tmp_path / "skip", '"purchase tests: no iPhone simulator could be made"')
        assert run.returncode == 0, run.stdout + run.stderr
        assert "SKIP purchase tests: no iPhone simulator could be made" in run.stdout
        assert recorded == "", "a tree with a part that never ran was recorded as passed"
        # The same ending with nothing skipped does record: the stand-in works.
        run, recorded = self._ci_local_ends(tmp_path / "whole", "")
        assert run.returncode == 0, run.stdout + run.stderr
        assert recorded == "record full all\n", recorded

    # -- a cancelled run leaves nothing behind ---------------------------------

    def test_stop_tree_stops_a_process_and_what_it_started(self, tmp_path):
        import subprocess
        _ci_files("WatchApp/stop-tree.sh")
        marker = tmp_path / "child.pid"
        parent = subprocess.Popen(["bash", "-c", "sleep 300 & echo $! > %s; wait" % marker])
        for _ in range(50):
            if marker.exists() and marker.read_text().strip():
                break
            time.sleep(0.1)
        child = int(marker.read_text())
        subprocess.run(["bash", os.path.join(_ROOT, "WatchApp", "stop-tree.sh"),
                        str(parent.pid)], check=True, timeout=30)
        parent.wait(timeout=10)
        time.sleep(0.2)
        with pytest.raises(OSError):
            os.kill(child, 0)

    def _flows_lock(self, tmp_path, env):
        """watch-flows.sh's lock block, run on its own in a scratch folder."""
        import shutil
        import subprocess
        (flows,) = _ci_files("WatchApp/watch-flows.sh")
        start = flows.index('LOCK="${TMPDIR')
        end = flows.index('[ -n "${GITHUB_RUN_ID:-}" ] && echo "$GITHUB_RUN_ID" > "$LOCK/run"')
        end = flows.index("\n", end) + 1
        shutil.copy(os.path.join(_ROOT, "WatchApp", "stop-tree.sh"), tmp_path / "stop-tree.sh")
        script = 'set -u\nPREFIX="Test Flows"\n' + flows[start:end] + 'echo TOOK\n'
        run_env = {k: v for k, v in os.environ.items() if not k.startswith("GITHUB_")}
        run_env.update(TMPDIR=str(tmp_path) + "/", FLOWS_LOCK_WAIT="1", **env)
        return subprocess.run(["bash", "-c", script], cwd=tmp_path, env=run_env,
                              capture_output=True, text=True, timeout=60)

    def _held_lock(self, tmp_path, run_id=None):
        import subprocess
        holder = subprocess.Popen(["sleep", "300"])
        lock = tmp_path / "tapproval-flows-Test-Flows.lock"
        lock.mkdir()
        (lock / "pid").write_text(str(holder.pid))
        if run_id:
            (lock / "run").write_text(run_id)
        return holder

    def test_ci_takes_over_the_flows_a_cancelled_run_left(self, tmp_path):
        """A live holder from another CI run is a leftover: this Mac has one
        runner. Waiting it out failed every merge for a morning."""
        holder = self._held_lock(tmp_path, run_id="111")
        try:
            done = self._flows_lock(tmp_path, {"GITHUB_RUN_ID": "222"})
            assert done.returncode == 0 and "TOOK" in done.stdout, done.stderr
            assert holder.wait(timeout=10) is not None, "the leftover still runs"
            lock = tmp_path / "tapproval-flows-Test-Flows.lock"
            assert (lock / "run").read_text().strip() == "222"
        finally:
            holder.kill()

    def test_a_run_by_hand_is_still_waited_for(self, tmp_path):
        holder = self._held_lock(tmp_path)          # no run id: by hand
        try:
            done = self._flows_lock(tmp_path, {"GITHUB_RUN_ID": "222"})
            assert done.returncode == 1 and "another flows run" in done.stderr
            assert holder.poll() is None, "a run by hand was stopped"
        finally:
            holder.kill()

    def test_both_scripts_stop_their_children_when_cancelled(self):
        (local, flows) = _ci_files("ci-local.sh", "WatchApp/watch-flows.sh")
        for script in (local, flows):
            assert "trap stop TERM INT HUP" in script
            assert "stop-tree.sh" in script
        # The flows in the background and waited on: a foreground job holds
        # the cancel until it ends.
        assert 'WatchApp/watch-flows.sh &\n      CHILDREN+=("$!")\n      wait "$!"' in local

    def test_ci_local_says_what_it_left_out(self):
        (local,) = _ci_files("ci-local.sh")
        assert "SCOPE=$(python3 ci_plan.py scope)" in local
        assert local.count('NOT_NEEDED+=(') == 2, "the flows and the purchase tests"
        assert "NOT RUN %s (scope light" in local

    def test_the_checkout_is_deep_enough_to_see_the_base(self):
        (workflow,) = _ci_files(".github/workflows/tests.yml")
        for job in ("mini", "build-watch", "purchase"):
            body = workflow.split("\n  %s:\n" % job, 1)[1]
            body = body[:body.find("\n\n  ")] if "\n\n  " in body else body
            assert "fetch-depth: 0" in body, job


@pytest.mark.private_layout
class TestEveryTestRunSaysWhyItEnded:
    """A test host that is killed or never starts fails no assertion: the
    run ends "0 failures … TEST FAILED", and the filter each step prints
    shows nothing else. The watch tests learned to say why on 2026-09-21;
    the purchase tests, added later, did not, and failed that way twice on
    2026-10-15 with their log deleted. Every xcodebuild test step now says
    why and keeps its log."""

    def test_every_logged_test_run_explains_a_failure(self):
        (script,) = _ci_files("ci-local.sh")
        logs = re.findall(r'^\s*(\w+_LOG)=\$\(mktemp', script, re.MULTILINE)
        tested = [name for name in logs
                  if re.search(r'xcodebuild test[^\n]*(?:\n[^\n]*){0,3}\$%s' % name, script)]
        assert set(tested) >= {"WATCH_LOG", "PURCHASE_LOG"}, tested
        for name in tested:
            assert re.search(r'why_it_ended "\$%s"' % name, script), \
                "%s's run never says why it ended" % name

    def test_the_cause_lines_are_found_and_the_log_kept(self, tmp_path):
        import subprocess
        (script,) = _ci_files("ci-local.sh")
        func = re.search(r"^why_it_ended\(\) \{.*?^\}", script, re.MULTILINE | re.DOTALL).group(0)
        log = tmp_path / "x.log"
        log.write_text("Test Suite 'All tests' started\n"
                       "Executed 4 tests, with 4 tests skipped and 0 failures\n"
                       "Testing failed:\n\tTapproval (1234) encountered an error "
                       "(Early unexpected exit, operation never finished bootstrapping)\n"
                       "** TEST FAILED **\n", encoding="utf-8")
        out = subprocess.run(["bash", "-c", func + '\nwhy_it_ended "$1" purchase-tests', "_", str(log)],
                             cwd=tmp_path, capture_output=True, text=True, check=True).stdout
        assert "Early unexpected exit" in out and "Testing failed" in out
        assert (tmp_path / "WatchApp/build/ci-logs/purchase-tests.log").read_text() == log.read_text()

    def test_a_missing_iphone_simulator_is_remade_from_a_real_type(self):
        """The newest plain iPhone, never "iPhone-18" read out of
        "iPhone-18-Pro" (a type that does not exist), which left CI unable
        to remake its iPhone simulator."""
        import subprocess
        (script,) = _ci_files("ci-local.sh")
        pick = re.search(r"IOS_TYPE=\$\(xcrun simctl list devicetypes \\\n(.*?)\)\s+#", script,
                         re.DOTALL).group(1)
        listing = "\n".join("%s (com.apple.CoreSimulator.SimDeviceType.%s)" % (n, t) for n, t in [
            ("iPhone 16 Pro", "iPhone-16-Pro"), ("iPhone 17", "iPhone-17"),
            ("iPhone 17e", "iPhone-17e"), ("iPhone 17 Pro Max", "iPhone-17-Pro-Max"),
            ("iPhone 18 Pro", "iPhone-18-Pro"), ("iPhone 18 Pro Max", "iPhone-18-Pro-Max")])
        got = subprocess.run(["bash", "-c", "printf '%s\\n' \"$1\" " + pick.strip(), "_", listing],
                             capture_output=True, text=True).stdout.strip()
        assert got == "com.apple.CoreSimulator.SimDeviceType.iPhone-17"


class TestCiFailsSafeOnWhatItCannotRead:
    """2026-10-19 review: three ways CI quietly did less than it said."""

    @pytest.mark.private_layout
    def test_a_name_ci_local_does_not_know_is_refused(self):
        """`./ci-local.sh Lint` ran nothing and printed "green"."""
        run = subprocess.run(["bash", os.path.join(_ROOT, "ci-local.sh"), "Lint"],
                             capture_output=True, text=True, timeout=30)
        assert run.returncode == 2, run.stdout + run.stderr
        assert "usage" in run.stderr and "green" not in run.stdout

    @pytest.mark.private_layout
    def test_only_an_explicit_light_leaves_the_watch_jobs_out(self):
        """An empty answer from a planner that crashed meant "light":
        the flows and purchase tests went unrun, unremarked."""
        script = open(os.path.join(_ROOT, "ci-local.sh"), encoding="utf-8").read()
        assert '"$SCOPE" = full' not in script
        # The flows, the purchase tests and the purchase proof.
        assert script.count('"$SCOPE" != light') == 3

    @pytest.mark.private_layout
    def test_a_file_moved_out_of_watchapp_still_counts_as_a_watch_change(self, tmp_path):
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                   GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid",
                   GITHUB_EVENT_NAME="pull_request")

        def run(*cmd):
            return subprocess.run(cmd, check=True, capture_output=True, text=True,
                                  env=env, cwd=str(tmp_path))
        shutil.copy(os.path.join(_ROOT, "ci_plan.py"), tmp_path / "ci_plan.py")
        (tmp_path / "WatchApp").mkdir()
        (tmp_path / "design").mkdir()
        (tmp_path / "WatchApp" / "Foo.swift").write_text("a\nb\nc\nd\n")
        run("git", "init", "-q", "-b", "main", ".")
        run("git", "add", ".")
        run("git", "commit", "-q", "-m", "base")
        run("git", "checkout", "-q", "-b", "pr")
        run("git", "mv", "WatchApp/Foo.swift", "design/Foo.swift")
        run("git", "commit", "-q", "-m", "move")
        run("git", "checkout", "-q", "main")
        run("git", "merge", "-q", "--no-ff", "--no-edit", "pr")
        assert run(sys.executable, "ci_plan.py", "scope").stdout.strip() == "full"

    @pytest.mark.private_layout
    def test_a_failed_build_number_lookup_reaches_its_warning(self):
        """Under set -e the lookup's failure ended the deploy at the
        assignment, so the "not fatal, never silent" warning was dead code."""
        script = open(os.path.join(_ROOT, "WatchApp", "deploy-testflight.sh"),
                      encoding="utf-8").read()
        line = next(text for text in script.splitlines() if text.startswith("APPLE_HIGHEST=$("))
        assert line.rstrip().endswith("|| true)"), line


class TestTheLocalFallbackRunsWhatCiRuns:
    """`ci-local.sh` is the proof when GitHub will not run the workflow.

    On 2026-09-17 every job failed in three seconds with no steps at all —
    GitHub had stopped starting them over billing — which looks exactly
    like a broken tree and is not one. The fallback exists for that day,
    and a fallback that quietly checks less than CI is worse than none: it
    would report green over a matrix entry or a locale nobody ran.

    The two files are deliberately not generated from one another (a
    workflow that sources a shell script is harder to read than either),
    so this holds the pieces that matter equal.
    """

    @staticmethod
    def _files():
        return _ci_files(".github/workflows/tests.yml", "ci-local.sh")

    def test_ci_tests_the_watch_on_a_simulator_nobody_else_uses(self):
        """2026-09-21: CI took the first watchOS simulator on the list, which
        is the one everybody reaches for by name. A test run from a working
        session landed on it fifteen seconds earlier; installing the app for
        one run killed the other's test host, and CI said "Executed 34 tests
        ... 0 failures" and then TEST FAILED, with no test to blame because
        none had failed. The runner is the owner's own Mac, so this is the
        ordinary case, not a freak one."""
        _, local = self._files()
        watch = local.split("# --- the watch app", 1)[1]
        assert 'CI_SIM="Tapproval CI"' in local
        # Found or made on demand by sim-own.sh (by hand, sim-shared.sh),
        # whose own tests hold that.
        own = watch.index('own_sim 46mm "$CI_SIM"')
        shared = watch.index("sharing the first one listed")
        assert own < shared, "look for CI's own simulator before borrowing one"

    def test_a_run_by_hand_never_shares_cis_simulators(self):
        """On CI's names a run by hand killed a CI run's test host and held
        its flows lock, and CI failed with no test to blame (#871). By hand
        it takes the shared ones, one per kind (#1082), never CI's."""
        import subprocess
        _, local = self._files()
        start = local.index('CI_SIM="Tapproval CI"')
        naming = local[start:local.index("\ngive_sim()", start) + 1]
        script = (naming + 'echo "$CI_SIM|${CI_SIM:+$CI_SIM Flows}|${CI_SIM:+$CI_SIM iPhone}"\n'
                  'own_sim 46mm "$CI_SIM" type rt\n')
        bin_dir = tempfile.mkdtemp()
        os.makedirs(os.path.join(bin_dir, "WatchApp"))
        for helper in ("sim-own.sh", "sim-shared.sh"):
            with open(os.path.join(bin_dir, "WatchApp", helper), "w") as stub:
                stub.write('#!/bin/sh\necho "%s $*"\n' % helper)
            os.chmod(os.path.join(bin_dir, "WatchApp", helper), 0o755)

        def names(**env):
            run_env = {k: v for k, v in os.environ.items() if k != "GITHUB_ACTIONS"}
            run_env.update(env)
            out = subprocess.run(["bash", "-c", script], env=run_env, capture_output=True,
                                 cwd=bin_dir, text=True, check=True).stdout.strip()
            return out.split("\n")
        try:
            ci = names(GITHUB_ACTIONS="true")
            assert ci[0].split("|") == ["Tapproval CI", "Tapproval CI Flows", "Tapproval CI iPhone"]
            assert ci[1] == "sim-own.sh Tapproval CI type rt", ci
            by_hand = names()
            assert by_hand[0].split("|") == ["", "", ""], by_hand
            assert by_hand[1].startswith("sim-shared.sh take 46mm type rt "), by_hand
        finally:
            shutil.rmtree(bin_dir)
        # Every simulator name the script uses comes from that one choice.
        assert local.count('"Tapproval CI') == 1, "a CI simulator named outside the choice"
        assert "Tapproval Local" not in local
        assert 'FLOWS_SIM_PREFIX="${CI_SIM:+$CI_SIM Flows}"' in local
        assert 'IOS_SIM="${CI_SIM:+$CI_SIM iPhone}"' in local

    def test_a_run_that_dies_without_a_failing_test_says_why(self):
        """The output filter keeps assertions and totals. A killed test host
        fails no assertion, so the reason was in the part thrown away."""
        _, local = self._files()
        assert "tee \"$WATCH_LOG\"" in local
        assert "why the run ended" in local

    def test_every_interpreter_in_the_matrix_is_run_locally(self):
        workflow, local = self._files()
        matrix = re.search(r'python:\s*\[([^\]]+)\]', workflow).group(1)
        versions = re.findall(r'"([\d.]+)"', matrix)
        assert versions, "the matrix should name interpreters"
        every = re.search(r'^  PYTHONS="([^"]+)"$', local, re.MULTILINE).group(1).split()
        assert every == versions, (every, versions)

    def test_the_interpreters_run_at_once_and_each_is_judged(self, tmp_path):
        """What users run on every interpreter, our own scripts' tests on the
        oldest and newest (owner, 2026-12-31): two halves of one mark, so on
        both ends nothing is left out. Any one of the runs failing is a red."""
        _ci_files("ci-local.sh")
        shutil.copy(os.path.join(_ROOT, "ci-local.sh"), tmp_path / "ci-local.sh")
        for name in ("e2e_host_roundtrip.py", "e2e_plugin_install.py"):
            (tmp_path / name).write_text("")
        (tmp_path / "WatchApp").mkdir()
        (tmp_path / "bin").mkdir()
        for path, body in (
                ("sync-helper.sh", ""), ("WatchApp/sim-turn.sh", ""),
                ("bin/uvx", 'while [ $# -gt 0 ]; do case "$1" in --python) v=$2;; -m) m=$2;; esac; shift; done\n'
                            'echo "$v $m" >> runs; [ "$v $m" != "$FAILS" ]\n')):
            (tmp_path / path).write_text("#!/bin/bash\n" + body)
            (tmp_path / path).chmod(0o755)

        def run(fails=""):
            (tmp_path / "runs").write_text("")
            done = subprocess.run(["bash", "ci-local.sh", "pytest"], cwd=tmp_path, capture_output=True, text=True,
                                  timeout=30, env=dict(os.environ, FAILS=fails, PATH="%s:%s" % (
                                      tmp_path / "bin", os.environ["PATH"])))
            return done, sorted((tmp_path / "runs").read_text().splitlines())

        done, runs = run()
        assert done.returncode == 0, done.stdout + done.stderr
        versions = ["3.9", "3.10", "3.11", "3.12", "3.13"]
        assert runs == sorted(["%s not private_layout" % v for v in versions]
                              + ["%s private_layout" % v for v in (versions[0], versions[-1])])
        for which in runs:
            done, _ = run(which)
            name = ("pytest " if " not " in which else "own scripts ") + which.split()[0]
            assert done.returncode == 1 and "FAIL %s " % name in done.stdout, (which, done.stdout)

    def test_pytest_finishes_before_watch_work_and_is_still_judged(self):
        """Keep the full parallel matrix, without overlapping Xcode and
        simulators on the same Mac. A started matrix must still be judged
        in both entry points, including failures, before the summary."""
        _, local = self._files()
        lint = local.index("# --- lint")
        watch = local.index("# --- the watch app")
        summary = local.index('say "Summary (')
        alone = local.index('[ "$WHICH" = pytest ] && judge_pytest')
        everything = local.index('then judge_pytest; fi')
        assert alone < lint, "on its own, pytest is judged at once"
        assert lint < everything < watch < summary, (
            "in a full run, the matrix finishes before Xcode and simulators start")
        assert local.count("judge_pytest; fi") == 1 and local.count("&& judge_pytest") == 1

    SHELLCHECK = "git ls-files -z '*.sh' ':!:design/**' | xargs -0 shellcheck"

    def test_the_same_scripts_are_shellchecked(self):
        """Every tracked script, by the same line in both. The hand-kept
        lists drifted (ci-local.sh added itself) and neither named
        ci-runner.sh, which holds gh admin rights (2026-10-10 debt pass)."""
        workflow, local = self._files()
        assert self.SHELLCHECK in workflow
        assert self.SHELLCHECK in local
        listed = re.findall(r'^\s*(?:- run: )?shellcheck \S', workflow + local, re.MULTILINE)
        assert not listed, "a hand-kept list of scripts is back: %s" % listed

    def test_ruff_is_run_with_the_same_rules(self):
        workflow, local = self._files()
        def flags(text):
            found = re.search(r'ruff(?:==|@)([\d.]+) check ([^\n]+)', text)
            assert found, "ruff must be pinned to a version"
            return found.group(1), found.group(2).strip()
        assert flags(local) == flags(workflow)

    def test_pytest_is_pinned_to_the_same_version(self):
        """Pinned, because an unpinned tool can turn main red with no code
        change — and pinned alike, because the local fallback exists to
        say what CI would say."""
        workflow, local = self._files()
        def version(text):
            return re.findall(r'pytest==([\d.]+)', text)
        assert version(workflow) and set(version(workflow)) == set(version(local))

    @pytest.mark.parametrize("fragment", [
        "-destination 'generic/platform=watchOS'",      # the device compile
        "-only-testing:TapprovalTests",                 # the second pass
        "-testLanguage en -testRegion DK",              # in the release Mac's locale
        "CODE_SIGNING_ALLOWED=NO",
    ])
    def test_the_watch_job_runs_the_same_xcodebuild(self, fragment):
        """One copy now: the hosted job calls ci-local.sh watch."""
        _, local = self._files()
        assert fragment in local.split("# --- the watch app", 1)[1], fragment

    def test_the_hosted_watch_job_is_the_local_one(self):
        """The hosted job was a hand-written copy that compiled and tested
        but left out the flows, the skip allowlist and the purchase tests,
        so a fallback to GitHub would have checked less than CI and said
        nothing (2026-10-14 tech-debt audit). It calls the script instead,
        and holds nothing of its own that could drift again."""
        workflow, _ = self._files()
        job = workflow.split("\n  build-watch:\n", 1)[1]
        job = re.split(r"\n  (?=\w)", job, maxsplit=1)[0]
        runs = re.findall(r"^\s*- run: (.+)$", job, re.MULTILINE)
        assert runs == ["./ci-local.sh watch"], runs
        assert "xcodebuild" not in job
        assert "vars.CI_RUNNER != 'self-hosted'" in job, "still only the fallback"

    @pytest.mark.private_layout
    def test_purchase_gate_runs_on_its_working_host_whenever_selected(self):
        """The plan leaves purchases out on the Mac, whose StoreKit serves
        nothing (owner, 2026-11-02); the job itself never reads the runner."""
        workflow, local = self._files()
        job = workflow.split("\n  purchase:\n", 1)[1]
        job = re.split(r"\n  (?=\w)", job, maxsplit=1)[0]
        assert "runs-on: macos-15" in job
        assert "CI_RUNNER" not in job, "only the plan decides whether purchases run"
        assert "github.event.action != 'closed'" in job
        assert "TAPPROVAL_LEGACY_STOREKIT_SDK: '1'" in job
        assert "- run: ./ci-local.sh purchase" in job
        assert '"$WHICH" = purchase ] && [ "$PURCHASES_PROVEN" != 1' in local
        assert 'record 1 "purchase runtime proof"' in local
        assert 'WatchApp/ci_skips.py "$PURCHASE_LOG"' in local

    def test_the_dependency_refusal_is_checked_in_both(self):
        workflow, local = self._files()
        for name in ("requirements.txt", "pyproject.toml"):
            assert name in workflow and name in local, name

    def test_both_read_the_watch_compile_for_swift6_warnings(self):
        _, local = self._files()
        watch = local.split("# --- the watch app", 1)[1]
        assert 'WatchApp/swift6-warnings.sh "$WATCH_LOG"' in watch
        assert watch.index("swift6-warnings.sh") < watch.index('rm -f "$WATCH_LOG"'), (
            "read the log before deleting it")

    def test_both_test_runs_are_held_to_the_skip_allowlist(self):
        """Purchase tests skip on this Mac (StoreKit testing serves nothing
        here), and a skip read as green is how the purchase path went
        unproven. A skip count above WatchApp/expected-skips.txt fails the
        run; a run that proves no purchase says so at the end."""
        _, local = self._files()
        watch = local.split("# --- the watch app", 1)[1]
        assert 'WatchApp/ci_skips.py "$WATCH_LOG"' in watch
        assert watch.index('ci_skips.py "$WATCH_LOG"') < watch.index('rm -f "$WATCH_LOG"'), (
            "read the log before deleting it")
        assert 'WatchApp/ci_skips.py "$PURCHASE_LOG"' in watch
        assert watch.index('ci_skips.py "$PURCHASE_LOG"') < watch.index('rm -f "$PURCHASE_LOG"')
        assert "PURCHASES UNPROVEN: record a device purchase check for this build (RELEASING.md)" in local
        # A new skip is a failure, through the same mechanism as every
        # other job, not a line that scrolls past.
        assert len(re.findall(r'record "?\$\(\(\w+ & ~4\)\)"? "[^"]*skips', watch)) == 2, watch


class TestSwift6WarningsFailCi:
    """2026-10-02: "Watch: no Swift 6 concurrency warnings" cleared every
    one, and the proof-covers-answer work put two back. Nothing noticed
    until the archive of build 146 printed them. The check has to be seen
    to fail before it is trusted to pass."""

    WARNING = ("/x/WatchApp/Tapproval/RelayModel.swift:1610:62: warning: main "
               "actor-isolated static property 'provesAnswersKey' can not be "
               "referenced from a nonisolated autoclosure; this is an error in "
               "the Swift 6 language mode")

    @staticmethod
    def _run(tmp_path, text):
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "WatchApp", "swift6-warnings.sh")
        if not os.path.isfile(script):
            pytest.skip("WatchApp/ is not in this layout (the public repo)")
        log = tmp_path / "build.log"
        log.write_text(text, encoding="utf-8")
        return subprocess.run(["bash", script, str(log)],
                              capture_output=True, text=True)

    def test_a_swift6_warning_fails(self, tmp_path):
        done = self._run(tmp_path, "CompileSwift normal\n%s\n** TEST SUCCEEDED **\n"
                         % self.WARNING)
        assert done.returncode == 1
        assert "RelayModel.swift:1610:62" in done.stdout

    def test_other_warnings_pass(self, tmp_path):
        done = self._run(tmp_path, "/x/PurchaseModel.swift:665:13: warning: "
                         "switch must be exhaustive\n** TEST SUCCEEDED **\n")
        assert done.returncode == 0, done.stdout

    def test_the_copy_under_the_excerpt_is_not_counted_again(self, tmp_path):
        done = self._run(tmp_path, "%s\n 1610 |  x\n      |  `- warning: main "
                         "actor-isolated ... in the Swift 6 language mode\n"
                         % self.WARNING)
        assert done.returncode == 1
        assert done.stdout.count("warning:") == 1, done.stdout

    def test_an_empty_log_is_not_a_clean_one(self, tmp_path):
        assert self._run(tmp_path, "").returncode == 2


@pytest.mark.private_layout
class TestNewSkipsFailCi:
    """StoreKit testing serves nothing on the CI Mac, so every purchase
    test skips — and "6 skipped" read as green is how the purchase path
    went unproven. WatchApp/expected-skips.txt holds today's counts; one
    more skip anywhere is a regression. The guard has to be seen to fail
    before it is trusted to pass."""

    @staticmethod
    def _module():
        path = os.path.join(_ROOT, "WatchApp", "ci_skips.py")
        if not os.path.isfile(path):
            pytest.skip("WatchApp/ is not in this layout (the public repo)")
        spec = importlib.util.spec_from_file_location("ci_skips", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    WATCH_LOG = ("Test Suite 'All tests' started at 2026-10-12 10:00:00.000.\n"
                 + _xctest_suite("AlertsTests", 21, 0)
                 + _xctest_suite("PurchaseCompletesTests", 12, 5)
                 + _xctest_suite("TapprovalTests.xctest", 107, 5)
                 + _xctest_suite("All tests", 107, 5)
                 + "** TEST SUCCEEDED **\n")

    def test_counts_are_read_per_suite_and_the_totals_are_left_out(self):
        counts = self._module().parse(self.WATCH_LOG)
        assert counts == {"AlertsTests": (21, 0), "PurchaseCompletesTests": (12, 5)}

    def test_one_skipped_test_is_read_in_the_singular(self):
        counts = self._module().parse(_xctest_suite("StoreKitHarnessTests", 1, 1))
        assert counts == {"StoreKitHarnessTests": (1, 1)}

    def test_the_allowlist_reads_names_and_numbers_and_ignores_comments(self):
        allowed = self._module().read_allowlist(
            "# why these skip\n\nPurchaseCompletesTests 5   # the till\nStoreKitHarnessTests 1\n")
        assert allowed == {"PurchaseCompletesTests": 5, "StoreKitHarnessTests": 1}

    def test_as_many_skips_as_allowed_pass(self):
        m = self._module()
        assert m.over({"PurchaseCompletesTests": (12, 5)}, {"PurchaseCompletesTests": 5}) == []

    def test_one_more_skip_fails(self):
        m = self._module()
        found = m.over({"PurchaseCompletesTests": (12, 6)}, {"PurchaseCompletesTests": 5})
        assert len(found) == 1 and "PurchaseCompletesTests" in found[0]

    def test_a_skip_in_a_suite_nobody_listed_fails(self):
        m = self._module()
        found = m.over({"AlertsTests": (21, 1)}, {"PurchaseCompletesTests": 5})
        assert len(found) == 1 and "AlertsTests" in found[0]

    def test_a_listed_suite_missing_from_the_run_is_not_a_crash(self):
        m = self._module()
        assert m.over({"AlertsTests": (21, 0)}, {"PurchaseOnIOSHostTests": 5}) == []

    def test_the_allowlist_holds_todays_counts(self):
        """Read from the code on 2026-10-12: five of PurchaseCompletesTests'
        twelve call requireTestStore. The iOS run's six skipped until
        2026-10-17, when the iOS 27.0 test store worked on the CI Mac and
        none did; its suites are unlisted, so a skip there fails CI.
        TLSPinLiveTests (2026-10-23) runs only under WatchApp/tls-e2e.sh,
        which starts the real helper it needs; anywhere else it skips.
        AutoUpdateLiveTests (2026-10-24) the same, under auto-update-e2e.sh."""
        m = self._module()
        with open(os.path.join(_ROOT, "WatchApp", "expected-skips.txt"), encoding="utf-8") as f:
            allowed = m.read_allowlist(f.read())
        assert allowed == {"PurchaseCompletesTests": 5, "TLSPinLiveTests": 2,
                           "EncryptionLiveTests": 3, "AutoUpdateLiveTests": 1}

    def _run(self, tmp_path, text):
        self._module()                      # skips in the public layout
        log = tmp_path / "test.log"
        log.write_text(text, encoding="utf-8")
        return subprocess.run([sys.executable, os.path.join(_ROOT, "WatchApp", "ci_skips.py"),
                               str(log)], capture_output=True, text=True)

    def test_todays_watch_run_passes_but_proves_no_purchase(self, tmp_path):
        done = self._run(tmp_path, self.WATCH_LOG)
        assert done.returncode == 4, done.stdout + done.stderr

    def test_a_new_skip_fails_the_run(self, tmp_path):
        done = self._run(tmp_path, self.WATCH_LOG + _xctest_suite("AlertsTests", 21, 1))
        assert done.returncode & 1, done.stdout + done.stderr
        assert "AlertsTests" in done.stdout

    def test_a_purchase_suite_that_ran_proves_purchases(self, tmp_path):
        done = self._run(tmp_path, _xctest_suite("PurchaseOnIOSHostTests", 5, 0)
                         + _xctest_suite("StoreKitHarnessTests", 1, 0))
        assert done.returncode == 0, done.stdout + done.stderr

    def test_todays_ios_run_proves_the_purchase(self, tmp_path):
        """2026-10-17, iOS 27.0: all six ran, none skipped."""
        done = self._run(tmp_path, _xctest_suite("PurchaseOnIOSHostTests", 5, 0)
                         + _xctest_suite("StoreKitHarnessTests", 1, 0))
        assert done.returncode == 0, done.stdout + done.stderr

    def test_the_ios_run_skipping_again_fails_ci(self, tmp_path):
        """The run that was normal until 2026-10-17 is a regression now."""
        done = self._run(tmp_path, _xctest_suite("PurchaseOnIOSHostTests", 5, 5)
                         + _xctest_suite("StoreKitHarnessTests", 1, 1))
        assert done.returncode == 5, done.stdout + done.stderr

    def test_a_check_that_never_ran_is_a_failure_and_proves_nothing(self, tmp_path):
        """Python answers 2 when it cannot open the script; that was also
        "purchases unproven", so a missing check read as no new skips."""
        gone = subprocess.run([sys.executable, str(tmp_path / "ci_skips.py")],
                              capture_output=True).returncode
        assert gone & ~4, "ci-local.sh would record a pass"
        ran = self._run(tmp_path, self.WATCH_LOG).returncode
        assert ran and not ran & ~4, "unproven alone is not a failure"

    def test_a_log_with_no_counts_is_not_a_clean_one(self, tmp_path):
        done = self._run(tmp_path, "** BUILD FAILED **\n")
        assert done.returncode & 1, done.stdout + done.stderr


@pytest.mark.private_layout
class TestCiSkipCheckerCaller:
    """Run the real local-CI entry points with no Xcode or simulator access.

    #1984 fixed the exit-2 collision. Check the caller's verdict and final
    summary too: reproducing its arithmetic alone cannot catch a broken
    invocation, a lost failure or a false purchase-proof claim.
    """

    @staticmethod
    def _run_local(tmp_path, entry, mode, script=None):
        local, checker, allowance = _ci_files(
            "ci-local.sh", "WatchApp/ci_skips.py", "WatchApp/expected-skips.txt")
        (tmp_path / "ci-local.sh").write_text(local if script is None else script)
        watch = tmp_path / "WatchApp"
        watch.mkdir()
        bin_path = tmp_path / "bin"
        bin_path.mkdir()

        def stand_in(path, body):
            path.write_text("#!/bin/bash\nset -eu\n" + body)
            path.chmod(0o755)

        (tmp_path / "ci_plan.py").write_text('print("full")\n')
        for name in ("sim-turn.sh", "sim-tidy.sh", "swift6-warnings.sh", "watch-flows.sh"):
            stand_in(watch / name, "exit 0\n")
        stand_in(watch / "sim-runtime.sh", "echo fixture-runtime\n")
        stand_in(watch / "sim-devtype.sh", "echo fixture-watch\n")
        stand_in(watch / "sim-shared.sh", 'if [ "$1" = take ]; then echo fixture-device; fi\n')
        stand_in(watch / "sim-own.sh", "echo fixture-device\n")
        stand_in(bin_path / "xcrun",
                 'case "$*" in\n'
                 '  "simctl list devicetypes") echo "iPhone (com.apple.CoreSimulator.SimDeviceType.iPhone-18)" ;;\n'
                 '  "simctl boot fixture-device"|"simctl bootstatus fixture-device -b") ;;\n'
                 '  *) echo "unexpected simulator command: $*" >&2; exit 99 ;;\n'
                 'esac\n')
        stand_in(bin_path / "xcodebuild",
                 'case "$1" in\n'
                 '  test|test-without-building) cat "$CI_TEST_LOG" ;;\n'
                 '  *) echo "** BUILD SUCCEEDED **" ;;\n'
                 'esac\n')
        stand_in(bin_path / "python3", 'exec "$CI_TEST_PYTHON" "$@"\n')

        log = _xctest_suite("PurchaseOnIOSHostTests", 5, 0)
        if mode == "allowed_skips":
            log = TestNewSkipsFailCi.WATCH_LOG
        elif mode == "new_skip":
            log += _xctest_suite("AlertsTests", 2, 1)
        elif mode == "no_counts":
            log = "no test counts\n"
        (tmp_path / "xcode.log").write_text(log + "** TEST SUCCEEDED **\n")
        if mode == "crash":
            checker = 'raise RuntimeError("injected checker crash")\n'
        elif mode == "unexpected_exit":
            checker = 'raise SystemExit(8)\n'
        if mode != "missing":
            (watch / "ci_skips.py").write_text(checker)
        (watch / "expected-skips.txt").write_text(
            "malformed allowance\n" if mode == "bad_allowlist" else allowance)
        env = {"PATH": str(bin_path) + os.pathsep + os.defpath,
               "TMPDIR": str(tmp_path), "GITHUB_ACTIONS": "false",
               "CI_TEST_PYTHON": sys.executable, "CI_TEST_LOG": str(tmp_path / "xcode.log")}
        return subprocess.run(["bash", str(tmp_path / "ci-local.sh"), entry],
                              cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)

    @pytest.mark.parametrize("entry", ["watch", "purchase"])
    @pytest.mark.parametrize("mode", [
        "missing", "crash", "bad_allowlist", "unexpected_exit", "new_skip", "no_counts",
    ])
    def test_checker_failure_reaches_the_final_failed_summary(self, tmp_path, entry, mode):
        run = self._run_local(tmp_path, entry, mode)
        output = run.stdout + run.stderr
        assert run.returncode != 0, output
        assert "FAIL %s tests: no new skips" % entry in run.stdout, output
        assert "checks green" not in run.stdout, output
        if entry == "purchase":
            assert "FAIL purchase runtime proof" in run.stdout, output
            assert "PURCHASES UNPROVEN:" in run.stdout, output

    @pytest.mark.parametrize("entry", ["watch", "purchase"])
    def test_successful_purchase_check_still_passes(self, tmp_path, entry):
        run = self._run_local(tmp_path, entry, "clean")
        assert run.returncode == 0, run.stdout + run.stderr
        assert "PASS %s tests: no new skips" % entry in run.stdout
        assert "PURCHASES UNPROVEN:" not in run.stdout

    @pytest.mark.parametrize("entry", ["watch", "purchase"])
    def test_allowed_skips_do_not_satisfy_the_purchase_gate(self, tmp_path, entry):
        run = self._run_local(tmp_path, entry, "allowed_skips")
        output = run.stdout + run.stderr
        assert "PASS %s tests: no new skips" % entry in run.stdout, output
        if entry == "purchase":
            assert run.returncode != 0, output
            assert "FAIL purchase runtime proof" in run.stdout, output
            assert "PURCHASES UNPROVEN:" in run.stdout, output
        else:
            assert run.returncode == 0, output
            assert "CI requires its separate purchase gate" in run.stdout, output


@pytest.mark.private_layout
class TestCiCanBeMovedToThisMacAndBack:
    """Where CI runs is one repository variable, and coming back is
    deleting it.

    The fallback earns its keep only if the return trip is certain: a
    switch that has to be reverted in a commit is a switch nobody makes on
    the bad day, and a default that points at a Mac in someone's house is a
    repository a stranger cannot build. So the checks are: GitHub is the
    default everywhere, exactly one of the two paths can run, and the
    script that flips it names the same variable this file reads.
    """

    @staticmethod
    def _files():
        return _ci_files(".github/workflows/tests.yml", "ci-runner.sh", "ci-local.sh")

    def test_unset_means_github(self):
        """A fresh clone, and the repository after ./ci-runner.sh github,
        have no CI_RUNNER at all. Every hosted job must run in that state."""
        workflow, _, _ = self._files()
        # Only the jobs: block — "on: push:" is indented the same way.
        jobs = re.findall(r"^  (\w[\w-]*):\n((?:    .*\n|\n)*)",
                          workflow.split("\njobs:\n", 1)[1], re.MULTILINE)
        assert len(jobs) >= 4, [name for name, _ in jobs]
        for name, body in jobs:
            if name in {"scope", "docs", "metadata", "ci-gate"}:
                # Both modes run these, so they follow the variable: GitHub's
                # Linux when unset, the Mac when GitHub starts nothing at all
                # (2026-11-02, when they alone kept the mini from helping).
                # On the Mac they ask for any of its runners, never for
                # tapproval-mini: the light runner takes them while the
                # native job holds that one (2026-12-09).
                assert ("runs-on: ${{ vars.CI_RUNNER == 'self-hosted' && "
                        "fromJSON('[\"self-hosted\",\"macOS\"]') "
                        "|| 'ubuntu-latest' }}") in body, name
                continue
            if name == "purchase":
                # Selected by the plan, which leaves it out on the Mac.
                assert "CI_RUNNER" not in body
                assert "runs-on: macos-15" in body
                continue
            guard = re.search(r"if: vars\.CI_RUNNER (==|!=) 'self-hosted'", body)
            assert guard, "%s has no CI_RUNNER guard; it would run on both" % name
            runs_on = re.search(r"runs-on: (.+)", body).group(1)
            if name == "mini":
                assert guard.group(1) == "==" and "self-hosted" in runs_on
            else:
                assert guard.group(1) == "!=", name
                assert "self-hosted" not in runs_on, (
                    "%s would point at a machine in someone's house" % name)

    def test_exactly_one_path_runs_in_either_setting(self):
        workflow, _, _ = self._files()
        guards = re.findall(r"if: vars\.CI_RUNNER (==|!=) 'self-hosted'", workflow)
        for setting in ("self-hosted", ""):
            running = [g for g in guards
                       if (g == "==") == (setting == "self-hosted")]
            assert running, "nothing runs when CI_RUNNER=%r" % setting

    @staticmethod
    def _install(tmp_path, published):
        """./ci-runner.sh install against a stand-in gh and curl: the
        download is a real tarball, and ``published`` is what the release's
        notes say its SHA-256 is (a function of the real one). The token
        request fails, so a run that gets past the check stops there."""
        import hashlib
        import tarfile
        payload = tmp_path / "payload"
        payload.mkdir()
        (payload / "unpacked-marker").write_text("x")
        tarball = tmp_path / "runner.tar.gz"
        with tarfile.open(tarball, "w:gz") as tar:
            tar.add(payload / "unpacked-marker", arcname="unpacked-marker")
        real = hashlib.sha256(tarball.read_bytes()).hexdigest()
        body = "notes <!-- BEGIN SHA osx-arm64 -->%s<!-- END SHA osx-arm64 --> more" % published(real) \
            if published(real) else "notes with no hash"
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        (bin_dir / "gh").write_text(
            '#!/bin/bash\n'
            'case "$*" in\n'
            '  "auth status") exit 0 ;;\n'
            '  *releases/latest*) echo v9.9.9 ;;\n'
            '  *releases/tags/v9.9.9*) printf "%s\\n" "$BODY" ;;\n'
            '  *registration-token*) exit 1 ;;\n'
            '  *) echo "unexpected gh $*" >&2; exit 2 ;;\n'
            'esac\n')
        (bin_dir / "curl").write_text(
            '#!/bin/bash\n'
            'while [ $# -gt 0 ]; do [ "$1" = -o ] && { cp "%s" "$2"; exit 0; }; shift; done\n'
            'exit 1\n' % tarball)
        for fake in bin_dir.iterdir():
            fake.chmod(0o755)
        home = tmp_path / "home"
        home.mkdir()
        shutil.copy(os.path.join(_ROOT, "ci-runner.sh"), tmp_path / "ci-runner.sh")
        env = dict(os.environ, PATH="%s:%s" % (bin_dir, os.environ["PATH"]),
                   HOME=str(home), BODY=body)
        run = subprocess.run(["bash", str(tmp_path / "ci-runner.sh"), "install"], env=env,
                             capture_output=True, text=True, timeout=30)
        return run, home / ".tapproval-ci-runner"

    @pytest.mark.private_layout
    def test_the_runner_is_unpacked_only_when_its_release_hash_matches(self, tmp_path):
        """The runner runs every CI job as this user: its download is held
        to the SHA-256 its release publishes (#680)."""
        run, runner = self._install(tmp_path, lambda real: real)
        assert (runner / "unpacked-marker").exists(), run.stdout + run.stderr
        assert "refusing" not in run.stderr

    @pytest.mark.private_layout
    @pytest.mark.parametrize("which", ["", "light"])
    def test_the_light_runner_never_takes_the_native_job(self, tmp_path, which):
        """The second runner on the Mac (2026-12-09) gets a name and a
        folder of its own, and never the tapproval-mini label: with it, it
        would start a second native run on the same simulators."""
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        (bin_dir / "gh").write_text(
            '#!/bin/bash\n'
            'case "$*" in\n'
            '  "auth status") exit 0 ;;\n'
            '  *registration-token*) echo fake-token ;;\n'
            '  *) echo "unexpected gh $*" >&2; exit 2 ;;\n'
            'esac\n')
        (bin_dir / "gh").chmod(0o755)
        home = tmp_path / "home"
        folder = home / (".tapproval-ci-runner-light" if which else ".tapproval-ci-runner")
        folder.mkdir(parents=True)
        for name in ("config.sh", "svc.sh"):
            (folder / name).write_text('#!/bin/bash\necho "%s $*" >> "$HOME/calls"\n' % name)
            (folder / name).chmod(0o755)
        shutil.copy(os.path.join(_ROOT, "ci-runner.sh"), tmp_path / "ci-runner.sh")
        env = dict(os.environ, PATH="%s:%s" % (bin_dir, os.environ["PATH"]), HOME=str(home))
        run = subprocess.run(["bash", str(tmp_path / "ci-runner.sh"), "install", *([which] if which else [])],
                             env=env, capture_output=True, text=True, timeout=30)
        assert run.returncode == 0, run.stdout + run.stderr
        config = [line for line in (home / "calls").read_text().splitlines() if line.startswith("config.sh")]
        assert len(config) == 1, config
        labels = config[0].split("--labels ", 1)[1].split()[0].split(",")
        name = config[0].split("--name ", 1)[1].split()[0]
        if which:
            assert name == "tapproval-mini-light"
            assert "tapproval-mini" not in labels and {"self-hosted", "macOS"} <= set(labels), labels
        else:
            assert name == "tapproval-mini" and "tapproval-mini" in labels

    @pytest.mark.private_layout
    def test_the_advice_for_a_runner_that_is_off_works_as_printed(self, tmp_path):
        """A runner's svc.sh refuses to start from any other folder ("Must
        run from runner root"), and the owner runs the printed line from
        wherever his terminal is: so status prints it with its cd, and
        that line, run from elsewhere, starts both runners (2026-12-18)."""
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        (bin_dir / "gh").write_text(
            '#!/bin/bash\n'
            'case "$*" in\n'
            '  "auth status") exit 0 ;;\n'
            '  "variable list"*) echo "CI_RUNNER self-hosted" ;;\n'
            '  *actions/runners*) echo offline ;;\n'
            '  *) echo "unexpected gh $*" >&2; exit 2 ;;\n'
            'esac\n')
        (bin_dir / "gh").chmod(0o755)
        home = tmp_path / "home"
        for name in (".tapproval-ci-runner", ".tapproval-ci-runner-light"):
            folder = home / name
            folder.mkdir(parents=True)
            (folder / "svc.sh").write_text(
                '#!/bin/bash\n'
                '[ "$PWD" = "%s" ] || { echo "Failed: Must run from runner root"; exit 1; }\n'
                'echo "%s $*" >> "$HOME/calls"\n' % (folder, name))
            (folder / "svc.sh").chmod(0o755)
        shutil.copy(os.path.join(_ROOT, "ci-runner.sh"), tmp_path / "ci-runner.sh")
        env = dict(os.environ, PATH="%s:%s" % (bin_dir, os.environ["PATH"]), HOME=str(home))
        run = subprocess.run(["bash", str(tmp_path / "ci-runner.sh"), "status"], env=env,
                             capture_output=True, text=True, timeout=30)
        assert run.returncode == 0, run.stdout + run.stderr
        advice = [line.strip() for line in run.stdout.splitlines() if "svc.sh" in line]
        assert len(advice) == 2, run.stdout
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        for line in advice:
            started = subprocess.run(["bash", "-c", line], env=env, cwd=str(elsewhere),
                                     capture_output=True, text=True, timeout=30)
            assert started.returncode == 0, (line, started.stdout + started.stderr)
        assert sorted((home / "calls").read_text().splitlines()) == [
            ".tapproval-ci-runner start", ".tapproval-ci-runner-light start"]

    @pytest.mark.private_layout
    @pytest.mark.parametrize("command", ["status", "github"])
    def test_github_not_answering_is_not_read_as_ci_on_github(self, tmp_path, command):
        """`gh variable list` failing printed nothing, which read as "the
        variable is unset": status said CI runs on GitHub's runners and
        `github` said it already did, deleting nothing (review 2026-12-20)."""
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        (bin_dir / "gh").write_text(
            '#!/bin/bash\n'
            'case "$*" in\n'
            '  "auth status") exit 0 ;;\n'
            '  "variable list"*) echo "HTTP 503" >&2; exit 1 ;;\n'
            '  "variable delete"*) echo deleted >> "$HOME/calls" ;;\n'
            '  *actions/runners*) echo online ;;\n'
            '  *) echo "unexpected gh $*" >&2; exit 2 ;;\n'
            'esac\n')
        (bin_dir / "gh").chmod(0o755)
        home = tmp_path / "home"
        home.mkdir()
        shutil.copy(os.path.join(_ROOT, "ci-runner.sh"), tmp_path / "ci-runner.sh")
        env = dict(os.environ, PATH="%s:%s" % (bin_dir, os.environ["PATH"]), HOME=str(home))
        run = subprocess.run(["bash", str(tmp_path / "ci-runner.sh"), command], env=env,
                             capture_output=True, text=True, timeout=30)
        assert run.returncode != 0, run.stdout
        assert "could not ask GitHub" in run.stderr
        assert "GitHub's runners" not in run.stdout
        assert not (home / "calls").exists()

    @pytest.mark.private_layout
    @pytest.mark.parametrize("published", [lambda real: "0" * 64, lambda real: ""],
                             ids=["wrong hash", "no hash published"])
    def test_a_runner_whose_hash_does_not_match_is_refused(self, tmp_path, published):
        run, runner = self._install(tmp_path, published)
        assert run.returncode == 1
        assert "refusing runner 9.9.9" in run.stderr, run.stderr
        assert not (runner / "unpacked-marker").exists(), "unpacked before it was checked"
        assert not list(runner.glob("*.tar.gz")), "the refused download was left behind"

    def test_the_mac_job_runs_the_same_checks(self):
        """Not a smaller set: the Mac job runs ci-local.sh, which
        TestTheLocalFallbackRunsWhatCiRuns holds equal to the hosted jobs."""
        workflow, _, _ = self._files()
        mini = workflow.split("  mini:", 1)[1].split("\n  pytest:", 1)[0]
        assert "./ci-local.sh" in mini
        assert "actions/checkout" in mini

    def test_the_switch_script_and_the_workflow_agree(self):
        workflow, switch, _ = self._files()
        assert "CI_RUNNER" in switch and "CI_RUNNER" in workflow
        # The labels the workflow selects on must be the labels the runner
        # registers with, or the job queues for a machine that never answers.
        wanted = re.search(r"runs-on: \[([^\]]+)\]", workflow).group(1)
        labels = re.search(r'LABELS="([^"]+)"', switch).group(1).split(",")
        assert sorted(x.strip() for x in wanted.split(",")) == sorted(labels)

    def test_going_back_deletes_rather_than_sets(self):
        _, switch, _ = self._files()
        github = switch.split("  github)", 1)[1].split(";;", 1)[0]
        assert "gh variable delete CI_RUNNER" in github
        assert "variable set" not in github, (
            "going back must clear the variable, not set another value")

    def test_it_refuses_to_point_at_a_mac_that_is_not_listening(self):
        _, switch, _ = self._files()
        mini = switch.split("\n  mini)", 1)[1].split(";;", 1)[0]
        assert "runner_state" in mini, (
            "switching to a runner nobody registered queues every job forever")


class TestWatchSimulatorsAreChosenBySize:
    """watch-flows.sh named its faces by model (SE 3, Ultra 3) and runs
    inside CI; Xcode's lineup moves on every year (Series 12 and Ultra 4
    arrived beside them), and a named type that is gone fails the job.
    The helper reads the newest runtime's supported types instead
    (2026-10-14 tech-debt audit)."""

    # Not in version order, as on 2026-10-17 (27.0 listed before 26.5), and
    # with a newer runtime that is listed but not installed: the newest
    # *available* one is 27.0, and its types are the ones that count.
    RT = "com.apple.CoreSimulator.SimRuntime."
    RUNTIMES = {"runtimes": [
        {"platform": "watchOS", "isAvailable": True, "version": "27.0",
         "identifier": RT + "watchOS-27-0", "supportedDeviceTypes": [
            {"name": "Apple Watch Series 13 (43mm)", "identifier": "s13-43"},
            {"name": "Apple Watch Ultra 5 (50mm)", "identifier": "u5-50"},
            {"name": "Apple Watch Ultra 4 (49mm)", "identifier": "u4-49"},
            {"name": "Apple Watch SE 4 (41mm)", "identifier": "se4-41"},
            {"name": "Apple Watch SE 3 (41mm)", "identifier": "se3-41"}]},
        {"platform": "iOS", "isAvailable": True, "version": "27.0",
         "identifier": RT + "iOS-27-0", "supportedDeviceTypes": [
            {"name": "iPhone 18", "identifier": "phone"}]},
        {"platform": "watchOS", "isAvailable": False, "version": "27.1",
         "identifier": RT + "watchOS-27-1", "supportedDeviceTypes": [
            {"name": "Apple Watch Series 14 (38mm)", "identifier": "gone-38"}]},
        {"platform": "watchOS", "isAvailable": True, "version": "26.5",
         "identifier": RT + "watchOS-26-5", "supportedDeviceTypes": [
            {"name": "Apple Watch Series 9 (40mm)", "identifier": "old-40"}]},
    ]}

    def _helper(self, tmp_path, want):
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir(exist_ok=True)
        (tmp_path / "runtimes.json").write_text(json.dumps(self.RUNTIMES))
        fake = bin_dir / "xcrun"
        fake.write_text('#!/bin/sh\ncat "%s"\n' % (tmp_path / "runtimes.json"))
        fake.chmod(0o755)
        return subprocess.run(
            [os.path.join(_ROOT, "WatchApp", "sim-devtype.sh"), want],
            env=dict(os.environ, PATH="%s:%s" % (bin_dir, os.environ["PATH"])),
            capture_output=True, text=True, timeout=30)

    @pytest.mark.private_layout
    @pytest.mark.parametrize("want, picked", [
        ("smallest", "se4-41\tApple Watch SE 4 (41mm)"),     # newest model of the smallest size
        ("largest", "u5-50\tApple Watch Ultra 5 (50mm)"),
        ("43mm", "s13-43\tApple Watch Series 13 (43mm)"),
    ])
    def test_a_renamed_lineup_still_gives_the_two_ends(self, tmp_path, want, picked):
        run = self._helper(tmp_path, want)
        assert (run.returncode, run.stdout.strip()) == (0, picked), run.stderr

    @pytest.mark.private_layout
    def test_a_size_the_runtime_cannot_run_is_an_error_not_a_guess(self, tmp_path):
        run = self._helper(tmp_path, "38mm")
        assert run.returncode != 0 and "38 mm" in run.stderr

    @pytest.mark.private_layout
    def test_the_flows_name_no_watch_model(self):
        script = open(os.path.join(_ROOT, "WatchApp", "watch-flows.sh"), encoding="utf-8").read()
        code = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))
        assert not re.search(r"(SE|Ultra|Series)[ -]\d+[ -(]*\d+mm", code), \
            "a model name ages out with the next Xcode"
        assert "./sim-devtype.sh" in code

    def _udid(self, tmp_path, name):
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir(exist_ok=True)
        (bin_dir / "xcrun").write_text(
            '#!/bin/bash\n'
            '[ "$*" = "simctl list devices available" ] || exit 1\n'
            'echo "-- watchOS 26.5 --"\n'
            'echo "    Tapproval Flows 41mm Extra (CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC) (Shutdown)"\n'
            'echo "    Tapproval Flows 41mm (AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA) (Shutdown)"\n'
            'echo "    Tapproval Flows 41mm (DDDDDDDD-DDDD-DDDD-DDDD-DDDDDDDDDDDD) (Booted)"\n')
        (bin_dir / "xcrun").chmod(0o755)
        return subprocess.run(
            [os.path.join(_ROOT, "WatchApp", "sim-udid.sh"), name],
            env=dict(os.environ, PATH="%s:%s" % (bin_dir, os.environ["PATH"])),
            capture_output=True, text=True, timeout=30)

    @pytest.mark.private_layout
    def test_a_simulator_is_found_by_its_whole_name(self, tmp_path):
        """One helper for the five lookups the watch scripts each spelled
        out: the first device with exactly this name, never one whose name
        merely starts the same."""
        run = self._udid(tmp_path, "Tapproval Flows 41mm")
        assert run.stdout == "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA\n", run.stderr
        assert self._udid(tmp_path, "Tapproval Flows 50mm").stdout == ""

    @pytest.mark.private_layout
    def test_the_watch_scripts_look_simulators_up_in_one_place(self):
        for name in ("watch-flows.sh", "watch-shots.sh", "demo-film.sh", "e2e-lib.sh"):
            script = open(os.path.join(_ROOT, "WatchApp", name), encoding="utf-8").read()
            assert "simctl list devices available" not in script, name
            # Directly, or through e2e-lib.sh's e2e_one_face.
            assert "sim-udid.sh" in script or "e2e_one_face " in script, name

    # Every script that runs a watch simulator by hand; one asking for
    # Apple's own models by name kept a second copy of each size on an
    # older runtime, and that runtime installed for them alone (2026-11-23).
    FACE_SCRIPTS = ("watch-shots.sh", "demo-film.sh", "encryption-e2e.sh", "tls-e2e.sh",
                    "auto-update-e2e.sh")

    @pytest.mark.private_layout
    def test_no_watch_script_asks_for_one_of_apples_models_by_name(self):
        """The shared faces ("Tapproval Watch NNmm", sim-shared.sh) are the
        hand-run faces; a script may still be pointed at any simulator by
        its own *_SIM override, but none names a model of its own."""
        for name in self.FACE_SCRIPTS:
            script = open(os.path.join(_ROOT, "WatchApp", name), encoding="utf-8").read()
            code = "\n".join(line for line in script.splitlines()
                              if not line.lstrip().startswith("#"))
            assert not re.search(r"Apple Watch [^\"]*\(\d+mm\)", code), name
            assert "e2e_one_face " in code, name

    OURS = {"com.apple.CoreSimulator.SimRuntime.watchOS-27-0": [
        ("Tapproval Watch 41mm", "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA", "Shutdown"),
        ("Tapproval Watch 50mm", "BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB", "Shutdown")]}
    OLD = {"com.apple.CoreSimulator.SimRuntime.watchOS-26-5": [
        ("Tapproval Watch 41mm", "CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC", "Shutdown"),
        ("Tapproval Watch 50mm", "DDDDDDDD-DDDD-DDDD-DDDD-DDDDDDDDDDDD", "Shutdown")]}
    SHARED = {"com.apple.CoreSimulator.SimRuntime.watchOS-27-0": [
        ("Apple Watch SE 4 (41mm)", "11111111-1111-1111-1111-111111111111", "Shutdown"),
        ("Apple Watch Ultra 5 (50mm)", "22222222-2222-2222-2222-222222222222", "Shutdown")]}

    @staticmethod
    def _simctl(tmp_path, devices, events, create=True, runtimes=None):
        """A stand-in xcrun serving RUNTIMES (or these runtimes) and these
        devices, as JSON and as text, and writing every create, shutdown,
        erase and delete to events. With create=False, making a simulator
        fails."""
        (tmp_path / "runtimes.json").write_text(json.dumps(
            TestWatchSimulatorsAreChosenBySize.RUNTIMES if runtimes is None else runtimes))
        (tmp_path / "devices.json").write_text(json.dumps({"devices": {
            rt: [{"name": n, "udid": u, "state": st, "isAvailable": True} for n, u, st in sims]
            for rt, sims in devices.items()}}))
        (tmp_path / "devices.txt").write_text("".join(
            "-- %s --\n" % rt + "".join("    %s (%s) (%s)\n" % sim for sim in sims)
            for rt, sims in devices.items()))
        made = ('echo "$*" >> "%s"; echo "EEEEEEEE-$(echo "$3" | tr -dc 0-9)-EEEE-EEEE-EEEEEEEEEEEE"'
                % events) if create else "exit 1"
        return (
            '#!/bin/bash\n'
            'case "$*" in\n'
            '  "simctl list -j runtimes") cat "%(d)s/runtimes.json" ;;\n'
            '  "simctl list -j devices available"|"simctl list devices -j") cat "%(d)s/devices.json" ;;\n'
            '  "simctl list devices available") cat "%(d)s/devices.txt" ;;\n'
            '  "simctl create "*) %(made)s ;;\n'
            '  "simctl shutdown "*|"simctl erase "*|"simctl delete "*) echo "$*" >> "%(e)s" ;;\n'
            '  "simctl boot "*|"simctl bootstatus "*) echo "$*" >> "%(e)s" ;;\n'
            '  *) exit 1 ;;\n'
            'esac\n') % {"d": tmp_path, "e": events, "made": made}

    def _flows(self, tmp_path, fail_face=None, devices=None, create=True, keep=False,
               lock_pid=None, workers=None, faces=None):
        """watch-flows.sh itself, against a stand-in Xcode whose test runs
        take two seconds each and say when they started and stopped. Our
        own faces exist on the newest runtime unless devices says otherwise.
        Every simulator's data counts as big, so tidying erases it."""
        import shutil
        app = tmp_path / "WatchApp"
        app.mkdir()
        for name in ("watch-flows.sh", "sim-devtype.sh", "sim-udid.sh", "sim-retire.sh",
                     "sim-runtime.sh", "sim-tidy.sh", "sim-own.sh", "sim-shared.sh",
                     "sim-turn.sh"):
            shutil.copy(os.path.join(_ROOT, "WatchApp", name), app / name)
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        events = tmp_path / "events"
        events.write_text("")
        sims = self.OURS if devices is None else devices
        (bin_dir / "xcrun").write_text(self._simctl(tmp_path, sims, events, create))
        data = tmp_path / "Devices"
        for udid in [u for group in (sims, self.OURS) for v in group.values() for _, u, _ in v] \
                + ["EEEEEEEE-41-EEEE-EEEE-EEEEEEEEEEEE", "EEEEEEEE-50-EEEE-EEEE-EEEEEEEEEEEE"]:
            (data / udid / "data").mkdir(parents=True, exist_ok=True)
            (data / udid / "data" / "grown").write_bytes(b"x" * 8192)
        (bin_dir / "xcodebuild").write_text(
            '#!/bin/bash\n'
            'dest=$(printf "%%s\\n" "$@" | grep -m1 "^id=")\n'
            'case "$1" in\n'
            '  build-for-testing) echo build >> "%s"; echo "** TEST BUILD SUCCEEDED **" ;;\n'
            '  test-without-building)\n'
            '    echo "start $dest $(date +%%s)" >> "%s"; sleep 2\n'
            '    echo "end $dest $(date +%%s)" >> "%s"\n'
            '    echo "workers $(printf "%%s\\n" "$@" | grep -A1 -x -- -parallel-testing-enabled'
            ' | tail -1) $(printf "%%s\\n" "$@" | grep -A1 -x -- -parallel-testing-worker-count'
            ' | tail -1)" >> "%s"\n'
            '    echo "Test case \'FlowUITests.testA()\' passed on \'Clone 1 of x\' (1.0 seconds)"\n'
            '    if [ "$dest" = "id=$FAIL_UDID" ]; then\n'
            '      echo "Test case \'FlowUITests.testB()\' failed on \'Clone 2 of x\' (1.0 seconds)"\n'
            '      echo "** TEST FAILED **"; exit 65; fi\n'
            '    echo "Test case \'FlowUITests.testB()\' passed on \'Clone 2 of x\' (1.0 seconds)"\n'
            '    echo "** TEST SUCCEEDED **" ;;\n'
            '  *) echo "unexpected: $1" >> "%s"; exit 2 ;;\n'
            'esac\n' % (events, events, events, events, events))
        for fake in bin_dir.iterdir():
            fake.chmod(0o755)
        env = dict(os.environ, PATH="%s:%s" % (bin_dir, os.environ["PATH"]),
                   TMPDIR=str(tmp_path), SIM_DEVICES_DIR=str(data), SIM_TIDY_MB="0",
                   FLOWS_LOCK_WAIT="1", SIM_LOCK_DIR=str(tmp_path / "locks"))
        env.pop("FLOWS_KEEP_SIM", None)
        env.pop("FLOWS_SIM_PREFIX", None)
        env.pop("SIM_LOCK_WAIT", None)
        env.pop("FLOWS_WORKERS", None)
        env.pop("FLOW_FACES", None)
        if faces is not None:
            env["FLOW_FACES"] = faces
        if workers is not None:
            env["FLOWS_WORKERS"] = str(workers)
        if fail_face:
            env["FAIL_UDID"] = fail_face
        if keep:
            env["FLOWS_KEEP_SIM"] = "1"
        if lock_pid is not None:
            lock = tmp_path / "tapproval-flows-Tapproval-Watch.lock"
            lock.mkdir()
            (lock / "pid").write_text("%d\n" % lock_pid)
        run = subprocess.run(["bash", str(app / "watch-flows.sh")], env=env,
                             capture_output=True, text=True, timeout=60)
        return run, events.read_text().splitlines()

    @pytest.mark.private_layout
    def test_the_flows_build_once_and_run_both_faces_at_once(self, tmp_path):
        """One face after the other took 9.6 of CI's 16 minutes; the two
        runs now overlap, from one build (2026-10-15)."""
        run, events = self._flows(tmp_path)
        assert run.returncode == 0, run.stdout + run.stderr
        assert events.count("build") == 1, events
        starts = [int(e.split()[-1]) for e in events if e.startswith("start")]
        ends = [int(e.split()[-1]) for e in events if e.startswith("end")]
        assert len(starts) == 2 and len(ends) == 2, events
        assert max(starts) < min(ends), "the second face waited for the first: %s" % events
        assert run.stdout.count("TEST SUCCEEDED") == 2

    @pytest.mark.private_layout
    @pytest.mark.parametrize("faces", ["smallest", "largest"])
    def test_flow_faces_runs_one_face(self, tmp_path, faces):
        """CI: a pull request runs the smallest face, its merge the largest
        (2026-12-09)."""
        run, events = self._flows(tmp_path, faces=faces)
        assert run.returncode == 0, run.stdout + run.stderr
        assert len([e for e in events if e.startswith("start")]) == 1, events
        assert run.stdout.count("TEST SUCCEEDED") == 1

    @pytest.mark.private_layout
    def test_an_unknown_face_is_refused_rather_than_run_as_both(self, tmp_path):
        run, events = self._flows(tmp_path, faces="tiny")
        assert run.returncode == 2 and "FLOW_FACES" in run.stderr, run.stderr
        assert not [e for e in events if e.startswith("start")]

    @pytest.mark.private_layout
    def test_each_face_splits_its_tests_across_two_clones(self, tmp_path):
        """One face's test list was the whole 9.5 minutes of the flows: the
        faces already overlapped. Split across two clones per face it took
        355-434 s instead of 634 s, all 32 tests passing on both faces
        (2026-10-17). FLOWS_WORKERS=1 is one simulator per face, as before."""
        run, events = self._flows(tmp_path)
        assert run.returncode == 0, run.stdout + run.stderr
        assert [e for e in events if e.startswith("workers")] == ["workers YES 2"] * 2, events
        # Split, xcodebuild prints no "Executed" totals; the log counts instead.
        assert run.stdout.count("2 tests passed, 0 failed (split across clones)") == 2, run.stdout
        one = tmp_path / "one"
        one.mkdir()
        run, events = self._flows(one, workers=1)
        assert run.returncode == 0, run.stdout + run.stderr
        assert [e for e in events if e.startswith("workers")] == ["workers NO 1"] * 2, events

    @pytest.mark.private_layout
    def test_every_flow_group_is_run_and_none_holds_up_the_rest(self):
        """Xcode hands tests to the clones a class at a time. One class of 69
        left the other clone idle for a third of the flows (2026-12-31), so
        it became groups; a group nobody lists would pass by never running,
        and a test in the shared FlowCase would run once in every group."""
        with open(os.path.join(_ROOT, "WatchApp", "watch-flows.sh"), encoding="utf-8") as handle:
            listed = re.search(r'^GROUPS_RUN="([^"]+)"', handle.read(), re.M).group(1).split()
        sizes, flows = {}, set()
        for path in glob.glob(os.path.join(_ROOT, "WatchApp", "TapprovalUITests", "*.swift")):
            with open(path, encoding="utf-8") as handle:
                parts = re.split(r"^(?:final )?class (\w+): (\w+) \{", handle.read(), flags=re.M)
            for name, parent, body in zip(parts[1::3], parts[2::3], parts[3::3]):  # noqa: B905
                sizes[name] = len(re.findall(r"^    func test\w+\(", body, re.M))
                if parent == "FlowCase":
                    flows.add(name)
        assert sizes["FlowCase"] == 0, "a test in FlowCase runs once in every group"
        assert flows and flows <= set(listed), "never run: %s" % sorted(flows - set(listed))
        assert len(listed) == len(set(listed)) and set(listed) <= set(sizes), listed
        total = sum(sizes[name] for name in listed)
        for name in listed:
            assert 0 < sizes[name] <= total * 0.4, (
                "%s holds %d of the %d flows; split it, or one simulator waits for the other"
                % (name, sizes[name], total))

    @pytest.mark.private_layout
    def test_each_face_is_booted_and_waited_on_before_its_tests(self, tmp_path):
        """As the purchase step's iPhone is: booted first, the flows ran 31 of
        31 on both faces, split across clones, in 416 s warm (2026-10-19)."""
        run, events = self._flows(tmp_path)
        assert run.returncode == 0, run.stdout + run.stderr
        for udid in ("AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA", "BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB"):
            waited = events.index("simctl bootstatus %s -b" % udid)
            started = next(i for i, e in enumerate(events) if e.startswith("start id=" + udid))
            assert events.index("simctl boot " + udid) < waited < started, events

    @pytest.mark.private_layout
    def test_a_failure_on_a_clone_is_counted(self, tmp_path):
        run, _ = self._flows(tmp_path, fail_face="BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB")
        assert run.returncode == 1
        assert "1 tests passed, 1 failed (split across clones)" in run.stdout, run.stdout

    @pytest.mark.private_layout
    def test_one_failing_face_fails_the_run_and_is_named(self, tmp_path):
        run, _ = self._flows(tmp_path, fail_face="BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB")
        assert run.returncode == 1
        out = run.stdout
        assert "TEST FAILED" in out and "TEST SUCCEEDED" in out
        # The failure sits under its own face's heading, not the other's.
        assert out.index("50mm") < out.index("TEST FAILED")

    @pytest.mark.private_layout
    def test_a_missing_face_is_made_on_the_newest_runtime(self, tmp_path):
        """The runtime list is not in version order: on 2026-10-17 it listed
        watchOS 27.0 before 26.5, and `tail -1` had made every simulator on
        26.5 for weeks, keeping 24 GB of 26.5 runtime images alive. The
        stand-in lists them in that order, with a newer 27.1 that is not
        installed and must not be chosen."""
        run, events = self._flows(tmp_path, devices={})
        assert run.returncode == 0, run.stdout + run.stderr
        created = [e for e in events if e.startswith("simctl create ")]
        assert len(created) == 2, events
        assert all(e.endswith("SimRuntime.watchOS-27-0") for e in created), created

    @pytest.mark.private_layout
    def test_ours_on_an_older_runtime_go_only_once_new_ones_are_made(self, tmp_path):
        run, events = self._flows(tmp_path, devices=self.OLD)
        assert run.returncode == 0, run.stdout + run.stderr
        for short, old in (("41mm", "CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC"),
                           ("50mm", "DDDDDDDD-DDDD-DDDD-DDDD-DDDDDDDDDDDD")):
            create = [i for i, e in enumerate(events)
                      if e.startswith("simctl create Tapproval Watch %s " % short)]
            assert len(create) == 1 and "simctl delete %s" % old in events, events
            assert create[0] < events.index("simctl delete %s" % old), \
                "retired before a replacement existed: %s" % events

    @pytest.mark.private_layout
    def test_ours_on_an_older_runtime_are_kept_when_no_new_one_can_be_made(self, tmp_path):
        """Retiring first left nothing of our own when the create failed,
        and the run fell back to a shared face another run could kill."""
        devices = dict(self.OLD, **self.SHARED)
        run, events = self._flows(tmp_path, devices=devices, create=False)
        assert run.returncode == 0, run.stdout + run.stderr
        assert not any(e.startswith("simctl delete ") for e in events), events
        assert "WARNING: sharing" not in run.stderr, run.stderr
        assert "start id=CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC" in " ".join(events), events

    @pytest.mark.private_layout
    def test_the_faces_are_tidied_after_the_run_unless_asked_to_keep(self, tmp_path):
        """A simulator only ever shut down grew to 2-4 GB; 31 of them filled
        the Mac mini on 2026-10-17. Ours are shut down, and erased once
        big. A borrowed shared face is someone else's: untouched, not even
        shut down, since another run may be on it. FLOWS_KEEP_SIM=1 leaves
        ours exactly as they are, for a look at a failure."""
        _, events = self._flows(tmp_path)
        for udid in ("AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA", "BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB"):
            assert "simctl shutdown %s" % udid in events, events
            assert "simctl erase %s" % udid in events, events
        (tmp_path / "shared").mkdir()
        run, events = self._flows(tmp_path / "shared", devices=self.SHARED, create=False)
        assert "WARNING: sharing" in run.stderr, run.stderr
        assert not any(e.startswith(("simctl shutdown", "simctl erase")) for e in events), events
        (tmp_path / "keep").mkdir()
        _, events = self._flows(tmp_path / "keep", keep=True)
        assert not any(e.startswith(("simctl shutdown", "simctl erase")) for e in events), events

    @pytest.mark.private_layout
    def test_a_second_run_on_the_same_faces_waits_and_is_refused(self, tmp_path):
        """Two sessions in one checkout ran the flows at once; the first to
        finish would erase the faces the other was still testing on."""
        run, events = self._flows(tmp_path, lock_pid=os.getpid())
        assert run.returncode == 1, run.stdout + run.stderr
        assert "another flows run" in run.stderr, run.stderr
        assert "build" not in events, "it ran beside the other: %s" % events
        assert (tmp_path / "tapproval-flows-Tapproval-Watch.lock").is_dir(), \
            "the refused run removed the other run's lock"

    @pytest.mark.private_layout
    def test_a_lock_left_by_a_run_that_is_gone_is_taken_over(self, tmp_path):
        gone = subprocess.Popen(["true"])
        gone.wait()
        run, events = self._flows(tmp_path, lock_pid=gone.pid)
        assert run.returncode == 0, run.stdout + run.stderr
        assert not (tmp_path / "tapproval-flows-Tapproval-Watch.lock").exists()

    def _helper_run(self, tmp_path, script, *args, devices=None, env=None):
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir(exist_ok=True)
        events = tmp_path / "events"
        events.write_text("")
        (bin_dir / "xcrun").write_text(self._simctl(tmp_path, devices or {}, events))
        (bin_dir / "xcrun").chmod(0o755)
        run = subprocess.run(
            [os.path.join(_ROOT, "WatchApp", script), *args],
            env=dict(os.environ, PATH="%s:%s" % (bin_dir, os.environ["PATH"]), **(env or {})),
            capture_output=True, text=True, timeout=30)
        return run, events.read_text().splitlines()

    @pytest.mark.private_layout
    @pytest.mark.parametrize("platform, newest", [
        ("watchOS", "com.apple.CoreSimulator.SimRuntime.watchOS-27-0"),  # not 27.1: not installed
        ("iOS", "com.apple.CoreSimulator.SimRuntime.iOS-27-0"),
        ("tvOS", ""),
    ])
    def test_the_newest_installed_runtime_by_version(self, tmp_path, platform, newest):
        run, _ = self._helper_run(tmp_path, "sim-runtime.sh", platform)
        assert (run.returncode, run.stdout.strip()) == (0, newest), run.stderr

    @pytest.mark.private_layout
    def test_a_runtime_narrows_the_lookup_to_it(self, tmp_path):
        devices = dict(self.OLD, **self.OURS)
        run, _ = self._helper_run(tmp_path, "sim-udid.sh", "Tapproval Watch 41mm",
                                  "com.apple.CoreSimulator.SimRuntime.watchOS-27-0", devices=devices)
        assert run.stdout == "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA\n", run.stderr
        run, _ = self._helper_run(tmp_path, "sim-udid.sh", "Tapproval Watch 41mm",
                                  "com.apple.CoreSimulator.SimRuntime.watchOS-27-0", devices=self.OLD)
        assert run.stdout == "", run.stdout

    @pytest.mark.private_layout
    def test_only_a_big_simulator_is_erased(self, tmp_path):
        """Erasing after every run cost each next run a first boot; erasing
        never let them grow to 2-4 GB. sim-tidy.sh shuts all down and
        erases only the one past SIM_TIDY_MB."""
        data = tmp_path / "Devices"
        for udid, size in (("BIG", 3 * 1024 * 1024), ("SMALL", 1024)):
            (data / udid / "data").mkdir(parents=True)
            (data / udid / "data" / "f").write_bytes(b"x" * size)
        run, events = self._helper_run(tmp_path, "sim-tidy.sh", "BIG", "SMALL", "NODATA",
                                       env={"SIM_DEVICES_DIR": str(data), "SIM_TIDY_MB": "2"})
        assert run.returncode == 0, run.stderr
        assert events == ["simctl shutdown BIG", "simctl erase BIG",
                          "simctl shutdown SMALL", "simctl shutdown NODATA"], events


class TestScreenshotsBuildOnceAndShootTwoFacesAtATime:
    """watch-shots.sh used to be one full `xcodebuild test` per face, one
    after another: the sixteen runs the "see every screen" check asks for
    each built and booted in turn. It now builds once and photographs the
    faces SHOTS_PARALLEL at a time (2026-10-17). These run the real script
    against a stand-in Xcode whose test runs take two seconds each."""

    # The shared faces the script takes (sim-shared.sh), one per size, on
    # the newest runtime; the faces' model names come from that runtime.
    RT = "com.apple.CoreSimulator.SimRuntime.watchOS-27-0"
    MODELS = (("Apple Watch SE 3 (40mm)", "se3-40"), ("Apple Watch Series 11 (42mm)", "s11-42"),
              ("Apple Watch Series 11 (46mm)", "s11-46"), ("Apple Watch Ultra 3 (49mm)", "u3-49"))
    FACES = (("Tapproval Watch 40mm", "40404040-0000-0000-0000-000000000040"),
             ("Tapproval Watch 42mm", "42424242-0000-0000-0000-000000000042"),
             ("Tapproval Watch 46mm", "46464646-0000-0000-0000-000000000046"),
             ("Tapproval Watch 49mm", "49494949-0000-0000-0000-000000000049"))

    def _shots(self, tmp_path, parallel=None, fail_udid=None, only=None, faces=None):
        import shutil
        app = tmp_path / "WatchApp"
        app.mkdir()
        for name in ("watch-shots.sh", "e2e-lib.sh", "e2e_shots.py", "sim-udid.sh", "sim-devtype.sh",
                     "sim-turn.sh", "sim-runtime.sh", "sim-shared.sh", "sim-own.sh",
                     "sim-retire.sh", "sim-tidy.sh"):
            shutil.copy(os.path.join(_ROOT, "WatchApp", name), app / name)
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        events = tmp_path / "events"
        events.write_text("")
        runtimes = {"runtimes": [{
            "platform": "watchOS", "isAvailable": True, "version": "27.0",
            "identifier": self.RT, "supportedDeviceTypes": [
                {"name": n, "identifier": i} for n, i in self.MODELS]}]}
        devices = {self.RT: [(n, u, "Shutdown") for n, u in
                             (self.FACES if faces is None else faces)]}
        simctl = TestWatchSimulatorsAreChosenBySize._simctl(
            tmp_path, devices, events, runtimes=runtimes)
        (bin_dir / "xcrun").write_text(simctl.replace("#!/bin/bash\n", (
            '#!/bin/bash\n'
            'if [ "$1 $2 $3" = "xcresulttool export attachments" ]; then\n'
            '  out=$(printf "%s\\n" "$@" | grep -A1 -x -- --output-path | tail -1)\n'
            '  mkdir -p "$out"; echo png > "$out/a1.png"\n'
            '  echo \'[{"attachments": [{"exportedFileName": "a1.png",'
            ' "suggestedHumanReadableName": "screen.png"}]}]\' > "$out/manifest.json"\n'
            '  exit 0; fi\n'), 1))
        (bin_dir / "xcodebuild").write_text(
            '#!/bin/bash\n'
            'dest=$(printf "%%s\\n" "$@" | grep -m1 "^id=")\n'
            'case "$1" in\n'
            '  build-for-testing) echo build >> "%(e)s"; echo "** TEST BUILD SUCCEEDED **" ;;\n'
            '  test-without-building)\n'
            '    bundle=$(printf "%%s\\n" "$@" | grep -A1 -x -- -resultBundlePath | tail -1)\n'
            '    mkdir -p "$bundle"\n'
            '    echo "start $dest $(date +%%s)" >> "%(e)s"; sleep 2\n'
            '    echo "end $dest $(date +%%s)" >> "%(e)s"\n'
            '    if [ "$dest" = "id=$FAIL_UDID" ]; then echo "** TEST FAILED **"; exit 65; fi\n'
            '    echo "** TEST SUCCEEDED **" ;;\n'
            '  *) echo "unexpected: $1" >> "%(e)s"; exit 2 ;;\n'
            'esac\n' % {"e": events})
        for fake in bin_dir.iterdir():
            fake.chmod(0o755)
        env = dict(os.environ, PATH="%s:%s" % (bin_dir, os.environ["PATH"]),
                   TMPDIR=str(tmp_path), ALL_SIZES="1", SIM_LOCK_DIR=str(tmp_path / "locks"),
                   SIM_DEVICES_DIR=str(tmp_path / "Devices"))
        for key in ("SHOTS_PARALLEL", "ONLY_SIZE", "CONTENT_SIZE", "FAIL_UDID", "SIM_LOCK_WAIT",
                    "SIM_TURN_WAIT"):
            env.pop(key, None)
        if only is not None:
            env["ONLY_SIZE"] = only
        if parallel is not None:
            env["SHOTS_PARALLEL"] = str(parallel)
        if fail_udid:
            env["FAIL_UDID"] = fail_udid
        run = subprocess.run(["bash", str(app / "watch-shots.sh"), "testCaptureX"], env=env,
                             capture_output=True, text=True, timeout=60)
        lines = events.read_text().splitlines()
        spans = {}
        for line in lines:
            kind, dest, at = (line.split() + ["", ""])[:3]
            if kind in ("start", "end"):
                spans.setdefault(dest, {})[kind] = int(at)
        return run, lines, spans, app / "build" / "shots" / "testCaptureX"

    @staticmethod
    def _most_at_once(spans):
        times = sorted(t for s in spans.values() for t in (s["start"], s["end"]))
        return max(sum(1 for s in spans.values() if s["start"] <= t < s["end"]) for t in times)

    @pytest.mark.private_layout
    def test_one_build_and_two_faces_at_a_time(self, tmp_path):
        run, lines, spans, out = self._shots(tmp_path)
        assert run.returncode == 0, run.stdout + run.stderr
        assert lines.count("build") == 1, lines
        assert len(spans) == 4, spans
        assert self._most_at_once(spans) == 2, spans
        for size in ("40mm", "42mm", "46mm", "49mm"):
            assert (out / size / "screen.png").exists(), size

    @pytest.mark.private_layout
    def test_one_at_a_time_on_request(self, tmp_path):
        run, lines, spans, _ = self._shots(tmp_path, parallel=1)
        assert run.returncode == 0, run.stdout + run.stderr
        assert lines.count("build") == 1, lines
        assert self._most_at_once(spans) == 1, spans

    @pytest.mark.private_layout
    def test_a_failed_face_fails_the_run_and_keeps_every_picture(self, tmp_path):
        run, _, _, out = self._shots(tmp_path, fail_udid=self.FACES[1][1])
        assert run.returncode == 1
        assert "the test FAILED on Apple Watch Series 11 (42mm)" in run.stderr
        for size in ("40mm", "42mm", "46mm", "49mm"):
            assert (out / size / "screen.png").exists(), size

    @pytest.mark.private_layout
    def test_the_faces_are_the_shared_ones_given_back_switched_off(self, tmp_path):
        """Each face is the shared one of its size, held while the pictures
        are taken and then shut down and given back, so a flow waiting for
        it gets it; the lock folder is empty again at the end."""
        run, lines, spans, _ = self._shots(tmp_path)
        assert run.returncode == 0, run.stdout + run.stderr
        assert sorted(spans) == sorted("id=" + udid for _, udid in self.FACES), spans
        for _, udid in self.FACES:
            assert "simctl shutdown " + udid in lines, (udid, lines)
        assert not [p for p in (tmp_path / "locks").iterdir() if p.name.endswith(".lock")]

    @pytest.mark.private_layout
    def test_one_size_by_its_size_or_by_a_models_name(self, tmp_path):
        for only in ("40mm", "Apple Watch SE 3 (40mm)"):
            case = tmp_path / only.replace(" ", "_").replace("(", "").replace(")", "")
            case.mkdir()
            run, _, spans, out = self._shots(case, only=only)
            assert run.returncode == 0, run.stdout + run.stderr
            assert list(spans) == ["id=" + self.FACES[0][1]], (only, spans)
            assert (out / "40mm" / "screen.png").exists(), only

    @pytest.mark.private_layout
    def test_a_missing_face_is_made_on_the_newest_runtime(self, tmp_path):
        """No shared 42 mm yet: it is made from that size's model on the
        newest runtime (sim-own.sh), never looked for under a model name."""
        faces = [face for face in self.FACES if not face[0].endswith("42mm")]
        run, lines, spans, out = self._shots(tmp_path, faces=faces)
        assert run.returncode == 0, run.stdout + run.stderr
        assert "simctl create Tapproval Watch 42mm s11-42 " + self.RT in lines, lines
        assert (out / "42mm" / "screen.png").exists()


@pytest.mark.private_layout
def test_the_two_ci_workflows_share_their_test_steps():
    """helper/.github/workflows/tests.yml is copied verbatim into the public
    repo. Its Python steps must be the private workflow's, or the public
    repo tests something else than what shipped."""
    private = os.path.join(_ROOT, ".github", "workflows", "tests.yml")
    public = os.path.join(HELPER_DIR, ".github", "workflows", "tests.yml")
    if not os.path.isfile(private):
        pytest.skip("no private workflow in this layout")
    def python_steps(path, job="pytest"):
        """A job, without the line that says where it runs.

        It used to be "every line before shellcheck", which also covered
        the header and any job declared above pytest — so adding the
        CI_RUNNER switch (ci-runner.sh) made the two files differ in a way
        that says nothing about what the public repo tests. The matrix and
        the steps are what must match; the runner is deliberately private.
        """
        lines = open(path, encoding="utf-8").read().split("\n")
        start = lines.index("  %s:" % job)
        rest = lines[start + 1:]
        end = next((i for i, line in enumerate(rest)
                    if line.startswith("  ") and not line.startswith("   ")), len(rest))
        # The public matrix also names its hosts (Linux, Windows, macOS);
        # the private fallback runs on one, as the runner is private. So
        # is a span marked "hosts only": which image a host's job runs on
        # (Linux 3.9 on the image that still has it, 2026-11-15).
        kept, hosts_only = [], False
        for line in rest[:end]:
            if "# hosts only: begin" in line:
                hosts_only = True
            elif "# hosts only: end" in line:
                hosts_only = False
            elif not hosts_only:
                kept.append(line)
        assert not hosts_only, "a hosts-only span that never ends hides the rest"
        return [line for line in kept
                if "vars.CI_RUNNER" not in line and "runs-on:" not in line
                and not line.strip().startswith("needs:")
                and not line.strip().startswith("os: [")
                and "Every host the helper promises" not in line]
    assert python_steps(private) == python_steps(public)
    # The lint job too, by its run lines (comments may differ): the public
    # copy named two scripts by hand and ran no ruff at all, the shape the
    # private workflow had already banned (2026-10-14 tech-debt audit).
    def runs(path):
        return [line.strip() for line in python_steps(path, "shellcheck")
                if line.strip() and not line.lstrip().startswith("#")]
    assert runs(private) == runs(public)


@pytest.mark.private_layout
def test_the_public_pytest_ini_differs_only_where_it_must():
    """This file is copied verbatim into the public repo, where WatchApp/,
    sync-helper.sh and the CI tooling are not. Tests that need them carry
    @pytest.mark.private_layout, and helper/pytest.ini deselects that
    marker, so the public run says "deselected" where it used to say
    "skipped" for a reason nobody read. The two ini files may differ in
    testpaths (no WatchApp/asc over there) and in that one -m, nothing
    else — a marker registered in one only, or a deselect lost in the
    public copy, fails here instead of quietly changing what runs there."""
    private = os.path.join(_ROOT, "pytest.ini")
    public = os.path.join(_ROOT, "helper", "pytest.ini")
    if not os.path.isfile(public):
        pytest.skip("no helper/ in this layout")
    deselect = ' -m "not private_layout"'

    def lines(path):
        with open(path, encoding="utf-8") as handle:
            return [line.rstrip() for line in handle.read().splitlines()]

    mine, theirs = lines(private), lines(public)
    assert [line for line in theirs if deselect in line] == \
        ["addopts = -v" + deselect], "the public run must deselect private_layout"
    assert not [line for line in mine if "not private_layout" in line], \
        "the product repo runs every test"
    assert any(line.strip().startswith("private_layout:") for line in mine), \
        "the marker must be registered"

    def normalized(found):
        return [line.replace(deselect, "") for line in found
                if not line.startswith("testpaths")]

    assert normalized(mine) == normalized(theirs)


class TestTestsAfterAnAutoWrittenTest:
    """Under --quiet a test file is a LOW write, and pytest was a SAFE run,
    so a session could write test_x.py and run it with no human: any code
    at all. A guard read the audit log for that pair; a test run is now
    MEDIUM in itself, so it asks whatever was written before it."""

    def _policy(self, tmp_path):
        return {"mode": "enforce", "auto_allow_at_or_below": "LOW",
                "audit_log": str(tmp_path / "audit.jsonl")}

    def _run_tests(self, policy, session, command="pytest -q"):
        event = {"session_id": session, "tool_name": "Bash", "cwd": "/p",
                 "tool_input": {"command": command}}
        response, audit, _ = crc.build_response(event, policy)
        return _behavior(response), audit

    @pytest.mark.parametrize("command", [
        "pytest -q", "python3 -m pytest", "python -m unittest", "npm test",
        "yarn run test", "tox", "tox -e py", "nox", "py.test x", "uv run pytest",
        "cd sub && pytest", "env CI=1 pytest"])
    def test_a_test_run_asks_under_quiet(self, tmp_path, command):
        verdict, audit = self._run_tests(self._policy(tmp_path), "s1", command)
        assert verdict == "escalate"
        assert audit["tier"] == "MEDIUM"
        assert any(rule.endswith("runs-project-code") for rule in audit["rules"]), audit["rules"]

    def test_it_reads_no_audit_log(self, tmp_path):
        """The old guard read the log's tail on every Bash call. A missing
        log must change nothing now."""
        policy = dict(self._policy(tmp_path), audit_log=str(tmp_path / "nope" / "a.jsonl"))
        assert self._run_tests(policy, "s1")[0] == "escalate"

    def test_static_checkers_stay_read_only(self):
        for command in ("mypy .", "flake8 src"):
            assert crc.classify_bash(command)[0] == Risk.SAFE, command


class TestOurSimulatorsFollowTheNewestRuntime:
    """The scripts find their simulators by name, and one found on an older
    runtime was used for ever: after Xcode 27 every Tapproval simulator was
    still on watchOS 26.5, keeping 24 GB of 26.5 images alive (2026-10-17).
    sim-retire.sh deletes ours on any other runtime before the lookup."""

    DEVICES = {"devices": {
        "com.apple.CoreSimulator.SimRuntime.watchOS-26-5": [
            {"name": "Tapproval CI", "udid": "OLD-OFF", "state": "Shutdown"},
            {"name": "Tapproval CI", "udid": "OLD-ON", "state": "Booted"},
            {"name": "Tapproval CI 2", "udid": "OTHER", "state": "Shutdown"}],
        "com.apple.CoreSimulator.SimRuntime.watchOS-27-0": [
            {"name": "Tapproval CI", "udid": "CURRENT", "state": "Shutdown"}],
    }}

    def _retire(self, tmp_path, *args):
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        (tmp_path / "devices.json").write_text(json.dumps(self.DEVICES))
        log = tmp_path / "calls"
        (bin_dir / "xcrun").write_text(
            '#!/bin/bash\n'
            'case "$*" in\n'
            '  "simctl list devices -j") cat "%s" ;;\n'
            '  *) echo "$*" >> "%s" ;;\n'
            'esac\n' % (tmp_path / "devices.json", log))
        (bin_dir / "xcrun").chmod(0o755)
        run = subprocess.run(
            [os.path.join(_ROOT, "WatchApp", "sim-retire.sh"), *args],
            env=dict(os.environ, PATH="%s:%s" % (bin_dir, os.environ["PATH"])),
            capture_output=True, text=True, timeout=30)
        return run, (log.read_text().splitlines() if log.exists() else [])

    @pytest.mark.private_layout
    def test_only_ours_on_an_older_runtime_and_switched_off_is_deleted(self, tmp_path):
        run, calls = self._retire(tmp_path, "Tapproval CI",
                                  "com.apple.CoreSimulator.SimRuntime.watchOS-27-0")
        assert run.returncode == 0, run.stderr
        assert calls == ["simctl delete OLD-OFF"], calls  # not the booted one, not "CI 2", not 27.0

    @pytest.mark.private_layout
    def test_no_runtime_deletes_nothing(self, tmp_path):
        run, calls = self._retire(tmp_path, "Tapproval CI", "")
        assert run.returncode == 0 and calls == [], calls

    NEW = "com.apple.CoreSimulator.SimRuntime.watchOS-27-0"
    OLDER = "com.apple.CoreSimulator.SimRuntime.watchOS-26-5"
    OLD = "0000000A-0000-0000-0000-00000000000A"
    CURRENT = "0000000C-0000-0000-0000-00000000000C"

    def _own(self, tmp_path, devices, create=True):
        """sim-own.sh against a stand-in xcrun serving ``devices`` (runtime ->
        [(name, udid, state)]) and logging every create and delete."""
        import shutil
        app = tmp_path / "WatchApp"
        app.mkdir()
        for name in ("sim-own.sh", "sim-udid.sh", "sim-retire.sh"):
            shutil.copy(os.path.join(_ROOT, "WatchApp", name), app / name)
        listing = {"devices": {rt: [{"name": n, "udid": u, "state": st, "isAvailable": True}
                                    for n, u, st in sims] for rt, sims in devices.items()}}
        (tmp_path / "devices.json").write_text(json.dumps(listing))
        (tmp_path / "devices.txt").write_text("".join(
            "-- %s --\n" % rt + "".join("    %s (%s) (%s)\n" % sim for sim in sims)
            for rt, sims in devices.items()))
        log = tmp_path / "calls"
        log.write_text("")
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        made = 'echo "$*" >> "%s"; echo NEW-UDID' % log if create else "exit 1"
        (bin_dir / "xcrun").write_text(
            '#!/bin/bash\n'
            'case "$*" in\n'
            '  "simctl list -j devices available"|"simctl list devices -j") cat "%(d)s/devices.json" ;;\n'
            '  "simctl list devices available") cat "%(d)s/devices.txt" ;;\n'
            '  "simctl create "*) %(made)s ;;\n'
            '  "simctl delete "*) echo "$*" >> "%(log)s" ;;\n'
            '  *) exit 1 ;;\n'
            'esac\n' % {"d": tmp_path, "made": made, "log": log})
        (bin_dir / "xcrun").chmod(0o755)
        run = subprocess.run([str(app / "sim-own.sh"), "Tapproval CI", "devtype-46", self.NEW],
                             env=dict(os.environ, PATH="%s:%s" % (bin_dir, os.environ["PATH"])),
                             capture_output=True, text=True, timeout=30)
        return run, log.read_text().splitlines()

    @pytest.mark.private_layout
    def test_ours_on_the_newest_runtime_is_used_and_the_old_one_retired(self, tmp_path):
        run, calls = self._own(tmp_path, {
            self.OLDER: [("Tapproval CI", self.OLD, "Shutdown")],
            self.NEW: [("Tapproval CI", self.CURRENT, "Shutdown")]})
        assert run.returncode == 0 and run.stdout == self.CURRENT + "\n", run.stdout + run.stderr
        assert calls == ["simctl delete " + self.OLD], calls

    @pytest.mark.private_layout
    def test_one_is_made_before_the_old_one_goes(self, tmp_path):
        run, calls = self._own(tmp_path, {
            self.OLDER: [("Tapproval CI", self.OLD, "Shutdown")]})
        assert run.stdout == "NEW-UDID\n", run.stdout + run.stderr
        assert calls == ["simctl create Tapproval CI devtype-46 %s" % self.NEW,
                         "simctl delete " + self.OLD], calls
        assert "created a simulator of our own" in run.stderr

    @pytest.mark.private_layout
    def test_when_none_can_be_made_the_old_one_is_kept_and_used(self, tmp_path):
        """Retiring first left nothing of our own when making one failed."""
        run, calls = self._own(tmp_path, {
            self.OLDER: [("Tapproval CI", self.OLD, "Shutdown")]},
            create=False)
        assert run.stdout == self.OLD + "\n", run.stdout + run.stderr
        assert calls == [], "the only one we have was deleted: %s" % calls
        assert "kept Tapproval CI on its older runtime" in run.stderr

    @pytest.mark.private_layout
    def test_nothing_to_be_had_prints_nothing(self, tmp_path):
        run, calls = self._own(tmp_path, {self.NEW: [("Someone Else", "X", "Shutdown")]},
                               create=False)
        assert run.returncode == 0 and run.stdout == "", run.stdout
        assert calls == []

    @pytest.mark.private_layout
    def test_every_own_simulator_is_found_through_the_helper(self):
        """CI's watch, CI's iPhone and the flows: one helper, so a fix to the
        order is made once (2026-10-18)."""
        ci = open(os.path.join(_ROOT, "ci-local.sh"), encoding="utf-8").read()
        flows = open(os.path.join(_ROOT, "WatchApp", "watch-flows.sh"), encoding="utf-8").read()
        assert 'own_sim 46mm "$CI_SIM"' in ci and 'own_sim iPhone "$IOS_SIM"' in ci
        assert 'WatchApp/sim-own.sh "$2"' in ci and 'WatchApp/sim-shared.sh take "$1"' in ci
        assert './sim-own.sh "$own"' in flows and './sim-shared.sh take "$short"' in flows
        for script in (ci, flows):
            assert "simctl create" not in script
            assert "sim-retire.sh" not in script


@pytest.mark.private_layout
class TestFlowsShareOneSimulatorPerKind:
    """Each flow, and each session that set a prefix of its own, made
    simulators of its own per test name and face: "Tapproval Pill 40mm",
    "Tapproval Unattended Handoff 49mm", "KeepPlan Flows 40mm" ... 58 on
    2026-10-30, and with Tapmerge's about 10 GB a day (#1082). Now every
    hand-run flow takes the one simulator of its kind (sim-shared.sh), in
    turn; CI keeps its own. All against a stand-in xcrun that remembers
    what it made, never the real simctl."""

    RT = "com.apple.CoreSimulator.SimRuntime.watchOS-27-0"
    SCRIPTS = ("watch-flows.sh", "e2e-lib.sh", "sim-shared.sh", "sim-own.sh", "sim-udid.sh",
               "sim-retire.sh", "sim-runtime.sh", "sim-devtype.sh", "sim-tidy.sh", "stop-tree.sh",
               "sim-turn.sh")
    E2E = ("pill-e2e.sh", "place-e2e.sh", "tap-e2e.sh", "mark-e2e.sh", "codex-e2e.sh",
           "archive-e2e.sh")

    # A stand-in xcrun with a memory: what `simctl create` makes is listed
    # from then on, and every create, boot, shutdown, erase and delete is
    # written to the events file.
    XCRUN = r'''#!/usr/bin/env python3
import json, os, sys, uuid
here = os.environ["STUB_DIR"]
state_path = os.path.join(here, "devices.json")
state = json.load(open(state_path))
args = sys.argv[1:]
def log(line):
    with open(os.path.join(here, "events"), "a") as f:
        f.write(line + "\n")
def save():
    json.dump(state, open(state_path, "w"))
def find(udid):
    for devices in state["devices"].values():
        for d in devices:
            if d["udid"] == udid:
                return d
    return {}
if args[:3] == ["simctl", "list", "-j"] and args[3:4] == ["runtimes"]:
    print(open(os.path.join(here, "runtimes.json")).read())
elif args[:2] == ["simctl", "list"] and "-j" in args:
    print(json.dumps(state))
elif args[:2] == ["simctl", "list"]:
    for rt, devices in state["devices"].items():
        print("-- %s --" % rt)
        for d in devices:
            print("    %s (%s) (%s)" % (d["name"], d["udid"], d["state"]))
elif args[:2] == ["simctl", "create"]:
    name, devtype, rt = args[2:5]
    udid = str(uuid.uuid4()).upper()
    state["devices"].setdefault(rt, []).append(
        {"name": name, "udid": udid, "state": "Shutdown", "isAvailable": True})
    save()
    log("create %s" % name)
    print(udid)
elif args[:2] == ["simctl", "delete"]:
    for rt in state["devices"]:
        state["devices"][rt] = [d for d in state["devices"][rt] if d["udid"] != args[2]]
    save()
    log("delete %s" % args[2])
elif args[:2] == ["simctl", "boot"]:
    find(args[2])["state"] = "Booted"
    save()
    log("boot %s" % args[2])
elif args[:2] == ["simctl", "shutdown"]:
    find(args[2])["state"] = "Shutdown"
    save()
    log("shutdown %s" % args[2])
elif args[:2] == ["simctl", "erase"]:
    log("erase %s" % args[2])
elif args[:2] == ["simctl", "bootstatus"]:
    pass
else:
    sys.exit(1)
'''
    XCODEBUILD = r'''#!/bin/bash
dest=$(printf "%s\n" "$@" | grep -m1 "^id=")
case "$1" in
  build-for-testing) echo "** TEST BUILD SUCCEEDED **" ;;
  test-without-building) echo "test $dest" >> "$STUB_DIR/events"; echo "** TEST SUCCEEDED **" ;;
  *) exit 2 ;;
esac
'''

    def _mac(self, tmp_path, devices=None):
        """A WatchApp folder of the real scripts beside a stand-in Xcode;
        returns (app folder, environment, events file)."""
        app = tmp_path / "WatchApp"
        app.mkdir()
        for name in self.SCRIPTS + self.E2E + ("auto-update-e2e.sh",):
            source = os.path.join(_ROOT, "WatchApp", name)
            if os.path.exists(source):
                shutil.copy(source, app / name)
        stub = tmp_path / "stub"
        stub.mkdir()
        (stub / "runtimes.json").write_text(json.dumps(TestWatchSimulatorsAreChosenBySize.RUNTIMES))
        (stub / "devices.json").write_text(json.dumps({"devices": devices or {}}))
        (stub / "events").write_text("")
        for name, body in (("xcrun", self.XCRUN), ("xcodebuild", self.XCODEBUILD)):
            (stub / name).write_text(body)
            (stub / name).chmod(0o755)
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("GITHUB_", "FLOWS_", "FLOW_FACES", "ALL_SIZES", "SIM_"))
               and not k.endswith(("_SIM_PREFIX", "_FACE", "_KEEP_SIM"))}
        env.update(PATH="%s:%s" % (stub, os.environ["PATH"]), STUB_DIR=str(stub),
                   TMPDIR=str(tmp_path) + "/", SIM_LOCK_DIR=str(tmp_path / "locks"),
                   SIM_DEVICES_DIR=str(tmp_path / "Devices"), FLOWS_LOCK_WAIT="1",
                   SIM_LOCK_WAIT="1")
        return app, env, stub / "events"

    @staticmethod
    def _names(tmp_path):
        state = json.loads((tmp_path / "stub" / "devices.json").read_text())
        return sorted(d["name"] for devices in state["devices"].values() for d in devices)

    @staticmethod
    def _tested_on(events):
        return sorted(set(e.split("id=")[1] for e in events if e.startswith("test id=")))

    def test_two_flows_runs_under_different_names_get_the_same_two_simulators(self, tmp_path):
        """Sessions ran the flows as "KeepPlan Flows" and "E2E166 Flows" (both
        still on this Mac on 2026-10-31), each making two faces of its own."""
        app, env, events = self._mac(tmp_path)
        seen = []
        for prefix in ("KeepPlan Flows", "E2E166 Flows", None):
            run_env = dict(env)
            if prefix:
                run_env["FLOWS_SIM_PREFIX"] = prefix
            events.write_text("")
            run = subprocess.run(["bash", str(app / "watch-flows.sh")], env=run_env,
                                 capture_output=True, text=True, timeout=60)
            assert run.returncode == 0, run.stdout + run.stderr
            seen.append(self._tested_on(events.read_text().splitlines()))
        assert self._names(tmp_path) == ["Tapproval Watch 41mm", "Tapproval Watch 50mm"], \
            self._names(tmp_path)
        assert len(seen[0]) == 2 and seen[0] == seen[1] == seen[2], seen

    def test_every_e2e_script_takes_the_same_faces(self, tmp_path):
        """Each e2e script's own call, as the script writes it, run one after
        another: one simulator per face between them, not one per script."""
        app, env, events = self._mac(tmp_path)
        got = {}
        for script in self.E2E:
            text = (app / script).read_text()
            prefix = [line for line in text.splitlines() if line.startswith("PREFIX=")]
            call = next(line.strip() for line in text.splitlines()
                        if line.strip().startswith("e2e_pick_faces"))
            snippet = "\n".join(['set -uo pipefail', '. "%s/e2e-lib.sh" || exit 1' % app]
                                + prefix + [call, 'echo "${E2E_UDIDS[*]}"',
                                            'e2e_finish "" 1 /nonexistent'])
            run = subprocess.run(["bash", "-c", snippet], env=env, cwd=app,
                                 capture_output=True, text=True, timeout=60)
            assert run.returncode == 0, script + run.stdout + run.stderr
            got[script] = run.stdout.split()
        assert self._names(tmp_path) == ["Tapproval Watch 41mm", "Tapproval Watch 50mm"], \
            self._names(tmp_path)
        assert len(set(map(tuple, got.values()))) == 1, got
        assert not list((tmp_path / "locks").glob("*.lock")), "a run kept its simulator"

    def _take(self, app, env, kind="41mm", devtype="se4-41", holder=None, *extra, wait=None):
        run_env = dict(env)
        if wait is not None:
            run_env["SIM_LOCK_WAIT"] = str(wait)
        return subprocess.run(
            [str(app / "sim-shared.sh"), "take", kind, devtype, self.RT,
             str(holder or os.getpid()), *extra],
            env=run_env, capture_output=True, text=True, timeout=60)

    def test_a_flow_that_needs_a_clean_simulator_gets_it_erased(self, tmp_path):
        """The Auto-update flow wants a Keychain with no key but its own:
        it erased a simulator of its own; now it erases the shared one it
        holds, switched off first, rather than making one."""
        app, env, events = self._mac(tmp_path)
        plain = self._take(app, env)
        assert plain.returncode == 0, plain.stderr
        udid = plain.stdout.strip()
        assert not any(e.startswith("erase") for e in events.read_text().splitlines())
        subprocess.run([str(app / "sim-shared.sh"), "give", "41mm", str(os.getpid())],
                       env=env, check=True)
        events.write_text("")
        clean = self._take(app, env, "41mm", "se4-41", None, "clean")
        assert clean.returncode == 0 and clean.stdout.strip() == udid, clean.stderr
        assert events.read_text().splitlines() == ["shutdown " + udid, "erase " + udid]
        assert self._names(tmp_path) == ["Tapproval Watch 41mm"]
        auto = (app / "auto-update-e2e.sh").read_text()
        assert re.search(r'sim-shared\.sh take "\$short" .* \$\$ clean\)', auto), \
            "auto-update-e2e.sh no longer asks for an erased simulator"
        assert "sim-own.sh" not in auto

    def test_a_second_flow_waits_its_turn_and_then_gets_the_same_one(self, tmp_path):
        app, env, events = self._mac(tmp_path)
        first = subprocess.Popen(["sleep", "300"])
        second = subprocess.Popen(["sleep", "300"])
        try:
            udid = self._take(app, env, holder=first.pid).stdout.strip()
            assert udid
            events.write_text("")
            waiting = subprocess.Popen(
                [str(app / "sim-shared.sh"), "take", "41mm", "se4-41", self.RT, str(second.pid)],
                env=dict(env, SIM_LOCK_WAIT="30"), stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True)
            time.sleep(2)
            assert waiting.poll() is None, "it did not wait: %s" % (waiting.communicate(),)
            assert events.read_text() == "", "it touched the simulator in use"
            subprocess.run([str(app / "sim-shared.sh"), "give", "41mm", str(first.pid)],
                           env=env, check=True)
            out, err = waiting.communicate(timeout=30)
            assert waiting.returncode == 0 and out.strip() == udid, err
            assert "waiting for Tapproval Watch 41mm" in err
            lock = tmp_path / "locks" / "Tapproval-Watch-41mm.lock"
            assert (lock / "pid").read_text().strip() == str(second.pid)
        finally:
            first.kill()
            second.kill()

    def test_a_simulator_still_in_use_is_refused_and_left_alone(self, tmp_path):
        app, env, events = self._mac(tmp_path)
        holder = subprocess.Popen(["sleep", "300"])
        try:
            assert self._take(app, env, holder=holder.pid).returncode == 0
            events.write_text("")
            busy = self._take(app, env, "41mm", "se4-41", None, "clean", wait=1)
            assert busy.returncode == 3 and "in use" in busy.stderr, busy.stderr
            assert busy.stdout == "" and events.read_text() == "", events.read_text()
            lock = tmp_path / "locks" / "Tapproval-Watch-41mm.lock"
            assert (lock / "pid").read_text().strip() == str(holder.pid)
            # Giving back is the holder's alone.
            subprocess.run([str(app / "sim-shared.sh"), "give", "41mm", str(os.getpid())],
                           env=env, check=True)
            assert lock.is_dir(), "another flow freed a simulator it did not hold"
        finally:
            holder.kill()

    def test_a_simulator_whose_flow_is_gone_is_taken_over(self, tmp_path):
        app, env, _ = self._mac(tmp_path)
        gone = subprocess.Popen(["true"])
        gone.wait()
        assert self._take(app, env, holder=gone.pid).returncode == 0
        again = self._take(app, env)
        assert again.returncode == 0 and again.stdout.strip(), again.stderr

    def test_two_flows_never_both_take_over_a_dead_flows_simulator(self, tmp_path):
        """A lock whose flow is gone used to be cleared check-then-remove:
        two waiters both saw the dead holder, the first removed it and took
        the simulator, and the second then removed the first's new lock and
        took it too, so two flows installed onto one simulator (review of
        2026-11-01). However many arrive at once, one gets it."""
        app, env, _ = self._mac(tmp_path)
        lock = tmp_path / "locks" / "Tapproval-Watch-41mm.lock"
        holders = [subprocess.Popen(["sleep", "300"]) for _ in range(8)]
        try:
            for attempt in range(8):
                gone = subprocess.Popen(["true"])
                gone.wait()
                if lock.exists():
                    shutil.rmtree(lock)
                lock.mkdir(parents=True)
                (lock / "pid").write_text("%d\n" % gone.pid)
                waiters = [subprocess.Popen(
                    [str(app / "sim-shared.sh"), "take", "41mm", "se4-41", self.RT,
                     str(h.pid)], env=dict(env, SIM_LOCK_WAIT="1"),
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    for h in holders]
                won = [w for w in waiters if w.wait(timeout=60) == 0]
                assert len(won) == 1, "attempt %d: %d flows took the simulator at once" % (
                    attempt, len(won))
                kept = (lock / "pid").read_text().strip()
                assert kept in {str(h.pid) for h in holders}, kept
                assert not list((tmp_path / "locks").glob("*.reap")), "a reap was left behind"
        finally:
            for h in holders:
                h.kill()

    @staticmethod
    def _started(pid):
        out = subprocess.run(["ps", "-o", "lstart=", "-p", str(pid)],
                             capture_output=True, text=True,
                             env=dict(os.environ, LC_ALL="C", TZ="UTC")).stdout
        return " ".join(out.split())

    def test_a_reused_process_number_does_not_hold_a_simulator(self, tmp_path):
        """A lock names its holder by process number and start time: macOS
        hands a dead flow's number to some later process, and the number
        alone kept the simulator held for SIM_LOCK_WAIT, half an hour (#1087)."""
        app, env, _ = self._mac(tmp_path)
        stranger = subprocess.Popen(["sleep", "300"])
        try:
            lock = tmp_path / "locks" / "Tapproval-Watch-41mm.lock"
            lock.mkdir(parents=True)
            (lock / "pid").write_text("%d\n" % stranger.pid)
            (lock / "start").write_text("Mon Jan  1 00:00:00 2001\n")
            took = self._take(app, env, wait=2)
            assert took.returncode == 0 and took.stdout.strip(), took.stderr
            assert (lock / "pid").read_text().strip() == str(os.getpid())
            assert (lock / "start").read_text().strip() == self._started(os.getpid())
        finally:
            stranger.kill()

    def test_a_live_holder_with_its_own_start_time_is_still_waited_for(self, tmp_path):
        app, env, events = self._mac(tmp_path)
        holder = subprocess.Popen(["sleep", "300"])
        try:
            assert self._take(app, env, holder=holder.pid).returncode == 0
            lock = tmp_path / "locks" / "Tapproval-Watch-41mm.lock"
            assert (lock / "start").read_text().strip() == self._started(holder.pid)
            events.write_text("")
            busy = self._take(app, env, wait=1)
            assert busy.returncode == 3 and "in use" in busy.stderr, busy.stderr
            assert busy.stdout == "" and events.read_text() == "", events.read_text()
            assert (lock / "pid").read_text().strip() == str(holder.pid)
        finally:
            holder.kill()

    def test_a_holder_started_in_another_language_is_still_waited_for(self, tmp_path):
        """ps writes a start time in the reader's language and time zone. A
        flow from a shell wrote "Wed 25 Nov", one from the CI service read
        "Wed Nov 25", took the holder for gone and took its simulator (the
        same fault as the Mac's turn, 25 November)."""
        app, env, _ = self._mac(tmp_path)
        holder = subprocess.Popen(["sleep", "300"])
        try:
            took = self._take(app, dict(env, LC_ALL="en_GB.UTF-8", LANG="en_GB.UTF-8",
                                        TZ="Pacific/Auckland"), holder=holder.pid)
            assert took.returncode == 0, took.stderr
            busy = self._take(app, dict(env, LC_ALL="C", LANG="C", TZ="UTC"), wait=1)
            assert busy.returncode == 3, "a live holder's simulator was taken: " + busy.stderr
            lock = tmp_path / "locks" / "Tapproval-Watch-41mm.lock"
            assert (lock / "pid").read_text().strip() == str(holder.pid)
        finally:
            holder.kill()

    def _own(self, app, env, name, **more):
        return subprocess.run([str(app / "sim-own.sh"), name, "se4-41", self.RT],
                              env=dict(env, **more), capture_output=True, text=True, timeout=60)

    def test_a_name_of_a_sessions_own_is_refused_and_nothing_is_made(self, tmp_path):
        """A Codex session made "Tapproval Switcher 40mm 20261031" and its 49 mm
        twin on 2026-10-31, the day after #1084, by calling sim-own.sh with a
        name of its own. Only the shared names and CI's are made."""
        app, env, events = self._mac(tmp_path)
        for name in ("Tapproval Switcher 40mm 20261031", "KeepPlan Flows 41mm",
                     "Tapproval Watch 41mm 2", "Tapproval Watch", "Tapproval iPhone 2",
                     "Tapproval Pill 40mm"):
            run = self._own(app, env, name)
            assert run.returncode != 0 and run.stdout == "", name + run.stdout + run.stderr
            assert "sim-shared.sh take" in run.stderr, run.stderr
        assert self._names(tmp_path) == [] and events.read_text() == "", events.read_text()

    def test_the_shared_names_and_cis_are_still_made(self, tmp_path):
        app, env, _ = self._mac(tmp_path)
        names = ["Tapproval Watch 41mm", "Tapproval iPhone", "Tapproval CI",
                 "Tapproval CI Flows 50mm", "Tapproval CI iPhone"]
        for name in names:
            run = self._own(app, env, name)
            assert run.returncode == 0 and run.stdout.strip(), name + run.stderr
            assert "WARNING" not in run.stderr, run.stderr
        assert self._names(tmp_path) == sorted(names)

    def test_a_deliberate_one_off_needs_the_escape_hatch_and_is_warned(self, tmp_path):
        app, env, _ = self._mac(tmp_path)
        run = self._own(app, env, "Tapproval Repro 41mm", SIM_OWN_ANY_NAME="1")
        assert run.returncode == 0 and run.stdout.strip(), run.stderr
        assert "WARNING" in run.stderr and "14 days" in run.stderr, run.stderr
        assert self._names(tmp_path) == ["Tapproval Repro 41mm"]

    def test_an_iphone_and_each_face_are_named_by_kind(self, tmp_path):
        app, env, _ = self._mac(tmp_path)
        for kind in ("iPhone", "40mm", "49mm"):
            run = subprocess.run([str(app / "sim-shared.sh"), "name", kind], env=env,
                                 capture_output=True, text=True, check=True)
            assert run.stdout.strip() == ("Tapproval iPhone" if kind == "iPhone"
                                          else "Tapproval Watch " + kind)
        bad = subprocess.run([str(app / "sim-shared.sh"), "name", "Pill 40mm"], env=env,
                             capture_output=True, text=True)
        assert bad.returncode == 2

    def test_ci_keeps_its_own_faces(self, tmp_path):
        """The runner on this Mac uses "Tapproval CI Flows NNmm", found or made
        by name and never queued behind a run by hand."""
        app, env, _ = self._mac(tmp_path)
        run = subprocess.run(["bash", str(app / "watch-flows.sh")],
                             env=dict(env, FLOWS_SIM_PREFIX="Tapproval CI Flows"),
                             capture_output=True, text=True, timeout=60)
        assert run.returncode == 0, run.stdout + run.stderr
        assert self._names(tmp_path) == ["Tapproval CI Flows 41mm", "Tapproval CI Flows 50mm"]
        # Nothing is left there but the line for the Mac's turn, empty: no
        # simulator's lock, no turn, no ticket (sim-turn.sh's folder "queue").
        left = [str(p.relative_to(tmp_path)) for p in (tmp_path / "locks").rglob("*")]
        assert left in ([], ["locks/queue"]), left

    def test_no_script_names_a_simulator_per_test(self):
        """The way back to 58: a per-script name, or a prefix a session can set."""
        for path in glob.glob(os.path.join(_ROOT, "WatchApp", "*.sh")):
            text = open(path, encoding="utf-8").read()
            name = os.path.basename(path)
            assert not re.search(r"sim-own\.sh \"Tapproval", text), name
            if name != "watch-flows.sh":   # CI's own prefix, honoured only with "CI" in it
                assert "_SIM_PREFIX" not in text, name


@pytest.mark.private_layout
class TestOneSimulatorRunAtATimeOnThisMac:
    """Each project took turns with itself; nothing made Tapproval's CI,
    Tapmerge's CI and the runs sessions start by hand wait for one another.
    On 2026-11-12 three ran at once: six simulators on a 24 GB Mac, runs of
    twenty minutes that took two hours, and a pull request failed twice by
    a test that only ran out of time. Now every run that uses a simulator
    waits for one turn, the Mac's (WatchApp/sim-turn.sh), and a simulator
    left on by a run that was killed is switched off by the next to take
    it. Against stand-in Xcode tools; never the real turn."""

    TURN = os.path.join(_ROOT, "WatchApp", "sim-turn.sh")

    def _turn(self, tmp_path, *args, wait=None, **popen):
        env = dict(os.environ, SIM_TURN_DIR=str(tmp_path / "turn"), SIM_TURN_POLL="1")
        if wait is not None:
            env["SIM_TURN_WAIT"] = str(wait)
        if popen:
            return subprocess.Popen(["bash", self.TURN, *map(str, args)], env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return subprocess.run(["bash", self.TURN, *map(str, args)], env=env,
                              capture_output=True, text=True, timeout=60)

    @pytest.mark.parametrize("missing_start", [False, True])
    def test_a_holder_we_cannot_signal_keeps_its_turn(self, tmp_path, missing_start):
        holder = subprocess.Popen(["sleep", "300"])
        try:
            assert self._turn(tmp_path, "take", holder.pid, "another account").returncode == 0
            # A standard CI account cannot signal the personal account.
            # Inject EPERM independently of the test machine's current UID.
            env = dict(os.environ, SIM_TURN_DIR=str(tmp_path / "turn"), SIM_TURN_WAIT="1")
            if missing_start:
                env["PATH"] = self._ps_that_cannot_read(tmp_path, holder.pid)
            run = subprocess.run(["bash", "-c",
                                  'kill() { return 1; }; export -f kill; exec bash "$@"',
                                  "denied-signal", self.TURN, "take", str(os.getpid()), "CI"],
                                 env=env, capture_output=True, text=True, timeout=15)
            assert run.returncode == 3, run.stdout + run.stderr
            assert self._turn(tmp_path, "who").stdout.strip() == "another account (pid %d)" % holder.pid
        finally:
            holder.kill()
            holder.wait()

    def test_a_second_run_waits_for_the_first_and_says_for_whom(self, tmp_path):
        first = subprocess.Popen(["sleep", "300"])
        second = subprocess.Popen(["sleep", "300"])
        try:
            assert self._turn(tmp_path, "take", first.pid, "Tapmerge's CI").returncode == 0
            assert self._turn(tmp_path, "who").stdout.strip() == \
                "Tapmerge's CI (pid %d)" % first.pid
            waiting = self._turn(tmp_path, "take", second.pid, "the flows", wait=30, background=True)
            time.sleep(3)
            assert waiting.poll() is None, "it did not wait: %s" % (waiting.communicate(),)
            # Giving back is the holder's alone.
            self._turn(tmp_path, "give", second.pid)
            assert self._turn(tmp_path, "who").stdout.strip().startswith("Tapmerge's CI")
            self._turn(tmp_path, "give", first.pid)
            _, err = waiting.communicate(timeout=30)
            assert waiting.returncode == 0, err
            assert "waiting for a turn" in err and "Tapmerge's CI has it" in err, err
            assert self._turn(tmp_path, "who").stdout.strip() == "the flows (pid %d)" % second.pid
        finally:
            first.kill()
            second.kill()

    def test_a_turn_still_taken_is_refused_and_left_alone(self, tmp_path):
        holder = subprocess.Popen(["sleep", "300"])
        try:
            assert self._turn(tmp_path, "take", holder.pid, "a long run").returncode == 0
            late = self._turn(tmp_path, "take", os.getpid(), "me", wait=2)
            assert late.returncode == 3 and "still in use by a long run" in late.stderr, late.stderr
            assert self._turn(tmp_path, "who").stdout.strip().startswith("a long run")
        finally:
            holder.kill()

    def test_a_turn_whose_run_is_gone_is_taken_over(self, tmp_path):
        gone = subprocess.Popen(["sleep", "300"])
        assert self._turn(tmp_path, "take", gone.pid, "a killed run").returncode == 0
        gone.kill()
        gone.wait()
        assert self._turn(tmp_path, "who").stdout == "", "a dead run still has the turn"
        again = self._turn(tmp_path, "take", os.getpid(), "the next run", wait=10)
        assert again.returncode == 0, again.stderr
        assert self._turn(tmp_path, "who").stdout.strip() == "the next run (pid %d)" % os.getpid()

    def _ps_that_cannot_read(self, tmp_path, pid):
        """A PATH whose ps fails for ``pid`` alone, as ps does for a moment
        on a Mac under load, and is the real one for every other."""
        bin_ = tmp_path / "bin"
        bin_.mkdir()
        (bin_ / "ps").write_text(
            '#!/bin/bash\nfor a in "$@"; do [ "$a" = "%d" ] && exit 1; done\n'
            'exec /bin/ps "$@"\n' % pid)
        os.chmod(bin_ / "ps", 0o755)
        return "%s%s%s" % (bin_, os.pathsep, os.environ["PATH"])

    def test_a_holder_ps_cannot_read_for_a_moment_keeps_its_turn(self, tmp_path, monkeypatch):
        """2026-11-14 review: a ps that failed once read as "the holder is
        gone", and the next run took the turn from a run still going.
        Only a process that is gone, or one started at another time, has
        lost it (as sim-shared.sh's holding() already had it)."""
        holder = subprocess.Popen(["sleep", "300"])
        try:
            assert self._turn(tmp_path, "take", holder.pid, "a run still going").returncode == 0
            monkeypatch.setenv("PATH", self._ps_that_cannot_read(tmp_path, holder.pid))
            late = self._turn(tmp_path, "take", os.getpid(), "me", wait=2)
            assert late.returncode == 3, "took a live run's turn: %s" % late.stderr
            assert "still in use by a run still going" in late.stderr, late.stderr
            assert self._turn(tmp_path, "who").stdout.strip() == \
                "a run still going (pid %d)" % holder.pid
        finally:
            holder.kill()

    def test_a_process_number_given_to_a_later_process_is_not_the_holder(self, tmp_path):
        """macOS hands a dead run's number on: alive, but started at another time."""
        later = subprocess.Popen(["sleep", "300"])
        try:
            (tmp_path / "turn").mkdir()
            os.symlink("%d@Thu Jan  1 00:00:00 1970|a dead run" % later.pid,
                       tmp_path / "turn" / "turn")
            assert self._turn(tmp_path, "who").stdout == ""
            again = self._turn(tmp_path, "take", os.getpid(), "the next run", wait=10)
            assert again.returncode == 0, again.stderr
        finally:
            later.kill()

    def test_however_many_arrive_at_a_dead_runs_turn_one_gets_it(self, tmp_path):
        gone = subprocess.Popen(["true"])
        holders = [subprocess.Popen(["sleep", "300"]) for _ in range(6)]
        try:
            assert self._turn(tmp_path, "take", os.getpid(), "x").returncode == 0
            self._turn(tmp_path, "give", os.getpid())
            gone.wait()
            # A lock left by a process that is gone, as a kill -9 leaves it.
            os.symlink("%d@Thu Jan  1 00:00:00 1970|a dead run" % gone.pid,
                       tmp_path / "turn" / "turn")
            takers = [self._turn(tmp_path, "take", h.pid, "run %d" % n, wait=2, background=True)
                      for n, h in enumerate(holders)]
            codes = [t.wait(timeout=30) for t in takers]
            assert sorted(codes) == [0, 3, 3, 3, 3, 3], codes
        finally:
            for h in holders:
                h.kill()

    def test_a_lock_that_went_between_two_looks_is_not_cleared(self, tmp_path):
        """The lock is there when a waiter tries to make its own, and gone
        when it reads whose it is. The waiter then took "no lock" for a dead
        run's, and its clearing removed the lock another waiter had made in
        between: two runs each had the turn (CI, 2026-11-15; 16 rounds of
        150 with staggered waiters). Nothing is cleared when nothing was
        seen. Stand-in `ln` and `rm`: the first `ln` fails as if a lock were
        there, and any `rm` leaves a mark."""
        tools = tmp_path / "tools"
        tools.mkdir()
        # Both look at the lock only ("…/turn"): a waiter also makes and
        # removes its own place in the line, which is not the lock.
        (tools / "ln").write_text(
            '#!/bin/bash\ncase "${@: -1}" in */turn)\n'
            '  if [ ! -e "$MARKS/first-ln" ]; then : > "$MARKS/first-ln"; exit 1; fi ;;\nesac\n'
            'exec /bin/ln "$@"\n')
        (tools / "rm").write_text(
            '#!/bin/bash\ncase "${@: -1}" in */turn) : > "$MARKS/rm-called" ;; esac\n'
            'exec /bin/rm "$@"\n')
        for tool in ("ln", "rm"):
            os.chmod(tools / tool, 0o755)
        holder = subprocess.Popen(["sleep", "300"])
        try:
            run = subprocess.run(
                ["bash", self.TURN, "take", str(holder.pid), "a run"],
                env=dict(os.environ, SIM_TURN_DIR=str(tmp_path / "turn"), SIM_TURN_POLL="1",
                         SIM_TURN_WAIT="5", MARKS=str(tmp_path),
                         PATH="%s%s%s" % (tools, os.pathsep, os.environ["PATH"])),
                capture_output=True, text=True, timeout=60)
            assert run.returncode == 0, run.stderr
            assert (tmp_path / "first-ln").exists(), "the stand-in ln was not used"
            assert not (tmp_path / "rm-called").exists(), "it cleared a lock it never saw"
            assert self._turn(tmp_path, "who").stdout.strip() == "a run (pid %d)" % holder.pid
        finally:
            holder.kill()

    # First come, first served. The turn had no line: when a run ended,
    # whichever waiter happened to look first got the Mac. On 2026-11-17 a
    # Tapmerge run waited 40 minutes behind "ci-local.sh watch", then
    # "ci-local.sh native", which came later, went in ahead of it, and the
    # Tapmerge run failed with its tests NOT RUN. Like a shop counter with
    # no ticket numbers. Now each waiter takes a ticket (the folder
    # "queue"), and the oldest goes next.

    def _waiter(self, tmp_path, pid, what, poll, first=False, since=None, own_group=False):
        """A `take` left waiting in the background, once it says it waits."""
        env = dict(os.environ, SIM_TURN_DIR=str(tmp_path / "turn"), SIM_TURN_POLL=str(poll),
                   SIM_TURN_WAIT="60")
        env.pop("SIM_TURN_FIRST", None)
        env.pop("SIM_TURN_SINCE", None)
        if first:
            env["SIM_TURN_FIRST"] = "1"
        if since is not None:
            env["SIM_TURN_SINCE"] = str(since)
        proc = subprocess.Popen(
            ["bash", self.TURN, "take", str(pid), what],
            env=env, start_new_session=own_group,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert "waiting for a turn" in proc.stderr.readline()
        return proc

    def test_the_run_that_waited_longest_goes_next(self, tmp_path):
        holder, first, second = (subprocess.Popen(["sleep", "300"]) for _ in range(3))
        early = late = None
        try:
            assert self._turn(tmp_path, "take", holder.pid, "the run that has it").returncode == 0
            # The first to arrive looks rarely, the second all the time:
            # without a line the second is at the door when it opens.
            early = self._waiter(tmp_path, first.pid, "came first", poll=4)
            time.sleep(1.1)  # tickets are told apart by the second
            late = self._waiter(tmp_path, second.pid, "came second", poll=1)
            time.sleep(1.5)
            self._turn(tmp_path, "give", holder.pid)
            assert early.wait(timeout=30) == 0
            assert self._turn(tmp_path, "who").stdout.strip() == "came first (pid %d)" % first.pid
            assert late.poll() is None, "the run that came second did not go on waiting"
            self._turn(tmp_path, "give", first.pid)
            assert late.wait(timeout=30) == 0
            assert self._turn(tmp_path, "who").stdout.strip() == \
                "came second (pid %d)" % second.pid
            assert os.listdir(tmp_path / "turn" / "queue") == [], \
                "a run that got its turn kept its ticket"
        finally:
            for proc in (early, late, holder, first, second):
                if proc is not None:
                    proc.kill()
                    proc.communicate()

    def test_mains_ci_goes_to_the_front_of_the_line(self, tmp_path):
        """#1513: main's run waited behind Tapmerge and runs by hand until
        its hour ran out, and main read red for nothing. Its ticket goes
        first, but the run that has the turn keeps it."""
        holder, waiting, main = (subprocess.Popen(["sleep", "300"]) for _ in range(3))
        early = late = None
        try:
            assert self._turn(tmp_path, "take", holder.pid, "Tapmerge's CI").returncode == 0
            early = self._waiter(tmp_path, waiting.pid, "a run by hand", poll=1)
            time.sleep(1.1)
            late = self._waiter(tmp_path, main.pid, "main's CI", poll=4, first=True)
            names = sorted(os.listdir(tmp_path / "turn" / "queue"))
            assert names[0].startswith("0."), names
            time.sleep(1.5)
            assert self._turn(tmp_path, "who").stdout.strip() == \
                "Tapmerge's CI (pid %d)" % holder.pid, "main's run took a turn that was held"
            self._turn(tmp_path, "give", holder.pid)
            assert late.wait(timeout=30) == 0
            assert self._turn(tmp_path, "who").stdout.strip() == "main's CI (pid %d)" % main.pid
            assert early.poll() is None, "the run that came first went ahead of main's"
            self._turn(tmp_path, "give", main.pid)
            assert early.wait(timeout=30) == 0
        finally:
            for proc in (early, late, holder, waiting, main):
                if proc is not None:
                    proc.kill()
                    proc.communicate()

    def test_a_run_is_placed_by_when_it_began_not_by_when_it_was_ready(self, tmp_path):
        """ci-local.sh asks for its turn only once its Python tests are
        done, seven to nine minutes in, and a run that came to the Mac
        meanwhile stood ahead of it. SIM_TURN_SINCE gives its ticket the
        second it began. The turn is never held while it is not ready."""
        holder, quick, began_first = (subprocess.Popen(["sleep", "300"]) for _ in range(3))
        began = int(time.time()) - 400
        early = late = None
        try:
            assert self._turn(tmp_path, "take", holder.pid, "the run that has it").returncode == 0
            early = self._waiter(tmp_path, quick.pid, "asked first", poll=1)
            late = self._waiter(tmp_path, began_first.pid, "began first", poll=4, since=began)
            names = sorted(os.listdir(tmp_path / "turn" / "queue"))
            assert names[0].startswith("%d." % began), names
            time.sleep(1.5)
            self._turn(tmp_path, "give", holder.pid)
            assert late.wait(timeout=30) == 0
            assert early.poll() is None, "the run that began later went ahead"
            self._turn(tmp_path, "give", began_first.pid)
            assert early.wait(timeout=30) == 0
        finally:
            for proc in (early, late, holder, quick, began_first):
                if proc is not None:
                    proc.kill()
                    proc.communicate()

    @pytest.mark.parametrize("since", ["", "0", "000", "soon", "-5", "99999999999"])
    def test_a_start_time_that_cannot_be_true_is_no_way_to_the_front(self, tmp_path, since):
        """Number 0 is main's alone (#1513); anything else unreadable, or
        still to come, stands where it arrived."""
        holder, waiting = (subprocess.Popen(["sleep", "300"]) for _ in range(2))
        proc = None
        before = int(time.time())
        try:
            assert self._turn(tmp_path, "take", holder.pid, "the run that has it").returncode == 0
            proc = self._waiter(tmp_path, waiting.pid, "a run", poll=1, since=since)
            (name,) = os.listdir(tmp_path / "turn" / "queue")
            assert before <= int(name.split(".")[0]) <= time.time(), name
        finally:
            for one in (proc, holder, waiting):
                if one is not None:
                    one.kill()
                    one.communicate()

    def test_ci_local_says_when_it_began(self):
        (ci,) = _ci_files("ci-local.sh")
        assert 'SIM_TURN_SINCE="$BEGAN" WatchApp/sim-turn.sh take $$' in ci
        assert ci.index("BEGAN=$(date +%s)") < ci.index("uvx --quiet --python"), "noted before any work"
        assert "export SIM_TURN_SINCE" not in ci, "it would leak into the suite's own tests"

    def test_only_a_push_to_main_goes_first(self):
        """The front of the line is main's alone (#1513): a pull request,
        the weekly run and a release branch take a ticket like anyone."""
        flow = open(os.path.join(_ROOT, ".github", "workflows", "tests.yml"),
                    encoding="utf-8").read()
        assert flow.count("SIM_TURN_FIRST") == 1, "set in more than one place"
        line = next(row for row in flow.splitlines() if "SIM_TURN_FIRST:" in row)
        assert "github.event_name == 'push'" in line and \
            "github.ref == 'refs/heads/main'" in line, line
        mini = flow[flow.index("\n  mini:"):flow.index("\n  pytest:")]
        assert "SIM_TURN_FIRST" in mini, "set outside the job that waits for the simulators"

    @pytest.mark.parametrize("inflight_lock", [False, True])
    def test_a_waiter_that_is_gone_does_not_hold_up_the_line(self, tmp_path, monkeypatch,
                                                           inflight_lock):
        release = tmp_path / "release-ln"
        if inflight_lock:
            # Stop the first waiter's second lock attempt inside ln. Killing
            # only its shell leaves that child able to take the released turn
            # for the still-live holder, so the next waiter times out (#476).
            tools = tmp_path / "tools"
            tools.mkdir()
            (tools / "ln").write_text(
                '#!/bin/bash\ncase "${@: -1}" in */turn)\n'
                '  case "$2" in *"|came first")\n'
                '    if [ -e "$MARKS/first-attempt" ]; then\n'
                '      : > "$MARKS/ln-started"\n'
                '      while [ ! -e "$MARKS/release-ln" ]; do sleep 0.1; done\n'
                '    fi\n'
                '    : > "$MARKS/first-attempt" ;;\n'
                '  esac ;;\nesac\nexec /bin/ln "$@"\n')
            os.chmod(tools / "ln", 0o755)
            monkeypatch.setenv("PATH", "%s%s%s" % (tools, os.pathsep, os.environ["PATH"]))
            monkeypatch.setenv("MARKS", str(tmp_path))
        holder, first, second = (subprocess.Popen(["sleep", "300"]) for _ in range(3))
        early = late = None
        try:
            assert self._turn(tmp_path, "take", holder.pid, "the run that has it").returncode == 0
            early = self._waiter(tmp_path, first.pid, "came first", poll=1, own_group=True,
                                 since=int(time.time()) - 60)
            if inflight_lock:
                _wait_until(lambda: (tmp_path / "ln-started").exists(),
                            what="the cancelled waiter's in-flight lock attempt")
            # Kill its entire private group: an orphaned ln could otherwise
            # acquire the turn after this shell dies. No EXIT trap runs, so
            # the stale ticket is still left for the next waiter to remove.
            os.killpg(early.pid, signal.SIGKILL)
            # EOF proves that children have stopped too, before releasing the
            # holder's turn. A surviving ln keeps these pipes open.
            early.communicate(timeout=30)
            early = None
            # Inspect the dead ticket before starting its successor: a live
            # successor may already have reaped it by the time we look.
            assert len(os.listdir(tmp_path / "turn" / "queue")) == 1, \
                "the killed waiter left no ticket to test with"
            late = self._waiter(tmp_path, second.pid, "came second", poll=1)
            self._turn(tmp_path, "give", holder.pid)
            assert late.wait(timeout=30) == 0
            assert self._turn(tmp_path, "who").stdout.strip() == \
                "came second (pid %d)" % second.pid
            assert os.listdir(tmp_path / "turn" / "queue") == [], \
                "the dead waiter or its successor kept a ticket"
        finally:
            release.touch()
            if early is not None:
                try:
                    os.killpg(early.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            for proc in (early, late, holder, first, second):
                if proc is not None:
                    proc.kill()
                    proc.communicate()

    def test_a_run_that_gives_up_waiting_leaves_the_line(self, tmp_path):
        holder = subprocess.Popen(["sleep", "300"])
        try:
            assert self._turn(tmp_path, "take", holder.pid, "the run that has it").returncode == 0
            assert self._turn(tmp_path, "take", os.getpid(), "no patience", wait=1).returncode == 3
            assert os.listdir(tmp_path / "turn" / "queue") == [], \
                "a run that gave up kept its place in the line"
        finally:
            holder.kill()

    def test_a_script_the_holder_started_is_part_of_its_run(self, tmp_path):
        """ci-local.sh takes the turn and starts watch-flows.sh, which asks
        for it too: it passes at once, and its giving back leaves the turn
        with the run that has it."""
        script = (
            'set -u\n"$T" take $$ "the parent" || exit 9\n'
            'bash -c \'"$T" take $$ "the child" || exit 8; "$T" give $$\' || exit $?\n'
            '"$T" who\n')
        run = subprocess.run(["bash", "-c", script],
                             env=dict(os.environ, T=self.TURN, SIM_TURN_DIR=str(tmp_path / "turn"),
                                      SIM_TURN_WAIT="2", SIM_TURN_POLL="1"),
                             capture_output=True, text=True, timeout=60)
        assert run.returncode == 0, run.stdout + run.stderr
        assert run.stdout.startswith("the parent (pid "), run.stdout

    def test_every_script_that_uses_a_simulator_takes_the_turn(self):
        """Read from the scripts, so one added later cannot go round it."""
        app = os.path.join(_ROOT, "WatchApp")
        takers = {"watch-flows.sh": "./sim-turn.sh take $$",
                  "watch-shots.sh": "./sim-turn.sh take $$",
                  "auto-update-e2e.sh": "e2e_take_turn"}
        for name, call in takers.items():
            text = open(os.path.join(app, name), encoding="utf-8").read()
            assert call in text, name
            first_sim = min(i for i in (text.find("sim-shared.sh take"), text.find("sim-udid.sh "),
                                        text.find("sim-own.sh "), text.find("e2e_one_face "))
                            if i >= 0)
            first_sim = text.find("sim-shared.sh take") if name == "auto-update-e2e.sh" else first_sim
            code = "\n".join(line for line in text[:first_sim].splitlines()
                              if not line.lstrip().startswith("#"))
            assert call in code, "%s reaches for a simulator before its turn" % name
        lib = open(os.path.join(app, "e2e-lib.sh"), encoding="utf-8").read()
        pick = lib[lib.index("e2e_pick_faces() {"):]
        assert pick.index("e2e_take_turn") < pick.index("sim-shared.sh"), "e2e-lib.sh"
        # One face, named by hand or shared: the turn before the lookup.
        one = lib[lib.index("e2e_one_face() {"):]
        one = one[:one.index("\n}\n")]
        assert one.index("e2e_take_turn") < one.index("sim-udid.sh"), "e2e_one_face"
        assert "e2e_pick_faces" in one, "e2e_one_face"
        assert '"$E2E_WATCHAPP/sim-turn.sh" give $$' in lib
        (ci,) = _ci_files("ci-local.sh")
        assert ci.index("WatchApp/sim-turn.sh take $$") < ci.index("Compile the watch app")
        assert "trap 'WatchApp/sim-turn.sh give $$' EXIT" in ci
        # Every script that boots a simulator is one of those, or theirs.
        for name in sorted(os.listdir(app)):
            if not name.endswith(".sh"):
                continue
            text = open(os.path.join(app, name), encoding="utf-8").read()
            if "simctl boot" in text or "e2e_boot" in text:
                assert ("sim-turn.sh take" in text or "e2e_take_turn" in text
                        or "e2e_pick_faces" in text or "e2e_one_face " in text
                        or name in self.NOT_QUEUED), name

    # The library is where the turn is taken (above); demo-film.sh takes it
    # through e2e_one_face since 2026-11-23, like every other script.
    NOT_QUEUED = ("e2e-lib.sh",)

    def test_the_flows_wait_their_turn_and_give_it_back(self, tmp_path):
        mac = TestFlowsShareOneSimulatorPerKind()
        app, env, events = mac._mac(tmp_path)
        holder = subprocess.Popen(["sleep", "300"])
        turn = dict(env, SIM_TURN_POLL="1")
        try:
            assert subprocess.run(["bash", str(app / "sim-turn.sh"), "take", str(holder.pid),
                                   "another project"], env=turn).returncode == 0
            busy = subprocess.run(["bash", str(app / "watch-flows.sh")],
                                  env=dict(turn, SIM_TURN_WAIT="2"),
                                  capture_output=True, text=True, timeout=60)
            assert busy.returncode != 0 and "still in use by another project" in busy.stderr, \
                busy.stdout + busy.stderr
            assert events.read_text() == "", "it touched a simulator without its turn"
            subprocess.run(["bash", str(app / "sim-turn.sh"), "give", str(holder.pid)], env=turn)
            run = subprocess.run(["bash", str(app / "watch-flows.sh")], env=turn,
                                 capture_output=True, text=True, timeout=60)
            assert run.returncode == 0, run.stdout + run.stderr
            assert not (tmp_path / "locks" / "turn").is_symlink(), "the flows kept the turn"
        finally:
            holder.kill()

    def test_a_simulator_left_on_by_a_killed_run_is_switched_off_by_the_next(self, tmp_path):
        mac = TestFlowsShareOneSimulatorPerKind()
        app, env, events = mac._mac(tmp_path)
        took = mac._take(app, env)
        udid = took.stdout.strip()
        assert took.returncode == 0 and udid
        # The same flow asking again keeps its simulator as it is.
        subprocess.run(["xcrun", "simctl", "boot", udid], env=env, check=True)
        events.write_text("")
        again = mac._take(app, env)
        assert again.stdout.strip() == udid and events.read_text() == "", events.read_text()
        # Killed: its lock stays, and so does the simulator, still on.
        dead = subprocess.Popen(["true"])
        dead.wait()
        (tmp_path / "locks" / "Tapproval-Watch-41mm.lock" / "pid").write_text(str(dead.pid))
        (tmp_path / "locks" / "Tapproval-Watch-41mm.lock" / "start").write_text("")
        nxt = mac._take(app, env)
        assert nxt.returncode == 0 and nxt.stdout.strip() == udid, nxt.stderr
        assert events.read_text().splitlines() == ["shutdown " + udid]
        assert "left on by a run that is gone" in nxt.stderr

    def test_a_cancelled_ci_run_switches_its_simulators_off_and_lets_go(self):
        (ci,) = _ci_files("ci-local.sh")
        stop = ci[ci.index("stop() {"):ci.index("trap stop TERM INT HUP")]
        assert 'WatchApp/sim-tidy.sh "$CI_OWN"' in stop and 'WatchApp/sim-tidy.sh "$IOS_UDID"' in stop
        assert "sim-shared.sh give 46mm $$" in stop and "sim-shared.sh give iPhone $$" in stop
        # A simulator given back is no longer this run's to switch off.
        assert 'give_sim 46mm\n    CI_OWN=""' in ci and 'give_sim iPhone\n      IOS_UDID=""' in ci

    def test_the_ci_job_outlasts_its_wait_for_a_turn(self):
        """The wait counts against the job's clock: at 45 minutes a run that
        waited behind another was cancelled, which read as a failure. At
        ninety, one that waited the whole hour and was then given the turn was
        cancelled in its flows (2026-12-17). Besides the wait a run needs
        about nine minutes before it, for the Python checks, and up to
        thirty-five after it."""
        (workflow,) = _ci_files(".github/workflows/tests.yml")
        mini = workflow[workflow.index("runs-on: [self-hosted, macOS, tapproval-mini]"):]
        minutes = int(re.search(r"timeout-minutes: (\d+)", mini).group(1))
        turn = open(self.TURN, encoding="utf-8").read()
        wait = int(re.search(r"limit=\$\{SIM_TURN_WAIT:-(\d+)\}", turn).group(1))
        assert minutes * 60 >= wait + 50 * 60, "a run that waited its whole hour is cancelled at its work"

    def test_a_run_started_in_another_language_still_holds_its_turn(self, tmp_path):
        """A waiter compares the holder's start time with what it reads
        itself, and ps writes it in the reader's language and time zone. On
        25 November a run from a shell wrote "Wed 25 Nov" and one from the
        CI service read "Wed Nov 25": each took the other for gone and both
        ran on the simulators, cutting four Tapmerge runs off."""
        holder = subprocess.Popen(["sleep", "300"])
        try:
            env = dict(os.environ, SIM_TURN_DIR=str(tmp_path / "turn"), SIM_TURN_POLL="1")
            took = subprocess.run(["bash", self.TURN, "take", str(holder.pid), "a run by hand"],
                                  env=dict(env, LC_ALL="en_GB.UTF-8", LANG="en_GB.UTF-8",
                                           TZ="Pacific/Auckland"),
                                  capture_output=True, text=True, timeout=60)
            assert took.returncode == 0, took.stderr
            waiter = subprocess.run(["bash", self.TURN, "take", str(os.getpid()), "a run by CI"],
                                    env=dict(env, LC_ALL="C", LANG="C", TZ="UTC", SIM_TURN_WAIT="1"),
                                    capture_output=True, text=True, timeout=60)
            assert waiter.returncode == 3, "the waiter took a turn that was still held: " + waiter.stderr
        finally:
            holder.kill()
            holder.wait()

    def test_tapmerge_and_tapproval_wait_at_the_same_door(self):
        """Tapmerge carries the same script. Two keys to the same room are
        no lock: the folder, the name and the holder's form are fixed here."""
        turn = open(self.TURN, encoding="utf-8").read()
        assert 'dir="${SIM_TURN_DIR:-${SIM_LOCK_DIR:-/tmp/mac-simulator-turn}}"' in turn
        assert 'lock="$dir/turn"' in turn
        assert 'ln -sn "$me|$what" "$lock"' in turn
        assert "printf '%s@%s' \"$1\" \"$(LC_ALL=C TZ=UTC ps -p \"$1\" -o lstart=" in turn
        # The line at the door is shared too: its folder, a ticket's name
        # (when it arrived, then the waiting script's process number) and
        # what it holds (that script, as a holder is written).
        assert 'queue="$dir/queue"' in turn
        assert 'ticket="$queue/$arrived.$$"' in turn
        assert 'arrived=$(date +%s)' in turn
        assert 'ln -sn "$(ident $$)|$what" "$ticket"' in turn


@pytest.mark.private_layout
class TestTheEndIsHeldOnItsOwnLayout:
    def test_a_round_trip_counts_only_on_the_layout_the_end_was_held_on(self):
        """EndKeeper asked "went round to the top" before "the thread changed
        size", so a re-layout that briefly shrank the thread sent the reader
        to a stale offset (2026-10-26 review)."""
        path = os.path.join(_ROOT, "WatchApp", "Tapproval", "SessionDetail.swift")
        if not os.path.isfile(path):
            pytest.skip("no watch app in this layout")
        source = open(path, encoding="utf-8").read()
        follow = source[source.index("struct EndKeeper"):]
        follow = follow[follow.index("private func follow()"):]
        round_trip = follow.index("wentRoundToTheTop(")
        assert "reach.content == heldContent" in follow[:round_trip], \
            "the round trip must be judged on the layout the end was held on"


@pytest.mark.private_layout
class TestArchiveE2EReadsEachFacesOwnRelayLines:
    """archive-e2e.sh runs one relay for every face, and greped its whole
    log after each: a later face whose watch never reached /archive still
    printed every "PASS relay said" from the first face's lines (2026-11-09
    review). Each face now reads only what the relay logged after its test
    began."""

    def script(self):
        return open(os.path.join(_ROOT, "WatchApp", "archive-e2e.sh"), encoding="utf-8").read()

    def test_every_relay_line_check_reads_the_faces_own_slice(self):
        body = self.script()
        loop = body[body.index('for i in "${!E2E_UDIDS[@]}"'):]
        checks = [line for line in loop.splitlines() if 'grep -q "relay:' in line]
        assert checks, "the relay-line checks moved; re-read this test"
        for line in checks:
            assert '"$face_log"' in line and "relay.log" not in line, line

    def test_the_slice_starts_before_the_faces_test_runs(self):
        loop = self.script()[self.script().index('for i in "${!E2E_UDIDS[@]}"'):]
        mark = loop.index('mark=$(wc -c < "$TMP/relay.log")')
        assert mark < loop.index("e2e_test_without_building")
        assert loop.index('tail -c +"$((mark + 1))" "$TMP/relay.log" > "$face_log"') \
            < loop.index('grep -q "relay:')

    def test_the_slice_is_what_came_after_the_mark(self, tmp_path):
        log = tmp_path / "relay.log"
        log.write_text("relay: archive claude aaaaaaaa archived\n")
        script = ('mark=$(wc -c < "%s"); printf "relay: face two\\n" >> "%s"; '
                  'tail -c +"$((mark + 1))" "%s"' % (log, log, log))
        out = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True)
        assert out.stdout == "relay: face two\n"


class TestIdleSimulatorsSwitchOff:
    """A simulator left switched on holds 2-3 GB of the Mac mini's 24 GB.
    On 2026-12-09 two iPhone simulators from other projects stayed on for
    hours while CI swapped 13 of 14 GB and a test ran out of time.
    WatchApp/sim-idle-off.py, run every ten minutes, switches off one that
    nothing has touched for two hours. Against a stand-in xcrun, ps and
    launchctl, never the real ones."""

    UDID = "9630E9B2-D638-4741-8DCF-5E8AFD651716"
    NAME = "HOV Gallery iPhone"
    T0 = 1_800_000_000.0
    # What the Mac shows for a booted simulator nobody uses: its own
    # launchd_sim, the app inside it, and the Claude app's viewer waiting
    # on notifyutil for as long as it is attached (seen 2026-12-09).
    QUIET = [
        "1200 launchd_sim /Users/x/Library/Developer/CoreSimulator/Devices/%s/data/var/run/launchd_bootstrap.plist" % UDID,
        "3000000 /Users/x/Library/Developer/CoreSimulator/Devices/%s/data/Containers/Bundle/Application/A/HOV.app/HOV" % UDID,
        "900 /Applications/Claude.app/Contents/Helpers/disclaimer -- xcrun simctl spawn %s notifyutil -v -w "
        "com.apple.backboardd.orientation" % UDID,
        "500 /bin/zsh -l",
    ]
    XCRUN = r'''#!/usr/bin/env python3
import json, os, sys
here = os.environ["STUB_DIR"]
args = sys.argv[1:]
devices = json.load(open(os.path.join(here, "devices.json")))
if os.path.exists(os.path.join(here, "list-fails")):
    sys.stderr.write("CoreSimulatorService is not running\n")
    sys.exit(1)
if args == ["simctl", "list", "devices", "booted", "-j"]:
    print(json.dumps({"devices": {"rt": [d for d in devices if d["state"] == "Booted"]}}))
elif args[:2] == ["simctl", "shutdown"]:
    with open(os.path.join(here, "events"), "a") as f:
        f.write("shutdown %s\n" % args[2])
else:
    sys.exit(1)
'''

    def _mac(self, tmp_path, names=None, ps=None):
        stub = tmp_path / "stub"
        stub.mkdir(exist_ok=True)
        devices = [{"udid": self.UDID if n == self.NAME else "UDID-%d" % i, "name": n, "state": "Booted"}
                   for i, n in enumerate(names or [self.NAME])]
        (stub / "devices.json").write_text(json.dumps(devices))
        (stub / "ps.txt").write_text("\n".join(self.QUIET + (ps or [])) + "\n")
        for tool, body in (("xcrun", self.XCRUN),
                           ("ps", '#!/bin/sh\ncat "$STUB_DIR/ps.txt"\n'),
                           ("launchctl", '#!/bin/sh\necho "launchctl $*" >> "$STUB_DIR/events"\n')):
            (stub / tool).write_text(body)
            (stub / tool).chmod(0o755)
        home = tmp_path / "home"
        home.mkdir(exist_ok=True)
        env = dict(os.environ, PATH="%s:%s" % (stub, os.environ["PATH"]), STUB_DIR=str(stub),
                   HOME=str(home), SIM_TURN_DIR=str(tmp_path / "turn"), SIM_LOCK_DIR=str(tmp_path / "locks"))
        for key in ("SIM_IDLE_STATE", "SIM_IDLE_LOG", "SIM_IDLE_DRY", "SIM_IDLE_HOURS", "SIM_IDLE_NOW"):
            env.pop(key, None)
        return stub, home, env

    def _look(self, env, at, *args, **extra):
        return subprocess.run(
            [sys.executable, os.path.join(_ROOT, "WatchApp", "sim-idle-off.py")] + list(args),
            env=dict(env, SIM_IDLE_NOW=str(at), **extra), capture_output=True, text=True, timeout=60)

    def _events(self, stub):
        path = stub / "events"
        return path.read_text().splitlines() if path.exists() else []

    def _seen_long_ago(self, env):
        """Its first sighting, three hours back (in use then or not)."""
        run = self._look(env, self.T0 - 3 * 3600)
        assert run.returncode == 0 and ", kept" in run.stdout and "switched off" not in run.stdout, run.stderr

    @pytest.mark.private_layout
    def test_a_simulator_nothing_touches_goes_off_after_two_hours(self, tmp_path):
        stub, home, env = self._mac(tmp_path)
        for at, said in ((self.T0, "first seen, kept"), (self.T0 + 3600, "idle 60 min, kept"),
                         (self.T0 + 7199, "idle 119 min, kept")):
            run = self._look(env, at)
            assert run.returncode == 0 and said in run.stdout, (run.stdout, run.stderr)
            assert self._events(stub) == []
        run = self._look(env, self.T0 + 7200)
        assert run.returncode == 0 and "switched off" in run.stdout, run.stderr
        assert self._events(stub) == ["shutdown %s" % self.UDID]
        log = (home / "Library" / "Logs" / "sim-idle-off.log").read_text()
        assert "switched off %s" % self.NAME in log and "idle 120 min" in log and "about 2930 MB" in log

    @pytest.mark.private_layout
    @pytest.mark.parametrize("command", [
        "4000 /Applications/Xcode.app/Contents/Developer/usr/bin/xcodebuild test -destination id=%s" % UDID,
        "800 xcrun simctl io %s screenshot shot.png" % UDID,
        "800 /usr/bin/xcrun simctl io booted screenshot shot.png",
        "300 maestro --device booted test flow.yaml",
        "200 bash ./gallery-e2e.sh --device HOV Gallery iPhone",
    ])
    def test_a_process_that_names_it_keeps_it_on(self, tmp_path, command):
        stub, _, env = self._mac(tmp_path, ps=[command])
        self._seen_long_ago(env)
        run = self._look(env, self.T0)
        assert run.returncode == 0 and "in use, kept" in run.stdout, (run.stdout, run.stderr)
        assert self._events(stub) == []

    @pytest.mark.private_layout
    def test_a_held_turn_postpones_without_restarting_the_two_hours(self, tmp_path):
        # 2026-12-09: runs queued for the turn all afternoon, and a turn that
        # counted as use restarted every simulator's two hours at each look.
        stub, _, env = self._mac(tmp_path)
        self._seen_long_ago(env)
        (tmp_path / "turn").mkdir()
        os.symlink("%d@Wed Dec  9 10:00:00 2026|Tapmerge's ci-local.sh apps" % os.getpid(), tmp_path / "turn" / "turn")
        for at in (self.T0, self.T0 + 600):
            run = self._look(env, at)
            assert "kept while a run has the simulator turn" in run.stdout, (run.stdout, run.stderr)
            assert self._events(stub) == [], run.stdout
        # A turn whose run is gone holds nothing, and the idle time counted on.
        gone = subprocess.Popen(["true"])
        gone.wait()
        os.remove(tmp_path / "turn" / "turn")
        os.symlink("%d@then|a run that ended" % gone.pid, tmp_path / "turn" / "turn")
        run = self._look(env, self.T0 + 1200)
        assert "idle 200 min, switched off" in run.stdout, run.stdout
        assert self._events(stub) == ["shutdown %s" % self.UDID], run.stdout

    @pytest.mark.private_layout
    @pytest.mark.parametrize("label", ["Tapmerge's ci-local.sh apps", "Tapmerge focused tests (a5fix)"])
    def test_a_held_turn_holds_back_only_its_own_projects_simulators(self, tmp_path, label):
        # Overnight to 2026-12-10 the turn was free at 1 look in 57, nearly
        # always Tapmerge's, and an idle HOV simulator stayed on 11 hours.
        stub, _, env = self._mac(tmp_path, names=[self.NAME, "Tapmerge Local Watch L"])
        self._seen_long_ago(env)
        (tmp_path / "turn").mkdir()
        os.symlink("%d@Thu Dec 10 01:00:00 2026|%s" % (os.getpid(), label), tmp_path / "turn" / "turn")
        run = self._look(env, self.T0)
        assert "Tapmerge Local Watch L: idle 180 min, kept while a run has the simulator turn" in run.stdout, run.stdout
        assert "%s: idle 180 min, switched off" % self.NAME in run.stdout, run.stdout
        assert self._events(stub) == ["shutdown %s" % self.UDID], run.stdout

    @pytest.mark.private_layout
    def test_a_shared_simulator_lock_keeps_its_simulator_on(self, tmp_path):
        stub, _, env = self._mac(tmp_path, names=["Tapproval Watch 40mm"])
        lock = tmp_path / "locks" / "Tapproval-Watch-40mm.lock"
        lock.mkdir(parents=True)
        (lock / "pid").write_text("%d\n" % os.getpid())
        self._seen_long_ago(env)
        run = self._look(env, self.T0)
        assert "in use, kept" in run.stdout and self._events(stub) == [], run.stdout

    @pytest.mark.private_layout
    @pytest.mark.parametrize("name", ["Tapproval CI", "Tapproval CI Flows 40mm", "Tapmerge CI Watch S"])
    def test_ci_simulators_are_never_switched_off(self, tmp_path, name):
        stub, _, env = self._mac(tmp_path, names=[name])
        self._look(env, self.T0 - 3 * 3600)
        run = self._look(env, self.T0)
        assert "CI's, left alone" in run.stdout and self._events(stub) == [], run.stdout

    @pytest.mark.private_layout
    def test_a_simulator_booted_again_starts_its_two_hours_afresh(self, tmp_path):
        stub, _, env = self._mac(tmp_path)
        self._seen_long_ago(env)
        (stub / "devices.json").write_text("[]")      # switched off by hand meanwhile
        self._look(env, self.T0 - 3600)
        self._mac(tmp_path)                           # and booted again
        run = self._look(env, self.T0)
        assert "first seen, kept" in run.stdout and self._events(stub) == [], run.stdout

    @pytest.mark.private_layout
    def test_a_dry_run_switches_nothing_and_remembers_nothing_new(self, tmp_path):
        stub, home, env = self._mac(tmp_path)
        self._seen_long_ago(env)
        state = home / ".local" / "state" / "sim-idle-off" / "last-used.json"
        before = state.read_text()
        run = self._look(env, self.T0, SIM_IDLE_DRY="1")
        assert "would switch off" in run.stdout and self._events(stub) == [], run.stdout
        assert state.read_text() == before

    @pytest.mark.private_layout
    def test_a_list_that_fails_is_said_and_switches_nothing(self, tmp_path):
        stub, home, env = self._mac(tmp_path)
        (stub / "list-fails").write_text("")
        run = self._look(env, self.T0)
        assert run.returncode == 1 and "CoreSimulatorService is not running" in run.stderr
        assert "stopped:" in (home / "Library" / "Logs" / "sim-idle-off.log").read_text()
        assert self._events(stub) == []

    @pytest.mark.private_layout
    def test_install_runs_a_copy_outside_the_checkout_and_uninstall_removes_it(self, tmp_path):
        stub, home, env = self._mac(tmp_path)
        run = self._look(env, self.T0, "install")
        assert run.returncode == 0, run.stderr
        agent = home / "Library" / "LaunchAgents" / "org.thoughtfulsteward.sim-idle-off.plist"
        job = plistlib.loads(agent.read_bytes())
        copy = home / ".local" / "share" / "sim-idle-off" / "sim-idle-off.py"
        assert job["ProgramArguments"] == ["/usr/bin/python3", str(copy)]
        assert job["StartInterval"] == 600
        assert copy.read_text() == open(os.path.join(_ROOT, "WatchApp", "sim-idle-off.py"), encoding="utf-8").read()
        assert "launchctl bootstrap gui/%d %s" % (os.getuid(), agent) in self._events(stub)
        run = self._look(env, self.T0, "uninstall")
        assert run.returncode == 0 and not agent.exists() and not copy.exists()
        assert "launchctl bootout gui/%d/org.thoughtfulsteward.sim-idle-off" % os.getuid() in self._events(stub)
@pytest.mark.private_layout
class TestTheSimulatorKeyIsIssuedInOnePlace:
    """Eight e2e scripts carried the same seven lines that issue the
    Simulator a device key (it cannot pair). They are e2e_issue_key in
    e2e-lib.sh now: one copy to keep right, and every script uses it."""

    LIB = os.path.join(_ROOT, "WatchApp", "e2e-lib.sh")

    def test_no_script_issues_a_key_of_its_own(self):
        scripts = sorted(glob.glob(os.path.join(_ROOT, "WatchApp", "*-e2e.sh")))
        if not scripts:
            pytest.skip("no e2e scripts in this layout")
        own = [os.path.basename(p) for p in scripts
               if "issue_device(" in open(p, encoding="utf-8").read()]
        # setup-e2e.sh's issue also marks the setup card as owed, which
        # must happen in the same breath as the key: its own on purpose.
        assert own == ["setup-e2e.sh"], "issue the key with e2e_issue_key: %s" % own
        using = [os.path.basename(p) for p in scripts
                 if "e2e_issue_key " in open(p, encoding="utf-8").read()]
        assert len(using) >= 8, using

    def test_the_key_it_prints_is_one_the_relay_in_that_home_accepts(self, tmp_path):
        """Run for real, in a throwaway home: the printed key opens the
        relay's own key file there, and no other home is touched."""
        if not os.path.isfile(self.LIB) or not shutil.which("bash"):
            pytest.skip("no e2e library or bash here")
        home = tmp_path / "home"
        home.mkdir()
        done = subprocess.run(
            ["bash", "-c", '. "$1" || exit 1; e2e_issue_key "$2" sim-test HOME="$3"',
             "e2e", self.LIB, _ROOT, str(home)],
            capture_output=True, text=True, timeout=60,
            env={k: v for k, v in os.environ.items() if not k.startswith("CLAUDE_RISK_")})
        assert done.returncode == 0, done.stderr
        key = done.stdout.strip()
        assert key and "\n" not in key, done.stdout
        auth = watch_relay.Auth(path=str(home / ".tapproval" / "data" / "auth.json"))
        assert auth.device_for(key) is not None, "the relay in that home does not know the key"
        assert auth.device_for(key + "x") is None


@pytest.mark.private_layout
def test_a_stopped_e2e_script_stops_the_test_run_it_started(tmp_path):
    """Stopped mid-run (Ctrl-C, a stopped task), a script tidied its
    simulators and gave the turn back while its xcodebuild went on driving
    them, beside the next run (review 2026-12-20)."""
    real = os.path.join(_ROOT, "WatchApp")
    if not os.path.isfile(os.path.join(real, "e2e-lib.sh")) or not shutil.which("bash"):
        pytest.skip("no e2e library or bash here")
    app, bin_dir = tmp_path / "WatchApp", tmp_path / "bin"
    app.mkdir()
    bin_dir.mkdir()
    for name in ("e2e-lib.sh", "stop-tree.sh"):
        shutil.copy(os.path.join(real, name), app / name)
    for name in ("sim-turn.sh", "sim-tidy.sh", "sim-shared.sh"):
        (app / name).write_text("#!/bin/bash\necho \"%s $*\" >> \"%s/events\"\n" % (name, tmp_path))
        (app / name).chmod(0o755)
    # The stand-in run starts a child of its own, as xcodebuild starts its test host.
    (bin_dir / "xcodebuild").write_text(
        "#!/bin/bash\nsleep 300 &\necho \"$$ $!\" > \"%s/pids\"\nwait\n" % tmp_path)
    (bin_dir / "xcodebuild").chmod(0o755)
    script = tmp_path / "some-e2e.sh"
    script.write_text("\n".join([
        "#!/bin/bash", "set -uo pipefail", '. "%s/e2e-lib.sh" || exit 1' % app,
        "trap 'e2e_finish 1 1 /nonexistent' EXIT",
        'e2e_test_without_building UDID "%s/dd" "%s/bundle" "%s/log" 60 120' % ((tmp_path,) * 3), ""]))
    env = {k: v for k, v in os.environ.items() if not k.startswith("CLAUDE_RISK_")}
    env["PATH"] = "%s%s%s" % (bin_dir, os.pathsep, env["PATH"])
    run = subprocess.Popen(["bash", str(script)], env=env, cwd=str(app),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pids = tmp_path / "pids"
    try:
        _wait_until(lambda: pids.exists() and len(pids.read_text().split()) == 2,
                    what="the stand-in run to start")
        started = [int(p) for p in pids.read_text().split()]
        run.terminate()
        run.wait(timeout=30)

        def gone(pid):
            try:
                os.kill(pid, 0)
            except OSError:
                return True
            return False
        _wait_until(lambda: all(gone(p) for p in started), what="the run and its child to stop")
        assert "sim-turn.sh give" in (tmp_path / "events").read_text(), "and the turn is still given back"
    finally:
        if run.poll() is None:
            run.kill()
        if pids.exists():
            for pid in pids.read_text().split():
                try:
                    os.kill(int(pid), 9)
                except (OSError, ValueError):
                    pass
def test_every_script_reaches_only_for_what_the_relay_has():
    """A hand-run check is not in the suite, so a name moved out of
    watch_relay.py broke e2e_installer.py unseen until it ran on GitHub's
    machines (2026-12-23, #717). Read, not run: each `relay.name`, whatever
    the script calls the module, must be there."""
    reached, missing = 0, []
    for path in sorted(glob.glob(os.path.join(_ROOT, "*.py"))
                       + glob.glob(os.path.join(_ROOT, "WatchApp", "**", "*.py"), recursive=True)):
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        called = {alias.asname or alias.name for node in ast.walk(tree)
                  if isinstance(node, ast.Import)
                  for alias in node.names if alias.name == "watch_relay"}
        for node in ast.walk(tree):
            if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                    and node.value.id in called):
                reached += 1
                if not hasattr(watch_relay, node.attr):
                    missing.append("%s:%d %s" % (os.path.relpath(path, _ROOT), node.lineno, node.attr))
            elif isinstance(node, ast.ImportFrom) and node.module == "watch_relay":
                missing += ["%s:%d %s" % (os.path.relpath(path, _ROOT), node.lineno, alias.name)
                            for alias in node.names if not hasattr(watch_relay, alias.name)]
    assert reached > 50, "it found nothing to check"
    assert not missing, missing


def test_every_hand_run_check_has_a_row_in_the_testing_guide():
    """TESTING.md is the one home for "which check answers what"; a script
    it never names is a check nobody knows to run (review 2026-12-20: four
    of Codex's were missing)."""
    import pathlib
    root = pathlib.Path(__file__).resolve().parent
    if not (root / "TESTING.md").exists():
        pytest.skip("the public tree carries the helper's checks, not this guide")
    guide = (root / "TESTING.md").read_text(encoding="utf-8")
    scripts = sorted(p.name for p in root.glob("e2e_*.py")) + ["which_road.py", "shapes_seen.py", "codex_catalog_check.py"]
    scripts += sorted(p.name for p in (root / "WatchApp").glob("*-e2e.sh"))
    missing = [name for name in scripts if "`%s`" % name not in guide and "/%s`" % name not in guide]
    assert not missing, missing
