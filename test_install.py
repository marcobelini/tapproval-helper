# -*- coding: utf-8 -*-
"""Installing, updating and checking the helper, the Mac bridge and the login item, on every host.

Moved verbatim from test_claude_risk_classifier.py (2026-12-18); the
shared helpers and fixtures are in tests_common.py.
"""
# ruff: noqa: F403, F405
from tests_common import *


class TestModuleCachesStartEmpty:
    def test_every_cache_is_found_and_emptied(self, monkeypatch):
        names = set().union(*map(_module_caches, CACHED_MODULES))
        for module in (relay_state, relay_tunnel):
            assert not _module_caches(module), "%s: add it to CACHED_MODULES" % module.__name__
        assert {"_SKILLS_CACHE", "_TAILSCALE_CACHE", "_RECAP_CACHE", "_META_CACHE",
                "_ORIGIN_CACHE", "_AT_MAC_CACHE", "_AUDIT_PATH_MEMO"} <= names
        # Fill every one, as an earlier test would, then reset as the
        # fixture does before the next test.
        for module in CACHED_MODULES:
            for name, value in _module_caches(module).items():
                if isinstance(value, dict):
                    value["left over"] = "by an earlier test"
                else:
                    monkeypatch.setattr(module, name, ("left", "over"))
        _reset_module_caches(monkeypatch)
        for module in CACHED_MODULES:
            for name, value in _module_caches(module).items():
                assert not any(v is not None for v in (value.values() if isinstance(value, dict)
                                                        else value)), name

    def test_a_cache_of_an_unknown_kind_is_an_error(self, monkeypatch):
        class Module:
            __name__ = "fake"
        fake = Module()
        fake._ODD_CACHE = ["a list"]
        with pytest.raises(TypeError, match="_ODD_CACHE"):
            _reset_module_caches(monkeypatch, modules=(fake,))


class TestTheFakeMacIsDated:
    """#917: an assumption nobody re-checks is how a fake keeps a suite green
    after the real thing changed."""

    def test_every_quirk_has_a_day_somebody_saw_it(self):
        import datetime
        for name, (_said, meaning, seen) in MAC_QUIRKS.items():
            assert datetime.date.fromisoformat(seen) <= datetime.date.today(), name
            assert meaning.endswith("."), "%s: say what it means, in a sentence" % name

    def test_every_quirk_is_one_the_fake_reads(self):
        import inspect
        source = inspect.getsource(_FakeMac)
        for name, (said, _meaning, _seen) in MAC_QUIRKS.items():
            assert 'mac_quirk("%s")' % name in source, "%s: named and read nowhere" % name
            assert len(said) < 10 or said not in source, "%s is spelled out beside the table" % name


class TestInstaller:
    """The installer writes to the user's real Claude Code config, so the
    safety properties matter more than the happy path."""

    def _handlers(self, path):
        data = json.loads(path.read_text(encoding="utf-8"))
        return [h for entry in data.get("hooks", {}).get("PermissionRequest", [])
                for h in entry.get("hooks", [])]

    def test_install_creates_the_file(self, settings, capsys):
        assert crc.run_install() == 0
        capsys.readouterr()
        assert settings.exists()
        commands = [h["command"] for h in self._handlers(settings)]
        assert len(commands) == 1
        assert "ClaudeRiskClassifier.py" in commands[0]

    def test_reboot_survival_installs_and_uninstalls_with_us(
            self, settings, capsys, monkeypatch):
        """A reboot must not orphan the watch: install writes a login
        wake-up for the relay, uninstall takes it out again."""
        agent = crc._launch_agent_path()
        monkeypatch.setattr(crc.sys, "platform", "darwin")
        assert crc.run_install() == 0
        assert os.path.exists(agent)
        xml = open(agent, encoding="utf-8").read()
        assert "com.tapproval.relay" in xml
        assert "--ensure" in xml
        assert "RunAtLoad" in xml
        # A re-run repairs a deleted agent even when settings are current.
        os.remove(agent)
        assert crc.run_install() == 0
        assert os.path.exists(agent)
        assert crc.run_uninstall() == 0
        capsys.readouterr()
        assert not os.path.exists(agent)

    def test_install_uses_the_running_interpreter(self, settings, capsys):
        crc.run_install()
        capsys.readouterr()
        assert sys.executable in self._handlers(settings)[0]["command"]

    def test_install_is_idempotent(self, settings, capsys):
        crc.run_install()
        crc.run_install()
        crc.run_install()
        capsys.readouterr()
        assert len(self._handlers(settings)) == 1

    def test_install_preserves_unrelated_settings(self, settings, capsys):
        settings.write_text(json.dumps({
            "model": "claude-opus-5",
            "env": {"FOO": "bar"},
            "hooks": {
                "PermissionRequest": [
                    {"matcher": "Bash",
                     "hooks": [{"type": "command", "command": "/other/guard.sh"}]}
                ],
                "Stop": [{"hooks": [{"type": "command", "command": "say done"}]}],
            },
        }), encoding="utf-8")
        crc.run_install()
        capsys.readouterr()
        data = json.loads(settings.read_text(encoding="utf-8"))
        assert data["model"] == "claude-opus-5"
        assert data["env"] == {"FOO": "bar"}
        assert data["hooks"]["Stop"][0]["hooks"][0]["command"] == "say done"
        commands = [h["command"] for h in self._handlers(settings)]
        assert "/other/guard.sh" in commands
        assert len(commands) == 2

    def test_install_repoints_a_stale_path(self, settings, capsys):
        settings.write_text(json.dumps({"hooks": {"PermissionRequest": [
            {"matcher": "*", "hooks": [{"type": "command",
                                        "command": "python /old/place/ClaudeRiskClassifier.py"}]}
        ]}}), encoding="utf-8")
        assert crc.run_install() == 0
        capsys.readouterr()
        handlers = self._handlers(settings)
        assert len(handlers) == 1
        assert "/old/place/" not in handlers[0]["command"]

    def test_install_refuses_to_touch_malformed_json(self, settings, capsys):
        settings.write_text("{ this is not json", encoding="utf-8")
        assert crc.run_install() == 1
        assert "Nothing was changed" in capsys.readouterr().out
        assert settings.read_text(encoding="utf-8") == "{ this is not json"

    def test_install_backs_up_before_changing(self, settings, capsys, tmp_path):
        settings.write_text(json.dumps({"model": "keep-me"}), encoding="utf-8")
        crc.run_install()
        capsys.readouterr()
        backups = list(tmp_path.glob("settings.json.bak-*"))
        assert len(backups) == 1
        assert json.loads(backups[0].read_text(encoding="utf-8")) == {"model": "keep-me"}

    def test_a_backup_is_as_private_as_the_settings_were(self, settings, tmp_path):
        """settings.json can hold keys in its env block; a 0600 file's copy
        was written with the default mode, readable by every account
        (2026-11-14 review). Compared with the original rather than with
        0600, because Windows keeps no such bits."""
        settings.write_text(json.dumps({"env": {"KEY": "synthetic"}}), encoding="utf-8")
        os.chmod(str(settings), 0o600)
        backup = crc._backup(str(settings))
        assert os.stat(backup).st_mode & 0o777 == os.stat(str(settings)).st_mode & 0o777
        assert json.loads(open(backup, encoding="utf-8").read()) == {"env": {"KEY": "synthetic"}}

    def test_a_backup_whose_mode_cannot_be_set_is_still_a_backup(self, settings, monkeypatch):
        settings.write_text("{}", encoding="utf-8")
        def refuse(*_a, **_k):
            raise OSError("no modes here")
        monkeypatch.setattr(crc.os, "chmod", refuse)
        backup = crc._backup(str(settings))
        assert backup and os.path.exists(backup)

    def test_uninstall_removes_only_our_entry(self, settings, capsys):
        settings.write_text(json.dumps({"hooks": {"PermissionRequest": [
            {"matcher": "Bash", "hooks": [{"type": "command", "command": "/other/guard.sh"}]}
        ]}}), encoding="utf-8")
        crc.run_install()
        crc.run_uninstall()
        capsys.readouterr()
        commands = [h["command"] for h in self._handlers(settings)]
        assert commands == ["/other/guard.sh"]

    def test_uninstall_leaves_no_empty_scaffolding(self, settings, capsys):
        crc.run_install()
        crc.run_uninstall()
        capsys.readouterr()
        assert json.loads(settings.read_text(encoding="utf-8")) == {}

    def test_uninstall_when_not_installed_is_a_no_op(self, settings, capsys):
        settings.write_text('{"hooks": {"PermissionRequest": []}}')
        assert crc.run_uninstall() == 0
        assert "nothing to remove" in capsys.readouterr().out.lower()
        # A run that changed nothing must leave nothing: the backup exists
        # to undo a write, and this used to drop a .bak on every clean run.
        assert not list(settings.parent.glob("settings.json.bak*"))

    def test_install_uninstall_round_trip_restores_the_file(self, settings, capsys):
        original = {"model": "claude-opus-5",
                    "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "x"}]}]}}
        settings.write_text(json.dumps(original), encoding="utf-8")
        crc.run_install()
        crc.run_uninstall()
        capsys.readouterr()
        assert json.loads(settings.read_text(encoding="utf-8")) == original


class TestStatus:
    def test_reports_installed_and_shadow_mode(self, tmp_path, monkeypatch, capsys):
        # The machine may have wrist approvals switched on globally; this
        # test is about the default, so clear the ambient settings.
        for key in ("CLAUDE_RISK_MODE", "CLAUDE_RISK_RELAY",
                    "CLAUDE_RISK_RELAY_WAIT", "CLAUDE_RISK_CONFIG"):
            monkeypatch.delenv(key, raising=False)
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "settings.json"))
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
        crc.run_install()
        capsys.readouterr()
        crc.run_status()
        out = capsys.readouterr().out
        assert "Installed     : yes" in out
        assert "shadow" in out

    def test_counts_collected_decisions(self, tmp_path, monkeypatch, capsys):
        log = tmp_path / "audit.jsonl"
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "settings.json"))
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(log))
        log.write_text('{"ts": "2026-08-14T10:00:00+00:00", "tier": "SAFE"}\n'
                       '{"ts": "2026-08-15T10:00:00+00:00", "tier": "HIGH"}\n', encoding="utf-8")
        crc.run_status()
        out = capsys.readouterr().out
        assert "Decisions     : 2 recorded" in out
        assert "since 2026-08-14" in out


class TestTheShortCommand:
    """``tapproval status`` in front of what Base already does (stage 0 of
    design/tapproval-base-on-the-computer.md). It adds no ability, never
    edits shell settings, and never takes over somebody else's command."""

    @pytest.fixture
    def calls(self, monkeypatch):
        made = []
        monkeypatch.setattr(subprocess, "call", lambda argv: made.append(argv) or 0)
        monkeypatch.setattr(crc, "run_hook",
                            lambda **k: pytest.fail("a word is never the hook"))
        return made

    @pytest.fixture
    def bin_dir(self, tmp_path, monkeypatch):
        folder = tmp_path / "bin"
        folder.mkdir()
        monkeypatch.setenv("TAPPROVAL_COMMAND_DIR", str(folder))
        monkeypatch.setattr(crc._host, "is_windows", lambda: False)
        return folder

    def test_status_is_the_report_the_flag_gives(self, calls, monkeypatch):
        monkeypatch.setattr(crc, "run_status", lambda: 7)
        assert crc.main(["status"]) == 7
        assert crc.main([crc.COMMAND_FLAG, "status"]) == 7
        assert crc.main(["--status"]) == 7 and calls == []

    @pytest.mark.parametrize("word", ["pair", "update"])
    def test_pair_and_update_are_the_relays_own(self, calls, word):
        assert crc.main([crc.COMMAND_FLAG, word]) == 0
        assert calls == [[sys.executable, crc._relay_path(), "--" + word]]

    def test_uninstall_runs_the_uninstaller_beside_the_helper(self, calls, monkeypatch):
        monkeypatch.setattr(crc._host, "is_windows", lambda: False)
        assert crc.main(["uninstall"]) == 0
        here = os.path.dirname(os.path.abspath(crc.__file__))
        assert calls == [["bash", os.path.join(here, "uninstall.sh")]]

    def test_uninstall_on_windows_is_the_powershell_one(self, calls, monkeypatch):
        monkeypatch.setattr(crc._host, "is_windows", lambda: True)
        assert crc.main(["uninstall"]) == 0
        assert calls[0][0] == "powershell.exe" and calls[0][-1].endswith("uninstall.ps1")

    def test_with_no_uninstaller_beside_it_nothing_runs(self, calls, monkeypatch, capsys):
        monkeypatch.setattr(crc.os.path, "exists", lambda path: False)
        assert crc.main(["uninstall"]) == 1
        assert calls == [] and "/plugin uninstall" in capsys.readouterr().err

    def test_the_launcher_alone_is_help_and_never_the_hook(self, calls, capsys):
        assert crc.main([crc.COMMAND_FLAG]) == 0
        assert "tapproval status" in capsys.readouterr().out and calls == []

    @pytest.mark.parametrize("words", [["nonsense"], ["status", "extra"]])
    def test_a_word_it_does_not_know_does_nothing(self, calls, monkeypatch, capsys, words):
        monkeypatch.setattr(crc, "run_status", lambda: pytest.fail("not asked for"))
        assert crc.main([crc.COMMAND_FLAG] + words) == 2
        assert calls == [] and "tapproval status" in capsys.readouterr().err

    def test_the_folder_must_exist_and_already_be_searched(self, tmp_path):
        home = tmp_path / "home"
        folder = home / ".local" / "bin"
        on_path = os.pathsep.join(["/usr/bin", str(folder)])
        assert crc.searched_bin(str(home), on_path) is None       # no such folder
        assert not folder.exists()                                # and none is made
        folder.mkdir(parents=True)
        assert crc.searched_bin(str(home), "/usr/bin") is None    # not searched
        assert crc.searched_bin(str(home), on_path) == str(folder)

    def test_an_install_with_settings_of_its_own_gets_no_command(self, monkeypatch, tmp_path):
        monkeypatch.delenv("TAPPROVAL_COMMAND_DIR")
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "settings.json"))
        monkeypatch.setattr(crc, "searched_bin",
                            lambda *a: pytest.fail("a trial install looks nowhere"))
        assert crc._command_path() is None and crc.install_command() is False

    def test_install_writes_it_and_uninstall_takes_it(self, settings, bin_dir, capsys):
        assert crc.run_install() == 0
        launcher = bin_dir / "tapproval"
        text = launcher.read_text(encoding="utf-8")
        assert text.startswith("#!/bin/sh\n") and text.rstrip().endswith(
            crc.COMMAND_FLAG + ' "$@"')
        assert "ClaudeRiskClassifier.py" in text and os.access(str(launcher), os.X_OK)
        assert 'Shortcut : type "tapproval status"' in capsys.readouterr().out
        assert crc.run_install() == 0                             # and again: still ours
        assert "Shortcut" in capsys.readouterr().out
        assert crc.run_uninstall() == 0
        assert not launcher.exists()

    def _leftovers(self, bin_dir):
        """The short command and the login entry an earlier --install left."""
        launcher = bin_dir / "tapproval"
        launcher.write_text(crc.command_text(sys.executable, crc.__file__), encoding="utf-8")
        assert crc._is_our_command(str(launcher))
        login = os.environ["CLAUDE_LAUNCH_AGENT_PATH"]
        os.makedirs(os.path.dirname(login), exist_ok=True)
        with open(login, "w", encoding="utf-8") as handle:
            handle.write("synthetic login entry\n")
        return launcher, login

    def test_uninstall_takes_them_when_the_settings_cannot_be_read(self, settings, bin_dir, capsys):
        """The two leftovers are ours whatever settings.json says; an
        unreadable file used to end the uninstall before either was
        looked for (2026-11-14 review)."""
        launcher, login = self._leftovers(bin_dir)
        settings.write_text("{ this is not json", encoding="utf-8")
        assert crc.run_uninstall() == 1
        assert not launcher.exists() and not os.path.exists(login)
        assert settings.read_text(encoding="utf-8") == "{ this is not json"

    def test_uninstall_takes_them_from_a_plugin_install_too(self, settings, bin_dir,
                                                           monkeypatch, capsys):
        launcher, login = self._leftovers(bin_dir)
        monkeypatch.setattr(crc, "_plugin_only_install", lambda: {"root": "/synthetic/plugin"})
        assert crc.run_uninstall() == 1
        assert "/plugin uninstall" in capsys.readouterr().out
        assert not launcher.exists() and not os.path.exists(login)

    @staticmethod
    def _codex_with_our_hook(tmp_path, monkeypatch):
        """A throwaway Codex home whose hooks.json holds our hook and
        somebody else's."""
        codex = tmp_path / "codex-home"
        codex.mkdir()
        monkeypatch.setenv("CODEX_HOME", str(codex))
        theirs = {"type": "command", "command": "python3 probe.py", "timeout": 5}
        ours = {"type": "command", "command": crc._codex_command(), "timeout": 5}
        hooks = codex / "hooks.json"
        hooks.write_text(json.dumps({"hooks": {"PermissionRequest": [
            {"matcher": "*", "hooks": [theirs, ours]}]}}), encoding="utf-8")
        assert crc._is_our_hook(ours) and not crc._is_our_hook(theirs)
        return hooks, theirs

    @staticmethod
    def _codex_commands(hooks):
        data = json.loads(hooks.read_text(encoding="utf-8"))
        return [h["command"] for entry in data["hooks"]["PermissionRequest"]
                for h in entry["hooks"]]

    def test_uninstall_takes_codex_hooks_when_the_settings_cannot_be_read(
            self, settings, tmp_path, monkeypatch, capsys):
        """Review 2026-12-19: Codex's hooks were taken out only after the
        two early ends, so an unreadable settings.json left Codex pointing
        at a helper uninstall.sh then deletes."""
        hooks, theirs = self._codex_with_our_hook(tmp_path, monkeypatch)
        settings.write_text("{ this is not json", encoding="utf-8")
        assert crc.run_uninstall() == 1
        assert self._codex_commands(hooks) == [theirs["command"]]
        assert "Removed from Codex's hooks too." in capsys.readouterr().out
        assert settings.read_text(encoding="utf-8") == "{ this is not json"

    def test_uninstall_takes_codex_hooks_from_a_plugin_install_too(
            self, settings, tmp_path, monkeypatch, capsys):
        hooks, theirs = self._codex_with_our_hook(tmp_path, monkeypatch)
        monkeypatch.setattr(crc, "_plugin_only_install", lambda: {"root": "/synthetic/plugin"})
        assert crc.run_uninstall() == 1
        assert self._codex_commands(hooks) == [theirs["command"]]
        out = capsys.readouterr().out
        assert "/plugin uninstall" in out and "Removed from Codex's hooks too." in out

    def test_with_nowhere_to_put_it_the_install_says_nothing(self, settings, capsys):
        assert crc.run_install() == 0                             # the autouse: nowhere
        assert "Shortcut" not in capsys.readouterr().out

    def test_somebody_elses_tapproval_stays_theirs(self, settings, bin_dir, capsys):
        theirs = bin_dir / "tapproval"
        theirs.write_text("#!/bin/sh\necho another product\n")
        assert crc.run_install() == 0
        assert "Shortcut" not in capsys.readouterr().out
        assert crc.run_uninstall() == 0
        assert theirs.read_text() == "#!/bin/sh\necho another product\n"

    def test_the_windows_launcher_is_one_line_cmd_has_read_whole(self, monkeypatch):
        monkeypatch.setattr(crc._host, "is_windows", lambda: True)
        text = crc.command_text(r"C:\py\python.exe", r"C:\h\ClaudeRiskClassifier.py")
        assert text.endswith('\r\n(goto) 2>nul & "C:\\py\\python.exe" '
                             '"C:\\h\\ClaudeRiskClassifier.py" --tapproval %*\r\n')
        monkeypatch.setenv("TAPPROVAL_COMMAND_DIR", "bin")
        assert crc._command_path() == os.path.join("bin", "tapproval.cmd")

    def test_the_launcher_runs_as_written(self, bin_dir, tmp_path):
        if os.name == "nt" or not shutil.which("sh"):
            pytest.skip("a /bin/sh launcher")
        assert crc.install_command() is True
        env = dict(os.environ, CLAUDE_SETTINGS_PATH=str(tmp_path / "settings.json"))
        for name in ("CLAUDE_RISK_MODE", "CLAUDE_RISK_RELAY", "CLAUDE_RISK_RELAY_WAIT"):
            env.pop(name, None)
        done = subprocess.run([str(bin_dir / "tapproval"), "help"], capture_output=True,
                              text=True, env=env, timeout=30)
        assert done.returncode == 0 and "tapproval uninstall" in done.stdout


class TestInstallerCLI:
    def _run(self, args, tmp_path):
        env = dict(os.environ)
        env["CLAUDE_SETTINGS_PATH"] = str(tmp_path / "settings.json")
        env["CLAUDE_RISK_AUDIT_LOG"] = str(tmp_path / "audit.jsonl")
        return subprocess.run(
            [sys.executable, os.path.join(os.path.dirname(__file__) or ".",
                                          "ClaudeRiskClassifier.py")] + args,
            capture_output=True, text=True, env=env, timeout=30,
        )

    def _status(self, tmp_path):
        """--status, told of a port nobody listens on: a program of its own
        is past _no_live_relay, and asked the relay this computer runs."""
        env = dict(os.environ, CLAUDE_SETTINGS_PATH=str(tmp_path / "settings.json"),
                   CLAUDE_RISK_AUDIT_LOG=str(tmp_path / "audit.jsonl"))
        code = ("import sys, ClaudeRiskClassifier as c; "
                "c.RELAY_URL = 'http://127.0.0.1:1'; sys.exit(c.main(['--status']))")
        done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                              env=env, timeout=30, cwd=os.path.dirname(crc.__file__))
        assert done.returncode == 0, done.stderr
        return done.stdout

    def test_install_then_status_then_uninstall(self, tmp_path):
        assert self._run(["--install"], tmp_path).returncode == 0
        assert "Installed     : yes" in self._status(tmp_path)
        assert self._run(["--uninstall"], tmp_path).returncode == 0
        assert "Installed     : no" in self._status(tmp_path)

    def test_installed_hook_command_actually_runs(self, tmp_path):
        """The command written into settings.json must work as written."""
        self._run(["--install"], tmp_path)
        data = json.loads((tmp_path / "settings.json").read_text(encoding="utf-8"))
        command = data["hooks"]["PermissionRequest"][0]["hooks"][0]["command"]
        event = json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls -la"}})
        env = dict(os.environ, CLAUDE_RISK_AUDIT_LOG=str(tmp_path / "audit.jsonl"))
        # Default behaviour is the subject here, so drop any ambient
        # wrist-approval settings the machine may have switched on.
        for key in ("CLAUDE_RISK_MODE", "CLAUDE_RISK_RELAY",
                    "CLAUDE_RISK_RELAY_WAIT", "CLAUDE_RISK_CONFIG"):
            env.pop(key, None)
        result = subprocess.run(crc._split_command(command), input=event,
                                capture_output=True, text=True, env=env, timeout=30)
        assert result.returncode == 0
        decision = _behavior(json.loads(result.stdout))
        assert decision == "escalate"


@pytest.mark.usefixtures("_mac_uid")
class TestTheLoginJobIsOnlyClaimedWhenLaunchdTookIt:
    """The installer dropped launchctl's answer, so a bootstrap that
    failed still printed "the relay wakes again at login" (2026-10-14
    tech-debt audit). Every path here is faked: no test touches launchd."""

    def _install(self, monkeypatch, tmp_path, answers):
        calls = []
        replies = iter(answers)
        monkeypatch.setattr(crc.sys, "platform", "darwin")
        monkeypatch.setattr(crc, "_relay_path", lambda: __file__)
        monkeypatch.setattr(crc, "_launch_agent_path", lambda: str(tmp_path / "agent.plist"))
        monkeypatch.setattr(crc, "_launch_agent_is_real", lambda: True)
        monkeypatch.setattr(crc, "_launchctl",
                            lambda *args: calls.append(args[0]) or next(replies))
        monkeypatch.setattr("time.sleep", lambda seconds: None)
        return crc.install_launch_agent(), calls

    def test_a_bootstrap_that_fails_twice_is_not_claimed(self, monkeypatch, tmp_path, capsys):
        ok, calls = self._install(monkeypatch, tmp_path, [False, False, False])
        assert ok is False
        assert calls == ["bootout", "bootstrap", "bootstrap"]
        assert "will not wake by itself" in capsys.readouterr().err

    def test_a_bootstrap_that_succeeds_on_the_retry_is_claimed(self, monkeypatch, tmp_path):
        ok, calls = self._install(monkeypatch, tmp_path, [False, False, True])
        assert ok is True and calls == ["bootout", "bootstrap", "bootstrap"]

    def test_the_job_launchd_reads_says_what_it_runs(self, monkeypatch, tmp_path):
        """Read back as launchd will: the label, this interpreter, the relay
        and --ensure, even from a folder whose name XML would choke on."""
        relay = tmp_path / "R&D <tools>" / "watch_relay.py"
        try:
            relay.parent.mkdir()
        except OSError:
            pytest.skip("this file system refuses < and > in a name")
        relay.write_text("")
        monkeypatch.setattr(crc.sys, "platform", "darwin")
        monkeypatch.setattr(crc, "_relay_path", lambda: str(relay))
        monkeypatch.setattr(crc, "_launch_agent_path", lambda: str(tmp_path / "agent.plist"))
        assert crc.install_launch_agent() is True          # the path is a test's: launchd untouched
        with open(tmp_path / "agent.plist", "rb") as handle:
            job = plistlib.load(handle)
        assert job == {"Label": "com.tapproval.relay",
                       "ProgramArguments": [crc.sys.executable, str(relay), "--ensure"],
                       "RunAtLoad": True}

    def test_a_job_that_was_not_loaded_is_fine(self, monkeypatch, tmp_path):
        """bootout of an unloaded job fails; that is the first install."""
        ok, calls = self._install(monkeypatch, tmp_path, [False, True])
        assert ok is True and calls == ["bootout", "bootstrap"]


class TestWatchRelayBridge:
    """ask_watch() + watch_relay.py, exercised together over real loopback HTTP.

    The safety property under test: every failure mode of the relay — unset,
    unreachable, timing out, replying nonsense — must collapse to "none" so
    the ordinary terminal prompt appears. Only an explicit human allow/deny
    from the watch may change a decision.
    """

    @pytest.fixture
    def relay(self):
        # A real Auth on the suite's key file: the hook signs with it, and
        # a relay with no key would refuse every card.
        server, queue = watch_relay.serve(port=0, auth=watch_relay.Auth())
        _serve(server)
        url = "http://127.0.0.1:%d" % server.server_address[1]
        yield url, queue
        server.shutdown()
        server.server_close()

    def _watch_is_present(self, queue):
        """Simulate a watch on a wrist: the relay only queues cards for one."""
        queue.pending(from_watch=True)

    def _answer_first_card(self, queue, decision):
        """Background 'human': decide the first card that appears."""

        def worker():
            pending = _wait_until(queue.pending, what="a card to answer")
            queue.decide(pending[0]["id"], decision)

        threading.Thread(target=worker, daemon=True).start()

    CARD = {"tier": "HIGH", "headline": "Delete build -r", "detail": "rm -r build"}

    def test_no_relay_configured_is_none_without_network(self):
        policy = dict(crc.DEFAULT_POLICY)
        assert crc.ask_watch(self.CARD, policy) == ("none", None)

    def test_non_http_relay_is_refused(self):
        policy = dict(crc.DEFAULT_POLICY, relay="file:///etc/passwd")
        assert crc.ask_watch(self.CARD, policy) == ("none", None)

    def test_unreachable_relay_fails_closed(self):
        policy = dict(crc.DEFAULT_POLICY, relay="http://127.0.0.1:1", relay_wait=0.5)
        assert crc.ask_watch(self.CARD, policy) == ("none", None)

    def test_watch_allow_comes_back(self, relay):
        url, queue = relay
        self._watch_is_present(queue)
        self._answer_first_card(queue, "allow")
        policy = dict(crc.DEFAULT_POLICY, relay=url, relay_wait=5.0)
        assert crc.ask_watch(self.CARD, policy) == ("allow", None)

    def test_watch_deny_comes_back(self, relay):
        url, queue = relay
        self._watch_is_present(queue)
        self._answer_first_card(queue, "deny")
        policy = dict(crc.DEFAULT_POLICY, relay=url, relay_wait=5.0)
        assert crc.ask_watch(self.CARD, policy) == ("deny", None)

    def test_a_proof_header_that_is_not_ascii_is_refused_not_a_crash(self, capsys):
        """hmac.compare_digest raises TypeError on a str with a non-ASCII
        character, and http.client decodes headers as latin-1: anything on
        the relay's port answering with such a header made ask_watch raise
        against its "never raises" contract. run_hook still escalated, but
        the audit line was skipped (2026-10-25 review). The relay's twin
        was fixed on 2026-10-21."""
        import http.server
        watch_relay.Auth()

        class Impostor(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                body = b'{"decision": "allow"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("X-Tapproval-Proof2", "\xe9" * 64)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Impostor)
        _serve(server)
        try:
            policy = dict(crc.DEFAULT_POLICY,
                          relay="http://127.0.0.1:%d" % server.server_address[1],
                          relay_wait=2.0)
            assert crc.ask_watch(self.CARD, policy) == ("none", None)
        finally:
            server.shutdown()
            server.server_close()
        assert "did not prove the relay's key" in capsys.readouterr().err

    def test_nobody_answers_means_none(self, relay):
        url, _ = relay
        policy = dict(crc.DEFAULT_POLICY, relay=url, relay_wait=0.2)
        assert crc.ask_watch(self.CARD, policy) == ("none", None)

    # A relay that dies holding a card: it took the request, then the
    # process went away and the kernel closed the socket. A user's two
    # cards vanished from the wrist that way on 2026-10-23, while their
    # terminal prompts stayed.
    @staticmethod
    def _dying_relay(hold=0.2, accept=1, silent=False):
        """Listen on a free port, take up to ``accept`` requests, and drop
        each (or, with ``silent``, hold it unanswered). Returns the port,
        the list of connections taken, and a stop()."""
        watch_relay.Auth()          # the key file the hook signs with
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        taken, held = [], []

        def run():
            for _ in range(accept):
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                data = conn.recv(65536)
                if not data:
                    conn.close()        # the hook knocking: is it back yet?
                    continue
                head, _, body = data.partition(b"\r\n\r\n")
                length = int((re.search(rb"(?i)content-length:\s*(\d+)", head)
                              or [0, b"0"])[1])
                while len(body) < length:
                    more = conn.recv(65536)
                    if not more:
                        break
                    body += more
                taken.append(body)
                if silent:
                    held.append(conn)
                    continue
                time.sleep(hold)
                conn.close()

        threading.Thread(target=run, daemon=True).start()

        def stop():
            listener.close()
            for conn in held:
                conn.close()

        return listener.getsockname()[1], taken, stop

    def test_a_relay_that_restarts_gets_the_card_again(self, monkeypatch):
        """The relay dies with the card, a new one comes up on the same
        port, and the hook posts the card to it: the wrist gets the
        question back, and the answer still reaches Claude."""
        monkeypatch.setattr(crc, "RELAY_RETURN_SECONDS", 10.0)
        port, taken, stop = self._dying_relay()
        servers = []

        def restart():
            _wait_until(lambda: taken, what="the first relay to take the card")
            stop()
            time.sleep(0.5)                     # the port stays shut a moment
            server, queue = watch_relay.serve(port=port, auth=watch_relay.Auth())
            servers.append(server)
            _serve(server)
            cards = _wait_until(lambda: queue.pending(from_watch=True),
                                what="the card on the new relay")
            queue.decide(cards[0]["id"], "allow")

        threading.Thread(target=restart, daemon=True).start()
        policy = dict(crc.DEFAULT_POLICY, relay="http://127.0.0.1:%d" % port,
                      relay_wait=20.0)
        try:
            assert crc.ask_watch(self.CARD, policy) == ("allow", None)
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()

    def test_a_stale_tap_by_the_old_id_lands_on_the_reposted_card(self, monkeypatch):
        """#795: the watch may still show the iCloud copy of the card the
        dead relay held, and a tap on it names that card's id. The repost
        keeps the id, so the tap answers the question it was meant for."""
        monkeypatch.setattr(crc, "RELAY_RETURN_SECONDS", 10.0)
        port, taken, stop = self._dying_relay()
        servers, seen = [], []

        def restart():
            _wait_until(lambda: taken, what="the first relay to take the card")
            old_id = json.loads(taken[0])["card"]["post_id"]
            stop()
            time.sleep(0.5)
            server, queue = watch_relay.serve(port=port, auth=watch_relay.Auth())
            servers.append(server)
            _serve(server)
            cards = _wait_until(lambda: queue.pending(from_watch=True),
                                what="the card on the new relay")
            seen.append((old_id, cards[0]["id"]))
            queue.decide(old_id, "allow")

        threading.Thread(target=restart, daemon=True).start()
        policy = dict(crc.DEFAULT_POLICY, relay="http://127.0.0.1:%d" % port,
                      relay_wait=20.0)
        try:
            assert crc.ask_watch(self.CARD, policy) == ("allow", None)
            [(old_id, new_id)] = seen
            assert re.fullmatch(r"[0-9a-f]{12}", old_id) and new_id == old_id
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()

    def test_a_relay_that_never_comes_back_is_no_answer(self, monkeypatch):
        monkeypatch.setattr(crc, "RELAY_RETURN_SECONDS", 1.0)
        port, taken, stop = self._dying_relay()
        threading.Thread(target=lambda: (_wait_until(lambda: taken), stop()),
                         daemon=True).start()
        policy = dict(crc.DEFAULT_POLICY, relay="http://127.0.0.1:%d" % port,
                      relay_wait=20.0)
        started = time.monotonic()
        assert crc.ask_watch(self.CARD, policy) == ("none", None)
        assert time.monotonic() - started < 5.0, "it waited out the whole card"

    def test_a_relay_that_keeps_dying_is_given_up_on(self, monkeypatch):
        monkeypatch.setattr(crc, "RELAY_RETURN_SECONDS", 5.0)
        port, taken, stop = self._dying_relay(hold=0.05, accept=10)
        policy = dict(crc.DEFAULT_POLICY, relay="http://127.0.0.1:%d" % port,
                      relay_wait=20.0)
        try:
            assert crc.ask_watch(self.CARD, policy) == ("none", None)
            assert len(taken) == 1 + crc.RELAY_REPOSTS
        finally:
            stop()

    def test_a_relay_that_simply_times_out_is_not_asked_again(self, monkeypatch):
        """Silence is the wait running out, not a restart: one post."""
        monkeypatch.setattr(crc, "RELAY_RETURN_SECONDS", 5.0)
        monkeypatch.setattr(crc, "RELAY_REPLY_GRACE", 0.2)
        port, taken, stop = self._dying_relay(accept=3, silent=True)
        policy = dict(crc.DEFAULT_POLICY, relay="http://127.0.0.1:%d" % port,
                      relay_wait=0.3)
        try:
            assert crc.ask_watch(self.CARD, policy) == ("none", None)
            assert len(taken) == 1
        finally:
            stop()

    def test_a_relay_that_was_never_there_costs_no_wait(self, monkeypatch):
        """Nothing on the port at the first post is a relay that is off,
        not one restarting: the terminal asks at once, as before."""
        monkeypatch.setattr(crc, "RELAY_RETURN_SECONDS", 10.0)
        policy = dict(crc.DEFAULT_POLICY, relay="http://127.0.0.1:1",
                      relay_wait=20.0)
        started = time.monotonic()
        assert crc.ask_watch(self.CARD, policy) == ("none", None)
        assert time.monotonic() - started < 2.0

    def test_relay_rejects_bogus_decisions(self, relay):
        _, queue = relay
        self._watch_is_present(queue)
        assert queue.decide("nope", "allow") is False          # unknown card
        card_ids = []
        threading.Thread(
            target=lambda: card_ids.append(queue.submit(self.CARD, 1.0)),
            daemon=True).start()
        _wait_until(queue.pending, what="the card to be queued")
        live = queue.pending()[0]["id"]
        assert queue.decide(live, "shrug") is False            # invalid verdict
        assert queue.decide(live, "allow") is True

    def test_enforce_hook_applies_the_watch_answer(self, relay, tmp_path, monkeypatch):
        import io
        url, queue = relay
        monkeypatch.setenv("CLAUDE_RISK_MODE", "enforce")
        monkeypatch.setenv("CLAUDE_RISK_RELAY", url)
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "a.jsonl"))
        monkeypatch.delenv("CLAUDE_RISK_CONFIG", raising=False)
        self._watch_is_present(queue)
        self._answer_first_card(queue, "allow")

        event = {"tool_name": "Bash", "tool_input": {"command": "rm -r build"}}
        stdout = io.StringIO()
        crc.run_hook(stdin=io.StringIO(json.dumps(event)), stdout=stdout)

        response = json.loads(stdout.getvalue())
        assert _behavior(response) == "allow"
        # An allow carries no message: the checked shape is {"behavior":
        # "allow"} and nothing else. The reason lives in the audit log.
        assert response["hookSpecificOutput"]["decision"] == {"behavior": "allow"}
        entries = crc.read_audit({"audit_log": str(tmp_path / "a.jsonl")})
        assert entries[-1]["watch"] == "allow"
        assert entries[-1]["effective"] == "allow"

    def test_shadow_mode_never_contacts_the_relay(self, tmp_path, monkeypatch):
        import io
        monkeypatch.setenv("CLAUDE_RISK_MODE", "shadow")
        # A relay that cannot exist: if shadow mode tried to reach it the
        # request would stall and fail. It must never be asked at all.
        monkeypatch.setenv("CLAUDE_RISK_RELAY", "http://127.0.0.1:1")
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "a.jsonl"))
        monkeypatch.delenv("CLAUDE_RISK_CONFIG", raising=False)

        called = []
        monkeypatch.setattr(crc, "ask_watch",
                            lambda *a, **k: called.append(1) or "allow")
        event = {"tool_name": "Bash", "tool_input": {"command": "rm -r build"}}
        stdout = io.StringIO()
        crc.run_hook(stdin=io.StringIO(json.dumps(event)), stdout=stdout)

        assert called == []
        decision = _behavior(json.loads(stdout.getvalue()))
        assert decision == "escalate"


class TestSelfStartingRelay:
    """--install wires a SessionStart hook so the relay's lifecycle is
    automatic: it exists whenever Claude Code does. No extra hardware, no
    always-on machine, nothing for the user to run."""

    @pytest.fixture(autouse=True)
    def _off_the_machines_ports(self, monkeypatch):
        """Point TUNNEL_PORT and DEFAULT_PORT at ports nobody holds.

        Since a stop is only proved when BOTH listeners are gone, these
        tests would otherwise consult the developer's own running relay
        and fail on a laptop while passing in CI — the worst direction for
        a test to be wrong in, and a coupling this suite already had one
        of elsewhere. The main port too, since --ensure will not start a
        relay onto a port something already holds.
        """
        import socket
        for name in ("TUNNEL_PORT", "DEFAULT_PORT"):
            probe = socket.socket()
            probe.bind(("127.0.0.1", 0))
            free = probe.getsockname()[1]
            probe.close()
            monkeypatch.setattr(watch_relay, name, free)

    def test_install_registers_session_start_relay(self, settings, capsys):
        crc.run_install()
        data = json.loads(settings.read_text())
        starters = data["hooks"]["SessionStart"]
        commands = [h["command"] for e in starters for h in e["hooks"]]
        assert any("watch_relay.py" in c and "--ensure" in c for c in commands)

    def test_install_is_idempotent_with_relay(self, settings, capsys):
        crc.run_install()
        first = settings.read_text()
        crc.run_install()
        assert settings.read_text() == first
        assert "Nothing to do" in capsys.readouterr().out

    def test_uninstall_removes_both_hooks(self, settings, capsys):
        crc.run_install()
        crc.run_uninstall()
        data = json.loads(settings.read_text())
        hooks = data.get("hooks", {})
        assert "PermissionRequest" not in hooks
        assert "SessionStart" not in hooks

    def test_the_self_probe_signs_with_the_key_file(self, monkeypatch):
        """--ensure decides on the pending count and the pairing state,
        which a raw loopback /health no longer carries (2026-10-25 review):
        the probe signs with the key file, as the hook and the bridge do.
        Without a key file it still learns the version."""
        server, queue = watch_relay.serve(port=0, auth=watch_relay.Auth())
        _serve(server)
        monkeypatch.setattr(watch_relay, "DEFAULT_PORT", server.server_address[1])
        try:
            signed = watch_relay._probe_relay()
            assert signed and "pending" in signed and "paired_ever" in signed, signed
            bare = watch_relay._loopback_json("/health")
            assert bare and bare["version"] == watch_relay.RELAY_VERSION, bare
            assert "pending" not in bare and "paired_ever" not in bare, bare
            monkeypatch.setattr(watch_relay.wire, "read_bootstrap", lambda path: None)
            unsigned = watch_relay._probe_relay()
            assert unsigned and unsigned["version"] == watch_relay.RELAY_VERSION
            assert "pending" not in unsigned
        finally:
            server.shutdown()
            server.server_close()

    def test_ensure_detects_running_relay(self, monkeypatch, capsys):
        server, _ = watch_relay.serve(port=0)
        _serve(server)
        monkeypatch.setattr(watch_relay, "DEFAULT_PORT",
                            server.server_address[1])
        spawned = []
        monkeypatch.setattr(watch_relay.subprocess, "Popen",
                            lambda *a, **k: spawned.append(a))
        assert watch_relay.ensure_running() == 0
        assert spawned == []
        server.shutdown()
        server.server_close()

    def test_ensure_spawns_when_down_and_says_so_only_once_it_answers(self, monkeypatch, capsys):
        """A spawn that produces nothing is not a start. Until 2026-09-09
        --ensure printed "started in the background" the moment Popen
        returned, over a child that had already died on a held port."""
        monkeypatch.setattr(watch_relay, "DEFAULT_PORT", 1)  # nothing there
        monkeypatch.setattr(watch_relay, "RELAY_START_WAIT", 0.0)
        spawned = []
        class FakeProc:
            pass
        monkeypatch.setattr(watch_relay.subprocess, "Popen",
                            lambda cmd, **k: spawned.append(cmd) or FakeProc())
        assert watch_relay.ensure_running() == 1
        assert len(spawned) == 1 and "--tunnel" in spawned[0]
        err = capsys.readouterr().err
        assert "did not come up" in err and "started" not in err

    def test_ensure_says_started_when_the_child_actually_serves(self, monkeypatch, capsys):
        started = {}
        def spawn(cmd, **k):
            server, _ = watch_relay.serve(port=0)
            _serve(server)
            started["server"] = server
            monkeypatch.setattr(watch_relay, "DEFAULT_PORT", server.server_address[1])
            return object()
        monkeypatch.setattr(watch_relay, "DEFAULT_PORT", 1)
        monkeypatch.setattr(watch_relay.subprocess, "Popen", spawn)
        try:
            assert watch_relay.ensure_running() == 0
            assert "started in the background" in capsys.readouterr().err
        finally:
            started["server"].shutdown()
            started["server"].server_close()

    def test_ensure_will_not_start_a_second_relay_on_a_held_port(self, monkeypatch, capsys):
        """The 2026-09-09 shape: an older relay that will not die. The
        honest answer is that the old one keeps serving — not a corpse
        on the port and a cheerful line in the log."""
        monkeypatch.setattr(watch_relay, "_probe_relay",
                            lambda timeout=2: {"version": watch_relay.RELAY_VERSION - 1, "pending": 0})
        monkeypatch.setattr(watch_relay, "_stop_relay", lambda deadline=8.0: False)
        monkeypatch.setattr(watch_relay, "_relay_pid", lambda port=None: 4242)
        spawned = []
        monkeypatch.setattr(watch_relay.subprocess, "Popen",
                            lambda cmd, **k: spawned.append(cmd))
        assert watch_relay.ensure_running(updated=True) == 1
        assert spawned == []
        err = capsys.readouterr().err
        assert "could not stop" in err and "4242" in err and "keeps serving" in err

    def test_a_deferred_update_is_tried_again_at_the_next_start(self, monkeypatch, capsys):
        """The owner's Mac, 2026-09-21: checkout at 1.1.9, relay serving
        1.1.8 for three days, and the relay's own condition promising to be
        replaced "the next time Claude Code starts" through dozens of
        starts. `updated` is true only in the invocation whose pull moved
        the checkout; defer that once and nothing ever asked again."""
        monkeypatch.setattr(watch_relay, "_self_update", lambda: None)
        monkeypatch.setattr(watch_relay, "_probe_relay", lambda timeout=2: {
            "version": watch_relay.RELAY_VERSION, "pending": 0,
            "helper_commit": "15642ba"})
        monkeypatch.setattr(watch_relay, "_head_commit", lambda root: "8720a1b")
        monkeypatch.setattr(watch_relay, "helper_provenance",
                            lambda here=None: ("8720a1b", "2026-09-18T22:40:00+02:00"))
        stopped = []
        monkeypatch.setattr(watch_relay, "_stop_relay",
                            lambda deadline=8.0: stopped.append(True) or True)
        monkeypatch.setattr(watch_relay, "RELAY_START_WAIT", 0.0)
        spawned = []
        monkeypatch.setattr(watch_relay.subprocess, "Popen",
                            lambda cmd, **k: spawned.append(cmd) or object())
        watch_relay.ensure_running()              # a plain start: updated=False
        assert stopped == [True], "the older relay was left serving"
        assert len(spawned) == 1 and "--tunnel" in spawned[0]
        assert "already running" not in capsys.readouterr().err

    def test_an_answer_that_hides_the_card_count_is_not_an_empty_relay(self, monkeypatch,
                                                                       capsys):
        """#1371: with the key file unreadable, /health answers unsigned:
        the version, never the card count. --ensure read the missing count
        as "nothing waiting" and could stop a relay holding someone's
        approval. Not knowing is no permission: the update waits."""
        monkeypatch.setattr(watch_relay, "_self_update", lambda: None)
        monkeypatch.setattr(watch_relay, "_probe_relay", lambda timeout=2: {
            "ok": True, "version": watch_relay.RELAY_VERSION, "helper": "1.0.0"})
        monkeypatch.setattr(watch_relay, "_admin_call", lambda path, timeout=2: None)
        stopped = []
        monkeypatch.setattr(watch_relay, "_stop_relay",
                            lambda deadline=8.0: stopped.append(True) or True)
        spawned = []
        monkeypatch.setattr(watch_relay.subprocess, "Popen",
                            lambda cmd, **k: spawned.append(cmd) or object())
        assert watch_relay.ensure_running() == 0
        assert stopped == [] and spawned == [], "a relay that may hold a card was replaced"
        assert "cannot see whether a card is waiting" in capsys.readouterr().err

    def test_the_retry_still_waits_for_a_card(self, monkeypatch, capsys):
        """Trying again is not permission to interrupt: a relay holding a
        card is holding someone's approval, on the second try as on the
        first."""
        monkeypatch.setattr(watch_relay, "_self_update", lambda: None)
        monkeypatch.setattr(watch_relay, "_probe_relay", lambda timeout=2: {
            "version": watch_relay.RELAY_VERSION, "pending": 1,
            "helper_commit": "15642ba"})
        monkeypatch.setattr(watch_relay, "_head_commit", lambda root: "8720a1b")
        monkeypatch.setattr(watch_relay, "helper_provenance",
                            lambda here=None: ("8720a1b", "x"))
        monkeypatch.setattr(watch_relay, "_admin_call", lambda path, timeout=2: {"ok": True})
        stopped = []
        monkeypatch.setattr(watch_relay, "_stop_relay",
                            lambda deadline=8.0: stopped.append(True) or True)
        assert watch_relay.ensure_running() == 0
        assert stopped == []
        assert "deferred" in capsys.readouterr().err

    def test_a_card_that_arrives_after_the_look_still_stops_the_swap(self, monkeypatch, capsys):
        """The first look at /health can be twenty seconds old by the time
        the old relay is stopped, and a card posted in between died with
        it. So the relay is asked again right before it is stopped."""
        monkeypatch.setattr(watch_relay, "_self_update", lambda: None)
        looks = iter([0, 1])
        monkeypatch.setattr(watch_relay, "_probe_relay", lambda timeout=2: {
            "version": watch_relay.RELAY_VERSION - 1, "pending": next(looks, 1)})
        monkeypatch.setattr(watch_relay, "_admin_call", lambda path, timeout=2: {"ok": True})
        stopped = []
        monkeypatch.setattr(watch_relay, "_stop_relay",
                            lambda deadline=8.0: stopped.append(True) or True)
        assert watch_relay.ensure_running(updated=True) == 0
        assert stopped == []
        assert "deferred" in capsys.readouterr().err

    @pytest.mark.parametrize("serving, installed", [
        (None, "8720a1b"),        # an older relay that reports no commit
        ("15642ba", None),        # a plugin install: no .git to ask
        (None, None),
        ("8720a1b", "8720a1b"),   # the same code: nothing to do
    ])
    def test_a_working_relay_is_not_replaced_on_a_guess(self, monkeypatch, capsys,
                                                         serving, installed):
        monkeypatch.setattr(watch_relay, "_self_update", lambda: None)
        monkeypatch.setattr(watch_relay, "_probe_relay", lambda timeout=2: {
            "version": watch_relay.RELAY_VERSION, "pending": 0,
            "paired_ever": True, "helper_commit": serving})
        monkeypatch.setattr(watch_relay, "_head_commit", lambda root: installed)
        monkeypatch.setattr(watch_relay, "helper_provenance",
                            lambda here=None: (installed, "x"))
        stopped = []
        monkeypatch.setattr(watch_relay, "_stop_relay",
                            lambda deadline=8.0: stopped.append(True) or True)
        assert watch_relay.ensure_running() == 0
        assert stopped == []
        assert "already running" in capsys.readouterr().err

    def _plugin_start(self, monkeypatch, running_helper, pending=0):
        """A plugin install (no commit anywhere) starting a session while a
        relay of ``running_helper`` serves. Returns whether it was stopped."""
        monkeypatch.setattr(watch_relay, "_self_update", lambda: None)
        monkeypatch.setattr(watch_relay, "HELPER_VERSION", "1.1.72")
        monkeypatch.setattr(watch_relay, "_probe_relay", lambda timeout=2: {
            "version": watch_relay.RELAY_VERSION, "pending": pending, "paired_ever": True,
            "helper": running_helper, "helper_commit": None})
        monkeypatch.setattr(watch_relay, "_head_commit", lambda root: None)
        monkeypatch.setattr(watch_relay, "helper_provenance", lambda here=None: (None, None))
        monkeypatch.setattr(watch_relay, "_admin_call", lambda path, timeout=2: {"ok": True})
        monkeypatch.setattr(watch_relay, "RELAY_START_WAIT", 0.0)
        monkeypatch.setattr(watch_relay.subprocess, "Popen", lambda cmd, **k: object())
        stopped = []
        monkeypatch.setattr(watch_relay, "_stop_relay",
                            lambda deadline=8.0: stopped.append(True) or True)
        watch_relay.ensure_running()
        return stopped == [True]

    def test_an_updated_plugin_helper_takes_over_from_the_old_one(self, monkeypatch):
        """Claude Code updates a plugin install in a new folder and starts
        sessions from it, while the relay it started earlier keeps serving:
        no commit to compare, the same protocol, so it served the old code
        until the computer restarted (2026-10-23). Its version says it."""
        assert self._plugin_start(monkeypatch, "1.1.70")

    @pytest.mark.parametrize("running", ["1.1.72", "1.1.80", "unknown", None, "nightly"])
    def test_the_same_newer_or_unreadable_helper_is_left_serving(self, monkeypatch, running):
        assert not self._plugin_start(monkeypatch, running)

    def test_an_older_plugin_helper_still_waits_for_a_card(self, monkeypatch):
        assert not self._plugin_start(monkeypatch, "1.1.70", pending=1)

    def test_stop_asks_by_pid_then_insists_and_reports_the_truth(self, monkeypatch):
        """pkill -f could not see the relay at all; the pid can always be
        signalled. TERM first; KILL when TERM is ignored; and the return
        value is whether the port is actually free, nothing else."""
        sent = []
        monkeypatch.setattr(watch_relay, "_relay_pid", lambda port=None: 4242)
        monkeypatch.setattr(watch_relay.os, "kill", lambda pid, sig: sent.append((pid, sig)))

        def still_up(timeout=2):
            # `os` is one module for the whole process, so while this test
            # waits its three seconds any other thread's signal lands in
            # `sent` too. On 2026-12-20 a thread left by an earlier test
            # sent one, and CI failed on a pull request that touched no
            # Python. Stand in for that thread here.
            watch_relay.os.kill(1143, watch_relay.signal.SIGTERM)
            return {"version": 2}

        monkeypatch.setattr(watch_relay, "_probe_relay", still_up)
        assert watch_relay._stop_relay(deadline=0.0) is False
        # Windows has no KILL: its TERM already ends the process.
        hard = getattr(watch_relay.signal, "SIGKILL", watch_relay.signal.SIGTERM)
        # Only what was sent to the relay counts.
        assert [each for each in sent if each[0] == 4242] == [
            (4242, watch_relay.signal.SIGTERM), (4242, hard)]

    def test_stop_is_content_with_a_relay_that_leaves_when_asked(self, monkeypatch):
        sent = []
        alive = {"up": True}
        monkeypatch.setattr(watch_relay, "_relay_pid", lambda port=None: 4242)
        def kill(pid, sig):
            sent.append(sig)
            alive["up"] = False
        monkeypatch.setattr(watch_relay.os, "kill", kill)
        monkeypatch.setattr(watch_relay, "_probe_relay",
                            lambda timeout=2: {"version": 2} if alive["up"] else None)
        assert watch_relay._stop_relay(deadline=1.0) is True
        assert sent == [watch_relay.signal.SIGTERM], "KILL must not follow a TERM that worked"

    def test_the_relay_is_found_by_the_pid_it_wrote(self, tmp_path, monkeypatch):
        pidfile = tmp_path / "relay.pid"
        pidfile.write_text(str(os.getpid()))
        monkeypatch.setattr(watch_relay, "PID_FILE", str(pidfile))
        assert watch_relay._relay_pid() == os.getpid()
        pidfile.write_text("999999999")                # a pid that is not alive
        monkeypatch.setattr(watch_relay.subprocess, "run",
                            lambda *a, **k: subprocess.CompletedProcess(a[0], 0, "", ""))
        assert watch_relay._relay_pid(port=1) is None, "a stale pidfile is not a relay"


class TestStatusRelayAwareness:
    def test_the_suite_never_asks_the_live_relay(self, monkeypatch):
        """_no_live_relay (tests_common.py), against a listener standing in
        for the relay this computer runs: nobody may knock."""
        with socket.socket() as live:
            live.bind(("127.0.0.1", 0))
            live.listen(1)
            live.settimeout(0.3)
            port = live.getsockname()[1]
            monkeypatch.setattr(crc, "RELAY_PORT", port)
            monkeypatch.setattr(crc, "RELAY_URL", "http://127.0.0.1:%d" % port)
            assert crc._relay_json("/health") is None
            with pytest.raises(socket.timeout):
                live.accept()

    def test_no_shared_fixture_is_left_off_the_list(self):
        """A topic file gets only what tests_common's __all__ names, so a
        guard missing from it protects nothing and says nothing: the one
        above did just that when it was written."""
        shared = sys.modules["tests_common"]
        source = Path(shared.__file__).read_text(encoding="utf-8")
        fixtures = re.findall(r"^@pytest\.fixture\b.*\ndef (\w+)", source, re.M)
        assert len(fixtures) > 15
        assert [name for name in fixtures if name not in shared.__all__] == []

    def test_status_reports_wired_relay(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "s.json"))
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "a.jsonl"))
        crc.run_install()
        capsys.readouterr()
        crc.run_status()
        out = capsys.readouterr().out
        assert "starts itself with every Claude Code session" in out
        assert "Relay         :" in out

    @pytest.mark.parametrize("codex, said", [("installed", "Claude Code or Codex session"),
                                             (None, "Claude Code session")])
    def test_install_names_codex_only_where_it_wired_codex(self, codex, said, tmp_path,
                                                           monkeypatch, capsys):
        """Readers use Claude Code, Codex or both (owner, 2026-11-26): a
        Codex user is not told to start a Claude Code session."""
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "s.json"))
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "a.jsonl"))
        monkeypatch.setattr(crc, "install_codex", lambda: codex)
        monkeypatch.setattr(crc, "_say_codex", lambda state: None)
        crc.run_install()
        out = capsys.readouterr().out
        assert "Relay    : starts itself with every " + said in out
        assert "Next: start a new " + said in out

    def test_status_flags_missing_relay_hook(self, tmp_path, monkeypatch, capsys):
        settings = tmp_path / "s.json"
        settings.write_text(json.dumps({"hooks": {"PermissionRequest": [
            {"matcher": "*", "hooks": [{"type": "command",
             "command": "python3 /x/ClaudeRiskClassifier.py"}]}]}}),
            encoding="utf-8")
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(settings))
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "a.jsonl"))
        crc.run_status()
        assert "not wired" in capsys.readouterr().out


class TestAnUpdateKeepsTheAwayAddress:
    """2026-09-30, 09:26: helper 1.1.28 went in and the relay minted a new
    away address although the old one was healthy — the watch had been
    using it a second earlier. One probe, fired the instant the new relay
    bound its tunnel port, met the edge still reconnecting to a dead
    origin. The probe now allows the edge a few seconds, and a changed
    address is said out loud."""

    URL = "https://calm-river-words.trycloudflare.com"

    @pytest.fixture(autouse=True)
    def _state(self, monkeypatch):
        monkeypatch.setattr(relay_tunnel, "TUNNEL_URL", None)
        monkeypatch.setattr(relay_tunnel, "TUNNEL_PROBE_GAP", 0)
        watch_relay.clear_condition("tunnel")
        yield
        watch_relay.clear_condition("tunnel")

    def test_the_probe_waits_out_a_bad_edge(self, monkeypatch):
        replies = iter([False, False, True])
        calls = []
        monkeypatch.setattr(relay_tunnel, "_tunnel_answers",
                            lambda url, token: calls.append(url) or next(replies))
        assert relay_tunnel._tunnel_answers_soon(self.URL, "tok", tries=5)
        assert len(calls) == 3, "stops at the first real answer"

    def test_the_probe_gives_up_after_its_tries(self, monkeypatch):
        calls = []
        monkeypatch.setattr(relay_tunnel, "_tunnel_answers",
                            lambda url, token: calls.append(url) or False)
        assert not relay_tunnel._tunnel_answers_soon(self.URL, "tok", tries=4)
        assert len(calls) == 4

    def test_adoption_survives_one_bad_reply(self, monkeypatch):
        replies = iter([False, True])
        monkeypatch.setattr(relay_tunnel, "_cloudflared", lambda: "/usr/bin/true")
        monkeypatch.setattr(relay_tunnel, "_adoptable_tunnel",
                            lambda port: {"pid": 4242, "url": self.URL, "port": port})
        monkeypatch.setattr(relay_tunnel, "_tunnel_answers",
                            lambda url, token: next(replies))
        monkeypatch.setattr(relay_tunnel, "_reap_stale_tunnels",
                            lambda port, keep=None: None)

        def no_new_tunnel(*a, **k):
            raise AssertionError("a tunnel that answers on the second try is kept")
        monkeypatch.setattr(watch_relay.subprocess, "Popen", no_new_tunnel)
        handle = watch_relay.start_tunnel(8978, "tok")
        assert handle.pid == 4242
        assert relay_tunnel.TUNNEL_URL == self.URL + "/t/tok"

    def test_a_changed_address_is_said_not_silent(self, monkeypatch):
        monkeypatch.setattr(relay_tunnel, "_cloudflared", lambda: "/usr/bin/true")
        monkeypatch.setattr(relay_tunnel, "_adoptable_tunnel",
                            lambda port: {"pid": 4242, "url": self.URL, "port": port})
        monkeypatch.setattr(relay_tunnel, "_tunnel_answers", lambda url, token: False)
        monkeypatch.setattr(relay_tunnel, "_reap_stale_tunnels",
                            lambda port, keep=None: None)
        monkeypatch.setattr(relay_tunnel, "_remember_tunnel", lambda *a: None)
        fresh = "https://new-words-here.trycloudflare.com"

        _fake_cloudflared(monkeypatch, fresh)
        watch_relay.start_tunnel(8978, "tok")
        _wait_until(lambda: relay_tunnel.TUNNEL_URL, what="the tunnel address")
        assert relay_tunnel.TUNNEL_URL == fresh + "/t/tok"
        said = [c["detail"] for c in watch_relay.conditions() if c["key"] == "tunnel"]
        assert said and "changed" in said[0] and "icloud" in said[0].lower(), said
        # Nothing is asked of the person: iCloud carries the new address.
        assert [c["tone"] for c in watch_relay.conditions()
                if c["key"] == "tunnel"] == ["in_hand"]

    def test_cloudflared_does_not_die_with_the_relay(self, monkeypatch):
        """Its stderr was a pipe into the relay: when the relay exited,
        cloudflared's next log line killed it. It now writes to its own
        file, in its own session, so the next relay can adopt it."""
        monkeypatch.setattr(relay_tunnel, "_cloudflared", lambda: "/usr/bin/true")
        monkeypatch.setattr(relay_tunnel, "_adoptable_tunnel", lambda port: None)
        monkeypatch.setattr(relay_tunnel, "_reap_stale_tunnels",
                            lambda port, keep=None: None)
        monkeypatch.setattr(relay_tunnel, "_remember_tunnel", lambda *a: None)
        calls = []
        _fake_cloudflared(monkeypatch, "https://own-file.trycloudflare.com", calls)
        watch_relay.start_tunnel(8978, "tok")
        started = calls[0]
        if tapproval_host.native_windows():                 # no sessions there
            assert started["creationflags"] & tapproval_host._DETACHED_PROCESS
        else:
            assert started.get("start_new_session") is True
        assert started.get("stderr") is not watch_relay.subprocess.PIPE
        assert started.get("stdout") is not watch_relay.subprocess.PIPE
        assert _owner_only(relay_tunnel.TUNNEL_LOG)

    def test_a_healthy_check_clears_the_notice(self, monkeypatch):
        monkeypatch.setattr(relay_tunnel, "TUNNEL_URL", self.URL + "/t/tok")
        watch_relay.note_condition("tunnel", "The away address changed.")
        monkeypatch.setattr(relay_tunnel, "_pid_alive", lambda pid: True)
        monkeypatch.setattr(relay_tunnel, "_tunnel_answers", lambda url, token: True)
        watch_relay.watch_tunnel(relay_tunnel._AdoptedTunnel(4242), 8978, "tok",
                                 sleep=lambda s: None,
                                 checks=relay_tunnel.TUNNEL_PROBE_EVERY)
        assert not [c for c in watch_relay.conditions() if c["key"] == "tunnel"]


@pytest.mark.private_layout
class TestTheBridgeSigns:
    """The Mac bridge proved its key by sending it, in X-Tapproval-Token,
    and so kept the relay accepting a key sent in the clear from every
    caller. It signs now, through one function in the file the watch
    compiles too (Shared/RelaySigning.swift); TestSigningVectors holds the
    bytes, and this holds the bridge's shape."""

    def _source(self, *parts):
        path = os.path.join(_ROOT, "WatchApp", *parts)
        if not os.path.isfile(path):
            pytest.skip("no Mac bridge in this layout")
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    def test_the_bridge_never_sends_its_key(self):
        source = (self._source("Bridge", "main.swift")
                  + self._source("Shared", "RelaySigning.swift"))
        assert 'forHTTPHeaderField: "X-Tapproval-Token"' not in source

    def test_every_relay_call_goes_through_the_signer(self):
        """Since the bridge checks the relay's proof (2026-10-16 review,
        S10) it signs in provenData, which keeps the nonce it needs for
        that: relayData hands it the session, and nothing calls the
        session itself."""
        main = self._source("Bridge", "main.swift")
        assert main.count(".data(for:") == 1, (
            "a relay call that skips relayData(for:) goes out unsigned")
        proven = main.split("func provenData(", 1)[1].split("\n}\n", 1)[0]
        assert "try await session.data(for: signed)" in proven
        assert "RelaySigning.header(key: key, request: request, nonce: nonce," in proven
        assert "v2: true" in proven and "v2: false" not in proven
        relay_data = main.split("func relayData(", 1)[1].split("\n}\n", 1)[0]
        assert ("provenData(for: request, key: bootstrapToken(), session: relaySession)"
                in relay_data)

    def test_the_bridge_signs_v2(self):
        """v1 leaves the query out, so a signed `?id=A` could be replayed as
        `?id=B`; the bridge was the last caller still sending it."""
        signing = self._source("Shared", "RelaySigning.swift")
        signed = signing[signing.index("static func signed("):]
        signed = signed[:signed.index("\n    }\n")]
        assert "v2: true" in signed and "v2: false" not in signed


class TestThePairingKeyIsInTheKeychain:
    """The watch's pairing key lived in UserDefaults and iCloud's key-value
    store, beside learned addresses (tech-debt item 6). It is a credential:
    the Keychain holds it now, and nothing writes it back to the old home
    but the fallback for a Keychain that refuses, which is UserDefaults
    alone, never iCloud."""

    def _source(self, name):
        path = os.path.join(_ROOT, "WatchApp", "Tapproval", name)
        if not os.path.isfile(path):
            pytest.skip("no watch app in this layout")
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    def test_the_key_is_not_kept_with_the_settings(self):
        model = self._source("RelayModel.swift")
        assert 'recall("relayToken")' not in model
        assert 'persist(relayToken' not in model
        assert "PairingKey.load(" in model and "PairingKey.save(" in model

    def test_the_keychain_item_stays_on_this_watch(self):
        store = self._source("KeyStore.swift")
        assert "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly" in store
        assert "kSecAttrSynchronizable" not in store
        assert "kSecAttrAccessGroup" not in store

    def test_the_fallback_never_reaches_icloud(self):
        store = self._source("KeyStore.swift")
        save = store[store.index("static func save("):]
        save = save[:save.index("\n    }\n")]
        assert "NSUbiquitousKeyValueStore" not in save
        assert "fallback?.set(value, forKey: oldName)" in save


class TestTheBridgeIsWatched:
    """The iCloud route — the only way cards reach a watch away from home
    with the phone off — rode on the Mac bridge, and the relay said nothing
    when it stopped: /health carried a bare `alert_route: null`. Now it is a
    sentence on the Connection screen."""

    @pytest.fixture(autouse=True)
    def _clean(self, monkeypatch):
        monkeypatch.setattr(watch_relay, "bridge_installed", lambda: True)
        watch_relay.clear_condition("bridge")
        self.queue = watch_relay.CardQueue()
        yield
        watch_relay.clear_condition("bridge")

    def _said(self):
        return [c["detail"] for c in watch_relay.conditions() if c["key"] == "bridge"]

    def test_a_silent_bridge_is_named(self):
        self.queue.last_bridge_poll = 1000.0
        ok = watch_relay.check_bridge(self.queue, started=0.0,
                                      now=1000.0 + watch_relay.BRIDGE_SILENT_SECONDS + 1)
        assert ok is False
        said = self._said()
        assert said and "icloud" in said[0].lower() and "bridge" in said[0].lower(), said

    def test_a_polling_bridge_clears_it(self):
        watch_relay.note_condition("bridge", "stale")
        self.queue.last_bridge_poll = 1000.0
        assert watch_relay.check_bridge(self.queue, started=0.0, now=1010.0)
        assert self._said() == []

    def test_a_bridge_that_never_polled_gets_a_grace(self):
        self.queue.last_bridge_poll = None
        assert watch_relay.check_bridge(self.queue, started=1000.0, now=1030.0)
        assert self._said() == []
        assert not watch_relay.check_bridge(
            self.queue, started=1000.0,
            now=1000.0 + watch_relay.BRIDGE_SILENT_SECONDS + 1)

    def test_no_bridge_installed_is_not_a_fault(self, monkeypatch):
        monkeypatch.setattr(watch_relay, "bridge_installed", lambda: False)
        watch_relay.note_condition("bridge", "stale")
        assert watch_relay.check_bridge(self.queue, started=0.0, now=10_000.0)
        assert self._said() == []

    def test_the_relay_starts_the_watch(self):
        import inspect
        assert "watch_bridge" in inspect.getsource(watch_relay.main)

    def test_a_look_that_breaks_is_not_the_last_one(self, monkeypatch, capsys):
        """The first exception ended the thread, so a bridge that stopped a
        day later was never said (#1491)."""
        looks = []

        def bridge(queue, started):
            looks.append("bridge")
            if len(looks) == 1:
                raise RuntimeError("a disk that did not answer")
        monkeypatch.setattr(watch_relay, "check_bridge", bridge)
        monkeypatch.setattr(watch_relay, "check_codex_hook", lambda: looks.append("codex"))
        watch_relay.watch_bridge(self.queue, sleep=lambda _s: None, checks=2)
        assert looks == ["bridge", "codex", "bridge", "codex"]
        assert "a disk that did not answer" in capsys.readouterr().err

    def _saves_said(self):
        return [c["detail"] for c in watch_relay.conditions() if c["key"] == "bridge_saves"]

    def test_a_bridge_whose_saves_are_refused_is_named(self, fresh_auth):
        """A bridge whose CloudKit saves all failed retried every card every
        2 s for ever and told nobody: the away watch simply got no cards
        (2026-10-25 review). The bridge now says so through /bridge-status,
        and the sentence reaches the Connection screen."""
        watch_relay.clear_condition("bridge_saves")
        server, _ = watch_relay.serve(port=0, auth=fresh_auth)
        _serve(server)
        base = "http://127.0.0.1:%d" % server.server_address[1]
        try:
            status, body = relay_call(base + "/bridge-status", token=fresh_auth.bootstrap,
                                      method="POST",
                                      body={"saves": {"failing": True, "error": "quota exceeded"}})
            assert status == 200 and body == {"ok": True}
            said = self._saves_said()
            assert said and "iCloud" in said[0] and "quota exceeded" in said[0], said
            status, body = relay_call(base + "/bridge-status", token=fresh_auth.bootstrap,
                                      method="POST", body={"saves": {"failing": False}})
            assert status == 200 and body == {"ok": True}
            assert self._saves_said() == []
            # A body that says nothing about saves changes nothing.
            watch_relay.note_condition("bridge_saves", "still")
            relay_call(base + "/bridge-status", token=fresh_auth.bootstrap, method="POST",
                       body={"icloud": "available"})
            assert self._saves_said() == ["still"]
            # Nonsense is refused, not recorded.
            assert watch_relay.note_bridge_saves("yes") is False
            assert watch_relay.note_bridge_saves({"failing": "maybe"}) is False
        finally:
            watch_relay.clear_condition("bridge_saves")
            server.shutdown()
            server.server_close()

    def test_the_bridge_reports_refused_saves_and_backs_off(self):
        """The bridge's half, read from its source: it counts refusals in a
        row, holds its saves for the server's retry-after (or 30 s) instead
        of every card every 2 s, and posts `saves` to /bridge-status both
        when they fail and when they work again."""
        path = os.path.join(_ROOT, "WatchApp", "Bridge", "main.swift")
        if not os.path.isfile(path):
            pytest.skip("no bridge in this layout")
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        assert "retryAfterSeconds" in source
        assert "saveFailures" in source and "savesHeldUntil" in source
        # One record's refusal holds that card alone: holding every save
        # for it kept each card behind it off iCloud (2026-10-26 review).
        assert "func holdsEverySave(" in source and "cardHeldUntil[card.id]" in source
        tick = source[source.index("func tick()"):]
        loop = tick[:tick.index("await mirror(card)")]
        assert "Date() < until { continue }" in loop, "a held card must not stop the others"
        assert '"saves"' in source and "bridge-status" in source
        assert '"failing"' in source


class TestStatusTroubleshoots:
    """--status used to stop at "relay running". It now reads the relay's
    own conditions and says the one next step."""

    HEALTH = {"ok": True, "pending": 0, "watch_seen_seconds_ago": 40,
              "alert_route": "bridge", "helper": "1.1.29",
              "conditions": [], "paired_ever": True}

    def _lines(self, health, tunnel=None, answers=None):
        return crc.connection_lines(health, tunnel or {}, answers)

    @pytest.mark.parametrize("health", [
        dict(HEALTH, conditions=["words", 3, None, {"detail": "The real one"}]),
        dict(HEALTH, conditions={"detail": "not a list"}),
        dict(HEALTH, conditions="words", watch_seen_seconds_ago="soon"),
    ])
    def test_conditions_of_any_shape_are_read_not_crashed_on(self, health):
        """Whatever answers on the relay's port is another program's JSON
        until proven otherwise (2026-11-14 review)."""
        text = "\n".join(self._lines(health))
        assert "Relay         : running" in text and "Next step" in text
        if isinstance(health["conditions"], list):
            assert "Problem       : The real one" in text

    @pytest.mark.parametrize("answer", ["[]", '["ok"]', "3", '"words"', "null"])
    def test_an_answer_that_is_not_an_object_is_no_relay(self, monkeypatch, answer, capsys,
                                                         tmp_path):
        import io
        import urllib.request
        monkeypatch.setattr(crc, "_relay_key", lambda _env: "")
        class Reply(io.BytesIO):
            def __enter__(self):
                return self
            def __exit__(self, *_a):
                return False
        monkeypatch.setattr(urllib.request, "urlopen",
                            lambda *_a, **_k: Reply(answer.encode()))
        assert crc._relay_health() is None
        monkeypatch.setenv("CLAUDE_PLUGINS_DIR", str(tmp_path / "empty"))
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "settings.json"))
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
        monkeypatch.delenv("CLAUDE_PLUGIN_ROOT", raising=False)
        assert crc.run_status() == 0
        assert "Relay         : not running" in capsys.readouterr().out

    def test_all_well_says_so(self):
        lines = self._lines(self.HEALTH, {"url": "https://a.trycloudflare.com/t/x",
                                          "tailscale": "http://100.1.2.3:8977"}, True)
        text = "\n".join(lines)
        assert "iCloud route  : on" in text
        assert "answers" in text and "Next step     : none" in text
        assert "~/.tapproval/logs/relay.log" in text

    def test_a_condition_is_printed_and_becomes_the_next_step(self):
        health = dict(self.HEALTH, alert_route=None, conditions=[
            {"key": "bridge", "detail": "The iCloud route is off: the bridge is not running."}])
        text = "\n".join(self._lines(health, {"url": None}, None))
        assert "The iCloud route is off" in text
        assert "iCloud route  : off" in text
        assert "Next step     : The iCloud route is off" in text

    def test_a_dead_away_address_is_the_next_step(self):
        text = "\n".join(self._lines(self.HEALTH,
                                     {"url": "https://a.trycloudflare.com/t/x"}, False))
        assert "does not answer" in text
        assert "Next step     :" in text and "--ensure" not in text.split("Next step")[0]

    def test_no_relay_says_how_to_start_it(self):
        text = "\n".join(self._lines(None))
        assert "not running" in text and "--ensure" in text

    def test_no_relay_names_this_copys_own_relay(self):
        """A plugin install has no ~/.tapproval checkout: the step names the
        relay beside this script, wherever it was installed (2026-12-06)."""
        text = "\n".join(self._lines(None))
        assert crc._relay_path() in text
        assert "~/.tapproval/watch_relay.py" not in text

    def test_a_watch_never_seen_says_pair(self):
        """The step is the watch, not a phrase for the agent: nothing ever
        understood "Open Tapproval pairing" (2026-12-06)."""
        health = dict(self.HEALTH, watch_seen_seconds_ago=None, paired_ever=False)
        text = "\n".join(self._lines(health, {"url": None}, None))
        assert "Next step     : open Tapproval on your watch" in text
        assert "Open Tapproval pairing" not in text


class TestTheHelperKeepsItsFilesInOneFolder:
    """Until 1.1.60 the helper left eight files loose in the home folder as
    ~/.tapproval-*. They live in ~/.tapproval/data and ~/.tapproval/logs
    now, beside its code, moved once by the relay (owner, 2026-10-21) —
    and nothing a user set up, above all a paired watch, is lost on the way.
    The suite's fixture points both folders into the test's own tmp_path."""

    @staticmethod
    def _old_install():
        loose = watch_relay.LEGACY_HOME
        os.makedirs(loose, exist_ok=True)
        for _folder, _name, legacy in watch_relay.LOOSE_FILES:
            with open(os.path.join(loose, legacy), "w", encoding="utf-8") as handle:
                handle.write("old " + legacy)
        return loose

    @staticmethod
    def _bridge(version):
        contents = os.path.join(bridge_install.app_path(), "Contents")
        os.makedirs(contents, exist_ok=True)
        with open(os.path.join(contents, "Info.plist"), "wb") as handle:
            plistlib.dump({"CFBundleShortVersionString": version}, handle)

    def test_every_loose_file_moves_and_keeps_what_it_held(self):
        loose = self._old_install()
        moved = watch_relay.move_loose_files()
        assert sorted(moved) == sorted(name for _f, name, _l in watch_relay.LOOSE_FILES)
        for folder, name, legacy in watch_relay.LOOSE_FILES:
            assert not os.path.exists(os.path.join(loose, legacy)), legacy
            with open(os.path.join(watch_relay.TAPPROVAL_DIR, folder, name), encoding="utf-8") as handle:
                assert handle.read() == "old " + legacy
        data = os.path.join(watch_relay.TAPPROVAL_DIR, "data")
        assert _owner_only(data, 0o700), "the keys' folder is this user's alone"
        assert watch_relay.move_loose_files() == [], "once"

    def test_a_paired_watch_needs_no_new_pairing(self):
        old = os.path.join(watch_relay.LEGACY_HOME, ".tapproval-auth.json")
        os.makedirs(watch_relay.LEGACY_HOME, exist_ok=True)
        before = _RealAuth(path=old)
        token = before.issue_device("watch-1")
        assert relay_state.home_file("data", "auth.json", ".tapproval-auth.json") == old
        assert watch_relay.move_loose_files() == ["auth.json"]
        where = relay_state.home_file("data", "auth.json", ".tapproval-auth.json")
        assert where == os.path.join(watch_relay.TAPPROVAL_DIR, "data", "auth.json")
        assert _owner_only(where)
        after = _RealAuth(path=where)
        assert [d["token"] for d in after.devices if d.get("id") == "watch-1"] == [token]
        assert after.bootstrap == before.bootstrap, "the bridge's key, too"

    def test_the_key_waits_for_a_bridge_that_can_find_it(self):
        """Bridge 1.0.0 reads ~/.tapproval-auth.json and nothing else: moving
        the key under it would stop a closed watch buzzing."""
        loose = self._old_install()
        self._bridge("1.0.0")
        moved = watch_relay.move_loose_files()
        assert "auth.json" not in moved and "tunnel.json" in moved
        assert os.path.exists(os.path.join(loose, ".tapproval-auth.json"))
        self._bridge("1.0.1")
        assert watch_relay.move_loose_files() == ["auth.json"]

    def test_a_bridge_whose_version_cannot_be_read_keeps_the_key_too(self):
        self._old_install()
        os.makedirs(bridge_install.app_path())                # no Info.plist
        assert "auth.json" not in watch_relay.move_loose_files()

    def test_the_bridge_the_helper_ships_reads_the_new_place(self):
        """Otherwise the key of a Mac with the bridge would never move."""
        with open(os.path.join(_ROOT, "bridge.json"), encoding="utf-8") as handle:
            pinned = tuple(int(p) for p in json.load(handle)["version"].split("."))
        assert pinned >= watch_relay.BRIDGE_READS_DATA_DIR

    def test_a_file_already_in_the_new_place_is_never_overwritten(self):
        loose = self._old_install()
        logs = os.path.join(watch_relay.TAPPROVAL_DIR, "logs")
        os.makedirs(logs)
        with open(os.path.join(logs, "relay.log"), "w", encoding="utf-8") as handle:
            handle.write("new")
        assert "relay.log" not in watch_relay.move_loose_files()
        with open(os.path.join(logs, "relay.log"), encoding="utf-8") as handle:
            assert handle.read() == "new"
        assert os.path.exists(os.path.join(loose, ".tapproval-relay.log"))

    def test_after_the_move_every_path_points_at_the_new_place(self, monkeypatch):
        """_use_moved_files re-points everything this process holds, from
        the same recipe the import used, and keeps a path a variable chose."""
        names = ("AUTH_FILE", "PID_FILE", "RELAY_LOG", "SAY_LOG", "_UPDATE_STAMP",
                 "TUNNEL_STATE", "TUNNEL_LOG")
        def home(name):
            return relay_tunnel if name.startswith("TUNNEL_") else watch_relay
        for name in names:                      # put back whatever this test sets
            monkeypatch.setattr(home(name), name, getattr(home(name), name))
        monkeypatch.setattr(crash_report, "CRASH_LOG", crash_report.CRASH_LOG)
        monkeypatch.setenv("TAPPROVAL_PID_FILE", "/chosen/relay.pid")
        monkeypatch.delenv("TAPPROVAL_UPDATE_STAMP", raising=False)
        monkeypatch.delenv("TAPPROVAL_TUNNEL_STATE", raising=False)
        self._old_install()
        watch_relay.move_loose_files()
        watch_relay._use_moved_files()
        data = os.path.join(watch_relay.TAPPROVAL_DIR, "data")
        logs = os.path.join(watch_relay.TAPPROVAL_DIR, "logs")
        assert {name: getattr(home(name), name) for name in names} == {
            "AUTH_FILE": os.path.join(data, "auth.json"),
            "PID_FILE": "/chosen/relay.pid",
            "RELAY_LOG": os.path.join(logs, "relay.log"),
            "SAY_LOG": os.path.join(logs, "say.log"),
            "_UPDATE_STAMP": os.path.join(data, "last-update"),
            "TUNNEL_STATE": os.path.join(data, "tunnel.json"),
            "TUNNEL_LOG": os.path.join(logs, "tunnel.log"),
        }
        assert crash_report.CRASH_LOG == os.path.join(data, "crashes.jsonl")

    def test_a_new_install_starts_in_the_new_place(self):
        assert relay_state.home_file("logs", "relay.log", ".tapproval-relay.log") == \
            os.path.join(watch_relay.TAPPROVAL_DIR, "logs", "relay.log")

    def test_a_relay_that_loses_the_port_moves_nothing(self, tmp_path, monkeypatch):
        """Another relay still holds the port and writes the old files: moving
        them under it would leave it writing a key the next relay never reads."""
        loose = self._old_install()
        monkeypatch.setattr(watch_relay, "Auth", lambda: _throwaway_auth(tmp_path))
        monkeypatch.setattr(watch_relay, "ensure_claude_on_path", lambda: None)
        monkeypatch.setattr(watch_relay, "helper_provenance", lambda: None)
        monkeypatch.setattr(watch_relay, "install_crash_reporting", lambda: None)
        # What holds the port never answers, so the whole wait is spent.
        monkeypatch.setattr(watch_relay, "PORT_TAKEN_WAIT", 0.5)
        holder = socket.socket()
        holder.bind(("127.0.0.1", 0))
        holder.listen(1)
        try:
            watch_relay.main(["--host", "127.0.0.1", "--port", str(holder.getsockname()[1]),
                              "--no-bonjour"])
        finally:
            holder.close()
            watch_relay.clear_condition("port")
        assert sorted(os.listdir(loose)) == sorted(legacy for _f, _n, legacy in watch_relay.LOOSE_FILES)

    def test_a_relay_that_holds_the_port_moves_them_and_keeps_its_key(self, tmp_path, monkeypatch):
        self._old_install()
        os.remove(os.path.join(watch_relay.LEGACY_HOME, ".tapproval-auth.json"))
        old_key = os.path.join(watch_relay.LEGACY_HOME, ".tapproval-auth.json")
        auth = _RealAuth(path=old_key)
        auth.issue_device("watch-1")
        monkeypatch.setattr(watch_relay, "Auth", lambda: auth)
        monkeypatch.setattr(watch_relay, "AUTH_FILE", old_key)
        for name in ("ensure_claude_on_path", "helper_provenance", "install_crash_reporting",
                     "check_helper_is_visible", "check_dashboard_is_loaded", "check_codex_hook",
                     "watch_bridge", "_inject_startup_cards"):
            monkeypatch.setattr(watch_relay, name, lambda *a, **k: None)
        monkeypatch.delenv("TAPPROVAL_PID_FILE", raising=False)
        monkeypatch.delenv("TAPPROVAL_TUNNEL_STATE", raising=False)
        monkeypatch.delenv("TAPPROVAL_UPDATE_STAMP", raising=False)
        for name in ("PID_FILE", "RELAY_LOG", "SAY_LOG", "_UPDATE_STAMP"):
            monkeypatch.setattr(watch_relay, name, getattr(watch_relay, name))  # put back after
        for name in ("TUNNEL_STATE", "TUNNEL_LOG"):
            monkeypatch.setattr(relay_tunnel, name, getattr(relay_tunnel, name))

        class Server:
            def serve_forever(self):
                raise KeyboardInterrupt

            def server_close(self):
                pass

        monkeypatch.setattr(watch_relay, "serve", lambda *a, **k: (Server(), watch_relay.CardQueue()))
        monkeypatch.setattr(watch_relay.signal, "signal", lambda *a: None)
        assert watch_relay.main(["--host", "127.0.0.1", "--port", "1", "--no-bonjour"]) == 0
        new_key = os.path.join(watch_relay.TAPPROVAL_DIR, "data", "auth.json")
        assert auth.path == new_key == watch_relay.AUTH_FILE
        assert relay_tunnel.TUNNEL_STATE == os.path.join(watch_relay.TAPPROVAL_DIR, "data", "tunnel.json")
        assert not os.path.exists(old_key)
        auth.issue_device("watch-2")                    # a pairing after the move
        assert {d.get("id") for d in _RealAuth(path=new_key).devices} >= {"watch-1", "watch-2"}

    def test_the_hook_reads_the_key_where_it_is(self, tmp_path):
        """The hook stands alone, so it decides once more, at import."""
        def where(home):
            env = dict(os.environ, HOME=str(home), USERPROFILE=str(home), PYTHONPATH=_ROOT)
            for name in ("CLAUDE_RISK_MODE", "CLAUDE_RISK_RELAY", "CLAUDE_RISK_RELAY_WAIT",
                         "CLAUDE_RISK_AUTH_FILE"):
                env.pop(name, None)
            run = subprocess.run([sys.executable, "-c",
                                  "import ClaudeRiskClassifier as c, crash_report as r;"
                                  "print(c.AUTH_FILE); print(r.CRASH_LOG)"],
                                 capture_output=True, text=True, env=env, cwd=str(home), timeout=60)
            assert run.returncode == 0, run.stderr
            return [os.path.normpath(line) for line in run.stdout.split()]
        home = tmp_path / "user"
        home.mkdir()
        assert where(home) == [str(home / ".tapproval/data/auth.json"),
                               str(home / ".tapproval/data/crashes.jsonl")]
        (home / ".tapproval-auth.json").write_text("{}")
        (home / ".tapproval-crashes.jsonl").write_text("")
        assert where(home) == [str(home / ".tapproval-auth.json"),
                               str(home / ".tapproval-crashes.jsonl")]
        (home / ".tapproval" / "data").mkdir(parents=True)
        (home / ".tapproval" / "data" / "auth.json").write_text("{}")
        assert where(home)[0] == str(home / ".tapproval/data/auth.json")

    def test_the_first_writes_make_their_folders(self, tmp_path):
        logs = os.path.join(watch_relay.TAPPROVAL_DIR, "logs", "say.log")
        assert watch_relay._spawn_detached([sys.executable, "-c", "pass"], logs) == ""
        assert os.path.isdir(os.path.dirname(logs))
        crashes = tmp_path / "fresh" / "data" / "crashes.jsonl"
        assert crash_report.record({"message": "x"}, path=str(crashes))

    def test_uninstall_still_removes_every_old_loose_file(self):
        with open(os.path.join(_ROOT, "uninstall.sh"), encoding="utf-8") as handle:
            script = handle.read()
        for _folder, _name, legacy in watch_relay.LOOSE_FILES:
            assert '"$HOME/%s"' % legacy in script, legacy
        assert 'rm -rf "$HOME/.tapproval"\n' in script

    def test_the_public_repository_ignores_both_folders(self):
        ignore = os.path.join(_ROOT, "helper", "gitignore")
        if not os.path.exists(ignore):                    # the public layout
            ignore = os.path.join(_ROOT, ".gitignore")
        with open(ignore, encoding="utf-8") as handle:
            names = handle.read().split()
        assert "/data/" in names and "/logs/" in names


class TestOneValueEverywhere:
    """The port, the key file and the wrist wait are written in Python
    twice, in shell, in JSON and in Swift, because each of those must
    stand alone. Each copy is held to the hook's own constant here, so a
    change made in one place cannot ship half-made (2026-10-17 tech-debt
    review, item 3). The hook's constant is the owner: it is the one
    every install already reads."""

    def test_the_relay_and_the_hook_agree(self):
        assert watch_relay.DEFAULT_PORT == crc.RELAY_PORT
        assert watch_relay.AUTH_FILE == crc.AUTH_FILE
        assert watch_relay.MAX_WAIT == crc.RELAY_WAIT_SECONDS

    def test_a_relay_without_the_hook_still_waits_as_long(self, tmp_path):
        """The relay's fallback for a missing hook module was 3600 s, so a
        card left the wrist after an hour while the terminal waited a day."""
        (tmp_path / "ClaudeRiskClassifier.py").write_text("raise ImportError('gone on purpose')\n")
        env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(tmp_path), _ROOT]),
                   HOME=str(tmp_path))
        for name in ("CLAUDE_RISK_MODE", "CLAUDE_RISK_RELAY", "CLAUDE_RISK_RELAY_WAIT"):
            env.pop(name, None)
        run = subprocess.run(
            [sys.executable, "-c", "import watch_relay as r; print(r.MAX_WAIT, r.HELPER_VERSION)"],
            capture_output=True, text=True, env=env, cwd=str(tmp_path), timeout=60)
        assert run.returncode == 0, run.stderr
        assert run.stdout.split()[-2:] == [str(float(crc.RELAY_WAIT_SECONDS)), "unknown"]

    @pytest.mark.private_layout   # reads WatchApp/, which the public helper repo does not have
    def test_the_watch_and_the_bridge_use_the_same_port(self):
        """Swift cannot import Python; every port it spells out is the hook's."""
        found = []
        for folder in ("Tapproval", "Bridge", "Shared"):
            for path in glob.glob(os.path.join(_ROOT, "WatchApp", folder, "*.swift")):
                with open(path, encoding="utf-8") as handle:
                    for line in handle:
                        if line.lstrip().startswith("//"):
                            continue
                        found += re.findall(r'127\.0\.0\.1:(\d{4,5})|"(\d{4,5})"|":(\d{4,5})"', line)
        ports = {int(next(p for p in groups if p)) for groups in found}
        assert ports == {crc.RELAY_PORT}, ports

    @pytest.mark.private_layout   # reads WatchApp/, which the public helper repo does not have
    def test_the_bridge_reads_the_key_where_the_helper_keeps_it(self):
        """The bridge reads the key file itself. It reads the new place in
        ~/.tapproval/data first, and the old loose file for a helper that has
        not moved it yet; the helper's own file must be one of the two."""
        with open(os.path.join(_ROOT, "WatchApp", "Bridge", "main.swift"), encoding="utf-8") as handle:
            swift = handle.read()
        listed = re.search(r"let authFiles = \[([^\]]*)\]", swift).group(1)
        places = [os.path.expanduser(name) for name in re.findall(r'"([^"]+)"', listed)]
        assert places == [os.path.expanduser("~/.tapproval/data/auth.json"),
                          os.path.expanduser("~/.tapproval-auth.json")]
        # The suite moves AUTH_FILE into a temporary home, so read the source:
        # the hook's new place and its old one must be the bridge's two.
        with open(os.path.join(_ROOT, "ClaudeRiskClassifier.py"), encoding="utf-8") as handle:
            call = re.search(r'^AUTH_FILE = wire\.home_file\("([^"]+)", "([^"]+)", "([^"]+)",'
                             r'\s*os\.path\.expanduser\("([^"]+)"\), os\.path\.expanduser\("([^"]+)"\)\)',
                             handle.read(), re.M)
        folder, name, legacy, home, loose = call.groups()
        assert [os.path.expanduser(os.path.join(home, folder, name)),
                os.path.expanduser(os.path.join(loose, legacy))] == places

    def test_uninstall_stops_the_tunnel_the_relay_starts(self):
        with open(os.path.join(_ROOT, "uninstall.sh"), encoding="utf-8") as handle:
            script = handle.read()
        assert "127.0.0.1:%d" % watch_relay.TUNNEL_PORT in script


class TestPluginManifest:
    """Shipped configuration, held to the module's own constants."""

    def test_hook_carries_the_env_the_installer_would_write(self):
        env, _timeout = crc._manifest_hook(_helper_manifest("hooks", "hooks.json"))
        assert env == crc.WATCH_ENV

    def test_hook_timeout_outlives_the_wrist_wait(self):
        _env, timeout = crc._manifest_hook(_helper_manifest("hooks", "hooks.json"))
        assert timeout == crc.WATCH_HOOK_TIMEOUT

    def test_session_start_starts_the_relay(self):
        wiring = _helper_manifest("hooks", "hooks.json")
        commands = [handler.get("command", "")
                    for entry in wiring["hooks"]["SessionStart"]
                    for handler in entry["hooks"]]
        assert any("watch_relay.py" in c and "--ensure" in c for c in commands)

    def test_plugin_version_matches_the_module(self):
        assert _helper_manifest(
            ".claude-plugin", "plugin.json")["version"] == crc.__version__

    def test_it_shows_as_tapproval_with_the_same_words_in_both_files(self):
        """One name for people, "Tapproval"; the id stays tapproval-helper so
        no install becomes a second plugin (2026-11-28)."""
        market = _helper_manifest(".claude-plugin", "marketplace.json")
        plugin = _helper_manifest(".claude-plugin", "plugin.json")
        entry, = market["plugins"]
        assert plugin["displayName"] == entry["displayName"] == "Tapproval"
        assert plugin["description"] == entry["description"]
        assert plugin["homepage"] == entry["homepage"]
        assert plugin["homepage"].startswith("https://tapproval.thoughtfulsteward.org/")
        assert "Base" not in plugin["description"]
        assert "Not affiliated with Anthropic" in plugin["description"]

    def test_marketplace_lists_the_plugin_it_ships(self):
        market = _helper_manifest(".claude-plugin", "marketplace.json")
        plugin = _helper_manifest(".claude-plugin", "plugin.json")
        assert len(market["plugins"]) == 1
        entry = market["plugins"][0]
        assert entry["name"] == plugin["name"] == crc.PLUGIN_NAME
        # plugin.json wins at install time and a mismatched entry version is
        # silently ignored, so the two must not be allowed to drift.
        assert entry["version"] == plugin["version"]


class TestPluginInstall:
    """A plugin user has no hook in settings.json.

    Every command that read only settings.json told them they were not
    installed while the hook ran happily underneath — the confident wrong
    answer this tool exists to prevent.
    """

    @pytest.fixture
    def plugin(self, tmp_path, monkeypatch):
        root = tmp_path / "cache" / "tapproval" / "tapproval-helper" / "1.1.0"
        (root / ".claude-plugin").mkdir(parents=True)
        (root / "hooks").mkdir()
        for parts in ((".claude-plugin", "plugin.json"), ("hooks", "hooks.json")):
            (root.joinpath(*parts)).write_text(
                json.dumps(_helper_manifest(*parts)), encoding="utf-8")
        # The registry Claude Code actually keeps; installPath is authoritative.
        (tmp_path / "installed_plugins.json").write_text(json.dumps({
            "version": 2,
            "plugins": {"tapproval-helper@tapproval": [
                {"scope": "user", "installPath": str(root), "version": "1.1.0"},
            ]},
        }), encoding="utf-8")
        monkeypatch.setenv("CLAUDE_PLUGINS_DIR", str(tmp_path))
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "settings.json"))
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
        monkeypatch.delenv("CLAUDE_PLUGIN_ROOT", raising=False)
        for key in ("CLAUDE_RISK_MODE", "CLAUDE_RISK_RELAY",
                    "CLAUDE_RISK_RELAY_WAIT", "CLAUDE_RISK_CONFIG"):
            monkeypatch.delenv(key, raising=False)
        return root

    def _installers_hook(self, tmp_path, **env):
        script = tmp_path / "installed" / "ClaudeRiskClassifier.py"
        script.parent.mkdir(exist_ok=True)
        script.write_text("")
        settings = {"env": dict({"CLAUDE_RISK_MODE": "enforce",
                                 "CLAUDE_RISK_RELAY": "http://127.0.0.1:1"}, **env),
                    "hooks": {"PermissionRequest": [{"matcher": "*", "hooks": [
                        {"type": "command", "command": crc._quote_path(sys.executable) + " "
                         + crc._quote_path(str(script))}]}]}}
        (tmp_path / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
        return script

    def test_with_both_installs_the_plugins_hook_steps_aside(self, plugin, tmp_path, monkeypatch):
        """Claude Code runs both hooks, and every question came twice: two
        cards for one command (2026-12-17)."""
        if crc._host.is_windows():
            pytest.skip("a PowerShell command line; e2e_host_roundtrip.py runs it there")
        monkeypatch.setenv("CLAUDE_PLUGIN_ROOT", os.path.dirname(os.path.abspath(crc.__file__)))
        script = self._installers_hook(tmp_path)
        assert crc._installed_copy_asks()
        # Any doubt, and the plugin asks: no card at all would be worse.
        self._installers_hook(tmp_path, CLAUDE_RISK_MODE="shadow")
        assert not crc._installed_copy_asks()
        self._installers_hook(tmp_path, CLAUDE_RISK_RELAY="")
        assert not crc._installed_copy_asks()
        self._installers_hook(tmp_path)
        script.unlink()
        assert not crc._installed_copy_asks()
        (tmp_path / "settings.json").write_text("not json")
        assert not crc._installed_copy_asks()
        (tmp_path / "settings.json").unlink()
        assert not crc._installed_copy_asks()

    def test_the_installers_own_hook_never_steps_aside(self, plugin, tmp_path, monkeypatch):
        self._installers_hook(tmp_path)
        assert not crc._installed_copy_asks()
        monkeypatch.setenv("CLAUDE_PLUGIN_ROOT", str(tmp_path / "somebody-elses-plugin"))
        assert not crc._installed_copy_asks()

    def test_the_installer_switches_the_plugin_off_and_nothing_else(self, plugin, tmp_path, capsys):
        """The plugin does not update itself, so one that steps aside may be
        a version away; switched off, an old one is silent too."""
        before = {"enabledPlugins": {"tapproval-helper@tapproval": True, "other@market": True}}
        path = tmp_path / "settings.json"
        path.write_text(json.dumps(before), encoding="utf-8")
        assert crc.run_install() == 0                   # without --watch: still shadow
        assert json.loads(path.read_text(encoding="utf-8"))["enabledPlugins"] == before["enabledPlugins"]
        capsys.readouterr()
        assert crc.run_install(then_watch=True) == 0
        after = json.loads(path.read_text(encoding="utf-8"))
        assert after["enabledPlugins"] == {"tapproval-helper@tapproval": False, "other@market": True}
        assert "was switched off" in capsys.readouterr().out
        assert crc.run_install(then_watch=True) == 0
        assert "was switched off" not in capsys.readouterr().out

    def test_found_through_the_registry(self, plugin):
        found = crc._plugin_install()
        assert found is not None
        assert found["root"] == str(plugin)
        assert found["env"]["CLAUDE_RISK_MODE"] == "enforce"
        assert found["relay"] is True

    def test_status_reports_the_plugin_and_its_real_mode(self, plugin, capsys):
        assert crc.run_status() == 0
        out = capsys.readouterr().out
        assert "Installed     : yes — as a Claude Code plugin" in out
        assert "Mode          : enforce" in out
        assert "Relay hook    : starts itself" in out
        assert "the plugin adds no login item" in out

    def test_status_says_no_when_nothing_is_installed(self, tmp_path, monkeypatch,
                                                      capsys):
        monkeypatch.setenv("CLAUDE_PLUGINS_DIR", str(tmp_path / "empty"))
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "settings.json"))
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
        monkeypatch.delenv("CLAUDE_PLUGIN_ROOT", raising=False)
        assert crc.run_status() == 0
        assert "Installed     : no" in capsys.readouterr().out

    def test_no_watch_refuses_rather_than_claiming_success(self, plugin, capsys):
        settings = os.environ["CLAUDE_SETTINGS_PATH"]
        assert crc.run_watch(False) == 1
        out = capsys.readouterr().out
        assert "/plugin disable" in out
        assert "OFF" not in out
        assert not os.path.exists(settings)

    def test_watch_says_it_is_already_on(self, plugin, capsys):
        assert crc.run_watch(True) == 0
        assert "already on" in capsys.readouterr().out

    def test_uninstall_refuses_rather_than_removing_nothing(self, plugin, capsys):
        assert crc.run_uninstall() == 1
        out = capsys.readouterr().out
        assert "/plugin uninstall" in out
        assert "nothing to remove" not in out

    def test_quiet_still_works_because_the_manifest_leaves_it_alone(
            self, plugin, capsys):
        """The inline assignments override only what they name; anything
        else still reaches the hook from settings.json."""
        assert "CLAUDE_RISK_AUTO_ALLOW" not in crc.WATCH_ENV
        assert crc.run_quiet(True) == 0
        capsys.readouterr()
        data = json.loads(
            open(os.environ["CLAUDE_SETTINGS_PATH"], encoding="utf-8").read())
        assert data["env"]["CLAUDE_RISK_AUTO_ALLOW"] == "LOW"


class TestHookCommandAssignments:
    """check_command() shlex-split the command and took the first word for
    the interpreter, so a plugin-shaped command reported
    'CLAUDE_RISK_MODE=enforce is not on PATH'."""

    def test_reads_past_inline_assignments(self):
        command = "CLAUDE_RISK_MODE=enforce %s %s" % (
            crc._quote_path(sys.executable),
            crc._quote_path(os.path.abspath(crc.__file__)))
        assert crc.check_command(command) == []

    def test_assignments_with_nothing_to_run_are_a_problem(self):
        assert crc.check_command("CLAUDE_RISK_MODE=enforce") == [
            "that command sets variables but never runs anything"]

    def test_splitter_stops_at_the_first_real_word(self):
        env, rest = crc._split_assignments(["A=1", "B=2", "python3", "C=3"])
        assert env == {"A": "1", "B": "2"}
        assert rest == ["python3", "C=3"]


class TestALoginAboutToEndSaysSoFirst:
    """2026-11-08: Claude Code's claude.ai login reached its hard end, which
    renewing does not move, and every New session from the wrist was then
    refused as "signed out" until someone sat at the Mac. Claude Code had
    said when, in `claude auth status`'s `loginExpiresAt` and six warnings
    in say.log, and nothing carried it to the wrist."""

    ENDS = "2026-12-08T14:57:00.011Z"          # the real shape, seen 2026-11-09
    ENDS_AT = 1796741820.011                    # the same instant, as a time stamp

    @pytest.fixture(autouse=True)
    def _fresh(self, monkeypatch):
        monkeypatch.setattr(watch_relay, "signed_in", _REAL_SIGNED_IN)
        monkeypatch.setattr(watch_relay, "_SIGNIN", {"at": 0.0, "in": None})
        for key in ("signin", "signin_expiring"):
            watch_relay.clear_condition(key)
        yield
        for key in ("signin", "signin_expiring"):
            watch_relay.clear_condition(key)

    @staticmethod
    def _status(logged_in, ends):
        import subprocess as sp
        said = {"loggedIn": logged_in, "authMethod": "claude.ai", "loginExpiresAt": ends}
        return lambda: sp.CompletedProcess(["claude"], 0 if logged_in else 1,
                                           json.dumps(said), "")

    def _said(self):
        return {c["key"]: c["detail"] for c in watch_relay.conditions()}

    def test_the_real_date_is_read(self):
        assert watch_relay.login_ends({"loginExpiresAt": self.ENDS}) == pytest.approx(self.ENDS_AT)

    @pytest.mark.parametrize("value", [
        None, "", "soon", 1796741820, "2026-12-08", "2026-12-08T14:57:00",  # no zone: whose day?
    ])
    def test_a_date_that_cannot_be_read_is_none(self, value):
        assert watch_relay.login_ends({"loginExpiresAt": value}) is None

    def test_two_days_before_the_wrist_hears_of_it(self):
        now = self.ENDS_AT - 2 * 86400
        assert watch_relay.signed_in(runner=self._status(True, self.ENDS), now=now) is True
        said = self._said()
        assert "signin_expiring" in said and "signin" not in said
        day = time.localtime(self.ENDS_AT)
        assert "%d December" % day.tm_mday in said["signin_expiring"]
        # The wrist's words, not the log's: no Terminal command to type.
        assert "Sign in again" in said["signin_expiring"]
        assert "claude auth" not in said["signin_expiring"]

    def test_a_month_before_it_stays_quiet(self):
        now = self.ENDS_AT - 30 * 86400
        watch_relay.signed_in(runner=self._status(True, self.ENDS), now=now)
        assert "signin_expiring" not in self._said()

    def test_signing_in_again_withdraws_it(self):
        watch_relay.note_condition("signin_expiring", "stale")
        now = self.ENDS_AT - 2 * 86400
        later = "2027-01-08T14:57:00.000Z"
        watch_relay.signed_in(runner=self._status(True, later), now=now)
        assert "signin_expiring" not in self._said()

    def test_once_it_has_ended_the_signed_out_row_takes_over(self):
        watch_relay.note_condition("signin_expiring", "stale")
        watch_relay.signed_in(runner=self._status(False, None), now=self.ENDS_AT + 60)
        said = self._said()
        assert "signin" in said and "signin_expiring" not in said

    def test_a_login_with_no_end_says_nothing(self):
        """An API key or a long-lived token reports no end; nothing to warn of."""
        watch_relay.signed_in(runner=self._status(True, None), now=self.ENDS_AT)
        assert "signin_expiring" not in self._said()

    def test_cannot_tell_leaves_what_was_said(self):
        """An unreadable answer is not news either way."""
        import subprocess as sp
        watch_relay.note_condition("signin_expiring", "kept")
        watch_relay.signed_in(runner=lambda: sp.CompletedProcess(["claude"], 1, "", ""),
                              now=self.ENDS_AT)
        assert self._said().get("signin_expiring") == "kept"


class TestTunnelBinaryLookup:
    """The travel tunnel must survive being started by launchd.

    A login item gets a bare PATH — no /opt/homebrew/bin, no
    /usr/local/bin. The relay is started that way after every reboot, so
    looking only on PATH found nothing, printed "cloudflared not
    installed" (which was false), and left the away-from-home route off
    until somebody restarted the relay from a shell. Nobody would notice
    until they were away from home with a watch that could not connect.
    """

    def test_found_on_path(self, monkeypatch, tmp_path):
        # Windows finds a program by its extension (PATHEXT).
        name = "cloudflared.exe" if tapproval_host.native_windows() else "cloudflared"
        fake = tmp_path / name
        fake.write_text("#!/bin/sh\n", encoding="utf-8")
        fake.chmod(0o755)
        monkeypatch.setenv("PATH", str(tmp_path))
        assert os.path.normcase(find_cloudflared()) == os.path.normcase(str(fake))

    def test_found_where_homebrew_puts_it_when_path_is_bare(
            self, monkeypatch, tmp_path):
        fake = tmp_path / "cloudflared"
        fake.write_text("#!/bin/sh\n", encoding="utf-8")
        fake.chmod(0o755)
        monkeypatch.setenv("PATH", "/nonexistent")
        monkeypatch.setattr(relay_tunnel, "_TUNNEL_PATHS", (str(fake),))
        assert find_cloudflared() == str(fake)

    def test_none_when_genuinely_absent(self, monkeypatch):
        monkeypatch.setenv("PATH", "/nonexistent")
        monkeypatch.setattr(relay_tunnel, "_TUNNEL_PATHS",
                            ("/nonexistent/cloudflared",))
        assert find_cloudflared() is None


class TestHelperKeepsItselfCurrent:
    """A stale helper is not a cosmetic problem.

    The version before 1.1.1 discarded every wrist approval in silence, so
    an update that never arrives is the failure this guards against. The
    SessionStart hook already runs on every session; it now kicks off a
    fast-forward of a git install at most once a day, in a detached
    process, so it is never in the way of a session.
    """

    def _spawns(self, monkeypatch):
        spawned = []
        monkeypatch.setattr(watch_relay, "_spawn_detached",
                            lambda argv, log: spawned.append(argv) or None)
        return spawned

    def test_a_plugin_install_is_never_rewritten(self, tmp_path, monkeypatch):
        """Claude Code owns a plugin's files and manages its own updates."""
        wr = watch_relay
        spawned = self._spawns(monkeypatch)
        monkeypatch.setattr(wr, "__file__", str(tmp_path / "watch_relay.py"))
        monkeypatch.setattr(wr, "_UPDATE_STAMP", str(tmp_path / "stamp"))
        wr._self_update()                      # no .git beside it
        assert spawned == []

    def test_a_stamp_two_hours_old_asks_again(self, tmp_path, monkeypatch):
        """Once a day left a helper published at 15:02 unread until the next
        morning (2026-10-01), while the watch said "start Claude Code once
        to update it". An hour keeps that sentence true."""
        wr = watch_relay
        spawned = self._spawns(monkeypatch)
        (tmp_path / ".git").mkdir()
        stamp = tmp_path / "stamp"
        stamp.write_text("earlier", encoding="utf-8")
        two_hours_ago = time.time() - 2 * 3600
        os.utime(stamp, (two_hours_ago, two_hours_ago))
        monkeypatch.setattr(wr, "__file__", str(tmp_path / "watch_relay.py"))
        monkeypatch.setattr(wr, "_UPDATE_STAMP", str(stamp))
        wr._self_update()
        assert len(spawned) == 1, "an update two hours stale must be asked for"

    def test_it_asks_at_most_once_an_hour(self, tmp_path, monkeypatch):
        wr = watch_relay
        spawned = self._spawns(monkeypatch)
        (tmp_path / ".git").mkdir()
        stamp = tmp_path / "stamp"
        stamp.write_text("recent", encoding="utf-8")
        monkeypatch.setattr(wr, "__file__", str(tmp_path / "watch_relay.py"))
        monkeypatch.setattr(wr, "_UPDATE_STAMP", str(stamp))
        wr._self_update()
        assert spawned == [], "a fresh stamp must skip the update entirely"

    def test_a_failure_never_blocks_the_session(self, tmp_path, monkeypatch):
        """No git, no network, a dirty clone — start what is already there."""
        wr = watch_relay
        monkeypatch.setattr(wr, "__file__", str(tmp_path / "watch_relay.py"))

        def boom(*_a, **_k):
            raise OSError("git is not installed")
        monkeypatch.setattr(wr.subprocess, "run", boom)
        assert wr._pull_update() is False


    def test_it_never_raises_whatever_git_does(self, tmp_path, monkeypatch):
        """This runs on the blocking path of a SessionStart hook. An
        exception here takes down the session — a far worse outcome than
        a missed update — so the guard catches everything, not a chosen
        list. A narrow except is how this promise was first broken: a
        test that stubbed subprocess.Popen made subprocess.run raise
        TypeError, which sailed straight through."""
        wr = watch_relay
        monkeypatch.setattr(wr, "__file__", str(tmp_path / "watch_relay.py"))
        for blow_up in (TypeError("no __enter__"), AttributeError("nope"),
                        ValueError("odd"), RuntimeError("worse")):
            def raiser(*_a, _e=blow_up, **_k):
                raise _e
            monkeypatch.setattr(wr.subprocess, "run", raiser)
            assert wr._pull_update() is False


class TestInstallTranscript:
    """What the installer says must be what it did.

    As two calls, install.sh's transcript promised "shadow mode — work
    normally for a week" and, three lines later, "Wrist approvals are ON".
    A first-time user reading that has no way to know which one is true.
    """

    def test_install_with_watch_does_not_promise_shadow_mode(
            self, settings, capsys):
        assert crc.main(["--install", "--watch"]) == 0
        out = capsys.readouterr().out
        assert "Wrist approvals are ON" in out
        assert "shadow mode" not in out
        assert "work normally for a week" not in out

    def test_install_alone_still_explains_shadow_mode(self, settings, capsys):
        """The plain --install path is unchanged: it IS shadow mode."""
        assert crc.main(["--install"]) == 0
        assert "shadow mode" in capsys.readouterr().out

    def test_install_with_watch_actually_enables_it(self, settings):
        crc.main(["--install", "--watch"])
        data = json.loads(settings.read_text(encoding="utf-8"))
        assert data["env"]["CLAUDE_RISK_MODE"] == "enforce"

    def test_the_wait_is_a_duration_a_person_would_say(self, settings, capsys):
        crc.main(["--install", "--watch"])
        out = capsys.readouterr().out
        assert "24 hours" in out
        # Held to the sentence, not the whole transcript. The transcript
        # also prints a backup filename stamped with the clock, and at
        # 14:40:54 on 2026-09-16 that stamp contained "1440" — CI went red
        # on a pull request that had not touched this code, and would have
        # gone red at 14:40 on any day.
        line = next(row for row in out.splitlines() if "24 hours" in row)
        assert "1440" not in line

    @pytest.mark.parametrize("seconds,expected", [
        (60, "1 minute"), (300, "5 minutes"), (3600, "1 hour"),
        (86400, "24 hours"), (5400, "90 minutes"), (0, "1 minute"),
    ])
    def test_human_duration(self, seconds, expected):
        assert crc._human_duration(seconds) == expected


class TestTheHelperSaysWhereItsCodeIsFrom:
    """A version number is a claim the code makes about itself; the
    checkout's commit and date are the receipt. On 2026-09-08 a helper
    four days behind the repository reported the same v1.1.1 the app
    expected, and nothing on the wrist could have said otherwise."""

    def _repo(self, tmp_path):
        import subprocess
        root = tmp_path / "helper"
        root.mkdir()
        (root / "watch_relay.py").write_text("# me\n")
        env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x", "GIT_COMMITTER_NAME": "t",
               "GIT_COMMITTER_EMAIL": "t@x", "PATH": os.environ["PATH"], "HOME": str(tmp_path)}
        for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "one"]):
            subprocess.run(["git", "-C", str(root)] + args, check=True, env=env, capture_output=True)
        return str(root)

    def test_a_git_checkout_names_its_commit_and_day(self, tmp_path):
        commit, date = watch_relay.helper_provenance(self._repo(tmp_path))
        assert re.fullmatch(r"[0-9a-f]{7,}", commit)
        assert re.match(r"\d{4}-\d{2}-\d{2}T", date), date

    def test_an_install_without_a_checkout_says_nothing_rather_than_guessing(self, tmp_path):
        plain = tmp_path / "plugin"
        plain.mkdir()
        assert watch_relay.helper_provenance(str(plain)) == (None, None)

    def test_the_commit_does_not_depend_on_git_answering(self, tmp_path, monkeypatch, capsys):
        """2026-09-23: a relay started at login reported helper_commit null,
        and with it the retry of a deferred update went dark. The commit is
        read from .git itself; git failing costs the date, and says so."""
        import subprocess as sp
        root = self._repo(tmp_path)
        expected = sp.run(["git", "-C", root, "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
        def refuse(*a, **k):
            raise sp.TimeoutExpired(a[0], 20)
        monkeypatch.setattr(watch_relay.subprocess, "run", refuse)
        commit, date = watch_relay.helper_provenance(root)
        assert commit == expected[:7]
        assert date is None
        assert "could not read this checkout's date" in capsys.readouterr().err

    def test_a_packed_ref_is_read_too(self, tmp_path):
        """After `git gc` a branch lives in packed-refs, not its own file."""
        git = tmp_path / "h" / ".git"
        git.mkdir(parents=True)
        (git / "HEAD").write_text("ref: refs/heads/main\n")
        sha = "b58337a" + "0" * 33
        (git / "packed-refs").write_text("# pack-refs with: peeled\n%s refs/heads/main\n" % sha)
        assert watch_relay._head_commit(str(tmp_path / "h")) == sha

    def test_git_abbreviating_differently_is_not_a_move(self, monkeypatch):
        monkeypatch.setattr(watch_relay, "_head_commit", lambda root: None)
        monkeypatch.setattr(watch_relay, "helper_provenance",
                            lambda here=None: ("b58337a", "x"))
        assert not watch_relay._serving_older_code({"helper_commit": "b58337a9"})
        assert watch_relay._serving_older_code({"helper_commit": "15642ba"})

    def test_the_commit_is_read_from_the_files_without_running_git(self, monkeypatch):
        """A session start waits on this check: the commit comes from .git
        itself, and git (which has a 20-second timeout) is not run when
        the files answer."""
        full = "8720a1b" + "0" * 33
        monkeypatch.setattr(watch_relay, "_head_commit", lambda root: full)
        monkeypatch.setattr(watch_relay, "helper_provenance",
                            lambda here=None: pytest.fail("ran git"))
        assert not watch_relay._serving_older_code({"helper_commit": "8720a1b"})
        assert watch_relay._serving_older_code({"helper_commit": "15642ba"})

    def test_main_reads_the_receipt_before_serving(self):
        """/health answers from what main() read at startup; a request
        must never be the thing that runs git."""
        with open(watch_relay.__file__, encoding="utf-8") as handle:
            source = handle.read()
        body = source.split("def main(", 1)[1]
        assert body.index("helper_provenance()") < body.index("serve(args.host")
        health = source.split("def _get_health", 1)[1].split("def _get_projects", 1)[0]
        assert "helper_provenance(" not in health


class TestStatusFacts:
    """--status as facts, not lines: the same truths the printout tells,
    reachable without parsing it."""

    def test_a_fresh_machine_reports_nothing_installed(self, tmp_path, monkeypatch):
        import ClaudeRiskClassifier as crc
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "settings.json"))
        monkeypatch.setattr(crc, "_plugin_install", lambda: None)
        monkeypatch.setattr(crc, "_relay_health", lambda: None)
        monkeypatch.setattr(crc, "read_audit", lambda policy: [])
        facts = crc.status_facts()
        assert facts["handlers"] == [] and facts["plugin_only"] is False
        assert facts["relay_wired"] is False and facts["relay_health"] is None
        assert facts["entries"] == []

    def test_a_plugin_install_reports_its_own_mode(self, tmp_path, monkeypatch):
        import ClaudeRiskClassifier as crc
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "settings.json"))
        monkeypatch.setattr(crc, "_plugin_install", lambda: {
            "root": "/plugins/tapproval", "env": {"CLAUDE_RISK_MODE": "enforce"}, "relay": True})
        monkeypatch.setattr(crc, "_relay_health", lambda: {"watch_seen_seconds_ago": 4})
        monkeypatch.setattr(crc, "read_audit", lambda policy: [])
        facts = crc.status_facts()
        assert facts["plugin_only"] is True
        assert facts["mode"] == "enforce"
        assert facts["relay_wired"] is True
        assert facts["relay_health"]["watch_seen_seconds_ago"] == 4

    # --status is typed in a plain terminal, and `tapproval status` made that
    # the usual way to ask. Two of its lines were read from the wrong place
    # (found on the owner's Mac, 2026-11-10): the mode from this shell, and
    # the login wake-up from a job file the bridge has since replaced.

    def _quiet(self, monkeypatch, tmp_path, env=None):
        path = tmp_path / "settings.json"
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(path))
        if env is not None:
            path.write_text(json.dumps({"env": env}), encoding="utf-8")
        monkeypatch.setattr(crc, "_plugin_install", lambda: None)
        monkeypatch.setattr(crc, "_relay_health", lambda: None)
        monkeypatch.setattr(crc, "read_audit", lambda policy: [])
        monkeypatch.delenv("CLAUDE_RISK_MODE", raising=False)

    def test_a_plain_terminal_reads_the_mode_sessions_run_in(self, tmp_path, monkeypatch):
        self._quiet(monkeypatch, tmp_path, env={"CLAUDE_RISK_MODE": "enforce"})
        assert crc.status_facts()["mode"] == "enforce"      # not this shell's "shadow"

    def test_settings_win_over_what_this_shell_exports(self, tmp_path, monkeypatch):
        self._quiet(monkeypatch, tmp_path, env={"CLAUDE_RISK_MODE": "shadow"})
        monkeypatch.setenv("CLAUDE_RISK_MODE", "enforce")
        assert crc.status_facts()["mode"] == "shadow"

    def test_with_nothing_in_settings_the_shell_still_counts(self, tmp_path, monkeypatch):
        self._quiet(monkeypatch, tmp_path)
        assert crc.status_facts()["mode"] == "shadow"
        monkeypatch.setenv("CLAUDE_RISK_MODE", "enforce")
        assert crc.status_facts()["mode"] == "enforce"

    def test_only_the_hooks_own_settings_are_carried_over(self):
        merged = crc.session_env({"env": {"CLAUDE_RISK_MODE": "enforce",
                                          "CLAUDE_RISK_RELAY_WAIT": 86400,
                                          "CLAUDE_RISK_RELAY": ["not", "a", "word"],
                                          "CLAUDE_RISK_AUTO_ALLOW": True,
                                          "PATH": "/elsewhere"}}, env={"PATH": "/bin"})
        assert merged == {"PATH": "/bin", "CLAUDE_RISK_MODE": "enforce",
                          "CLAUDE_RISK_RELAY_WAIT": "86400"}
        assert crc.session_env({"env": "nonsense"}, env={}) == {}
        assert crc.session_env([], env={"A": "b"}) == {"A": "b"}

    def _a_mac(self, monkeypatch, wakes):
        monkeypatch.setattr(crc._host, "is_mac", lambda: True)
        monkeypatch.setattr(bridge_install, "mac_supported", lambda *a: True)
        monkeypatch.setattr(bridge_install, "wakes_relay", lambda: wakes)
        assert not os.path.exists(crc._launch_agent_path())    # the old job is gone

    def test_a_mac_whose_bridge_wakes_the_relay_says_so(self, tmp_path, monkeypatch, capsys):
        self._quiet(monkeypatch, tmp_path)
        self._a_mac(monkeypatch, True)
        assert crc.status_facts()["login_item"] is True
        monkeypatch.setattr(crc, "_bridge_status_line", lambda health: None)
        assert crc.run_status() == 0
        out = capsys.readouterr().out
        assert "Reboot        : the relay wakes again at login" in out
        assert "no login wake-up" not in out

    def test_a_mac_with_neither_still_says_there_is_none(self, tmp_path, monkeypatch):
        self._quiet(monkeypatch, tmp_path)
        self._a_mac(monkeypatch, False)
        assert crc.status_facts()["login_item"] is False

    def test_a_mac_with_the_relays_own_job_never_asks_the_bridge(self, monkeypatch):
        monkeypatch.setattr(crc._host, "is_mac", lambda: True)
        monkeypatch.setattr(bridge_install, "wakes_relay",
                            lambda: pytest.fail("the job file already answers"))
        with open(crc._launch_agent_path(), "w") as handle:
            handle.write("job")
        assert crc.wakes_at_login() is True

    def test_linux_and_windows_look_for_their_login_file(self, monkeypatch, tmp_path):
        monkeypatch.setattr(crc._host, "is_mac", lambda: False)
        monkeypatch.setattr(bridge_install, "wakes_relay",
                            lambda: pytest.fail("the bridge is the Mac's"))
        target = tmp_path / "tapproval-base.desktop"
        monkeypatch.setenv("CLAUDE_LAUNCH_AGENT_PATH", str(target))
        assert crc.wakes_at_login() is False
        target.write_text("[Desktop Entry]\n")
        assert crc.wakes_at_login() is True

    def test_the_bridge_wakes_the_relay_only_with_all_three_in_place(self, monkeypatch):
        answers = []
        monkeypatch.setattr(bridge_install, "registers_itself", lambda app=None: True)
        monkeypatch.setattr(bridge_install, "login_item",
                            lambda action, app=None: answers.append(action) or "enabled")
        assert bridge_install.wakes_relay() is False and answers == []    # nothing here yet
        os.makedirs(bridge_install.app_path())
        assert bridge_install.wakes_relay() is False and answers == []    # no file to read
        with open(bridge_install.relay_start_path(), "w") as handle:
            handle.write("{}")
        assert bridge_install.wakes_relay() is True and answers == ["login-status"]
        monkeypatch.setattr(bridge_install, "login_item",
                            lambda action, app=None: "not-registered")
        assert bridge_install.wakes_relay() is False                      # switched off
        monkeypatch.setattr(bridge_install, "login_item",
                            lambda action, app=None: 1 / 0)
        assert bridge_install.wakes_relay() is False                      # never raises


class TestTheComputerSaysWhichAgentIsWhich:
    """The watch app names no product, so where both agents are the computer
    does (owner, 2026-12-24)."""

    SAID = "Claude Code is Agent A and Codex is Agent B"

    @pytest.mark.parametrize("codex, claude", [(True, True), (True, False), (False, True)])
    def test_status_says_it_where_there_are_two(self, codex, claude, monkeypatch, capsys):
        monkeypatch.setattr(crc, "codex_plugin_enabled", lambda: codex)
        monkeypatch.setattr(crc, "_claude_code_here", lambda: claude)
        assert crc.run_status() == 0
        assert (self.SAID in capsys.readouterr().out) is (codex and claude)

    @pytest.mark.parametrize("here, waiting", [(True, False), (True, True), (False, False)])
    def test_the_codex_plugins_welcome_says_it_once_claude_code_is_set_up(
            self, here, waiting, monkeypatch, tmp_path):
        # Said once per home, so each case gets a home of its own.
        for name in ("HOME", "USERPROFILE"):
            monkeypatch.setenv(name, str(tmp_path))
        monkeypatch.setattr(subprocess, "run", lambda argv, **kw: None)
        monkeypatch.setattr(crc, "_claude_code_here", lambda: here)
        monkeypatch.setattr(crc, "_claude_code_waiting", lambda: waiting)
        out = io.StringIO()
        crc.run_codex_plugin_start(stdin=io.StringIO("{}"), stdout=out)
        note = json.loads(out.getvalue())["systemMessage"]
        assert (self.SAID in note) is (here and not waiting)


class TestInstallerHelpers:
    """The installer's three moves, each on its own: point our hook at a
    command (idempotently), take our hooks out and nobody else's, and
    strip the env we injected."""

    @pytest.fixture(autouse=True)
    def _shell_form(self, monkeypatch):
        # These read the shell form; Windows' PowerShell one is TestEveryHost's.
        monkeypatch.setattr(crc, "_hook_shell", lambda: None)

    def test_sync_adds_our_hook_with_the_matcher_when_absent(self):
        import ClaudeRiskClassifier as crc
        entries = []
        assert crc._sync_hook(entries, "/x/ClaudeRiskClassifier.py", "*", "ClaudeRiskClassifier.py")
        assert entries == [{"matcher": "*", "hooks": [
            {"type": "command", "command": "/x/ClaudeRiskClassifier.py", "timeout": 10}]}]

    def test_sync_is_a_no_op_when_already_right(self):
        import ClaudeRiskClassifier as crc
        entries = [{"hooks": [{"type": "command", "command": "/x/ClaudeRiskClassifier.py"}]}]
        assert not crc._sync_hook(entries, "/x/ClaudeRiskClassifier.py", "*", "ClaudeRiskClassifier.py")
        assert len(entries) == 1

    def test_sync_repoints_a_stale_copy_in_place(self):
        import ClaudeRiskClassifier as crc
        entries = [{"hooks": [{"type": "command", "command": "/old/ClaudeRiskClassifier.py"},
                              {"type": "command", "command": "/theirs/other.py"}]}]
        assert crc._sync_hook(entries, "/new/ClaudeRiskClassifier.py", "*", "ClaudeRiskClassifier.py")
        assert entries[0]["hooks"][0]["command"] == "/new/ClaudeRiskClassifier.py"
        assert entries[0]["hooks"][1]["command"] == "/theirs/other.py"
        assert len(entries) == 1

    def test_removal_keeps_everyone_elses_hooks_and_counts_ours(self):
        import ClaudeRiskClassifier as crc
        hooks = {"PermissionRequest": [{"matcher": "*", "hooks": [
                     {"type": "command", "command": "python3 /x/ClaudeRiskClassifier.py"},
                     {"type": "command", "command": "/theirs/lint.sh"}]}],
                 "SessionStart": [{"hooks": [
                     {"type": "command", "command": "python3 /x/watch_relay.py --ensure"}]}]}
        removed = crc._remove_our_hooks(hooks)
        assert removed == 2
        assert hooks == {"PermissionRequest": [{"matcher": "*", "hooks": [
            {"type": "command", "command": "/theirs/lint.sh"}]}]}

    def test_only_our_env_keys_are_stripped(self):
        import ClaudeRiskClassifier as crc
        data = {"env": {"CLAUDE_RISK_MODE": "enforce", "CLAUDE_RISK_RELAY": "x", "EDITOR": "vim"}}
        crc._strip_our_env(data)
        assert data == {"env": {"EDITOR": "vim"}}
        data = {"env": {"CLAUDE_RISK_MODE": "enforce"}}
        crc._strip_our_env(data)
        assert data == {}


class TestTheUpdateLeavesTheBlockingPath:
    """The SessionStart hook never waits on git: when an update is due it
    spawns the pull and returns; the pull replaces the relay itself."""

    def test_a_due_update_is_spawned_not_run(self, tmp_path, monkeypatch):
        stamp = tmp_path / "stamp"
        stamp.write_text("0", encoding="utf-8")
        os.utime(stamp, (0, 0))
        monkeypatch.setattr(watch_relay, "_UPDATE_STAMP", str(stamp))
        monkeypatch.setattr(os.path, "isdir", lambda p: True)
        spawned = []
        monkeypatch.setattr(watch_relay, "_spawn_detached",
                            lambda argv, log: spawned.append(argv) or None)
        def no_git(*a, **k):
            raise AssertionError("git ran on the blocking path")
        monkeypatch.setattr(watch_relay.subprocess, "run", no_git)
        watch_relay._self_update()
        assert spawned and spawned[0][-1] == "--update"

    def test_the_detached_half_replaces_the_relay_only_if_the_code_moved(self, monkeypatch):
        ensured = []
        monkeypatch.setattr(watch_relay, "ensure_running",
                            lambda updated=None: ensured.append(updated) or 0)
        monkeypatch.setattr(watch_relay, "_pull_update", lambda: False)
        assert watch_relay.main(["--update"]) == 0
        assert ensured == []
        monkeypatch.setattr(watch_relay, "_pull_update", lambda: True)
        assert watch_relay.main(["--update"]) == 0
        assert ensured == [True]


class TestTheInstallerEndsWithTheNextSteps:
    """The installer's last lines are what people read, and what an agent
    that ran it repeats to them (a new Codex in the ChatGPT app runs it,
    2026-12-01). So it ends with the one step left, the set-up card on the
    watch: Tapproval is already running, so the watch can pair at once
    (2026-12-06, setup in the fewest steps). After it, as notes and not
    steps, only those that apply: Codex's trust if Codex was there before
    the install, the next Claude Code session if Claude Code was. The step
    comes before the notes because the agent repeats them in order: with
    the notes first, Codex told its user to trust the hooks before opening
    the watch (2026-12-09). Decided from what was there before, because the
    install itself creates Claude Code's settings folder."""

    @staticmethod
    def _script():
        path = os.path.join(_ROOT, "install.sh")
        if not os.path.isfile(path):
            pytest.skip("install.sh not in this layout")
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    def _ending(self, codex, claude):
        """Run the script's own detection and its ending, in a scratch home."""
        script = self._script()
        detect = script[script.index('had_codex=""'):script.index("# One call: --watch")]
        ending = script[script.index("# The one step left comes first"):]
        home = tempfile.mkdtemp()
        try:
            if codex:
                os.makedirs(os.path.join(home, ".codex"))
            if claude:
                os.makedirs(os.path.join(home, ".claude"))
            done = subprocess.run([_BASH, "-c", "set -euo pipefail\n" + detect + ending],
                                  env={"HOME": home, "PATH": "/usr/bin:/bin"},
                                  capture_output=True, text=True, check=True)
            return done.stdout
        finally:
            shutil.rmtree(home, ignore_errors=True)

    def test_the_next_step_comes_after_ready_and_nothing_but_notes_follow_it(self):
        script = self._script()
        ending = script[script.index('echo "Next: open Tapproval'):]
        assert script.index('echo "Next: open Tapproval') > script.index("TAPPROVAL_BASE_READY")
        assert ending.index('When it shows \\"Tapproval is set up\\"') < ending.index('"After that:"')
        assert "python3" not in ending and "git " not in ending
        assert "name is at the top of the watch's list" not in script

    @posix_scripts
    def test_codex_alone_gets_its_trust_note_and_the_card(self):
        out = self._ending(codex=True, claude=False)
        assert "open Settings, then Hooks, and choose \"Trust all\"" in out
        assert "a new chat and send any message" in out
        assert "Claude:" not in out
        assert out.index('"Tapproval is set up", tap Allow.') < out.index("ChatGPT (Codex):")

    @posix_scripts
    def test_claude_code_alone_gets_a_note_not_a_restart_step(self):
        out = self._ending(codex=False, claude=True)
        # Its settings are read again while it runs, so the open chat joins
        # by itself: 3 of 3 rehearsals (2026-12-17).
        assert "Claude: nothing more to do." in out
        assert "Codex" not in out
        assert "Next: open Tapproval on your watch" in out

    @posix_scripts
    def test_with_no_agent_found_the_card_is_all_it_says(self):
        out = self._ending(codex=False, claude=False)
        assert "After that" not in out
        assert out.strip().startswith("Next: open Tapproval on your watch")
        assert out.rstrip().endswith('When it shows "Tapproval is set up", tap Allow.')

    @posix_scripts
    def test_the_watch_comes_first_then_each_agent_in_turn(self):
        out = self._ending(codex=True, claude=True)
        assert out.strip().startswith("Next: open Tapproval on your watch")
        assert (out.index("Next: open Tapproval") < out.index("After that:")
                < out.index("ChatGPT (Codex):") < out.index("Claude:"))

    @posix_scripts
    @pytest.mark.parametrize("codex, claude", [(True, True), (True, False), (False, True)])
    def test_it_says_which_agent_is_which_only_where_there_are_two(self, codex, claude):
        """The watch app names no product, so the computer does (owner,
        2026-12-24)."""
        out = self._ending(codex=codex, claude=claude)
        assert ("Claude Code is Agent A and Codex is Agent B" in out) is (codex and claude)

    @posix_scripts
    def test_its_ending_survives_curl_pipe_bash(self, tmp_path):
        """Under `curl ... | bash` the script arrives on bash's input, and a
        command that reads its input swallows every line after it. The relay
        --ensure leaves running did exactly that, so no one ever saw the
        ready line, the OK or the next steps (2026-12-01). The stand-in
        python3 here reads all its input, as that relay did."""
        script = self._script()
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        stand_in = bin_dir / "python3"
        stand_in.write_text("#!/bin/sh\ncat >/dev/null\n")
        stand_in.chmod(0o755)
        detect = script[script.index('had_codex=""'):script.index("# One call: --watch")]
        rest = script[script.index('python3 "$DIR/ClaudeRiskClassifier.py"'):]
        piped = "set -euo pipefail\nDIR=/nowhere\n" + detect + rest
        done = subprocess.run([_BASH], input=piped, capture_output=True, text=True,
                              env={"HOME": str(tmp_path), "PATH": "%s:/usr/bin:/bin" % bin_dir})
        assert done.returncode == 0, done.stderr
        assert "TAPPROVAL_BASE_READY" in done.stdout
        assert "Next: open Tapproval on your watch" in done.stdout

    @posix_scripts
    def test_no_command_it_runs_reads_the_piped_script(self):
        """Every git and python3 line keeps off bash's input, so the next
        one added cannot swallow the rest of the script either."""
        for line in self._script().splitlines():
            code = line.split("#", 1)[0]
            if re.search(r"(^|\s)(git clone|python3) ", code):
                assert "</dev/null" in code, line

    @posix_scripts
    @pytest.mark.parametrize("tool, line", [
        ("apt-get", "sudo apt install -y git python3"), ("dnf", "sudo dnf install -y git python3"),
        ("pacman", "sudo pacman -S --needed git python"), (None, "system's own app store")])
    def test_a_missing_git_is_one_plain_sentence_and_nothing_is_changed(self, tmp_path, tool, line):
        """A fresh Ubuntu has no Git: the script ended on "git: command not
        found" (2026-12-17)."""
        folder = tmp_path / "bin"
        folder.mkdir()
        (folder / "uname").write_text("#!/bin/sh\necho Linux\n")
        if tool:
            (folder / tool).write_text("#!/bin/sh\n")
        for made in folder.iterdir():
            made.chmod(0o755)
        home = tmp_path / "home"
        home.mkdir()
        done = subprocess.run([_BASH], input=self._script(), capture_output=True, text=True,
                              env={"HOME": str(home), "PATH": str(folder)})
        assert done.returncode == 1
        assert "not installed yet" in done.stderr and line in done.stderr
        assert "command not found" not in done.stderr
        assert "READY" not in done.stdout and list(home.iterdir()) == []

    @posix_scripts
    def test_it_never_says_ready_when_nothing_was_downloaded_or_started(self, tmp_path):
        folder, home = tmp_path / "bin", tmp_path / "home"
        folder.mkdir()
        home.mkdir()
        env = {"HOME": str(home), "PATH": "%s:/usr/bin:/bin" % folder}

        def stand_in(name, body):
            (folder / name).write_text("#!/bin/sh\n" + body)
            (folder / name).chmod(0o755)
        stand_in("python3", "exit 0\n")
        stand_in("git", '[ "$1" = --version ] && exit 0\nexit 128\n')
        done = subprocess.run([_BASH], input=self._script(), capture_output=True, text=True, env=env)
        assert done.returncode == 1 and "on the internet" in done.stderr
        assert "READY" not in done.stdout
        stand_in("git", "exit 0\n")
        stand_in("python3", 'case "$*" in *--ensure*) exit 1;; esac\nexit 0\n')
        done = subprocess.run([_BASH], input=self._script(), capture_output=True, text=True, env=env)
        assert done.returncode == 1 and "did not start" in done.stderr
        assert "READY" not in done.stdout

    def test_windows_gets_what_is_missing_before_it_changes_anything(self):
        """A fresh PC has neither Git nor Python (2026-12-17). Windows' own
        installer gets them, and what it will do is said first."""
        path = os.path.join(_ROOT, "install.ps1")
        if not os.path.isfile(path):
            pytest.skip("install.ps1 not in this layout")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        first_change = text.index('if (Test-Path (Join-Path $Dir ".git"))')
        for needed in ('"Git" "Git.Git"', '"Python" "Python.Python.3.13"'):
            assert text.index(needed) < first_change
        assert text.index("which is free. Getting it") < text.index("& winget @ask")
        assert text.index('--ensure\nif ($LASTEXITCODE -ne 0) {') < text.index("TAPPROVAL_BASE_READY")

    def test_windows_waits_for_a_slow_first_start_before_saying_it_failed(self):
        """On a fresh PC the relay answered two seconds after --ensure gave
        up, while the firewall question was open, and the installer said
        "did not start" over a working install (Windows VM check,
        2026-12-19). It now asks /health for up to a minute first, and says
        beforehand what to click."""
        path = os.path.join(_ROOT, "install.ps1")
        if not os.path.isfile(path):
            pytest.skip("install.ps1 not in this layout")
        text = open(path, encoding="utf-8").read()
        ensure = text.index('watch_relay.py") --ensure')
        failed = text.index("it did not start. Run this once more")
        waits = text.index("http://127.0.0.1:%d/health" % watch_relay.DEFAULT_PORT)
        assert ensure < waits < failed
        assert "AddSeconds(60)" in text[ensure:failed] and "Start-Sleep" in text[ensure:failed]
        assert text.index("click Allow (with tick boxes, tick both)") < ensure

    def test_the_login_file_and_ensure_name_the_same_program(self, monkeypatch, tmp_path):
        """Checked together: the firewall's one question covers both only
        when they agree, on a Python with and without pythonw.exe beside it."""
        monkeypatch.setattr(watch_relay._host.sys, "platform", "win32")
        _set_home(monkeypatch, tmp_path / "home")         # not above this folder, as on Windows
        python = tmp_path / "Program Files" / "100%py" / "python.exe"
        python.parent.mkdir(parents=True)
        python.write_text("")
        spawned = []
        monkeypatch.setattr(watch_relay.subprocess, "Popen",
                            lambda cmd, **k: spawned.append(cmd) or object())
        monkeypatch.setattr(watch_relay.sys, "executable", str(python))
        monkeypatch.setattr(watch_relay, "DEFAULT_PORT", 1)
        monkeypatch.setattr(watch_relay, "RELAY_START_WAIT", 0.0)
        for quiet in (False, True):
            if quiet:
                (python.parent / "pythonw.exe").write_text("")
            spawned.clear()
            watch_relay.ensure_running()
            login = watch_relay._host.login_file_text(str(python), r"C:\r.py")
            program = spawned[0][0]
            assert program.endswith("pythonw.exe" if quiet else "python.exe")
            assert '"%s"' % program.replace("%", "%%") in login

    def test_every_relay_runs_under_the_login_files_python(self, monkeypatch):
        """Windows Firewall asks once per program: the installer's relay ran
        under python.exe and the login file's under pythonw.exe, so the
        question came back after the first restart (2026-12-19)."""
        monkeypatch.setattr(watch_relay, "DEFAULT_PORT", 1)
        monkeypatch.setattr(watch_relay, "RELAY_START_WAIT", 0.0)
        monkeypatch.setattr(watch_relay._host, "quiet_python",
                            lambda python: "QUIET:" + python)
        spawned = []
        monkeypatch.setattr(watch_relay.subprocess, "Popen",
                            lambda cmd, **k: spawned.append(cmd) or object())
        watch_relay.ensure_running()
        assert spawned and spawned[0][0] == "QUIET:" + sys.executable

    def test_windows_survives_a_program_that_complains(self):
        """Windows PowerShell 5.1 ends a script whose errors stop it when a
        program writes to a redirected error stream, and the Store's
        placeholder for Python does just that (e2e_installer.py runs it)."""
        path = os.path.join(_ROOT, "install.ps1")
        if not os.path.isfile(path):
            pytest.skip("install.ps1 not in this layout")
        stops, silenced = True, 0
        for line in open(path, encoding="utf-8"):
            said = re.match(r'\s*\$ErrorActionPreference = "(\w+)"', line)
            if said:
                stops = said.group(1) == "Stop"
            elif line.startswith("}"):
                stops = True            # a function's own setting ends with it
            if "2>$null" in line:
                silenced += 1
                assert not stops, line
        assert silenced >= 2

    def test_windows_ends_the_same_way(self):
        path = os.path.join(_ROOT, "install.ps1")
        if not os.path.isfile(path):
            pytest.skip("install.ps1 not in this layout")
        text = open(path, encoding="utf-8").read()
        ending = text.index("# The one step left comes first")
        assert ending > text.index("TAPPROVAL_BASE_READY")
        tail = text[ending:]
        for words in ("Trust all", "Claude: nothing more to do", "Next: open Tapproval",
                      "Tapproval is set up", "After that:"):
            assert words in tail
        assert (tail.index("Next: open Tapproval") < tail.index("After that:")
                < tail.index("Trust all") < tail.index("Claude: nothing more to do"))
        assert text.index("$HadCodex = ") < text.index("--install --watch")
        # Which agent is which, only where there are two, as install.sh says it.
        both = tail.split("if ($HadCodex -and $HadClaude) {")
        assert len(both) == 2 and "Agent A" not in both[0]
        said = " ".join(re.findall(r'Write-Host "\s*(.*)"', both[1].split("  }")[0]))
        assert said == ("On your watch, Claude Code is Agent A and Codex is Agent B. "
                        "Name them yourself there: Settings, Agent names.")


class TestClaudeIsFoundWhoeverStartedTheRelay:
    """2026-09-23: after a reboot the relay ran with launchd's bare PATH,
    could not see ~/.local/bin/claude, and every message from the watch
    came back "Could not send — try again"."""

    @pytest.fixture(autouse=True)
    def _clean(self):
        watch_relay.clear_condition("claude")
        yield
        watch_relay.clear_condition("claude")

    def _fake_claude(self, folder):
        folder.mkdir(parents=True, exist_ok=True)
        binary = folder / "claude"
        binary.write_text("#!/bin/sh\nexit 0\n")
        binary.chmod(0o755)
        # Windows finds a program by its extension (PATHEXT).
        (folder / "claude.exe").write_text("")
        return folder

    def test_a_bare_launchd_path_still_finds_a_native_install(self, tmp_path):
        home = self._fake_claude(tmp_path / "local-bin")
        env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}
        assert watch_relay.ensure_claude_on_path(env, homes=(str(home),))
        assert str(home) in env["PATH"].split(os.pathsep)
        assert watch_relay.shutil.which("claude", path=env["PATH"])
        assert "claude" not in {c["key"] for c in watch_relay.conditions()}

    def test_nothing_changes_when_claude_is_already_on_path(self, tmp_path):
        home = self._fake_claude(tmp_path / "bin")
        env = {"PATH": str(home)}
        assert watch_relay.ensure_claude_on_path(env, homes=())
        assert env["PATH"] == str(home)

    def test_no_claude_anywhere_is_said_on_the_wrist_not_behind_a_retry(self, tmp_path):
        env = {"PATH": str(tmp_path)}
        assert watch_relay.ensure_claude_on_path(env, homes=(str(tmp_path / "nope"),)) is False
        said = {c["key"]: c["detail"] for c in watch_relay.conditions()}.get("claude", "")
        assert "cannot find Claude Code" in said

    def test_a_message_from_the_watch_asks_the_same_question(self):
        source = open(os.path.join(_ROOT, "watch_relay.py"), encoding="utf-8").read()
        assert 'if not shutil.which("claude")' not in source, \
            "a bare which() is the check that failed under launchd"
        # A message, a new session, and the wrist's Sign in (2026-11-09).
        assert source.count("if not ensure_claude_on_path():") == 3


class TestANewerHelperIsSaid:
    """A plugin install is Claude Code's to update, and Claude Code leaves
    auto-update off for every marketplace but Anthropic's. A user sat on
    1.1.52 for weeks, without the bridge that makes a closed watch buzz,
    until they updated by hand (2026-10-23). The relay now asks GitHub
    once a day and says so on the wrist — quietly, because releases come
    often: not with auto-update on, not for a release under a week old,
    and as news, not as a problem."""

    NOW = 1_800_000_000.0
    DAY = 24 * 3600.0

    def _check(self, monkeypatch, ours, releases, auto=False):
        monkeypatch.setattr(watch_relay, "HELPER_VERSION", ours)
        watch_relay.check_for_newer_helper(releases=lambda: releases,
                                           auto_update=lambda: auto,
                                           now=lambda: self.NOW)
        return watch_relay.conditions()

    def test_a_release_out_a_week_is_said_quietly_with_how_to_get_it(self, monkeypatch):
        [condition] = self._check(monkeypatch, "1.1.52",
                                  [("v1.1.69", self.NOW - 8 * self.DAY)])
        assert condition["key"] == "outdated" and condition["tone"] == "in_hand"
        assert "/plugin" in condition["detail"] and "auto-update" in condition["detail"]

    def test_a_fresh_release_says_nothing(self, monkeypatch):
        """Released this morning, updated tomorrow: never nagged."""
        assert self._check(monkeypatch, "1.1.68",
                           [("v1.1.69", self.NOW - 2 * self.DAY)]) == []

    def test_one_old_missed_release_is_enough(self, monkeypatch):
        """Releases every few days must not keep it hidden for ever: what
        counts is the oldest release this helper is missing."""
        assert self._check(monkeypatch, "1.1.52", [
            ("v1.1.69", self.NOW - 1 * self.DAY),
            ("v1.1.60", self.NOW - 3 * self.DAY),
            ("v1.1.53", self.NOW - 9 * self.DAY)])

    def test_with_auto_update_on_nothing_is_said_or_asked(self, monkeypatch):
        asked = []
        monkeypatch.setattr(watch_relay, "HELPER_VERSION", "1.1.52")
        watch_relay.note_condition("outdated", "stale")
        watch_relay.check_for_newer_helper(releases=lambda: asked.append(True) or [],
                                           auto_update=lambda: True)
        assert watch_relay.conditions() == [] and asked == []

    @pytest.mark.parametrize("ours", ["1.1.69", "1.1.70", "1.2.0"])
    def test_a_current_helper_clears_it(self, monkeypatch, ours):
        watch_relay.note_condition("outdated", "stale")
        assert self._check(monkeypatch, ours, [("v1.1.69", self.NOW - 30 * self.DAY)]) == []

    def test_versions_compare_as_numbers_not_text(self, monkeypatch):
        assert self._check(monkeypatch, "1.1.9", [("v1.1.10", self.NOW - 30 * self.DAY)])

    def test_tags_that_are_not_versions_are_passed_over(self, monkeypatch):
        assert self._check(monkeypatch, "1.1.52", [("nightly", self.NOW - 30 * self.DAY),
                                                   (None, self.NOW - 30 * self.DAY)]) == []

    def test_a_failed_look_changes_nothing_and_says_so(self, monkeypatch, capsys):
        monkeypatch.setattr(watch_relay, "HELPER_VERSION", "1.1.52")
        watch_relay.note_condition("outdated", "as it was", tone="in_hand")
        capsys.readouterr()

        def offline():
            raise OSError("no network")

        watch_relay.check_for_newer_helper(releases=offline, auto_update=lambda: False)
        assert [c["detail"] for c in watch_relay.conditions()] == ["as it was"]
        assert "could not tell whether a newer helper is out" in capsys.readouterr().err

    @pytest.mark.parametrize("settings, known, expected", [
        (None, None, False),                                             # nothing said: off
        (None, {"tapproval": {"autoUpdate": True}}, True),               # the /plugin toggle
        ({"extraKnownMarketplaces": {"tapproval": {"autoUpdate": False}}},
         {"tapproval": {"autoUpdate": True}}, False),                    # settings come first
        (None, {"other": {"autoUpdate": True}}, False),                  # another marketplace
        ("not json", None, False),
    ])
    def test_claude_codes_auto_update_is_read_as_it_reads_it(self, monkeypatch, tmp_path,
                                                             settings, known, expected):
        settings_path, plugins = tmp_path / "settings.json", tmp_path / "plugins"
        plugins.mkdir()
        for path, data in ((settings_path, settings), (plugins / "known_marketplaces.json", known)):
            if data is not None:
                path.write_text(data if isinstance(data, str) else json.dumps(data))
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(settings_path))
        monkeypatch.setenv("CLAUDE_CODE_PLUGIN_CACHE_DIR", str(plugins))
        assert watch_relay._auto_update_on() is expected

    def test_a_git_install_is_left_to_its_own_updates(self, monkeypatch, tmp_path):
        (tmp_path / ".git").mkdir()
        asked = []
        monkeypatch.setattr(watch_relay, "RELEASES_URL", "https://example.invalid/latest")
        monkeypatch.setattr(watch_relay, "check_for_newer_helper",
                            lambda **k: asked.append(True))
        watch_relay.watch_for_newer_helper(here=str(tmp_path))
        assert asked == []

    def test_no_test_asks_github(self):
        """The suite's own fixture turns the look off, subprocesses too."""
        assert watch_relay.RELEASES_URL == ""
        assert os.environ.get("TAPPROVAL_RELEASES_URL") == ""


@pytest.mark.private_layout
def test_the_watch_names_the_helper_version_this_repository_ships():
    """The watch warns when the helper on the computer is behind it, and it
    can only do that against a version it was told to expect. That constant
    lives in Swift, `__version__` lives here, and nothing would notice them
    drifting apart: the row would simply stop firing, or fire forever. The
    same trap Version.xcconfig fell into when it said 1.1 and every build
    shipped 1.0."""
    swift = os.path.join(_ROOT, "WatchApp", "Tapproval", "RelayModel.swift")
    if not os.path.isfile(swift):
        pytest.skip("no watch app in this layout")
    with open(swift, encoding="utf-8") as handle:
        found = re.search(r'static let expected = "([^"]+)"', handle.read())
    assert found, "HelperVersion.expected is gone from RelayModel.swift"
    assert found.group(1) == crc.__version__, (
        "the watch expects helper %s, this repository ships %s"
        % (found.group(1), crc.__version__))


class TestStandardLibraryOnly:
    """Hard constraint 1, held by something that has been seen to fail.

    CI's guard for this was `test ! -f requirements.txt` — which is not
    what the rule says. The rule is about what the code imports, and a
    `import requests` added to the relay passes that check every time. In
    practice the suite caught it anyway, because CI installs only pytest
    and this file imports every module; but that is an accident of how
    the imports at the top of this file happen to be written, not a
    check, and it lasts exactly as long as somebody remembers to add the
    next module to them.

    This walks the source instead, and it takes **every** .py at the top
    of the repository rather than a list. That is the actual defect the
    2026-09-09 audit found twice: a guard that names its files by hand
    does not cover the file added tomorrow. `crash_report.py` and
    `watch_permission_tool.py` shipped on 2026-09-09 and joined neither
    the lint list nor any import check.

    WatchApp/asc is deliberately excluded: the release tooling runs on
    one machine, in a virtual environment, and genuinely uses PyJWT and
    cryptography. The constraint is about code that runs on a stranger's
    computer.
    """

    #: pytest is the one third-party import allowed, and only here: the
    #: test suite is not what a user's interpreter is asked to run.
    ALLOWED_THIRD_PARTY = {name: {"pytest"} for name in (
        "tests_common.py", "test_classifier.py", "test_hook.py", "test_relay_security.py",
        "test_relay.py", "test_sessions.py", "test_codex_in_helper.py", "test_install.py",
        "test_conditions.py", "test_release_and_site.py", "test_ci.py", "test_watch_source.py")}
    ALLOWED_THIRD_PARTY.update({
        "test_codex_approvals.py": {"pytest"}, "test_activity.py": {"pytest"},
        "test_codex_desktop.py": {"pytest"},
        "test_ci_plan.py": {"pytest"},
        "test_new_session_agent.py": {"pytest"},
        "test_onboarding_words.py": {"pytest"},
        "conftest.py": {"pytest"}})

    @staticmethod
    def _root_modules():
        """Every .py at the top of the repository, discovered not listed."""
        found = sorted(name for name in os.listdir(_ROOT)
                       if name.endswith(".py"))
        # If this ever comes back short, the discovery broke, not the repo.
        assert len(found) >= 5, found
        return found

    @staticmethod
    def _imported_names(source):
        """Top-level package of every import anywhere in the module.

        Includes imports inside functions and `try:` blocks — several
        modules import urllib lazily, and a third-party import hidden in
        a rarely-taken branch is the one that would survive review.
        """
        names = set()
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Import):
                names.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.level:      # relative: our own package, by definition
                    continue
                if node.module:
                    names.add(node.module.split(".")[0])
        return names

    @staticmethod
    def _is_standard_library(name):
        """True for a module that ships with the interpreter itself.

        `sys.stdlib_module_names` would say this in one line, and does
        not exist before 3.10 — and 3.9 is in the matrix precisely
        because macOS still ships it. So resolve the module and ask where
        it lives: builtin, frozen, or under the interpreter's own stdlib
        directory. Anything from site-packages fails, which is the case
        this exists to catch.
        """
        if name in sys.builtin_module_names:
            return True
        # Another host's standard library cannot be resolved here, and
        # tapproval_host imports it only on that host (msvcrt on Windows,
        # fcntl on macOS and Linux).
        if name in getattr(sys, "stdlib_module_names", ()) or name in (
                "msvcrt", "winreg", "_winapi", "fcntl", "termios", "pwd", "grp"):
            return True
        try:
            spec = importlib.util.find_spec(name)
        except (ImportError, ValueError):
            return False
        if spec is None:
            return False
        origin = spec.origin or ""
        if origin in ("built-in", "frozen"):
            return True
        # normcase: Windows calls the same folder "lib" and "Lib", and keeps
        # the compiled half of its standard library (select, _socket) in DLLs.
        origin = os.path.normcase(os.path.abspath(origin))
        homes = [os.path.normcase(sysconfig.get_paths()["stdlib"]),
                 os.path.normcase(os.path.join(sys.base_prefix, "DLLs"))]
        def under(home):
            try:
                return os.path.commonpath([origin, home]) == home
            except ValueError:                   # another drive, on Windows
                return False
        return any(under(home) for home in homes) and "site-packages" not in origin

    def test_every_module_at_the_root_imports_only_the_standard_library(self):
        ours = {name[:-3] for name in self._root_modules()}
        for module in self._root_modules():
            with open(os.path.join(_ROOT, module), encoding="utf-8") as handle:
                imported = self._imported_names(handle.read())
            allowed = ours | self.ALLOWED_THIRD_PARTY.get(module, set())
            for name in sorted(imported - allowed):
                assert self._is_standard_library(name), (
                    "%s imports %r, which is not in the standard library. "
                    "Hooks run under whatever python3 is on the user's "
                    "PATH; see CLAUDE.md, hard constraint 1." % (module, name))

    def test_the_guard_can_fail(self):
        """Issue #38: prove it, do not assert it.

        The check above passes today. It would also pass today if it were
        written wrongly, so this hands it a module that must fail.
        """
        assert not self._is_standard_library("pytest"), (
            "pytest resolved as standard library — the check cannot fail, "
            "which means it is not a check")
        imported = self._imported_names("import os\nimport requests\n")
        assert imported == {"os", "requests"}
        assert self._is_standard_library("os")

    def test_an_import_hidden_in_a_branch_is_still_seen(self):
        """The shape that would otherwise slip through review."""
        source = ("def send():\n"
                  "    try:\n"
                  "        import requests\n"
                  "    except ImportError:\n"
                  "        from urllib import request\n")
        assert self._imported_names(source) == {"requests", "urllib"}



# --- Codex beside Claude Code (#390, M1a) -------------------------------------

class TestNoRealGrok:
    """conftest.py's `_no_real_grok` keeps every test away from the owner's
    real Grok Build setup (design/grok-build-agent.md, G0a). It lives in
    conftest.py, not here, so test files written later inherit it."""

    def test_the_grok_homes_point_into_the_test_folder(self, tmp_path):
        real = os.path.expanduser("~")
        for name in ("GROK_HOME", "TAPPROVAL_GROK_HOME", "CURSOR_CONFIG_DIR"):
            value = os.environ.get(name, "")
            assert value.startswith(str(tmp_path)), name
            assert not value.startswith(os.path.join(real, ".grok")), name
            assert not value.startswith(os.path.join(real, ".cursor")), name

    @pytest.mark.private_layout
    def test_the_public_tree_carries_the_fixture(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "sync-helper.sh"), encoding="utf-8") as f:
            assert "conftest.py" in f.read()


@pytest.mark.usefixtures("_mac_uid")
class TestTheHelperInstallsTheMacBridge:
    """Route B (#378): every Mac running the helper gets the notarized
    Developer ID bridge, so a closed watch buzzes through iCloud. What
    reaches the Mac is trusted only after the pinned hash, the team's
    signature and Apple's notarization all agree; anything else is thrown
    away and the bridge already there keeps running."""

    @pytest.fixture(autouse=True)
    def _a_mac(self, monkeypatch):
        monkeypatch.setattr(bridge_install, "mac_supported", lambda *a, **k: True)
        self.mac = _FakeMac()
        monkeypatch.setattr(bridge_install, "RUN", self.mac)

    def _install(self, pin=None, payload=b"pretend zip of TapprovalBridge.app", **kw):
        return bridge_install.install(pin or _bridge_zip_pin(payload), **kw)

    # -- the pin ------------------------------------------------------------

    def test_a_good_pin_is_read_and_names_the_zip_beside_it(self):
        pin = _bridge_zip_pin()
        _write_pin(pin)
        assert bridge_install.read_pin() == pin
        assert os.path.normpath(pin["path"]) == os.path.join(
            os.path.dirname(os.environ["TAPPROVAL_BRIDGE_PIN"]),
            "bridge", "TapprovalBridge-1.0.0.zip")

    @pytest.mark.parametrize("change", [
        {"file": "bridge/../../evil/TapprovalBridge-1.0.0.zip"},
        {"file": "/etc/TapprovalBridge-1.0.0.zip"},
        {"file": "TapprovalBridge-1.0.0.zip"},
        {"file": "bridge/TapprovalBridge-9.9.9.zip"},
        {"file": "bridge/TapprovalBridge-1.0.0.dmg"},
        {"file": None},
        {"url": "https://example.com/TapprovalBridge-1.0.0.zip", "file": None},
        {"sha256": "abc"},
        {"size": bridge_install.MAX_BYTES + 1},
        {"size": True},
        {"version": "1.0"},
        {"team": "someone"},
        {"identifier": "app; rm -rf ~"},
    ])
    def test_a_pin_of_the_wrong_shape_pins_nothing(self, tmp_path, change):
        path = tmp_path / "bridge.json"
        pin = _bridge_zip_pin(**change)
        pin.pop("path")
        path.write_text(json.dumps(pin))
        assert bridge_install.read_pin(str(path)) is None

    def test_no_pin_file_pins_nothing(self, tmp_path):
        assert bridge_install.read_pin(str(tmp_path / "absent.json")) is None

    def test_the_pin_override_counts_only_inside_a_test_run(self, monkeypatch):
        """The pin is the trust anchor: an environment variable must not
        point a real install at another file."""
        assert bridge_install.pin_path() == os.environ["TAPPROVAL_BRIDGE_PIN"]
        monkeypatch.setattr(bridge_install, "_running_under_test", lambda: False)
        assert bridge_install.pin_path() == os.path.join(_ROOT, "bridge.json")

    def test_the_requirement_names_apple_developer_id_team_and_bundle(self):
        req = bridge_install.requirement(_bridge_zip_pin())
        assert req.startswith("=anchor apple generic"), "text, not a file path"
        assert "1.2.840.113635.100.6.2.6" in req and "1.2.840.113635.100.6.1.13" in req
        assert '[subject.OU] = "K2RX2Y5896"' in req and 'identifier "app.tapproval.bridge"' in req

    def test_the_helper_pins_its_bridge_beside_itself(self, monkeypatch):
        """The pin and its zip travel together, inside the helper."""
        monkeypatch.delenv("TAPPROVAL_BRIDGE_PIN")
        assert bridge_install.pin_path() == os.path.join(_ROOT, "bridge.json")

    # -- what this computer needs --------------------------------------------

    @pytest.mark.parametrize("name, version, supported", [
        ("linux", "", False), ("darwin", "12.7.6", False), ("darwin", "13.0", True),
        ("darwin", "26.1", True), ("darwin", "", False)])
    def test_only_a_mac_new_enough_for_the_bridge_gets_one(self, name, version, supported):
        assert _REAL_MAC_SUPPORTED(name, version) is supported

    def test_the_states(self):
        pin = _bridge_zip_pin()
        assert bridge_install.state(None) == "no-pin"
        assert bridge_install.state(pin) == "install"
        _make_app(bridge_install.app_path(), "1.0.0")
        assert bridge_install.state(pin) == "current"
        assert bridge_install.state(_bridge_zip_pin(version="1.0.1")) == "install"
        open(bridge_install.hand_built_marker(), "w").close()
        assert bridge_install.state(pin) == "hand-built"
        bridge_install.set_off(True)
        assert bridge_install.state(pin) == "off"

    # -- installing ---------------------------------------------------------

    def test_a_good_bridge_is_installed_with_its_login_job(self):
        import plistlib
        assert self._install() == "1.0.0"
        assert bridge_install.installed_version() == "1.0.0"
        with open(bridge_install.agent_path(), "rb") as handle:
            job = plistlib.load(handle)
        assert job["Label"] == "com.tapproval.bridge"
        assert job["ProgramArguments"] == [os.path.join(
            bridge_install.app_path(), "Contents", "MacOS", "TapprovalBridge")]
        assert job["RunAtLoad"] is True and job["KeepAlive"] is True
        assert job["StandardErrorPath"].endswith("bridge.log")
        assert self.mac.ran.count("codesign") == 1 and "spctl" in self.mac.ran
        leftovers = [n for n in os.listdir(bridge_install.bridge_dir())
                     if n.startswith("staging-")]
        assert leftovers == [], "the copy and its unpacking are cleaned up"

    @pytest.mark.parametrize("spoil", [
        "hash", "size", "short", "team", "identifier", "not developer id", "signature",
        "not notarized", "version"])
    def test_any_failed_check_leaves_the_bridge_that_was_there(self, spoil):
        _make_app(bridge_install.app_path(), "0.9.0")
        payload = b"pretend zip of TapprovalBridge.app"
        pin = _bridge_zip_pin(payload)
        if spoil == "hash":
            pin["sha256"] = hashlib.sha256(b"something else").hexdigest()
        elif spoil == "size":
            pin["size"] = len(payload) - 1
        elif spoil == "short":
            pin["size"] = len(payload) + 1
        elif spoil == "team":
            self.mac.team = "ABCDE12345"
        elif spoil == "identifier":
            self.mac.ident = "com.example.other"
        elif spoil == "not developer id":
            self.mac.developer_id = False
        elif spoil == "signature":
            self.mac.verify = 1
        elif spoil == "not notarized":
            self.mac.gatekeeper = (3, "x: rejected\nsource=Unnotarized Developer ID")
        elif spoil == "version":
            self.mac.version = "0.0.1"
        with pytest.raises(bridge_install.InstallError):
            bridge_install.install(pin)
        assert bridge_install.installed_version() == "0.9.0"
        assert not os.path.exists(bridge_install.agent_path())

    def test_a_new_bridge_that_stays_silent_is_swapped_back(self):
        _make_app(bridge_install.app_path(), "0.9.0")
        with pytest.raises(bridge_install.InstallError) as refused:
            self._install(wait_for_bridge=lambda: False)
        assert "previous one is back" in str(refused.value)
        assert bridge_install.installed_version() == "0.9.0"

    def test_a_login_job_launchd_refuses_puts_the_old_bridge_back(self, monkeypatch):
        _make_app(bridge_install.app_path(), "0.9.0")
        monkeypatch.setattr(bridge_install, "load_agent", lambda: False)
        with pytest.raises(bridge_install.InstallError) as refused:
            self._install()
        assert "previous one is back" in str(refused.value)
        assert bridge_install.installed_version() == "0.9.0"

    def test_a_bridge_that_cannot_be_set_aside_is_started_again(self, monkeypatch):
        # It was stopped first; a rename that failed then left the Mac with
        # no bridge running until the next login (2026-10-24 review).
        _make_app(bridge_install.app_path(), "0.9.0")
        started = []
        monkeypatch.setattr(bridge_install, "load_agent", lambda: started.append(1) or True)
        real = os.rename

        def rename(src, dst):
            if dst.endswith(".previous"):
                raise OSError(13, "Permission denied")
            return real(src, dst)

        monkeypatch.setattr(bridge_install.os, "rename", rename)
        with pytest.raises(bridge_install.InstallError) as refused:
            self._install()
        assert "previous one is back" in str(refused.value)
        assert bridge_install.installed_version() == "0.9.0" and started

    def test_a_first_install_that_fails_after_the_swap_leaves_nothing(self, monkeypatch):
        """Half-installed, it would read as "current" and never be retried."""
        monkeypatch.setattr(bridge_install, "load_agent", lambda: False)
        with pytest.raises(bridge_install.InstallError):
            self._install()
        assert bridge_install.installed_version() is None
        assert not os.path.exists(bridge_install.agent_path())
        assert bridge_install.state(_bridge_zip_pin()) == "install"

    def test_a_new_bridge_that_is_heard_from_stays(self):
        _make_app(bridge_install.app_path(), "0.9.0")
        assert self._install(wait_for_bridge=lambda: True) == "1.0.0"
        assert bridge_install.installed_version("%s.previous" % bridge_install.app_path()) \
            == "0.9.0", "one backup is kept"

    def test_a_zip_missing_from_the_helper_installs_nothing(self):
        _make_app(bridge_install.app_path(), "0.9.0")
        pin = _bridge_zip_pin()
        os.remove(pin["path"])
        with pytest.raises(bridge_install.InstallError) as refused:
            bridge_install.install(pin)
        assert "could not be read" in str(refused.value)
        assert bridge_install.installed_version() == "0.9.0"

    def test_nothing_is_fetched_from_anywhere(self):
        """One package (the owner's decision, 2026-10-16): the installer
        has no network code to go wrong, or to be pointed elsewhere."""
        with open(bridge_install.__file__, encoding="utf-8") as handle:
            src = handle.read()
        assert "urllib" not in src and "://" not in src

    def test_removing_takes_the_app_and_its_login_job(self):
        self._install()
        assert bridge_install.remove()
        assert not os.path.exists(bridge_install.app_path())
        assert not os.path.exists(bridge_install.agent_path())

    def test_removing_takes_the_rollback_copy_too(self):
        self._install()
        _make_app(bridge_install.app_path() + ".previous", "0.9.0")
        assert bridge_install.remove()
        assert not os.path.exists(bridge_install.app_path() + ".previous")

    def test_two_installs_take_turns(self, monkeypatch):
        """The relay's background update and --install interleaved their
        renames, and the loser's rollback deleted the winner's bridge."""
        import threading
        inside, overlap = [], []
        real = bridge_install._install

        def slow(*args):
            if inside:
                overlap.append(True)
            inside.append(1)
            time.sleep(0.2)
            try:
                return real(*args)
            finally:
                inside.pop()
        monkeypatch.setattr(bridge_install, "_install", slow)
        pin = _bridge_zip_pin()
        workers = [threading.Thread(target=bridge_install.install, args=(pin,))
                   for _ in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(30)
        assert not overlap, "two installs ran at once"
        assert bridge_install.installed_version() == pin["version"]

    # -- the classifier's --install, --no-bridge and --uninstall -------------

    def test_install_says_the_truth_off_a_mac(self, monkeypatch):
        monkeypatch.setattr(bridge_install, "mac_supported", lambda *a, **k: False)
        line = crc._bridge_step(None)
        assert "needs a Mac" in line and "open" in line
        assert not os.path.exists(bridge_install.bridge_dir())

    def test_install_with_nothing_pinned_says_nothing(self):
        assert crc._bridge_step(None) is None

    def test_install_puts_the_pinned_bridge_in(self):
        _write_pin(_bridge_zip_pin())
        assert "just installed" in crc._bridge_step(None)
        assert "buzzes through your own iCloud (bridge 1.0.0)" in crc._bridge_step(None)

    def test_no_bridge_removes_it_and_keeps_it_out(self):
        self._install()
        assert "off" in crc._bridge_step(False)
        assert not os.path.exists(bridge_install.app_path())
        assert bridge_install.state(_bridge_zip_pin()) == "off"
        assert "--bridge" in crc._bridge_step(None), "a plain re-install keeps the choice"
        crc._bridge_step(True)
        assert bridge_install.state(_bridge_zip_pin()) == "install"

    def test_the_flags_reach_the_installer(self, monkeypatch):
        seen = []
        monkeypatch.setattr(crc, "run_install",
                            lambda then_watch=False, bridge=None: seen.append(bridge) or 1)
        crc.main(["--install", "--no-bridge"])
        crc.main(["--install", "--bridge"])
        crc.main(["--install"])
        assert seen == [False, True, None]

    # -- its own login item, from 1.1.0 (Login Items says "Tapproval") ---------

    def _job_file(self):
        """The old-style job file, as a bridge before 1.1.0 left it."""
        with open(bridge_install.agent_path(), "wb") as handle:
            plistlib.dump({"Label": bridge_install.LABEL}, handle)

    def _install_v(self, version, **kw):
        self.mac.version = version
        return self._install(_bridge_zip_pin(version=version), **kw)

    def test_a_bridge_from_1_1_registers_itself_and_the_job_file_goes(self):
        """A job file in ~/Library/LaunchAgents is listed under the name on
        the signing certificate, the owner's legal name (2026-10-24)."""
        self._job_file()
        assert self._install_v("1.1.0") == "1.1.0"
        assert bridge_install.app_path() in self.mac.registered.values()
        assert ("Tapproval.app", "--register") in self.mac.login_calls
        assert not os.path.exists(bridge_install.agent_path())

    def test_a_false_enabled_from_the_old_job_still_registers(self):
        """Helper 1.1.80 took macOS's "enabled" — left from the old job file
        of the same label — as registered, kickstarted a job that did not
        exist, and every Mac moving from 1.0.3 rolled back (2026-10-24)."""
        _make_app(bridge_install.old_app_path(), "1.0.3")
        self._job_file()
        self.mac.stale_enabled = True
        assert self._install_v("1.1.0", wait_for_bridge=lambda: bool(self.mac.registered)) \
            == "1.1.0"
        assert ("Tapproval.app", "--register") in self.mac.login_calls
        assert bridge_install.job_registered()

    def test_a_bridge_on_the_old_label_moves_to_the_new_one(self):
        """1.1.0 sealed its item under the old job's label, which macOS could
        not start wherever it remembered the old job (2026-10-25). 1.1.1 has
        its own: only the old bridge can take its item away, before the swap."""
        self.mac.item_label = bridge_install.LABEL
        self._install_v("1.1.0")
        assert bridge_install.item_label(bridge_install.app_path()) == bridge_install.LABEL
        self.mac.item_label = bridge_install.ITEM_LABEL
        self.mac.login_calls.clear()
        assert self._install_v("1.1.1") == "1.1.1"
        calls = self.mac.login_calls
        assert ("Tapproval.app", "--unregister") in calls
        assert calls.index(("Tapproval.app", "--unregister")) < calls.index(("Tapproval.app", "--register"))
        assert set(self.mac.registered) == {bridge_install.ITEM_LABEL}
        assert bridge_install.job_registered()

    def test_a_failed_move_off_the_old_label_leaves_one_item(self):
        self.mac.item_label = bridge_install.LABEL
        self._install_v("1.1.0")
        self.mac.item_label = bridge_install.ITEM_LABEL
        with pytest.raises(bridge_install.InstallError):
            self._install_v("1.1.1", wait_for_bridge=lambda: False)
        assert bridge_install.installed_version() == "1.1.0"
        assert set(self.mac.registered) == {bridge_install.LABEL}

    def test_the_sealed_label_does_not_follow_the_old_jobs_label(self, tmp_path, monkeypatch):
        """e2e_login_item.py relabels the old job for its stand-in. The sealed
        file was looked up as LABEL + ".plist", so the relabel sent the read to
        a file that does not exist, and the fallback hid a bridge sealed under
        the shared label (seen 2026-10-25)."""
        shared = tmp_path / "shared.app"
        _make_app(str(shared), "1.1.0", bridge_install.LABEL)
        monkeypatch.setattr(bridge_install, "LABEL", "app.tapproval.e2e")
        assert bridge_install.item_label(str(shared)) == "com.tapproval.bridge"

    def test_the_sealed_label_is_read_from_each_bridge(self, tmp_path):
        old, new, none = tmp_path / "old.app", tmp_path / "new.app", tmp_path / "none.app"
        _make_app(str(old), "1.1.0", bridge_install.LABEL)
        _make_app(str(new), "1.1.1", bridge_install.ITEM_LABEL)
        _make_app(str(none), "1.1.1")
        assert bridge_install.item_label(str(old)) == "com.tapproval.bridge"
        assert bridge_install.item_label(str(new)) == "com.tapproval.bridge.login"
        assert bridge_install.item_label(str(none)) == bridge_install.ITEM_LABEL

    def test_an_update_leaves_the_registered_job_running(self, monkeypatch):
        """Same label: booting out "the old job" on an update stopped the
        bridge's own login item, and the update registered it again."""
        stopped = []
        monkeypatch.setattr(bridge_install, "unload_agent", lambda: stopped.append(1))
        self.mac.item_label = bridge_install.LABEL   # 1.1.0's: the old job's label
        self._job_file()
        self._install_v("1.1.0")
        assert stopped, "the old job file's job is stopped on the move"
        stopped.clear()
        self.mac.login_calls.clear()
        self._install_v("1.1.1")
        assert not stopped
        assert ("Tapproval.app", "--register") not in self.mac.login_calls

    def test_a_registration_macos_does_not_hold_is_a_failure(self):
        """No job in launchd after the register: rolled back, not "installed"."""
        _make_app(bridge_install.old_app_path(), "1.0.3")
        self.mac.stale_enabled, self.mac.refuses = True, True
        with pytest.raises(bridge_install.InstallError) as refused:
            self._install_v("1.1.0")
        assert "previous one is back" in str(refused.value)
        assert bridge_install.installed_version() == "1.0.3"

    def test_a_bridge_before_1_1_still_gets_its_job_file(self):
        self._install_v("1.0.3")
        assert os.path.exists(bridge_install.agent_path())
        assert self.mac.login_calls == []

    def test_an_update_keeps_the_login_item_and_the_users_switch(self):
        """Registering again could turn back on what the user switched off
        in Login Items. The registration outlives the swap; it is kept."""
        self._install_v("1.1.0")
        self.mac.switched_off = True
        self.mac.login_calls.clear()
        assert self._install_v("1.1.1") == "1.1.1"
        assert self.mac.login_calls == [("Tapproval.app", "--login-status")]
        assert bridge_install.login_item("login-status") == "requires-approval"

    def test_the_bridge_under_its_old_name_is_replaced(self):
        old = bridge_install.old_app_path()
        _make_app(old, "1.0.3")
        self._job_file()
        assert self._install_v("1.1.0") == "1.1.0"
        assert not os.path.exists(old)
        assert bridge_install.installed_version() == "1.1.0"
        assert bridge_install.installed_version(bridge_install.app_path() + ".previous") == "1.0.3"
        assert not os.path.exists(bridge_install.agent_path())

    @pytest.mark.parametrize("failure", ["silent", "refused"])
    def test_a_failed_move_puts_the_old_bridge_back_under_its_name(self, failure):
        import plistlib as pl
        old = bridge_install.old_app_path()
        _make_app(old, "1.0.3")
        if failure == "refused":
            self.mac.refuses = True
        with pytest.raises(bridge_install.InstallError) as refused:
            self._install_v("1.1.0", wait_for_bridge=lambda: failure != "silent")
        assert "previous one is back" in str(refused.value)
        assert bridge_install.installed_version(old) == "1.0.3"
        assert not os.path.exists(bridge_install.app_path())
        assert self.mac.registered == {}, "no login item left pointing at nothing"
        with open(bridge_install.agent_path(), "rb") as handle:
            job = pl.load(handle)
        assert job["ProgramArguments"] == [os.path.join(old, "Contents", "MacOS", "TapprovalBridge")]

    def test_a_rollback_that_cannot_put_the_old_bridge_back_says_both_things(self):
        """The rename back was unguarded inside the rollback: when it failed,
        a bare OSError about the rename escaped in place of the InstallError
        naming why the install failed, and the first reason was lost
        (2026-10-25 review). Here something has taken the old bridge's name
        by the time the new one has failed to start."""
        old = bridge_install.old_app_path()
        _make_app(old, "1.0.3")
        taken = os.path.join(old, "Contents", "somebody-elses")

        def never_started():
            os.makedirs(taken)          # a non-empty folder under the old name
            return False

        with pytest.raises(bridge_install.InstallError) as refused:
            self._install_v("1.1.0", wait_for_bridge=never_started)
        said = str(refused.value)
        assert "the new bridge did not start" in said, said
        assert "the previous bridge could not be put back" in said, said
        assert "previous one is back" not in said, said
        # Nothing is lost: the old bridge still waits under .previous, and
        # the new one, which never worked, is gone.
        assert bridge_install.installed_version(bridge_install.app_path() + ".previous") == "1.0.3"
        assert not os.path.exists(bridge_install.app_path())

    def test_a_rollback_that_raises_does_not_hide_why_the_install_failed(self, monkeypatch):
        """Only the rename back was guarded: a disk too full for the old
        bridge's job file threw its own error in place of the reason (#1491)."""
        _make_app(bridge_install.old_app_path(), "1.0.3")

        def full(app=None):
            raise OSError(28, "No space left on device")
        monkeypatch.setattr(bridge_install, "write_agent", full)
        with pytest.raises(bridge_install.InstallError) as refused:
            self._install_v("1.1.0", wait_for_bridge=lambda: False)
        said = str(refused.value)
        assert "the new bridge did not start" in said and "No space left" in said, said
        assert "previous one is back" not in said, said

    def test_removing_unregisters_the_login_item(self):
        self._install_v("1.1.0")
        Path(bridge_install.relay_start_path()).write_text("{}")
        assert bridge_install.remove()
        assert self.mac.registered == {}
        assert not os.path.exists(bridge_install.app_path())
        assert not os.path.exists(bridge_install.relay_start_path())

    def test_the_login_items_word_is_its_first_line(self, monkeypatch):
        monkeypatch.setattr(bridge_install, "RUN", lambda c, timeout=60: (
            1, "requires-approval\n--register: Operation not permitted"))
        assert bridge_install.login_item("register", "/x/Tapproval.app") == "requires-approval"
        monkeypatch.setattr(bridge_install, "RUN", lambda c, timeout=60: (1, "boom"))
        assert bridge_install.login_item("register", "/x/Tapproval.app") is None
        monkeypatch.setattr(bridge_install, "RUN", lambda c, timeout=60: (None, "gone"))
        assert bridge_install.login_item("login-status", "/x/Tapproval.app") is None

    def test_switched_off_in_login_items_is_said_on_the_wrist(self, monkeypatch):
        """The bridge never starts, so a closed watch stops buzzing; the
        helper keeps the user's switch, so the wrist says where it is."""
        monkeypatch.setattr(watch_relay, "_LOGIN_ITEM", {"at": 0.0})
        self._install_v("1.1.0")
        self.mac.switched_off = True
        calls = len(self.mac.login_calls)
        watch_relay.check_login_item(now=1e12)
        said = [c for c in watch_relay.conditions() if c["key"] == "login_item_off"]
        assert said and "Login Items" in said[0]["detail"]
        assert self.mac.login_calls[calls:] == [("Tapproval.app", "--login-status")], \
            "asked, never turned back on"
        watch_relay.check_login_item(now=1e12 + 1)
        assert len(self.mac.login_calls) == calls + 1, "asked at most every few minutes"
        self.mac.switched_off = False
        watch_relay.check_login_item(now=1e12 + watch_relay.LOGIN_ITEM_EVERY)
        assert not [c for c in watch_relay.conditions() if c["key"] == "login_item_off"]

    def test_a_login_item_check_that_breaks_keeps_what_it_last_saw(self, monkeypatch):
        """On any exception the word was reset to None and the condition
        cleared: a bridge that could not be asked read as "Login Items is
        fine" while the switch was still off (2026-10-25 review; the shape
        check_codex_hook was fixed for on 2026-10-17)."""
        monkeypatch.setattr(watch_relay, "_LOGIN_ITEM", {"at": 0.0})
        self._install_v("1.1.0")
        self.mac.switched_off = True
        watch_relay.check_login_item(now=1e12)
        assert [c for c in watch_relay.conditions() if c["key"] == "login_item_off"]

        def broken():
            raise OSError("the bridge cannot be asked today")
        monkeypatch.setattr(bridge_install, "app_path", broken)
        watch_relay.check_login_item(now=1e12 + watch_relay.LOGIN_ITEM_EVERY)
        try:
            assert [c for c in watch_relay.conditions() if c["key"] == "login_item_off"], \
                "a check that broke withdrew the condition"
        finally:
            watch_relay.clear_condition("login_item_off")

    def test_a_login_item_check_that_times_out_keeps_what_it_last_saw(self, monkeypatch):
        """A bridge that hangs past the timeout answers None, which reset the
        word just as an exception did (2026-10-26 review)."""
        monkeypatch.setattr(watch_relay, "_LOGIN_ITEM", {"at": 0.0})
        self._install_v("1.1.0")
        self.mac.switched_off = True
        watch_relay.check_login_item(now=1e12)
        monkeypatch.setattr(bridge_install, "login_item", lambda *_a, **_k: None)
        watch_relay.check_login_item(now=1e12 + watch_relay.LOGIN_ITEM_EVERY)
        try:
            assert [c for c in watch_relay.conditions() if c["key"] == "login_item_off"], \
                "a check that timed out withdrew the condition"
        finally:
            watch_relay.clear_condition("login_item_off")

    def test_health_never_waits_on_the_login_item_check(self, monkeypatch):
        """#1371: /health asked the bridge inline, and a bridge that hangs
        is given 30 s; the watch gives /health 5. Once every five minutes
        the Connection screen read a working Mac as no answer. The check
        now runs beside the answer, and its word lands when it comes."""
        monkeypatch.setattr(watch_relay, "_LOGIN_ITEM", {"at": 0.0})
        self._install_v("1.1.0")
        self.mac.switched_off = True
        gate = threading.Event()

        def slow(*_args, **_kwargs):
            gate.wait(5)
            return "requires-approval"
        monkeypatch.setattr(bridge_install, "login_item", slow)
        started = time.monotonic()
        watch_relay.check_login_item(now=1e12, background=True)
        try:
            assert time.monotonic() - started < 1, "the check held the answer"
            gate.set()
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and not [
                    c for c in watch_relay.conditions() if c["key"] == "login_item_off"]:
                time.sleep(0.02)
            assert [c for c in watch_relay.conditions() if c["key"] == "login_item_off"], \
                "the word that came later was never said"
        finally:
            gate.set()
            watch_relay.clear_condition("login_item_off")

    # -- the bridge wakes the relay, and the relay's own job goes ---------------

    def _relay_here(self, tmp_path, monkeypatch, place=".tapproval"):
        _set_home(monkeypatch, tmp_path)
        relay = tmp_path / place / "watch_relay.py"
        relay.parent.mkdir(parents=True, exist_ok=True)
        relay.write_text("# relay\n")
        monkeypatch.setattr(crc, "_relay_path", lambda: str(relay))
        # launchd is macOS; the public CI is Linux.
        monkeypatch.setattr(crc.sys, "platform", "darwin")
        return relay

    def test_a_registered_bridge_takes_the_relays_wake_up(self, tmp_path, monkeypatch):
        """One "Tapproval" row: the relay's job was listed under the
        interpreter's name ("Python", or "Xcode" on the owner's Mac)."""
        relay = self._relay_here(tmp_path, monkeypatch)
        Path(crc._launch_agent_path()).write_text("old relay job")
        self._install_v("1.1.0")
        assert crc.wake_relay_at_login()
        with open(bridge_install.relay_start_path(), encoding="utf-8") as handle:
            assert json.load(handle) == {"python": sys.executable, "relay": str(relay)}
        assert not os.path.exists(crc._launch_agent_path())

    @pytest.mark.parametrize("why", ["older bridge", "no bridge", "relay elsewhere"])
    def test_otherwise_the_relay_keeps_its_own_job(self, tmp_path, monkeypatch, why):
        self._relay_here(tmp_path, monkeypatch,
                         "elsewhere" if why == "relay elsewhere" else ".tapproval")
        Path(bridge_install.relay_start_path()).write_text("{}")
        if why == "older bridge":
            self._install_v("1.0.3")
        elif why == "relay elsewhere":
            self._install_v("1.1.0")
        assert crc.wake_relay_at_login()
        assert os.path.exists(crc._launch_agent_path())
        assert not os.path.exists(bridge_install.relay_start_path())

    @pytest.mark.private_layout
    def test_the_bridge_and_the_installer_agree_on_where_a_relay_may_be(self):
        swift = self._swift()
        homes = re.search(r"\[home \+ \"(/[^\"]+)\", home \+ \"(/[^\"]+)\"\]", swift).groups()
        assert tuple("~" + h for h in homes) == bridge_install.RELAY_HOMES
        assert '"watch_relay.py"' in swift and '"--ensure"' in swift

    @staticmethod
    def _swift():
        path = os.path.join(_ROOT, "WatchApp", "Bridge", "main.swift")
        if not os.path.isfile(path):
            pytest.skip("the bridge's source lives in the product repo")
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    @pytest.mark.private_layout
    def test_the_sealed_login_item_names_the_bridge_and_keeps_the_relay(self):
        import plistlib as pl
        path = os.path.join(_ROOT, "WatchApp", "Bridge", "com.tapproval.bridge.plist")
        if not os.path.isfile(path):
            pytest.skip("the bridge's source lives in the product repo")
        with open(path, "rb") as handle:
            job = pl.load(handle)
        assert job["Label"] == bridge_install.ITEM_LABEL != bridge_install.LABEL, \
            "its own label: under the old job's, macOS could not start it"
        assert job["BundleProgram"] == "Contents/MacOS/Tapproval"
        assert job["ProgramArguments"][1:] == ["--agent"]
        assert job["RunAtLoad"] and job["KeepAlive"]
        assert job["AbandonProcessGroup"], "the relay it wakes outlives a bridge restart"
        assert 'SMAppService.agent(plistName: "%s")' % bridge_install.SEALED_JOB in self._swift()
        project = os.path.join(_ROOT, "WatchApp", "Tapproval.xcodeproj", "project.pbxproj")
        with open(project, encoding="utf-8") as handle:
            text = handle.read()
        assert "dstPath = Contents/Library/LaunchAgents;" in text
        assert text.count("PRODUCT_BUNDLE_IDENTIFIER = app.tapproval.bridge;\n"
                          "\t\t\t\tPRODUCT_NAME = Tapproval;") == 2, \
            "the name Login Items shows is the bundle's"

    @pytest.mark.private_layout
    def test_the_bridge_wears_the_app_store_icon(self):
        icons = os.path.join(_ROOT, "WatchApp")
        store = os.path.join(icons, "Tapproval", "Assets.xcassets", "AppIcon.appiconset", "icon1024.png")
        bridge = os.path.join(icons, "Bridge", "Assets.xcassets", "AppIcon.appiconset",
                              "icon_512x512@2x.png")
        if not os.path.isfile(store):
            pytest.skip("the icons live in the product repo")
        with open(store, "rb") as a, open(bridge, "rb") as b:
            assert a.read() == b.read(), "regenerate the bridge's icon set from the App Store icon"

    def test_uninstall_removes_the_bridge(self):
        self._install()
        assert crc._remove_bridge()
        assert not os.path.exists(bridge_install.app_path())
        assert not crc._remove_bridge(), "nothing left the second time"

    # -- the relay keeps it current -------------------------------------------

    def _pinned(self, tmp_path, monkeypatch, payload=b"pretend zip of TapprovalBridge.app"):
        _write_pin(_bridge_zip_pin(payload))

    def test_a_session_start_spawns_the_update_once_an_hour(self, tmp_path, monkeypatch):
        self._pinned(tmp_path, monkeypatch)
        spawned = []
        monkeypatch.setattr(watch_relay, "_spawn_detached",
                            lambda command, log, cwd=None: spawned.append(command) or "")
        assert watch_relay._maybe_update_bridge()
        assert spawned[0][-1] == "--bridge-update"
        assert not watch_relay._maybe_update_bridge(), "retried at most hourly"
        assert len(spawned) == 1

    def test_a_session_start_with_the_bridge_current_spawns_nothing(self, monkeypatch):
        monkeypatch.setattr(watch_relay, "_spawn_detached",
                            lambda *a, **k: pytest.fail("spawned with nothing to do"))
        assert not watch_relay._maybe_update_bridge()

    def test_a_waiting_card_defers_the_update(self, tmp_path, monkeypatch):
        self._pinned(tmp_path, monkeypatch)
        monkeypatch.setattr(watch_relay, "_probe_relay", lambda timeout=2: {"pending": 1})
        monkeypatch.setattr(watch_relay, "_admin_call",
                            lambda *a, **k: pytest.fail("nothing to report yet"))
        assert watch_relay.run_bridge_update() == 0
        assert bridge_install.installed_version() is None

    def test_the_update_reports_how_it_went(self, tmp_path, monkeypatch):
        self._pinned(tmp_path, monkeypatch)
        said = []
        monkeypatch.setattr(watch_relay, "_admin_call", lambda path, timeout=5: said.append(path))
        monkeypatch.setattr(watch_relay, "_probe_relay", lambda timeout=2: None)
        self.mac.gatekeeper = (3, "rejected")
        assert watch_relay.run_bridge_update() == 1
        self.mac.gatekeeper = (0, "accepted\nsource=Notarized Developer ID")
        assert watch_relay.run_bridge_update() == 0
        assert said == ["/admin/bridge-failed", "/admin/bridge-ok"]
        assert bridge_install.installed_version() == "1.0.0"

    def test_the_relay_waits_for_a_fresh_poll(self, monkeypatch):
        """/health says "bridge" for BRIDGE_ALIVE_SECONDS after the old
        bridge's last poll; only a poll after that counts."""
        slept = []
        answers = iter([{}, {"alert_route": "bridge"}])
        monkeypatch.setattr(watch_relay, "_probe_relay", lambda timeout=2: next(answers))
        assert watch_relay._bridge_heard_from(wait=60, sleep=slept.append)
        assert slept[0] > watch_relay.CardQueue.BRIDGE_ALIVE_SECONDS

    def test_a_bridge_never_heard_from_is_a_failure(self, monkeypatch):
        monkeypatch.setattr(watch_relay, "_probe_relay", lambda timeout=2: None)
        assert not watch_relay._bridge_heard_from(wait=0, sleep=lambda s: None)

    # -- what the wrist is told -------------------------------------------------

    def test_a_failed_install_reaches_health_and_a_good_one_withdraws_it(self, fresh_auth):
        server, _queue = watch_relay.serve(port=0, auth=_known_watch(fresh_auth))
        _serve(server)
        try:
            base = "http://127.0.0.1:%d" % server.server_address[1]
            status, body = relay_call(base + "/admin/bridge-failed",
                                      token="bootstraptoken", method="POST")
            assert (status, body) == (200, {"ok": True})
            _status, body = relay_call(base + "/health", token="devicetoken")
            said = [c for c in body["conditions"] if c["key"] == "bridge_install"]
            assert said and said[0]["tone"] == "needs_you"
            assert "install.log" not in said[0]["detail"], "written for the wrist"
            relay_call(base + "/admin/bridge-ok", token="bootstraptoken", method="POST")
            _status, body = relay_call(base + "/health", token="devicetoken")
            assert [c for c in body["conditions"] if c["key"] == "bridge_install"] == []
        finally:
            server.shutdown()
            server.server_close()

    def test_a_mac_without_icloud_is_said_and_stops_carrying_the_key(
            self, fresh_auth, tmp_path, monkeypatch):
        Path(bridge_install.app_path()).mkdir(parents=True)
        assert watch_relay.icloud_carries_the_key(), "a bridge that never reported counts"
        server, _queue = watch_relay.serve(port=0, auth=_known_watch(fresh_auth))
        _serve(server)
        try:
            base = "http://127.0.0.1:%d" % server.server_address[1]
            status, _body = relay_call(base + "/bridge-status", method="POST",
                                       body={"icloud": "noAccount"})
            assert status == 403, "loopback alone is any process"
            assert watch_relay.icloud_carries_the_key()
            status, body = relay_call(base + "/bridge-status", method="POST",
                                      token="bootstraptoken", body={"icloud": "noAccount"})
            assert (status, body) == (200, {"ok": True})
            assert not watch_relay.icloud_carries_the_key()
            _status, body = relay_call(base + "/health", token="devicetoken")
            said = [c for c in body["conditions"] if c["key"] == "icloud_off"]
            assert said and "Apple Account" in said[0]["detail"]
            _status, body = relay_call(base + "/bridge-status", method="POST",
                                       token="bootstraptoken", body={"icloud": "<script>"})
            assert body == {"ok": False}
            assert not watch_relay.icloud_carries_the_key(), "nonsense changes nothing"
            relay_call(base + "/bridge-status", method="POST", token="bootstraptoken",
                       body={"icloud": "available"})
            assert watch_relay.icloud_carries_the_key()
            _status, body = relay_call(base + "/health", token="devicetoken")
            assert [c for c in body["conditions"] if c["key"] == "icloud_off"] == []
        finally:
            server.shutdown()
            server.server_close()

    def _unpaired(self, fresh_auth):
        auth = fresh_auth
        auth.bootstrap = "bootstraptoken"
        assert not auth.paired_ever and auth.window_open()
        server, queue = watch_relay.serve(port=0, auth=auth)
        _serve(server)
        return server, queue, auth, "http://127.0.0.1:%d" % server.server_address[1]

    def test_a_watch_seen_through_icloud_shuts_the_first_run_door(self, fresh_auth):
        """D2 opens the door on a fresh Mac with a bridge. A watch that
        only ever reaches it through iCloud must shut it, or it reopens
        for half an hour at every session start."""
        server, _queue, auth, base = self._unpaired(fresh_auth)
        try:
            relay_call(base + "/heartbeat", method="POST", body={"watch_seen_seconds_ago": 5})
            assert not auth.paired_ever, "a stray local process is no witness"
            signed_call(base + "/heartbeat", "bootstraptoken",
                        {"watch_seen_seconds_ago": 10_000})
            assert not auth.paired_ever, "a stale heartbeat is no witness either"
            signed_call(base + "/heartbeat", "bootstraptoken",
                        {"watch_seen_seconds_ago": 5})
            assert auth.paired_ever and not auth.window_open()
        finally:
            server.shutdown()
            server.server_close()

    def test_an_answer_carried_from_icloud_shuts_the_first_run_door(self, fresh_auth,
                                                                     monkeypatch):
        server, queue, auth, base = self._unpaired(fresh_auth)
        try:
            monkeypatch.setattr(queue, "decide", lambda *a, **k: False)
            relay_call(base + "/decision", method="POST", token="bootstraptoken",
                       body={"id": "c1", "decision": "allow"})
            assert not auth.paired_ever, "an answer nobody took proves nothing"
            monkeypatch.setattr(queue, "decide", lambda *a, **k: True)
            relay_call(base + "/decision", method="POST", token="bootstraptoken",
                       body={"id": "c1", "decision": "allow"})
            assert auth.paired_ever and not auth.window_open()
        finally:
            server.shutdown()
            server.server_close()

    # -- one folder (the owner's decision, 2026-10-16) ---------------------------

    def test_the_bridge_lives_inside_the_helpers_folder(self, monkeypatch):
        monkeypatch.delenv("TAPPROVAL_BRIDGE_DIR")
        assert bridge_install.bridge_dir() == os.path.expanduser("~/.tapproval/bridge-app")
        assert watch_relay._bridge_apps()[0] == bridge_install.app_path(), \
            "the relay asks the installer where it is"

    def test_the_public_repository_ignores_it(self):
        ignore = os.path.join(_ROOT, "helper", "gitignore")
        if not os.path.exists(ignore):                    # the public layout
            ignore = os.path.join(_ROOT, ".gitignore")
        with open(ignore, encoding="utf-8") as handle:
            assert "/bridge-app/" in handle.read().split()

    def _legacy(self, *names):
        old = bridge_install.legacy_dir()
        for name in names:
            _make_app(os.path.join(old, name), "0.9.0")
        return old

    def test_an_install_retires_the_old_place_and_keeps_what_else_is_there(self):
        old = self._legacy("TapprovalBridge.app", "TapprovalBridge.app.previous",
                           "TapprovalBridge.app.before-devid")
        self._install()
        assert bridge_install.installed_version() == "1.0.0"
        assert sorted(os.listdir(old)) == ["TapprovalBridge.app.before-devid"], \
            "the old app goes; someone's backup stays"

    def test_a_failed_install_leaves_the_old_place_running(self):
        old = self._legacy("TapprovalBridge.app")
        self.mac.gatekeeper = (3, "rejected")
        with pytest.raises(bridge_install.InstallError):
            self._install()
        assert os.path.isdir(os.path.join(old, "TapprovalBridge.app"))

    def test_a_first_install_that_fails_after_the_swap_hands_the_job_back(self):
        """On the owner's Mac the bridge runs from the old place under the
        one login job. A new bridge that never starts must not leave the
        Mac with none: the job points at the old bridge again."""
        import plistlib
        old = self._legacy("TapprovalBridge.app")
        with pytest.raises(bridge_install.InstallError):
            self._install(wait_for_bridge=lambda: False)
        assert os.path.isdir(os.path.join(old, "TapprovalBridge.app"))
        assert bridge_install.installed_version() is None
        with open(bridge_install.agent_path(), "rb") as handle:
            job = plistlib.load(handle)
        assert job["ProgramArguments"][0].startswith(os.path.join(old, "TapprovalBridge.app"))
        assert job["StandardErrorPath"] == os.path.join(old, "bridge.log")

    def test_a_hand_built_bridge_in_the_old_place_is_left_alone(self):
        old = self._legacy("TapprovalBridge.app")
        open(os.path.join(old, "HAND-BUILT"), "w").close()
        assert bridge_install.state(_bridge_zip_pin()) == "hand-built"

    def test_removing_takes_the_old_place_too(self):
        self._legacy("TapprovalBridge.app")
        self._install()
        self._legacy("TapprovalBridge.app")
        assert bridge_install.remove()
        assert not os.path.exists(os.path.join(bridge_install.legacy_dir(), "TapprovalBridge.app"))

    def test_the_relay_counts_a_bridge_in_either_place(self, tmp_path, monkeypatch):
        assert not watch_relay.bridge_installed()
        Path(bridge_install.legacy_dir(), "TapprovalBridge.app").mkdir(parents=True)
        assert watch_relay.bridge_installed(), "the owner's Mac, until the move"
        assert watch_relay.icloud_carries_the_key(), "so its pairing is as before"

    def test_uninstall_stops_the_bridge_before_deleting_its_folder(self):
        with open(os.path.join(_ROOT, "uninstall.sh"), encoding="utf-8") as handle:
            src = handle.read()
        stop = src.index('launchctl bootout "gui/$(id -u)/com.tapproval.bridge"')
        assert stop < src.index('rm -rf "$HOME/.tapproval"\n')
        assert 'rm -rf "$HOME/.tapproval-bridge"' in src

    @pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
    @posix_scripts
    def test_install_makes_a_checkout_of_a_folder_that_holds_the_bridge(self, tmp_path):
        """A plugin user's Mac can have ~/.tapproval holding only the bridge,
        and git clone refuses a folder that is not empty. install.sh's own
        checkout block runs here, against a local repository."""
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                   GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")

        def run(*cmd):
            return subprocess.run(cmd, check=True, capture_output=True, text=True, env=env)

        source = tmp_path / "source"
        source.mkdir()
        (source / ".gitignore").write_text("/bridge-app/\n/data/\n/logs/\n")
        (source / "watch_relay.py").write_text("# helper\n")
        run("git", "init", "-q", "-b", "main", str(source))
        run("git", "-C", str(source), "add", ".")
        run("git", "-C", str(source), "commit", "-q", "-m", "helper")
        home = tmp_path / ".tapproval"
        for kept in ("bridge-app", "data", "logs"):
            (home / kept).mkdir(parents=True)
            (home / kept / "marker").write_text("kept")
        with open(os.path.join(_ROOT, "install.sh"), encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        start = lines.index('if [ -d "$DIR/.git" ]; then')
        block = "\n".join(lines[start:lines.index("fi", start) + 1])
        run("bash", "-c", "set -euo pipefail\nDIR=%s\nREPO=%s\n%s"
            % (shlex.quote(str(home)), shlex.quote("file://" + str(source)), block))
        assert (home / "watch_relay.py").read_text() == "# helper\n"
        for kept in ("bridge-app", "data", "logs"):
            assert (home / kept / "marker").read_text() == "kept"
        assert run("git", "-C", str(home), "status", "--porcelain").stdout == ""
        assert run("git", "-C", str(home), "pull", "-q", "--ff-only").returncode == 0, \
            "the next update is an ordinary pull"

    @staticmethod
    def _update(tmp_path, clone_from, before_run=None, prelude=""):
        """install.sh's checkout block on an existing install whose pull
        fails (its remote is gone), with ``clone_from`` as the fresh source:
        a real repository, or one that does not exist."""
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                   GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")

        def run(*cmd, check=True):
            return subprocess.run(cmd, check=check, capture_output=True, text=True, env=env)

        source = tmp_path / "source"
        source.mkdir()
        (source / ".gitignore").write_text("/bridge-app/\n/data/\n/logs/\n")
        (source / "watch_relay.py").write_text("# new\n")
        run("git", "init", "-q", "-b", "main", str(source))
        run("git", "-C", str(source), "add", ".")
        run("git", "-C", str(source), "commit", "-q", "-m", "new")
        home = tmp_path / ".tapproval"
        run("git", "clone", "-q", "file://" + str(source), str(home))
        (home / "watch_relay.py").write_text("# installed\n")
        run("git", "-C", str(home), "commit", "-q", "-am", "installed")
        for kept in ("bridge-app", "data", "logs"):
            (home / kept).mkdir()
            (home / kept / "marker").write_text("kept")
        run("git", "-C", str(home), "remote", "set-url", "origin", "file://" + str(tmp_path / "gone"))
        repo = "file://" + str(source if clone_from == "source" else tmp_path / "also-gone")
        with open(os.path.join(_ROOT, "install.sh"), encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        start = lines.index('if [ -d "$DIR/.git" ]; then')
        block = "\n".join(lines[start:lines.index("fi", start) + 1])
        if before_run is not None:
            before_run()
        result = run("bash", "-c", "set -euo pipefail\nDIR=%s\nREPO=%s\n%s\n%s"
                     % (shlex.quote(str(home)), shlex.quote(repo), prelude, block),
                     check=False)
        return result, home, sorted(p.name for p in tmp_path.iterdir())

    @posix_scripts
    def test_an_update_from_a_fresh_copy_keeps_the_site_rules(self, tmp_path):
        """Review 2026-11-21: the fresh copy took the bridge, the keys and
        the logs, and left `site-rules.json` behind in the old one, so every
        sensitive-host rule went quietly and those commands lost HIGH."""
        rules = tmp_path / ".tapproval" / "site-rules.json"
        result, home, _names = self._update(
            tmp_path, clone_from="source",
            before_run=lambda: rules.write_text('{"sensitive_hosts": ["x"]}'))
        assert result.returncode == 0, result.stderr
        assert (home / "watch_relay.py").read_text() == "# new\n"
        assert (home / "site-rules.json").read_text() == '{"sensitive_hosts": ["x"]}'

    @posix_scripts
    def test_an_update_that_cannot_fetch_keeps_the_install(self, tmp_path):
        """2026-10-19 review: a pull and a clone that both fail (a network
        blip) moved the install aside and left nothing where every hook
        points — and a missing hook script exits 2, which Claude Code reads
        as a refusal."""
        result, home, names = self._update(tmp_path, clone_from="nowhere")
        assert result.returncode == 0, result.stderr
        assert (home / "watch_relay.py").read_text() == "# installed\n"
        assert (home / "bridge-app" / "marker").read_text() == "kept"
        assert not [n for n in names if ".superseded-" in n or ".fresh-" in n], names
        assert "keeping the one installed" in result.stderr

    @posix_scripts
    def test_an_update_whose_swap_fails_halfway_keeps_the_keys(self, tmp_path):
        """A move that failed after `data` had gone stopped the script under
        set -e, with the watches' keys in a .fresh- folder nothing reads
        (2026-10-24 review)."""
        stuck = tmp_path / ".tapproval" / "logs"
        try:
            # A folder moved to a new parent needs write on itself (for its
            # `..`): without it, `mv logs …` fails after data has moved.
            result, home, names = self._update(
                tmp_path, clone_from="source", before_run=lambda: os.chmod(stuck, 0o500))
        finally:
            os.chmod(stuck, 0o755)
        assert result.returncode == 0, result.stderr
        assert (home / "data" / "marker").read_text() == "kept"
        assert (home / "bridge-app" / "marker").read_text() == "kept"
        assert (home / "watch_relay.py").read_text() == "# installed\n"
        assert not [n for n in names if ".fresh-" in n or ".superseded-" in n], names
        assert "keeping the one installed" in result.stderr

    @posix_scripts
    def test_a_swap_that_cannot_be_undone_says_where_everything_is(self, tmp_path):
        """The fresh copy would not move in, and then the old one would not
        move back: the script stopped there under set -e without a word,
        the install in one folder and the watches' keys in another
        (2026-11-14 review, #1340)."""
        # Nothing moves to where the install lives; every other move is real.
        prelude = 'mv() { if [ "$2" = "$DIR" ]; then return 1; fi; command mv "$@"; }'
        result, home, names = self._update(tmp_path, clone_from="source", prelude=prelude)
        assert result.returncode != 0
        [old] = [n for n in names if ".superseded-" in n]
        [fresh] = [n for n in names if ".fresh-" in n]
        assert (tmp_path / old / "watch_relay.py").read_text() == "# installed\n"
        assert (tmp_path / fresh / "data" / "marker").read_text() == "kept"
        assert old in result.stderr and fresh in result.stderr
        assert "by hand" in result.stderr

    @posix_scripts
    def test_a_move_back_that_fails_never_deletes_the_keys(self, tmp_path):
        """The swap failed, the old copy went back, and then the move of
        `data` back into it failed: the cleanup deleted $fresh, and the
        paired watches' keys with it (2026-11-22 review)."""
        prelude = ('mv() { if [ "$1" = "${fresh:-}" ] || [ "$2" = "$DIR/data" ]; then return 1; fi; '
                   'command mv "$@"; }')
        result, home, names = self._update(tmp_path, clone_from="source", prelude=prelude)
        [fresh] = [n for n in names if ".fresh-" in n]
        assert (tmp_path / fresh / "data" / "marker").read_text() == "kept"
        assert (home / "watch_relay.py").read_text() == "# installed\n"
        assert fresh in result.stderr and "by hand" in result.stderr

    def test_the_windows_update_puts_the_install_back_before_the_keys(self):
        """install.ps1's rollback moved `data` back into a folder that was
        not there yet, then put the old copy back, then deleted $fresh with
        the keys still in it (2026-11-22 review). Read from the script: no
        PowerShell runs here."""
        with open(os.path.join(_ROOT, "install.ps1"), encoding="utf-8") as handle:
            script = handle.read()
        catch = script[script.index("} catch {"):]
        catch = catch[:catch.index("Write-Warning")]
        assert catch.index("Move-Item $superseded $Dir") < catch.index("foreach ($kept"), \
            "the kept items go back before the folder they go into"
        after = script[script.index("} catch {"):]
        removal = after.index("Remove-Item -Recurse -Force $fresh")
        assert "$left" in after[:removal] and "by hand" in after[:removal], \
            "$fresh is deleted without a look at what it still holds"

    @posix_scripts
    def test_an_update_by_fresh_clone_keeps_the_bridge(self, tmp_path):
        result, home, names = self._update(tmp_path, clone_from="source")
        assert result.returncode == 0, result.stderr
        assert (home / "watch_relay.py").read_text() == "# new\n"
        for kept in ("bridge-app", "data", "logs"):
            assert (home / kept / "marker").read_text() == "kept", \
                "%s went with the old copy (the paired watches' keys are in data)" % kept
        assert [n for n in names if ".superseded-" in n], names
        assert not [n for n in names if ".fresh-" in n], names


class TestEveryCloudKitCallIsBounded:
    """The watch's CloudKit calls had no timeout and no quality of service:
    a stuck query held the poll's refreshInFlight for about a minute, and a
    tap's save had no end (L3, 2026-10-16). `CloudRelay.bounded` configures
    each call; this holds every call in the watch app to going through it,
    so the next one added cannot quietly skip it."""

    CALLS = ("records(", "record(for", "save(", "modifySubscriptions(",
             "deleteRecord(", "fetch(withRecordID", "add(")

    def _sources(self):
        folder = os.path.join(_ROOT, "WatchApp", "Tapproval")
        if not os.path.isdir(folder):
            pytest.skip("no watch app in this layout")
        for name in sorted(os.listdir(folder)):
            if name.endswith(".swift"):
                with open(os.path.join(folder, name), encoding="utf-8") as handle:
                    yield name, handle.read()

    def test_no_call_reaches_the_database_directly(self):
        direct = []
        for name, source in self._sources():
            for call in self.CALLS:
                if "database.%s" % call in source:
                    direct.append("%s: database.%s" % (name, call))
        assert not direct, direct

    def test_the_bounded_database_is_actually_configured(self):
        cloud = dict(self._sources())["CloudRelay.swift"]
        body = cloud.split("func bounded<R>", 1)[1].split("\n    }\n", 1)[0]
        assert "configuredWith(configuration: operationConfiguration()" in body
        config = cloud.split("func operationConfiguration()", 1)[1].split("\n    }\n", 1)[0]
        for setting in ("timeoutIntervalForRequest", "timeoutIntervalForResource",
                        "qualityOfService = .userInitiated"):
            assert setting in config, setting

    def test_the_guard_can_fail(self):
        # Issue #38: a check nobody has seen be false is not a check.
        source = "let (r, _) = try await database.records(matching: q)"
        assert any("database.%s" % call in source for call in self.CALLS)


class TestWindowsProcessList:
    """`_windows_processes` read PowerShell in the console's code page and
    caught no decode error, so one process with a non-ASCII command line
    raised through every caller (2026-11-01 review)."""

    def test_it_asks_for_utf8_and_replaces_what_will_not_decode(self, monkeypatch):
        import subprocess
        import tapproval_host
        seen = {}

        class Done:
            stdout = "42\tPC\\me\tclaude --resume caf\ufffd\n"

        def run(argv, **kw):
            seen.update(kw, script=argv[-1])
            return Done()
        monkeypatch.setattr(subprocess, "run", run)
        assert tapproval_host._windows_processes() == [(42, "PC\\me", "claude --resume caf\ufffd")]
        assert seen.get("encoding") == "utf-8" and seen.get("errors") == "replace", seen
        assert "OutputEncoding" in seen["script"], "PowerShell must write UTF-8 to read it as UTF-8"

    def test_a_decode_error_is_nothing_not_a_crash(self, monkeypatch):
        import subprocess
        import tapproval_host

        def run(argv, **kw):
            raise UnicodeDecodeError("cp1252", b"\x81", 0, 1, "undefined")
        monkeypatch.setattr(subprocess, "run", run)
        assert tapproval_host._windows_processes() == []

    def test_a_process_with_other_bytes_does_not_hide_the_rest(self, monkeypatch):
        """Linux's `ps` hands on a program's words byte for byte, and one
        that is not UTF-8 raised through every caller (2026-12-25 review)."""
        import subprocess
        import tapproval_host
        real = subprocess.run

        def ps(argv, **kw):
            listed = b"41 501 python caf\xe9.py\n42 501 claude\n"
            return real([sys.executable, "-c", "import sys; sys.stdout.buffer.write(%r)" % (
                listed if "-axo" in argv else b"python caf\xe9.py\n")], **dict(kw, timeout=60))
        monkeypatch.setattr(tapproval_host, "native_windows", lambda: False)
        monkeypatch.setattr(subprocess, "run", ps)
        assert [(pid, owner) for pid, owner, _ in tapproval_host.processes()] == [
            (41, "501"), (42, "501")]
        assert tapproval_host.command_of(41) == "python caf\ufffd.py"


@pytest.mark.private_layout
class TestTheLoginItemCheckLeavesNothing:
    """e2e_login_item.py registers login items on a real Mac. macOS keeps a
    row for every identity it ever sees and offers no way to delete one, only
    `sfltool resetbtm`, which wipes every app's approvals and needs a restart;
    the owner was asked for that five times on 2026-10-24. So the check runs
    under one fixed stand-in identity, sweeps its own leftovers before and
    after every run, and cleans up on every exit path."""

    def _mod(self):
        # By name: the public helper layout has no e2e_login_item.py at the
        # root, and TestStandardLibraryOnly reads every import statement.
        return importlib.import_module("e2e_login_item")

    def test_one_fixed_identity_never_the_real_one(self):
        e2e = self._mod()
        assert e2e.IDENT == "app.tapproval.e2e"
        assert e2e.NOJOB_IDENT == "app.tapproval.e2e-nojob"
        assert "secrets" not in open(e2e.__file__).read(), "a random identity adds a row per run"

    def test_stale_leftovers_are_found_and_swept_and_nothing_else(self, tmp_path):
        e2e = self._mod()
        agents = tmp_path / "LaunchAgents"
        agents.mkdir()
        (agents / "app.tapproval.e2e.plist").write_text("x")
        (agents / "app.tapproval.e2e-nojob.plist").write_text("x")
        (agents / "app.tapproval.e2e-a82f083c.plist").write_text("x")   # a 2026-10-25 leftover
        (agents / "com.tapproval.desk.plist").write_text("live")
        home = tmp_path / "e2e-login-item"
        (home / "d290f67c" / "main").mkdir(parents=True)
        (home / "lock").write_text("1")
        loaded = ("PID\tStatus\tLabel\n-\t0\tcom.tapproval.desk\n"
                  "-\t0\tapp.tapproval.e2e-a82f083c\n123\t0\tapp.tapproval.e2e.login\n")
        ran = []

        def fake_run(command, **kw):
            ran.append(command)
            class Done:
                returncode = 0
                stderr = ""
                stdout = loaded if command[:2] == ["launchctl", "list"] else ""
            return Done()

        found = e2e.stale_leftovers(str(agents), str(home), run=fake_run)
        assert sorted(os.path.basename(p) for p in found["plists"]) == [
            "app.tapproval.e2e-a82f083c.plist", "app.tapproval.e2e-nojob.plist", "app.tapproval.e2e.plist"]
        assert sorted(found["labels"]) == ["app.tapproval.e2e-a82f083c", "app.tapproval.e2e.login"]
        assert [os.path.basename(f) for f in found["folders"]] == ["d290f67c"]

        e2e.sweep(found, run=fake_run)
        assert sorted(p.name for p in agents.iterdir()) == ["com.tapproval.desk.plist"]
        assert sorted(p.name for p in home.iterdir()) == ["lock"], "another run's lock is not ours"
        booted = [c[2] for c in ran if c[:2] == ["launchctl", "bootout"]]
        assert sorted(booted) == ["gui/%d/app.tapproval.e2e-a82f083c" % os.getuid(),
                                  "gui/%d/app.tapproval.e2e.login" % os.getuid()]
        assert not [c for c in ran if "sfltool" in c], "the sweep never resets anything"

    def test_clean_up_never_boots_out_a_label_that_is_not_the_stand_ins(
            self, tmp_path, monkeypatch):
        """A run stopped before aim_at left bridge_install.ITEM_LABEL the
        real one, and the no-job stand-in's label fell back to it: clean_up
        booted out the owner's live bridge (2026-10-26 review)."""
        e2e = self._mod()
        monkeypatch.setattr(bridge_install, "ITEM_LABEL", "com.tapproval.bridge.login")
        monkeypatch.setattr(bridge_install, "LABEL", "com.tapproval.bridge")
        app = tmp_path / "nojob" / "Tapproval.app"
        (app / "Contents" / "MacOS").mkdir(parents=True)
        ran = []
        monkeypatch.setattr(e2e.subprocess, "run", lambda command, **kw: ran.append(command))
        e2e.clean_up([(str(app), e2e.NOJOB_IDENT, str(tmp_path / "none.plist"))],
                     str(tmp_path / "current"))
        booted = [c[2].rsplit("/", 1)[1] for c in ran if c[:2] == ["launchctl", "bootout"]]
        assert booted and all(label.startswith(e2e.IDENT) for label in booted), booted

    def test_two_runs_cannot_both_hold_the_lock(self, tmp_path, monkeypatch):
        """Two runs that both found a stale lock could each remove the
        other's and go on together on one identity (2026-10-26 review)."""
        e2e = self._mod()
        monkeypatch.setattr(e2e, "HOME", str(tmp_path))
        monkeypatch.setattr(e2e, "LOCK", str(tmp_path / "lock"))
        (tmp_path / "lock").write_text("999999")       # a dead run's
        first = e2e.take_lock()
        try:
            with pytest.raises(e2e.CannotRun):
                e2e.take_lock()
        finally:
            e2e.release_lock(first)
        e2e.release_lock(e2e.take_lock())

    def test_a_run_that_cannot_start_says_so_with_exit_2(self, tmp_path, monkeypatch):
        """2 is "could not run", 1 "a scenario failed": an older --app that
        lacked a file exited 1 (2026-10-26 review)."""
        e2e = self._mod()
        monkeypatch.setattr(e2e, "HOME", str(tmp_path))
        monkeypatch.setattr(e2e, "LOCK", str(tmp_path / "lock"))
        monkeypatch.setattr(e2e.signal, "signal", lambda *a: None)
        calls = []

        def leftovers(*a, **k):
            calls.append(1)
            if len(calls) == 1:
                raise FileNotFoundError("no such file in that build")
            return {"labels": [], "plists": [], "folders": []}
        monkeypatch.setattr(e2e, "stale_leftovers", leftovers)
        assert e2e.main(["--app", str(tmp_path / "Tapproval.app")]) == 2

    def test_the_check_cleans_up_on_every_exit_path(self):
        src = open(self._mod().__file__).read()
        main = src[src.index("def main("):]
        assert "finally:" in main and "clean_up(" in main.split("finally:", 1)[1], \
            "clean_up must run from finally, not only on the happy path"
        assert "signal.SIGTERM" in src and "signal.signal(" in src, \
            "a killed run must still reach finally"
        assert "resetbtm" not in main, "the check never proposes the reset"

    def test_the_check_asks_the_owner_for_nothing_and_plants_nothing_in_his_name(self):
        """`sfltool dumpbtm` asked the owner for an administrator password on
        every call, and an old job running the team-signed stand-in was filed
        in Login Items under the certificate's name, his own (2026-10-25)."""
        import ast
        src = open(self._mod().__file__).read()
        strings = {n.value for n in ast.walk(ast.parse(src))
                   if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        assert "sfltool" not in strings, "no sfltool call: it asks for a password"
        move = src[src.index("def move_from_job_file("):src.index("def update_in_place(")]
        assert '"ProgramArguments": ["/usr/bin/true"]' in move
        assert "executable(app)" not in move, "the planted job runs no team-signed program"


# Shared Claude Code / Codex auto-update and process contention.
def test_codex_installs_the_same_starter_as_claude(tmp_path, monkeypatch):
    home = tmp_path / 'codex'
    home.mkdir()
    monkeypatch.setenv('CODEX_HOME', str(home))
    path = home / 'hooks.json'
    original = {'hooks': {'SessionStart': [{'hooks': [
        {'type': 'command', 'command': 'another-start-hook', 'timeout': 3}]}]}}
    path.write_text(json.dumps(original))
    assert crc.install_codex() == 'installed'
    hooks = json.loads(path.read_text())
    commands = [h['command'] for e in hooks['hooks']['SessionStart'] for h in e['hooks']]
    assert commands == ['another-start-hook', crc._relay_command()]
    assert crc.install_codex() == 'current'
    assert crc.uninstall_codex()
    assert json.loads(path.read_text()) == original


def test_a_failed_spawn_can_retry_without_waiting_an_hour(tmp_path, monkeypatch):
    (tmp_path / '.git').mkdir()
    monkeypatch.setattr(watch_relay, '__file__', str(tmp_path / 'watch_relay.py'))
    monkeypatch.setattr(watch_relay, '_UPDATE_STAMP', str(tmp_path / 'stamp'))
    calls = []
    monkeypatch.setattr(watch_relay, '_spawn_detached', lambda *args: calls.append(args) or 'failed')
    watch_relay._self_update()
    watch_relay._self_update()
    assert len(calls) == 2
    assert not (tmp_path / 'stamp').exists()


def test_simultaneous_session_starts_schedule_one_update(tmp_path):
    (tmp_path / '.git').mkdir()
    children = [_shared_update_child(tmp_path, 'schedule', str(i)) for i in range(6)]
    try:
        for child in children:
            assert child.stdout.readline().strip() == 'ready'
        (tmp_path / 'gate').touch()
        for child in children:
            _finish_shared_update(child)
        assert (tmp_path / 'events').read_text().splitlines() == ['spawn']
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
                child.communicate()


@pytest.mark.parametrize('mode', ['worker', 'start'])
def test_other_starters_return_while_one_process_owns_the_work(tmp_path, mode):
    first = _shared_update_child(tmp_path, mode, 'first')
    second = None
    try:
        end = time.monotonic() + 10
        while not (tmp_path / 'entered').exists():
            assert time.monotonic() < end, 'first process did not enter'
            time.sleep(.01)
        second = _shared_update_child(tmp_path, mode, 'second')
        _finish_shared_update(second)
        assert (tmp_path / 'events').read_text().splitlines() == ['first']
        (tmp_path / 'release').touch()
        _finish_shared_update(first)
        expected = ['first', 'replace'] if mode == 'worker' else ['first']
        assert (tmp_path / 'events').read_text().splitlines() == expected
    finally:
        for child in (first, second):
            if child is not None and child.poll() is None:
                child.kill()
                child.communicate()


def test_a_crashed_owner_does_not_leave_a_stale_startup_lock(tmp_path, monkeypatch):
    monkeypatch.setattr(watch_relay, '_UPDATE_STAMP', str(tmp_path / 'stamp'))
    first = _shared_update_child(tmp_path, 'start', 'first')
    try:
        end = time.monotonic() + 10
        while not (tmp_path / 'entered').exists():
            assert time.monotonic() < end
            time.sleep(.01)
        first.kill()
        first.communicate()
        calls = []
        monkeypatch.setattr(watch_relay, '_ensure_running', lambda **kwargs: calls.append(1) or 0)
        assert watch_relay.ensure_running() == 0
        assert calls == [1]
    finally:
        if first.poll() is None:
            first.kill()
            first.communicate()


class TestEveryHost:
    """tapproval_host is the one place that knows which computer this is.
    These run natively on whichever host CI gives them, and stand in for
    the others by setting sys.platform, as tapproval_host reads it per call."""

    # Where a host check may still live outside tapproval_host, and why.
    # Each line is matched by its text, so moving one is free and adding
    # one fails until it is listed here with its reason.
    ALLOWED = {
        "bridge_install.py": [
            # The bridge is a signed Mac app; this is its own seam.
            'if (platform_name or sys.platform) != "darwin":'],
        "crash_report.py": [
            # A crash report says which host it came from: data, no branch.
            '"platform": _clip(sys.platform, MAX_SHORT),'],
    }
    CHECK = re.compile(r"sys\.platform|os\.name\b|^\s*import (fcntl|msvcrt|termios)\b"
                       r"|^\s*from (fcntl|msvcrt|termios) import")

    def test_host_checks_live_in_tapproval_host_alone(self):
        """Six files each asked which host this was, and Windows was missed
        by all of them: --ensure never started a relay there."""
        sources = [name for name in os.listdir(_ROOT)
                   if name.endswith(".py") and not name.startswith(("test_", "e2e_", "render"))
                   and name not in ("tapproval_host.py", "conftest.py", "tests_common.py")]
        found = []
        for name in sorted(sources):
            with open(os.path.join(_ROOT, name), encoding="utf-8") as handle:
                for number, line in enumerate(handle, 1):
                    text = line.split("#", 1)[0].strip() if not line.strip().startswith(('"', "'")) else ""
                    if text and self.CHECK.search(text) and text not in self.ALLOWED.get(name, []):
                        found.append("%s:%d: %s" % (name, number, text))
        assert found == [], ("ask tapproval_host instead:\n  " + "\n  ".join(found))

    def test_a_held_lock_is_refused_and_a_released_one_taken(self, tmp_path):
        path = str(tmp_path / "start.lock")
        first = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        second = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            assert tapproval_host.try_lock(first) is True
            if not tapproval_host.is_windows():
                # flock is per open file, so a second descriptor contends;
                # msvcrt locks per process, which CI covers across processes.
                assert tapproval_host.try_lock(second) is False
            tapproval_host.unlock(first)
            assert tapproval_host.try_lock(second) is True
        finally:
            tapproval_host.unlock(second)
            os.close(first)
            os.close(second)

    def test_a_lock_held_by_another_process_is_refused(self, tmp_path):
        """What --ensure relies on: a second starter backs off."""
        path = str(tmp_path / "start.lock")
        holder = subprocess.Popen(
            [sys.executable, "-c",
             "import os,sys,time;sys.path.insert(0,sys.argv[2]);import tapproval_host as h;"
             "fd=os.open(sys.argv[1],os.O_CREAT|os.O_RDWR);print(h.try_lock(fd),flush=True);"
             "time.sleep(30)", path, _ROOT],
            stdout=subprocess.PIPE, text=True)
        try:
            assert holder.stdout.readline().strip() == "True"
            mine = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                assert tapproval_host.try_lock(mine) is False
            finally:
                os.close(mine)
        finally:
            holder.kill()
            holder.wait()

    def test_liveness_is_asked_without_a_signal(self):
        assert tapproval_host.pid_alive(os.getpid()) is True
        assert tapproval_host.pid_exists(os.getpid()) is True
        child = subprocess.Popen([sys.executable, "-c", "pass"])
        child.wait()
        assert tapproval_host.pid_alive(child.pid) is False
        assert tapproval_host.pid_alive("not a pid") is False

    def test_windows_never_sends_signal_zero(self, monkeypatch):
        """os.kill(pid, 0) is CTRL_C_EVENT on Windows: it would interrupt
        every process on the console instead of asking about one."""
        monkeypatch.setattr(tapproval_host, "native_windows", lambda: True)
        monkeypatch.setattr(tapproval_host.os, "kill",
                            lambda *a: pytest.fail("os.kill on Windows"))
        monkeypatch.setattr(tapproval_host, "_windows_process_state", lambda pid: True)
        assert tapproval_host.pid_alive(1234) is True
        monkeypatch.setattr(tapproval_host, "_windows_process_state", lambda pid: None)
        assert tapproval_host.pid_alive(1234) is False      # exists, not ours
        assert tapproval_host.pid_exists(1234) is True

    def test_a_detached_child_outlives_its_parents_session(self, tmp_path):
        child = tapproval_host.popen_detached([sys.executable, "-c", "import time;time.sleep(5)"],
                                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            assert tapproval_host.pid_alive(child.pid)
            if not tapproval_host.is_windows():
                assert os.getsid(child.pid) == child.pid      # its own session
        finally:
            assert tapproval_host.stop(child.pid, hard=True)
            child.wait(timeout=10)

    def test_windows_spawns_detached_and_retries_without_breakaway(self, monkeypatch):
        monkeypatch.setattr(tapproval_host, "native_windows", lambda: True)
        calls = []

        def popen(command, **kwargs):
            calls.append(kwargs)
            if kwargs["creationflags"] & tapproval_host._CREATE_BREAKAWAY_FROM_JOB:
                raise OSError(5, "Access is denied")
            return "child"
        monkeypatch.setattr(subprocess, "Popen", popen)
        assert tapproval_host.popen_detached(["relay"]) == "child"
        assert [bool(c["creationflags"] & tapproval_host._CREATE_BREAKAWAY_FROM_JOB)
                for c in calls] == [True, False]
        assert all("start_new_session" not in c for c in calls)
        assert all(c["creationflags"] & tapproval_host._DETACHED_PROCESS for c in calls)

    def test_a_hard_stop_works_where_there_is_no_sigkill(self, monkeypatch):
        sent = []
        monkeypatch.delattr(tapproval_host.signal, "SIGKILL", raising=False)
        monkeypatch.setattr(tapproval_host.os, "kill", lambda pid, sig: sent.append(sig))
        assert tapproval_host.stop(42, hard=True) is True
        assert sent == [tapproval_host.signal.SIGTERM]

    def test_windows_finds_who_listens_from_netstat(self, monkeypatch):
        """netstat is the fallback for a listener table that cannot be read."""
        monkeypatch.setattr(tapproval_host, "native_windows", lambda: True)
        monkeypatch.setattr(tapproval_host, "_windows_listeners", lambda: None)
        table = ("  Proto  Local Address          Foreign Address        State           PID\n"
                 "  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1000\n"
                 "  TCP    0.0.0.0:8977           0.0.0.0:0              LISTENING       4242\n"
                 "  TCP    127.0.0.1:8977         127.0.0.1:50000        ESTABLISHED     77\n")
        monkeypatch.setattr(subprocess, "run",
                            lambda *a, **k: subprocess.CompletedProcess(a, 0, table, ""))
        assert tapproval_host.listener_pid(8977) == 4242
        assert tapproval_host.listener_pid(9999) is None

    def test_the_hook_reads_its_event_as_utf8_whatever_the_code_page(self, monkeypatch):
        import io
        raw = json.dumps({"tool_input": {"command": "echo café ✓"}}, ensure_ascii=False)

        class Console:
            buffer = io.BytesIO(raw.encode("utf-8"))
        monkeypatch.setattr(tapproval_host.sys, "stdin", Console)
        assert "café ✓" in tapproval_host.read_stdin_text()

    def test_windows_hooks_name_powershell_and_quote_for_it(self, monkeypatch):
        """Git Bash reads a bare C:\\ path's backslashes as escapes, and
        PowerShell runs a quoted path only after its call operator."""
        monkeypatch.setattr(tapproval_host.sys, "platform", "win32")
        monkeypatch.setattr(crc.sys, "executable", r"C:\Program Files\Python312\python.exe")
        command = crc._hook_command()
        assert command.startswith(r"& 'C:\Program Files\Python312\python.exe' '")
        assert crc._hook_shell() == "powershell"
        assert crc._split_command(command)[0] == r"C:\Program Files\Python312\python.exe"
        assert crc._split_command(r"& 'C:\it''s\python.exe' 'x.py' --ensure") == [
            r"C:\it's\python.exe", "x.py", "--ensure"]
        entries = []
        assert crc._sync_hook(entries, command, None, "ClaudeRiskClassifier.py")
        assert entries[0]["hooks"][0]["shell"] == "powershell"
        assert not crc._sync_hook(entries, command, None, "ClaudeRiskClassifier.py")

    def test_macos_and_linux_hooks_are_unchanged(self, monkeypatch):
        monkeypatch.setattr(tapproval_host.sys, "platform", "linux")
        monkeypatch.setattr(crc.sys, "executable", "/usr/bin/python3")
        assert crc._hook_command() == "/usr/bin/python3 %s" % crc._quote_path(
            os.path.abspath(crc.__file__))
        entries = [{"hooks": [{"type": "command", "command": "old ClaudeRiskClassifier.py",
                               "shell": "powershell"}]}]
        assert crc._sync_hook(entries, crc._hook_command(), None, "ClaudeRiskClassifier.py")
        assert "shell" not in entries[0]["hooks"][0]

    def test_a_second_relay_on_a_held_port_is_refused(self):
        """Natively, on whichever host this runs: Windows' SO_REUSEADDR let
        a second relay bind beside the first, so a port race never failed
        and the suite waited on it for an hour (2026-10-28)."""
        first, _ = watch_relay.serve(port=0, auth=None)
        try:
            with pytest.raises(OSError):
                second, _ = watch_relay.serve(port=first.server_address[1], auth=None)
                second.server_close()
        finally:
            first.server_close()

    def test_windows_claims_its_port_alone(self, monkeypatch):
        options = []

        class Socket:
            def setsockopt(self, *option):
                options.append(option)

        class Server:
            allow_reuse_address = True
            socket = Socket()
        server = Server()
        monkeypatch.setattr(tapproval_host, "native_windows", lambda: False)
        tapproval_host.claim_port_alone(server)
        assert server.allow_reuse_address is True and options == []
        monkeypatch.setattr(tapproval_host, "native_windows", lambda: True)
        tapproval_host.claim_port_alone(server)
        assert server.allow_reuse_address is False
        assert options == [(socket.SOL_SOCKET,
                            getattr(socket, "SO_EXCLUSIVEADDRUSE", -5), 1)]

    @pytest.mark.parametrize("error, held", [
        (ConnectionResetError, True), (ConnectionAbortedError, True),
        (socket.timeout, True), (ConnectionRefusedError, False)])
    def test_a_port_that_resets_its_callers_is_still_held(self, monkeypatch, error, held):
        """2026-12-16: a relay on its way out reset new callers while it
        still held its ports. That read as free, so its replacement came up
        with no encrypted port and no away route."""
        def connect(address, timeout=None):
            raise error()
        monkeypatch.setattr(tapproval_host, "native_windows", lambda: False)
        monkeypatch.setattr(socket, "create_connection", connect)
        assert tapproval_host.something_listens(8978) is held

    def test_a_free_port_reads_free_and_a_held_one_held(self):
        """Natively: Windows retries a refused loopback connection for two
        seconds, so a one-second try read every free port as taken and
        --ensure never started a relay there (2026-10-28)."""
        holder = socket.socket()
        holder.bind(("127.0.0.1", 0))
        holder.listen(1)
        held = holder.getsockname()[1]
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        free = probe.getsockname()[1]
        probe.close()
        try:
            started = time.monotonic()
            assert tapproval_host.something_listens(held) is True
            assert tapproval_host.something_listens(free) is False
            assert time.monotonic() - started < 1.0, "a free port was waited on"
        finally:
            holder.close()

    def test_windows_reads_listeners_from_the_table_and_waits_when_it_cannot(self, monkeypatch):
        monkeypatch.setattr(tapproval_host, "native_windows", lambda: True)
        monkeypatch.setattr(tapproval_host, "_windows_listeners", lambda: {8977: 4242})
        assert tapproval_host.something_listens(8977) is True
        assert tapproval_host.something_listens(8978) is False
        assert tapproval_host.listener_pid(8977) == 4242
        waited = []

        def connect(address, timeout):
            waited.append(timeout)
            raise ConnectionRefusedError()
        monkeypatch.setattr(tapproval_host, "_windows_listeners", lambda: None)
        monkeypatch.setattr(socket, "create_connection", connect)
        assert tapproval_host.something_listens(8978, timeout=1.0) is False
        assert waited == [3.0], "a refusal there takes two seconds to come"

    def test_a_secret_made_here_is_its_owners_alone(self, tmp_path):
        """Natively: 0600 on macOS and Linux, one grant on Windows."""
        path = str(tmp_path / "secret")
        descriptor = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(descriptor)
        assert tapproval_host.restrict_to_owner(path) is True
        assert _owner_only(path)

    def test_windows_grants_the_owner_alone_and_reads_it_back(self, monkeypatch):
        sid = "S-1-5-21-1-2-3-1001"
        monkeypatch.setattr(tapproval_host, "native_windows", lambda: True)
        monkeypatch.setattr(tapproval_host, "_windows_user_sid", lambda: sid)
        # GitHub's runners are the built-in Administrator, which reads back as LA.
        monkeypatch.setattr(tapproval_host, "_windows_sid_spellings", lambda s: {s, "LA"})
        set_to = []
        monkeypatch.setattr(tapproval_host, "_windows_set_dacl",
                            lambda path, sddl: set_to.append((path, sddl)) or True)
        assert tapproval_host.restrict_to_owner("C:\\k") is True
        assert tapproval_host.restrict_to_owner("C:\\d", folder=True) is True
        assert set_to == [("C:\\k", "D:P(A;;FA;;;%s)" % sid),
                          ("C:\\d", "D:P(A;OICI;FA;;;%s)" % sid)]
        for sddl, alone in (("D:P(A;;FA;;;%s)" % sid, True),
                            ("D:PAI(A;OICI;FA;;;%s)" % sid, True),
                            ("D:PAI(A;;FA;;;LA)", True),                     # its alias
                            ("D:AI(A;ID;FA;;;%s)" % sid, False),           # inherited
                            ("D:P(A;;FA;;;%s)(A;;FR;;;BU)" % sid, False),  # Users may read
                            ("D:P", False)):                                # nobody: not "alone"
            monkeypatch.setattr(tapproval_host, "_windows_dacl", lambda path, s=sddl: s)
            assert tapproval_host.owner_only("C:\\k") is alone, sddl


class TestReview20261122HelperLows:
    """The Low findings of the 2026-11-16 and 2026-11-21 reviews (#1491,
    #1414) that the owner chose to fix on 2026-11-22."""

    # L1 -------------------------------------------------------------------
    def test_install_keeps_a_settings_change_made_while_it_ran(self, settings, monkeypatch,
                                                               capsys):
        """The installer read settings, ran the slow bridge step, then wrote
        its earlier copy back: a change Claude Code made meanwhile was lost."""
        settings.write_text(json.dumps({"model": "opus"}))

        def slow_bridge(choice=None):
            data = json.loads(settings.read_text())
            data["theme"] = "dark"
            settings.write_text(json.dumps(data))
            return None
        monkeypatch.setattr(crc, "_bridge_step", slow_bridge)
        assert crc.run_install() == 0
        capsys.readouterr()
        data = json.loads(settings.read_text())
        assert data.get("theme") == "dark", "a change made during the install was lost"
        assert data["model"] == "opus"
        assert any("ClaudeRiskClassifier.py" in h.get("command", "")
                   for e in data["hooks"]["PermissionRequest"] for h in e["hooks"])

    # L2 -------------------------------------------------------------------
    @pytest.mark.parametrize("odd", [
        {"hooks": None},
        {"hooks": {"PermissionRequest": None}},
        {"hooks": {"PermissionRequest": [None, {"hooks": [None, "x"]}]}},
        {"env": None},
    ], ids=["hooks-null", "event-null", "odd-entries", "env-null"])
    def test_odd_but_valid_settings_install_and_uninstall(self, settings, odd, capsys):
        settings.write_text(json.dumps(odd))
        assert crc.run_install() == 0
        assert crc.run_uninstall() == 0
        capsys.readouterr()
        json.loads(settings.read_text())

    def test_a_hooks_value_it_cannot_read_is_left_alone_in_words(self, settings, capsys):
        settings.write_text(json.dumps({"hooks": {"PermissionRequest": {"x": 1}}}))
        assert crc.run_install() == 1
        assert "left alone" in capsys.readouterr().out
        assert json.loads(settings.read_text()) == {"hooks": {"PermissionRequest": {"x": 1}}}
        assert crc.run_uninstall() in (0, 1)
        capsys.readouterr()

    def test_codex_hooks_as_an_empty_list_installs(self, tmp_path, monkeypatch):
        home = tmp_path / "codex"
        home.mkdir()
        monkeypatch.setenv("CODEX_HOME", str(home))
        (home / "hooks.json").write_text(json.dumps({"hooks": []}))
        assert crc.install_codex() == "installed"
        assert crc.codex_hook_trusted() in (False, None)

    def test_watch_on_with_env_null(self, settings, capsys):
        settings.write_text(json.dumps({"env": None}))
        assert crc._edit_settings_env(lambda data: data["env"].setdefault("X", "1") and "ok") == 0
        capsys.readouterr()
        assert json.loads(settings.read_text())["env"] == {"X": "1"}

    # L3 -------------------------------------------------------------------
    def test_a_full_log_disk_leaves_no_card_behind(self, monkeypatch):
        import errno

        class FullDisk:
            def write(self, _text):
                raise OSError(errno.ENOSPC, "No space left on device")

            def flush(self):
                raise OSError(errno.ENOSPC, "No space left on device")
        queue = watch_relay.CardQueue()
        monkeypatch.setattr(watch_relay.sys, "stderr", FullDisk())
        queue.submit({"tier": "HIGH", "headline": "x", "tool": "Bash"}, wait=0.2)
        monkeypatch.undo()
        assert queue.pending() == [], "a card nothing waits for still takes taps"

    # L4 -------------------------------------------------------------------
    def test_the_travel_address_record_survives_a_failed_write(self, tmp_path, monkeypatch):
        path = tmp_path / "tunnel.json"
        relay_tunnel._remember_tunnel(41, "https://a.example.test", 8977, path=str(path))
        before = path.read_text()

        def broken(*_args, **_kwargs):
            raise OSError("disk full")
        monkeypatch.setattr(watch_relay.json, "dump", broken)
        monkeypatch.setattr(watch_relay.json, "dumps", broken)
        relay_tunnel._remember_tunnel(42, "https://b.example.test", 8977, path=str(path))
        monkeypatch.undo()
        assert path.read_text() == before, "a failed write emptied the travel address"
        assert not [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")], \
            "a temp file was left"

    def test_a_travel_address_that_could_not_be_saved_says_so(self, tmp_path, monkeypatch,
                                                              capsys):
        """#1371: the save failed with no line in the log, so a travel address
        lost at the next restart had nothing to explain it."""
        def broken(*_args, **_kwargs):
            raise OSError("disk full")
        monkeypatch.setattr(relay_tunnel, "_write_private_atomic", broken)
        relay_tunnel._remember_tunnel(43, "https://c.example.test", 8977,
                                     path=str(tmp_path / "tunnel.json"))
        said = capsys.readouterr().err
        assert "travel address" in said and "disk full" in said, said

    def test_a_read_whose_path_is_not_text_is_asked_about(self):
        """#1371: a Read, Glob or Grep whose path is a list or a number read
        SAFE, so a secret named inside it slipped past the secret check.
        Claude Code validates its own tools first, but anything that is not
        what we can read escalates (hard constraint 3)."""
        for tool, key in (("Read", "file_path"), ("Glob", "pattern"), ("Grep", "path"),
                          ("NotebookRead", "notebook_path")):
            for value in (["~/.ssh/id_rsa"], 5, {"p": "~/.aws/credentials"}):
                result = crc.classify({"tool_name": tool, "tool_input": {key: value}})
                assert result["risk"] >= crc.Risk.MEDIUM, (tool, value, result)
                assert "path-not-text" in result["rules"], (tool, value, result)
        plain = crc.classify({"tool_name": "Read", "tool_input": {"file_path": "README.md"}})
        assert plain["risk"] == crc.Risk.SAFE, plain
        empty = crc.classify({"tool_name": "Read", "tool_input": {"file_path": None}})
        assert empty["risk"] == crc.Risk.SAFE, empty

    def test_two_writers_never_share_a_temporary_file(self, tmp_path):
        # Review 2026-11-22 Low: the temp file was named by pid alone and
        # opened with O_TRUNC, so a second writer in the same relay would
        # truncate the first one's half-written file. A stale file of the
        # old name must not be reused either.
        path = tmp_path / "record.json"
        stale = tmp_path / ("record.json.%d.tmp" % os.getpid())
        stale.write_text("half")
        seen = []
        real_replace = watch_relay.os.replace

        def spying(src, dst):
            seen.append(src)
            return real_replace(src, dst)
        watch_relay.os.replace = spying
        try:
            relay_state._write_private_atomic(str(path), "one")
            relay_state._write_private_atomic(str(path), "two")
        finally:
            watch_relay.os.replace = real_replace
        assert path.read_text() == "two"
        assert len(set(seen)) == 2, "two writes used the same temporary name"
        assert str(stale) not in seen, "a leftover temporary file was written into"
        assert stale.read_text() == "half"

    # L5 -------------------------------------------------------------------
    def test_usage_reads_past_a_model_that_is_not_a_word(self, tmp_path):
        line = json.dumps({"type": "assistant", "timestamp": "2026-10-27T11:00:00Z",
                           "message": {"model": ["x"], "usage": {"output_tokens": 5}}})
        entry = watch_dashboard._usage_entry_of(line)
        assert entry is not None and entry[-1] == "unknown"

    def test_the_registry_reads_past_an_entrypoint_that_is_not_a_word(self, tmp_path,
                                                                        monkeypatch):
        (tmp_path / "1.json").write_text(json.dumps(
            {"sessionId": "s1", "pid": os.getpid(), "entrypoint": ["cli"]}))
        rows = watch_dashboard.session_registry(str(tmp_path))
        assert rows["s1"]["status"] == "Connected"

    def test_a_tool_call_id_that_is_not_a_word_is_dropped(self):
        state = watch_dashboard._fresh_thread_state()
        line = json.dumps({"type": "assistant", "timestamp": "2026-10-27T11:00:00Z",
                           "message": {"role": "assistant", "content": [
                               {"type": "tool_use", "id": {"x": 1}, "name": "Bash",
                                "input": {"command": "ls", "description": "List"}}]}})
        watch_dashboard._thread_line(state, line, 14)
        assert state.get("running_tool_id") is None

    # L7 -------------------------------------------------------------------
    @pytest.mark.parametrize("command", ["git push --mirror origin",
                                         "git -C x push --mirror", "git push --mirror"])
    def test_a_mirror_push_is_critical(self, command):
        risk, rules = crc.classify_bash(command)
        assert risk == Risk.CRITICAL, (command, risk, rules)

    # L8 -------------------------------------------------------------------
    @pytest.mark.parametrize("registry", [[], {"plugins": []}, {"plugins": "x"}],
                             ids=["list", "plugins-list", "plugins-word"])
    def test_skills_read_past_an_odd_plugin_list(self, tmp_path, registry):
        plugins = tmp_path / ".claude" / "plugins"
        plugins.mkdir(parents=True)
        (plugins / "installed_plugins.json").write_text(json.dumps(registry))
        rows = watch_relay.known_skills(None, home=str(tmp_path), now=1.0)
        assert isinstance(rows, list)

    def test_auto_update_with_settings_that_are_not_an_object_says_why(self, tmp_path,
                                                                         monkeypatch):
        settings = tmp_path / "settings.json"
        settings.write_text("[]")
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(settings))
        result = watch_relay.set_auto_update(True)
        assert result[0] is None and result[1]


class TestTheInstallerFindsClaudeCodesSettings:
    """Whole-repo review, 2026-12-02 (B6): with CLAUDE_CONFIG_DIR set,
    Claude Code reads its settings there, and the installer wrote, and
    --status read, ~/.claude/settings.json: "installed", and no hook ran."""

    def test_the_config_folder_is_where_the_settings_are(self, monkeypatch, tmp_path):
        monkeypatch.delenv("CLAUDE_SETTINGS_PATH", raising=False)
        monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "cfg"))
        assert crc._settings_path() == str(tmp_path / "cfg" / "settings.json")

    def test_the_test_override_still_comes_first(self, monkeypatch, tmp_path):
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "s.json"))
        monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "cfg"))
        assert crc._settings_path() == str(tmp_path / "s.json")

    def test_without_either_it_is_the_usual_place(self, monkeypatch):
        monkeypatch.delenv("CLAUDE_SETTINGS_PATH", raising=False)
        monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
        assert crc._settings_path() == os.path.expanduser("~/.claude/settings.json")


class TestHomeParentOnEverySystem:
    """`rm -rf ~/..` names the folder of every home on every system. On
    Windows home is `C:\\Users\\you`, which the slash-only folding left as
    written, so it read HIGH there (public CI, 2026-12-04). Pretending the
    home is Windows' checks the Windows answer on any machine."""

    @pytest.fixture
    def windows_home(self, monkeypatch):
        real = os.path.expanduser

        def expand(path):
            if path == "~" or path.startswith("~/"):
                return "C:\\Users\\runner" + path[1:]
            return real(path)
        monkeypatch.setattr(os.path, "expanduser", expand)

    @pytest.mark.parametrize("command", [
        "rm -rf ~/..", "rm -rf $HOME/..", "rm -rf ~/{a,..}", "rm -rf '~/..'",
        "rm -rf ~/x/../..", "rm -rf ${HOME}/../..",
    ])
    def test_above_home_is_catastrophic_with_a_windows_home(self, windows_home, command):
        risk, rules = crc.classify_bash(command)
        assert risk == Risk.CRITICAL, (command, risk, rules)

    @pytest.mark.parametrize("command", [
        "rm -rf ~/build", "rm -rf ~/x/../y", "rm -rf $HOME/a/b/..", "rm -rf ./..x",
    ])
    def test_inside_home_keeps_its_tier(self, windows_home, command):
        risk, rules = crc.classify_bash(command)
        assert risk == Risk.HIGH, (command, risk, rules)


@pytest.mark.skipif(_signing_tools_missing() is not None,
                    reason=_signing_tools_missing() or "")
class TestSignedHelperUpdates:
    """ADR-2 (#717): a git-installed helper moves only to a release tag
    signed with a key its current version pins. Everything here runs on
    temporary repositories and throwaway keys; the relay is never told
    anything (``_admin_call`` is recorded, not sent)."""

    @pytest.fixture
    def world(self, tmp_path, monkeypatch):
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
        monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
        for name in ("GIT_AUTHOR", "GIT_COMMITTER"):
            monkeypatch.setenv(name + "_NAME", "Test")
            monkeypatch.setenv(name + "_EMAIL", "test@example.invalid")
        calls = []
        monkeypatch.setattr(watch_relay, "_admin_call",
                            lambda path, timeout=5: calls.append(path) or {"ok": True})
        monkeypatch.setattr(watch_relay, "UPDATE_SIGNATURES", "enforce")
        keys = {}
        for name in ("owner", "next", "stranger"):
            path = tmp_path / ("key-" + name)
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name,
                            "-f", str(path)], check=True)
            keys[name] = path
        origin = tmp_path / "origin"

        def git(where, *args):
            return subprocess.run(["git", "-C", str(where), *args], check=True,
                                  capture_output=True, text=True).stdout.strip()

        def signers(*names):
            return "".join('tapproval-release namespaces="git" %s\n'
                           % " ".join(keys[n].with_suffix(".pub").read_text().split()[:2])
                           for n in names)

        def release(version, key=None, signers_text=None, tag=None):
            """Commit version on origin's main and tag it vVERSION."""
            (origin / "ClaudeRiskClassifier.py").write_text('__version__ = "%s"\n' % version)
            if signers_text is not None:
                (origin / "allowed_signers").write_text(signers_text)
            git(origin, "add", "-A")
            git(origin, "commit", "-q", "-m", version)
            name = tag or "v" + version
            if key is None:
                git(origin, "tag", "-a", name, "-m", name)
            else:
                git(origin, "-c", "gpg.format=ssh", "-c", "user.signingkey=%s" % keys[key],
                    "tag", "-s", name, "-m", name)
            return git(origin, "rev-parse", "HEAD")

        origin.mkdir()
        git(origin, "init", "-q", "-b", "main")
        release("1.0.0", key="owner", signers_text="# comment\n" + signers("owner"))
        install = tmp_path / "install"
        # As install.sh makes it: shallow.
        subprocess.run(["git", "clone", "-q", "--depth", "1", "file://%s" % origin,
                        str(install)], check=True)
        monkeypatch.setattr(watch_relay, "__file__", str(install / "watch_relay.py"))
        monkeypatch.setattr(watch_relay, "HELPER_VERSION", "1.0.0")

        class World:
            pass
        world = World()
        world.__dict__.update(origin=origin, install=install, keys=keys, calls=calls,
                              git=git, release=release, signers=signers,
                              head=lambda: git(install, "rev-parse", "HEAD"))
        return world

    def test_a_tag_signed_by_the_pinned_key_is_taken(self, world):
        commit = world.release("1.0.1", key="owner")
        assert watch_relay._pull_update() is True
        assert world.head() == commit
        assert "/admin/update-unsigned" not in world.calls
        assert {"/admin/update-verified", "/admin/update-unstuck"} <= set(world.calls)

    @pytest.mark.parametrize("how", ["annotated, unsigned", "lightweight", "a stranger's key"])
    def test_a_tag_not_signed_by_the_pinned_key_is_refused(self, world, how):
        """The guard failing on purpose: three tags it must refuse."""
        before = world.head()
        if how == "lightweight":
            world.release("1.0.1", key="owner", tag="scratch")
            world.git(world.origin, "tag", "v1.0.1")
        else:
            world.release("1.0.1", key=None if how.startswith("annotated") else "stranger")
        assert watch_relay._pull_update() is False
        assert world.head() == before, how
        assert "/admin/update-unsigned" in world.calls
        assert "/admin/update-verified" not in world.calls

    def test_main_moving_without_a_tag_moves_nothing(self, world):
        """The attack ADR-2 closes: a push to main, no release."""
        before = world.head()
        (world.origin / "watch_relay.py").write_text("print('pwned')\n")
        world.git(world.origin, "add", "-A")
        world.git(world.origin, "commit", "-q", "-m", "evil")
        assert watch_relay._pull_update() is False
        assert world.head() == before
        assert world.calls == ["/admin/update-verified", "/admin/update-unstuck"]

    def test_a_signed_tag_filed_under_another_name_is_refused(self, world):
        """v1.0.0's genuine signed object, published again as v9.9.9."""
        before = world.head()
        world.release("1.0.1", key="owner", tag="scratch")
        old = world.git(world.origin, "rev-parse", "refs/tags/v1.0.0")
        world.git(world.origin, "update-ref", "refs/tags/v9.9.9", old)
        assert watch_relay._pull_update() is False
        assert world.head() == before
        assert "/admin/update-unsigned" in world.calls

    def test_the_signers_come_from_the_installed_version_not_the_fetched_one(self, world):
        """A stranger who adds their own key in the same commit they sign."""
        before = world.head()
        world.release("1.0.1", key="stranger",
                      signers_text=world.signers("owner", "stranger"))
        assert watch_relay._pull_update() is False
        assert world.head() == before

    def test_a_newer_unsigned_tag_is_skipped_and_said(self, world):
        signed = world.release("1.0.1", key="owner")
        world.release("1.0.2", key=None)
        assert watch_relay._pull_update() is True
        assert world.head() == signed
        assert "/admin/update-unsigned" in world.calls

    def test_a_new_key_arrives_only_in_a_release_the_old_one_signed(self, world, monkeypatch):
        world.release("1.0.1", key="owner", signers_text=world.signers("next"))
        assert watch_relay._pull_update() is True
        monkeypatch.setattr(watch_relay, "HELPER_VERSION", "1.0.1")
        world.calls.clear()
        newest = world.release("1.0.2", key="next")
        assert watch_relay._pull_update() is True
        assert world.head() == newest
        # And the old key is no longer trusted.
        monkeypatch.setattr(watch_relay, "HELPER_VERSION", "1.0.2")
        world.release("1.0.3", key="owner")
        assert watch_relay._pull_update() is False
        assert world.head() == newest

    def test_an_old_git_stays_put_and_says_so(self, world, monkeypatch):
        before = world.head()
        world.release("1.0.1", key="owner")
        monkeypatch.setattr(watch_relay, "_SIGNING_GIT", (99, 0))
        assert watch_relay._pull_update() is False
        assert world.head() == before
        assert world.calls == ["/admin/update-unverifiable"]

    def test_no_ssh_keygen_stays_put_and_says_so(self, world, monkeypatch):
        before = world.head()
        world.release("1.0.1", key="owner")
        monkeypatch.setattr(watch_relay, "_SSH_KEYGEN", str(world.origin / "no-ssh-keygen"))
        assert watch_relay._pull_update() is False
        assert world.head() == before
        assert world.calls == ["/admin/update-unverifiable"]

    def test_no_pinned_key_stays_put_and_says_so(self, world):
        (world.install / "allowed_signers").write_text("# only a comment\n")
        world.git(world.install, "commit", "-q", "-am", "no key")
        before = world.head()
        world.release("1.0.1", key="owner")
        assert watch_relay._pull_update() is False
        assert world.head() == before
        assert world.calls == ["/admin/update-stuck"]

    def test_no_network_is_quiet(self, world):
        before = world.head()
        shutil.rmtree(world.origin)
        assert watch_relay._pull_update() is False
        assert world.head() == before
        assert world.calls == [], "a network blip passes by itself"

    def test_a_signed_tag_that_does_not_fast_forward_is_stuck(self, world):
        before = world.head()
        world.git(world.install, "commit", "-q", "--allow-empty", "-m", "local edit")
        world.release("1.0.1", key="owner")
        assert watch_relay._pull_update() is False
        assert world.head() != world.git(world.origin, "rev-parse", "v1.0.1^{commit}")
        assert world.head() != before   # the local commit, untouched
        assert "/admin/update-repairable" in world.calls, "the wrist can offer Repair"

    @pytest.fixture
    def swaps(self, world, tmp_path, monkeypatch):
        """--repair on the temporary install, the relay's replacement counted."""
        monkeypatch.setattr(watch_relay, "_UPDATE_STAMP", str(tmp_path / "stamp"))
        monkeypatch.setattr(watch_relay, "_probe_relay", lambda timeout=2: {"pending": 0})
        swaps = []
        monkeypatch.setattr(watch_relay, "ensure_running",
                            lambda updated=None: swaps.append(updated) or 0)
        return swaps

    @pytest.mark.parametrize("state", ["a commit of its own", "a detached test build",
                                       "edited files", "a loose file in the way",
                                       "a lock a crash left"])
    def test_repair_puts_a_stuck_helper_on_the_signed_release(self, world, swaps, monkeypatch,
                                                              state):
        """2026-12-16: a test build left on the owner's Mac stopped every
        update for two days. One tap on the wrist puts the signed release
        in place, keeps what was there, and the next update is ordinary."""
        here, kept = world.install, None
        (here / "data").mkdir()
        (here / "data" / "auth.json").write_text("the key file")
        if state == "a detached test build":
            world.git(here, "checkout", "-q", "--detach")
        if state in ("a commit of its own", "a detached test build"):
            (here / "ClaudeRiskClassifier.py").write_text("a test build\n")
            world.git(here, "commit", "-q", "-am", "test build")
            kept = "a test build"
        elif state == "edited files":
            (here / "ClaudeRiskClassifier.py").write_text("my edit\n")
            kept = "my edit"
        elif state == "a loose file in the way":
            (here / "new_file.py").write_text("loose\n")
            (world.origin / "new_file.py").write_text("shipped\n")
        else:
            lock = here / ".git" / "index.lock"
            lock.write_text("")
            os.utime(str(lock), (1, 1))
        commit = world.release("1.0.1", key="owner")
        assert watch_relay._pull_update() is False, "stuck, or there is nothing to repair"
        assert "/admin/update-repairable" in world.calls
        world.calls.clear()
        assert watch_relay.main(["--repair"]) == 0
        assert world.head() == commit
        assert world.git(here, "status", "--porcelain", "--untracked-files=no") == ""
        assert (here / "data" / "auth.json").read_text() == "the key file"
        assert "/admin/update-unstuck" in world.calls
        assert "/admin/repair-failed" not in world.calls
        assert swaps == [True]
        if kept:
            refs = world.git(here, "for-each-ref", "--format=%(refname)", "refs/tapproval/")
            texts = [world.git(here, "show", ref + ":ClaudeRiskClassifier.py")
                     for ref in refs.splitlines()]
            assert kept in texts, "what was there is kept"
        if state == "a loose file in the way":
            assert (here / "new_file.py").read_text() == "shipped\n"
            assert [p.read_text() for p in here.glob("repair-*/new_file.py")] == ["loose\n"]
        monkeypatch.setattr(watch_relay, "HELPER_VERSION", "1.0.1")
        newest = world.release("1.0.2", key="owner")
        assert watch_relay._pull_update() is True, "the next update is an ordinary one"
        assert world.head() == newest

    @pytest.mark.parametrize("how", ["unsigned", "a stranger's key", "older"])
    def test_repair_takes_nothing_an_update_would_refuse(self, world, swaps, monkeypatch, how):
        """The tap moves the helper's own files, so it is held to the same
        signature, and it is no way back to an older version."""
        world.git(world.install, "commit", "-q", "--allow-empty", "-m", "local edit")
        before = world.head()
        if how == "older":
            world.release("1.0.1", key="owner")
            monkeypatch.setattr(watch_relay, "HELPER_VERSION", "1.0.5")
        else:
            world.release("1.0.1", key=None if how == "unsigned" else "stranger")
        watch_relay.main(["--repair"])
        assert world.head() == before
        assert swaps == []
        assert world.git(world.install, "for-each-ref", "refs/tapproval/") == ""

    def test_a_repair_without_the_internet_says_so_and_changes_nothing(self, world, swaps):
        world.git(world.install, "commit", "-q", "--allow-empty", "-m", "local edit")
        before = world.head()
        shutil.rmtree(world.origin)
        assert watch_relay.main(["--repair"]) == 1
        assert world.calls == ["/admin/repair-offline"]
        assert (world.head(), swaps) == (before, [])

    def test_a_repair_that_cannot_finish_says_so_and_loses_nothing(self, world, swaps,
                                                                   monkeypatch):
        """A git someone is using now holds a fresh lock: not ours to break."""
        (world.install / "ClaudeRiskClassifier.py").write_text("my edit\n")
        (world.install / ".git" / "index.lock").write_text("")
        world.release("1.0.1", key="owner")
        before = world.head()
        assert watch_relay.main(["--repair"]) == 1
        assert "/admin/repair-failed" in world.calls
        assert "/admin/update-unstuck" not in world.calls
        assert (world.head(), swaps) == (before, [])
        assert (world.install / "ClaudeRiskClassifier.py").read_text() == "my edit\n"

    def test_a_finished_repair_waits_for_the_card_then_swaps(self, world, swaps, monkeypatch):
        looks = iter([2, 1, 0])
        monkeypatch.setattr(watch_relay, "_probe_relay",
                            lambda timeout=2: {"pending": next(looks)})
        slept = []
        monkeypatch.setattr(watch_relay.time, "sleep", slept.append)
        watch_relay._swap_once_answered()
        assert swaps == [True, True], "asked at once (it defers), then when nothing waits"
        assert len(slept) == 2

    def test_report_mode_still_pulls_main_and_never_says_unsigned(self, world, monkeypatch):
        """Until the switch: today's update, with the check beside it."""
        monkeypatch.setattr(watch_relay, "UPDATE_SIGNATURES", "report")
        tip = world.release("1.0.1", key=None)
        assert watch_relay._pull_update() is True
        assert world.head() == tip
        assert "/admin/update-unsigned" not in world.calls

    def test_report_mode_warns_an_old_git_before_it_matters(self, world, monkeypatch):
        monkeypatch.setattr(watch_relay, "UPDATE_SIGNATURES", "report")
        monkeypatch.setattr(watch_relay, "_SIGNING_GIT", (99, 0))
        world.release("1.0.1", key="owner")
        assert watch_relay._pull_update() is True
        assert "/admin/update-unverifiable" in world.calls

    def test_report_mode_clears_when_the_newest_tag_checks_out(self, world, monkeypatch):
        monkeypatch.setattr(watch_relay, "UPDATE_SIGNATURES", "report")
        world.release("1.0.1", key="owner")
        assert watch_relay._pull_update() is True
        assert "/admin/update-verified" in world.calls

    def test_a_signed_move_hands_the_swap_to_ensure_running(self, world, tmp_path,
                                                            monkeypatch):
        """The checkout moves here; replacing the relay stays with
        ensure_running(updated=True), which defers while a card waits
        (the tests of update-deferred hold that half)."""
        monkeypatch.setattr(watch_relay, "_UPDATE_STAMP", str(tmp_path / "stamp"))
        ensured = []
        monkeypatch.setattr(watch_relay, "ensure_running",
                            lambda updated=None: ensured.append(updated) or 0)
        assert watch_relay.main(["--update"]) == 0
        assert ensured == [], "nothing signed and new: no swap"
        world.release("1.0.1", key="owner")
        assert watch_relay.main(["--update"]) == 0
        assert ensured == [True]


class TestTheRecoveryCommands:
    """`--pair`, `--pair-reset` and `--rotate-token` are what a user's agent
    runs when a watch cannot connect (run_admin). No test ran them: a
    wrong path would open no pairing, and a missed failure would print
    "Pairing is open" over nothing. The relay is never asked for real
    here: _admin_call is recorded."""

    @staticmethod
    def _args(pair=False, pair_reset=False, rotate_token=False):
        import argparse
        return argparse.Namespace(pair=pair, pair_reset=pair_reset, rotate_token=rotate_token)

    @pytest.fixture
    def relay(self, monkeypatch):
        """A running relay that answers each admin path with ``replies``."""
        state = {"running": True, "asked": [], "replies": {}}
        monkeypatch.setattr(watch_relay, "_probe_relay",
                            lambda timeout=2: {"ok": True} if state["running"] else None)

        def call(path, timeout=5):
            state["asked"].append(path)
            return state["replies"].get(path)
        monkeypatch.setattr(watch_relay, "_admin_call", call)
        return state

    def test_nothing_is_asked_of_a_relay_that_is_not_running(self, relay, capsys):
        relay["running"] = False
        for args in (self._args(pair=True), self._args(pair_reset=True),
                     self._args(rotate_token=True)):
            assert watch_relay.run_admin(args) == 1
        assert relay["asked"] == []
        said = capsys.readouterr()
        assert said.out == "", "stdout says nothing when nothing was done"
        assert said.err.count("Tapproval is not running on this computer") == 3

    def test_pair_opens_pairing_and_says_for_how_long(self, relay, capsys):
        relay["replies"]["/admin/pair-open"] = {"ok": True, "seconds": 300}
        assert watch_relay.run_admin(self._args(pair=True)) == 0
        assert relay["asked"] == ["/admin/pair-open"]
        out = capsys.readouterr().out
        assert "Pairing is open for 5 minutes" in out
        assert "Forgot" not in out

    def test_an_answer_without_a_length_says_the_usual_one(self, relay, capsys):
        relay["replies"]["/admin/pair-open"] = {"ok": True}
        assert watch_relay.run_admin(self._args(pair=True)) == 0
        minutes = int(watch_relay.PAIR_WINDOW_SECONDS) // 60
        assert "Pairing is open for %d minutes" % minutes in capsys.readouterr().out

    def test_pair_reset_forgets_every_device_first(self, relay, capsys):
        relay["replies"]["/admin/pair-reset"] = {"ok": True, "seconds": 120}
        assert watch_relay.run_admin(self._args(pair_reset=True)) == 0
        assert relay["asked"] == ["/admin/pair-reset"], "a reset never only opens pairing"
        out = capsys.readouterr().out
        assert out.index("Forgot every paired device.") < out.index("Pairing is open for 2 minutes")

    @pytest.mark.parametrize("flag, path", [("pair", "/admin/pair-open"),
                                            ("pair_reset", "/admin/pair-reset")])
    def test_a_refused_pairing_is_a_failure_and_claims_nothing(self, relay, capsys, flag, path):
        assert watch_relay.run_admin(self._args(**{flag: True})) == 1
        assert relay["asked"] == [path]
        said = capsys.readouterr()
        assert said.out == ""
        assert "Could not open pairing." in said.err

    def test_rotate_replaces_the_keys_and_opens_no_pairing(self, relay, capsys):
        relay["replies"]["/admin/rotate"] = {"ok": True}
        assert watch_relay.run_admin(self._args(rotate_token=True)) == 0
        assert relay["asked"] == ["/admin/rotate"]
        out = capsys.readouterr().out
        assert out.startswith("New keys in place.") and "Pairing is open" not in out

    def test_a_refused_rotation_is_a_failure_and_claims_nothing(self, relay, capsys):
        assert watch_relay.run_admin(self._args(rotate_token=True)) == 1
        assert relay["asked"] == ["/admin/rotate"]
        said = capsys.readouterr()
        assert said.out == "" and "Could not rotate the keys." in said.err

    def test_rotation_wins_over_pairing_when_both_are_asked(self, relay, capsys):
        relay["replies"]["/admin/rotate"] = {"ok": True}
        assert watch_relay.run_admin(self._args(pair=True, rotate_token=True)) == 0
        assert relay["asked"] == ["/admin/rotate"]


class TestTheUsersOwnSettingsAreNeverLost:
    """Claude Code's settings.json and Codex's hooks.json hold the user's
    own hooks and settings, not only ours. The ways a write fails, and the
    files the installer will not read, ran in no test (measured
    2026-12-17). Each must leave the user's file exactly as it was."""

    @pytest.fixture
    def codex(self, tmp_path, monkeypatch):
        home = tmp_path / "codex"
        home.mkdir()
        monkeypatch.setenv("CODEX_HOME", str(home))
        return home / "hooks.json"

    @pytest.mark.parametrize("fault", [OSError("disk full"), KeyboardInterrupt()])
    def test_a_settings_write_that_fails_keeps_the_old_file_and_no_temporary(
            self, tmp_path, monkeypatch, fault):
        folder = tmp_path / "own"
        folder.mkdir()
        path = folder / "settings.json"
        path.write_text('{"mine": true}\n', encoding="utf-8")

        def replace(src, dst):
            raise fault
        monkeypatch.setattr(crc.os, "replace", replace)
        with pytest.raises(type(fault)):
            crc._write_settings(str(path), {"mine": True, "hooks": {}})
        assert path.read_text(encoding="utf-8") == '{"mine": true}\n'
        assert sorted(p.name for p in folder.iterdir()) == ["settings.json"]

    def test_a_settings_file_behind_a_link_is_written_where_it_lives(self, tmp_path):
        real = tmp_path / "dotfiles" / "settings.json"
        real.parent.mkdir()
        real.write_text("{}", encoding="utf-8")
        link = tmp_path / "claude" / "settings.json"
        link.parent.mkdir()
        try:
            os.symlink(str(real), str(link))
        except (OSError, NotImplementedError):
            pytest.skip("this host makes no links without rights")
        crc._write_settings(str(link), {"written": 1})
        assert os.path.islink(str(link)), "the link stays a link"
        assert json.loads(real.read_text(encoding="utf-8")) == {"written": 1}

    @pytest.mark.parametrize("text", ["{not json", '{"hooks": ["theirs"]}', '{"hooks": 5}',
                                      '{"hooks": {"PermissionRequest": {"theirs": 1}}}'])
    def test_codex_hooks_it_cannot_read_are_left_exactly_alone(self, codex, text, capsys):
        codex.write_text(text, encoding="utf-8")
        assert crc.install_codex() is None
        assert crc.uninstall_codex() is False
        assert codex.read_text(encoding="utf-8") == text
        assert "left alone" in capsys.readouterr().out
        assert [p.name for p in codex.parent.iterdir()] == ["hooks.json"], "no backup of nothing"

    def test_uninstall_without_us_in_codex_changes_nothing(self, codex):
        theirs = {"hooks": {"PermissionRequest": [{"matcher": "*", "hooks": [
            {"type": "command", "command": "someone-else", "timeout": 5}]}]}}
        codex.write_text(json.dumps(theirs), encoding="utf-8")
        before = codex.read_text(encoding="utf-8")
        assert crc.uninstall_codex() is False
        assert codex.read_text(encoding="utf-8") == before
        assert [p.name for p in codex.parent.iterdir()] == ["hooks.json"]

    def test_uninstall_keeps_the_rest_and_drops_only_an_emptied_hooks_table(self, codex):
        codex.write_text(json.dumps({"model": "x"}), encoding="utf-8")
        assert crc.install_codex() == "installed"
        assert crc.uninstall_codex() is True
        assert json.loads(codex.read_text(encoding="utf-8")) == {"model": "x"}
        backups = [p.name for p in codex.parent.iterdir() if ".bak-" in p.name]
        assert len(backups) == 2, "each write was backed up first"

    def test_no_codex_here_means_no_codex_file(self, tmp_path, monkeypatch):
        monkeypatch.setenv("CODEX_HOME", str(tmp_path / "absent"))
        assert crc.install_codex() is None
        assert crc.uninstall_codex() is False
        assert not (tmp_path / "absent").exists()


class TestARepairThatCannotFinishLosesNothing:
    """Repair puts the helper's checkout on a signed release, keeping what
    was there first. Each step can fail: git refusing to keep the old
    commit or the edits, a listing that fails, a loose file that will not
    move, the last checkout. No test made them fail (measured
    2026-12-17). Whichever fails, it must say why and run nothing
    destructive after it: no reset, no checkout."""

    class Git:
        """A stand-in for git: each subcommand answers as told."""

        def __init__(self, fail=(), dirty=False, ours="", theirs=""):
            self.fail, self.dirty, self.ours, self.theirs = set(fail), dirty, ours, theirs
            self.ran = []

        def __call__(self, here, *args, timeout=30):
            step = next(a for a in args if a != "-c" and not a.startswith("user."))
            step = {"stash": "stash", "update-ref": "update-ref:" + args[1].split("-")[0]}.get(
                step, step)
            self.ran.append(step)
            out, code = "", 0
            if step == "stash":
                out = "abc123\n" if "stash" not in self.fail else ""
            elif step == "diff":
                code = 1 if self.dirty else 0
            elif step == "ls-files":
                out = self.ours
            elif step == "ls-tree":
                out = self.theirs
            if step in self.fail and step != "stash":
                code = 128
            return subprocess.CompletedProcess(args, code, out, "fatal: %s refused\n" % step)

    def _repair(self, tmp_path, monkeypatch, git):
        here = tmp_path / "helper"
        (here / ".git").mkdir(parents=True)
        monkeypatch.setattr(watch_relay, "_git", git)
        return here, watch_relay._put_on_release(str(here), "c0ffee")

    @pytest.mark.parametrize("fail, dirty, said", [
        ({"update-ref:refs/tapproval/before"}, False, "fatal: update-ref:refs/tapproval/before refused"),
        ({"stash"}, True, "the edits here could not be kept"),
        ({"update-ref:refs/tapproval/edits"}, True, "fatal: update-ref:refs/tapproval/edits refused"),
        ({"ls-files"}, False, "fatal: ls-files refused"),
        ({"ls-tree"}, False, "fatal: ls-tree refused"),
    ])
    def test_a_step_that_fails_stops_before_anything_is_thrown_away(
            self, tmp_path, monkeypatch, fail, dirty, said):
        git = self.Git(fail=fail, dirty=dirty)
        _, why = self._repair(tmp_path, monkeypatch, git)
        assert said in why
        assert "reset" not in git.ran and "checkout" not in git.ran, git.ran

    def test_a_loose_file_that_will_not_move_stops_it(self, tmp_path, monkeypatch):
        git = self.Git(ours="new_file.py\0", theirs="new_file.py\0ClaudeRiskClassifier.py\0")
        here = tmp_path / "helper"
        (here / ".git").mkdir(parents=True)
        (here / "new_file.py").write_text("loose\n", encoding="utf-8")
        real = os.replace

        def stuck(src, dst):
            if str(src).endswith("new_file.py"):
                raise PermissionError("in use")
            return real(src, dst)
        monkeypatch.setattr(watch_relay, "_git", git)
        monkeypatch.setattr(watch_relay.os, "replace", stuck)
        why = watch_relay._put_on_release(str(here), "c0ffee")
        assert why == "new_file.py could not be moved aside (PermissionError)"
        assert (here / "new_file.py").read_text(encoding="utf-8") == "loose\n"
        assert "checkout" not in git.ran

    def test_files_the_release_does_not_know_are_never_moved(self, tmp_path, monkeypatch):
        git = self.Git(ours="data/auth.json\0new_file.py\0", theirs="new_file.py\0")
        here = tmp_path / "helper"
        (here / ".git").mkdir(parents=True)
        (here / "data").mkdir()
        (here / "data" / "auth.json").write_text("the key file", encoding="utf-8")
        (here / "new_file.py").write_text("loose\n", encoding="utf-8")
        monkeypatch.setattr(watch_relay, "_git", git)
        assert watch_relay._put_on_release(str(here), "c0ffee") == ""
        assert (here / "data" / "auth.json").read_text(encoding="utf-8") == "the key file"
        assert [p.read_text(encoding="utf-8") for p in here.glob("repair-*/new_file.py")] == ["loose\n"]

    def test_the_last_checkout_failing_is_said(self, tmp_path, monkeypatch):
        git = self.Git(fail={"checkout"})
        _, why = self._repair(tmp_path, monkeypatch, git)
        assert why == "fatal: checkout refused"

    def test_edits_are_kept_before_they_are_reset(self, tmp_path, monkeypatch):
        git = self.Git(dirty=True)
        _, why = self._repair(tmp_path, monkeypatch, git)
        assert why == ""
        order = [step for step in git.ran if step in (
            "update-ref:refs/tapproval/before", "update-ref:refs/tapproval/edits", "reset", "checkout")]
        assert order == ["update-ref:refs/tapproval/before", "update-ref:refs/tapproval/edits",
                         "reset", "checkout"]


class TestEachFlagRunsItsOwnCommand:
    """main() turns the command line into one action. Most flags ran only
    in subprocesses, where no line is counted (measured 2026-12-18), and
    a flag sent to the wrong action would be quiet about it: --uninstall
    running the hook waits on stdin; --no-watch running --watch does the
    opposite of what was asked. Each flag must reach its own action, and
    only it."""

    class Ran(list):
        """What ran, in order, and what the install stand-in answers."""

    @pytest.fixture
    def ran(self, monkeypatch):
        ran = self.Ran()
        for name in ("run_hook", "run_uninstall", "run_quiet", "run_watch", "run_status",
                     "run_report", "run_explain"):
            monkeypatch.setattr(crc, name, lambda *a, _name=name, **k:
                                ran.append((_name, a, k)) or 0)
        install = {"code": 0}
        monkeypatch.setattr(crc, "run_install", lambda **k:
                            ran.append(("run_install", (), k)) or install["code"])
        ran.install = install
        return ran

    @pytest.mark.parametrize("argv, expected", [
        ([], [("run_hook", (), {"agent": None})]),
        (["--agent", "codex"], [("run_hook", (), {"agent": "codex"})]),
        (["--agent", "claude"], [("run_hook", (), {"agent": "claude"})]),
        # Past the hook's fast path, through argparse: still that agent's hook.
        (["--agent", "codex", "--tool", "Bash"], [("run_hook", (), {"agent": "codex"})]),
        (["--uninstall"], [("run_uninstall", (), {})]),
        (["--quiet"], [("run_quiet", (True,), {})]),
        (["--no-quiet"], [("run_quiet", (False,), {})]),
        (["--watch"], [("run_watch", (True,), {})]),
        (["--no-watch"], [("run_watch", (False,), {})]),
        (["--status"], [("run_status", (), {})]),
        (["--report"], [("run_report", (), {})]),
        (["--explain", "rm -rf /"], [("run_explain", ("rm -rf /", "Bash"), {})]),
        (["--explain", "/etc/hosts", "--tool", "Write"],
         [("run_explain", ("/etc/hosts", "Write"), {})]),
        (["--install"], [("run_install", (), {"then_watch": False, "bridge": None})]),
        (["--install", "--no-bridge"],
         [("run_install", (), {"then_watch": False, "bridge": False})]),
        (["--install", "--bridge"],
         [("run_install", (), {"then_watch": False, "bridge": True})]),
        (["--install", "--watch"], [("run_install", (), {"then_watch": True, "bridge": None}),
                                    ("run_watch", (True,), {})]),
    ])
    def test_each_flag_reaches_its_own_action(self, ran, argv, expected, capsys):
        assert crc.main(argv) == 0
        assert list(ran) == expected

    def test_an_install_that_failed_does_not_go_on_to_the_watch(self, ran):
        ran.install["code"] = 1
        assert crc.main(["--install", "--watch"]) == 1
        assert [name for name, _a, _k in ran] == ["run_install"]

    def test_a_flag_it_does_not_know_runs_nothing(self, ran, capsys):
        # A shortened flag is still taken ("--uninstal" uninstalls):
        # argparse's own default, left as it is.
        with pytest.raises(SystemExit) as stopped:
            crc.main(["--frobnicate"])
        assert stopped.value.code == 2
        assert list(ran) == []


class TestAWindowsFolderNamedAfterItsOwner:
    """Windows names the home folder after the person, and cmd reads a
    batch file in the computer's old code page: written in UTF-8, the "ø"
    of C:\\Users\\Søren came out as two other letters, so the file that
    wakes Tapproval at login pointed nowhere, and nothing said so
    (2026-12-25 review)."""

    NAMES = ["Søren", "Łukasz", "Юлия", "名前", "100% Zoë"]

    @pytest.fixture
    def windows(self, monkeypatch):
        monkeypatch.setattr(tapproval_host, "is_windows", lambda: True)
        monkeypatch.setattr(tapproval_host, "is_mac", lambda: False)

    @pytest.mark.parametrize("name", NAMES)
    def test_both_files_are_written_in_plain_letters(self, windows, name, monkeypatch):
        home = "C:\\Users\\" + name
        _set_home(monkeypatch, home)
        python, script = home + r"\Programs\python.exe", home + r"\.tapproval\x.py"
        for text in (tapproval_host.login_file_text(python, script),
                     crc.command_text(python, script)):
            assert text.isascii()
            assert r'"%USERPROFILE%\Programs\python.exe" "%USERPROFILE%\.tapproval\x.py"' in text

    def test_a_folder_that_only_begins_like_home_is_written_out(self, windows, monkeypatch):
        _set_home(monkeypatch, r"C:\Users\Jo")
        text = tapproval_host.login_file_text(r"C:\Users\Joe\python.exe", r"c:\users\jo\100%\x.py")
        assert r'"C:\Users\Joe\python.exe" "%USERPROFILE%\100%%\x.py"' in text

    def test_an_update_mends_one_that_is_there_and_makes_none(self, windows, monkeypatch, tmp_path):
        """An update runs no installer, so the file is looked at when a
        session starts."""
        target = tmp_path / "Tapproval Base.cmd"
        monkeypatch.setenv("CLAUDE_LAUNCH_AGENT_PATH", str(target))
        assert crc.rename_old_login_file() is False and not target.exists()
        target.write_bytes('start "" "C:\\Users\\Søren\\python.exe"\r\n'.encode("utf-8"))
        assert crc.rename_old_login_file() is True
        mended = target.read_bytes()
        assert mended.isascii() and b"--ensure" in mended
        assert crc.rename_old_login_file() is False           # once is enough

    @pytest.mark.skipif(os.name != "nt", reason="only Windows' own cmd can show it")
    @pytest.mark.parametrize("page", [850, 437, 65001])
    @pytest.mark.parametrize("name", NAMES)
    @pytest.mark.parametrize("which", ["login", "command"])
    def test_windows_runs_them(self, which, name, page, tmp_path, monkeypatch):
        """In the code pages a Windows PC has (850 in Western Europe, 437 in
        the US) and in UTF-8, which GitHub's machines use and which hid it."""
        home = tmp_path / name
        home.mkdir()
        _set_home(monkeypatch, home)
        script = home / "says.py"
        script.write_text("import os\nopen(os.path.join(os.path.dirname("
                          "os.path.abspath(__file__)), 'ran'), 'w').close()\n", encoding="utf-8")
        text = (tapproval_host.login_file_text(sys.executable, str(script)) if which == "login"
                else crc.command_text(sys.executable, str(script)))
        batch = tmp_path / "run.cmd"
        batch.write_bytes(text.encode("utf-8"))
        done = subprocess.run('cmd.exe /d /c "chcp %d >nul & call "%s" status"' % (page, batch),
                              capture_output=True, timeout=60)
        until = time.time() + 20          # `start` does not wait for it
        while not (home / "ran").exists() and time.time() < until:
            time.sleep(0.1)
        assert (home / "ran").exists(), (done.returncode, done.stdout, done.stderr)

    @pytest.mark.skipif(os.name != "nt", reason="only Windows' own cmd can show it")
    @pytest.mark.parametrize("shell", ["cmd", "powershell", "another batch file"])
    @pytest.mark.parametrize("removed", [False, True])
    def test_the_command_ends_as_the_program_did(self, shell, removed, tmp_path):
        """`tapproval status` said 0 whatever it found, and `tapproval
        uninstall` ended with "The batch file cannot be found"."""
        script, batch = tmp_path / "s.py", tmp_path / "tapproval.cmd"
        script.write_text("import os, sys\nprint(sys.argv[2:])\n"
                          + ("os.remove(%r)\n" % str(batch) if removed else "")
                          + "sys.exit(2)\n", encoding="utf-8")
        batch.write_bytes(crc.command_text(sys.executable, str(script)).encode("utf-8"))
        outer = tmp_path / "outer.cmd"
        outer.write_text('@echo off\ncall "%s" status "two words"\nexit /b %%errorlevel%%\n' % batch)
        call = {"cmd": ["cmd.exe", "/d", "/c", str(batch), "status", "two words"],
                "powershell": ["powershell.exe", "-NoProfile", "-Command",
                               "& '%s' status 'two words'; exit $LASTEXITCODE" % batch],
                "another batch file": ["cmd.exe", "/d", "/c", str(outer)]}[shell]
        done = subprocess.run(call, capture_output=True, timeout=60)
        assert (done.returncode, done.stderr) == (2, b""), (done.returncode, done.stdout, done.stderr)
        assert done.stdout.decode().strip() == "['status', 'two words']"


class TestWhatAProgramSaysIsReadAsUtf8:
    """git, claude and codex print UTF-8 on every computer. Read in Windows'
    own code page, a letter it does not have (the "Ł" of C:\\Users\\Łukasz)
    ended the whole read (2026-12-25 review)."""

    #: Asked for numbers and plain words only, or on a Mac or Linux alone.
    PLAIN = {"lsof", "ps", "pgrep", "netstat", "launchctl", "osascript", "open", "ipconfig",
             "candidate", "SIPS"}

    def _reads(self):
        import ast
        for name in sorted(os.listdir(_ROOT)):
            # The codex_*.py files are the other lane's (#1117).
            if (not name.endswith(".py") or "_test" in name
                    or name.startswith(("test", "e2e_", "render", "conftest", "codex_", "ci_", "ping", "bridge_install",
                                        "shapes_seen", "which_road"))):
                continue
            with open(os.path.join(_ROOT, name), encoding="utf-8") as handle:
                tree = ast.parse(handle.read())
            for call in ast.walk(tree):
                if (isinstance(call, ast.Call) and getattr(call.func, "attr", "") in ("run", "Popen")
                        and call.args):
                    given = {word.arg for word in call.keywords}
                    if given & {"text", "universal_newlines"}:
                        yield name, call, given

    def test_every_read_says_which_letters_it_expects(self):
        seen, bare = 0, []
        for name, call, given in self._reads():
            seen += 1
            words = call.args[0]
            while hasattr(words, "left"):              # ["open"] + more
                words = words.left
            first = getattr(words, "elts", [words])[0]
            program = getattr(first, "value", None) if hasattr(first, "value") else getattr(first, "id", "")
            if "encoding" not in given and "errors" not in given and program not in self.PLAIN:
                bare.append("%s:%d %s" % (name, call.lineno, program))
        assert seen > 5 and bare == []             # some were found, and each says it

    def test_a_remote_with_odd_letters_does_not_end_the_session_list(self, tmp_path):
        """repo_slug promises never to raise, and the list asks it for
        every session."""
        done = subprocess.run(["git", "init", "-q", str(tmp_path)], capture_output=True)
        assert done.returncode == 0
        with open(str(tmp_path / ".git" / "config"), "ab") as handle:
            handle.write(b'[remote "origin"]\n\turl = https://example.com/\xc5\x81\x81/shop.git\n')
        assert watch_dashboard.repo_slug(str(tmp_path)).endswith("/shop")


class TestCodexTrustIsReadOnWindows:
    """Codex keeps a hook's trust under its hooks.json path. On Windows that
    path is escaped in config.toml, and a hook the person had trusted kept
    reading as untrusted (2026-12-22, a real Codex 0.179 terminal)."""

    @pytest.mark.parametrize("windows", [True, False])
    @pytest.mark.parametrize("written", [
        r'"C:\\Users\\me\\.codex\\hooks.json:permission_request:0:0"',
        r"'C:\Users\me\.codex\hooks.json:permission_request:0:0'"])
    def test_the_escaped_path_is_the_same_path(self, monkeypatch, windows, written):
        monkeypatch.setattr(crc._host, "native_windows", lambda: windows)
        ours = crc._same_path_text(r"C:\Users\me/.codex\hooks.json:permission_request:0:0")
        assert (crc._hook_state_key("[hooks.state.%s]" % written) == ours) is windows

    def test_another_table_is_no_trust(self):
        assert crc._hook_state_key("[hooks.state]") is None
        assert crc._hook_state_key('[projects."/x"]') is None


class TestCodexTrustReadsWhatCodexWrites:
    """The whole answer, on a hooks.json and a config.toml as Codex itself
    leaves them (its own hooks/list agreed, Codex 0.179, 2026-12-22)."""

    def _wired(self, tmp_path, monkeypatch, home=None):
        real = tmp_path / "codex"
        real.mkdir()
        monkeypatch.setenv("CODEX_HOME", str(home or real))
        handler = {"type": "command", "timeout": 600,
                   "command": "python3 /x/ClaudeRiskClassifier.py --agent codex"}
        (real / "hooks.json").write_text(json.dumps(
            {"hooks": {"PermissionRequest": [{"matcher": "*", "hooks": [handler]}]}}))
        key = os.path.join(os.path.realpath(str(real)), "hooks.json") + ":permission_request:0:0"
        return real / "config.toml", key, crc._codex_hook_hash("permission_request", "*", handler)

    @staticmethod
    def _table(key, *lines):
        return "[hooks.state.%s]\n%s\n" % (json.dumps(key), "\n".join(lines))

    def test_a_trusted_hook_is_trusted(self, tmp_path, monkeypatch):
        config, key, current = self._wired(tmp_path, monkeypatch)
        config.write_text(self._table(key, 'trusted_hash = "%s"' % current))
        assert crc.codex_hook_trusted() is True

    def test_a_trusted_hook_is_trusted_on_windows(self, tmp_path, monkeypatch):
        """Ours is spelled with a forward slash, Codex's with backslashes."""
        config, key, current = self._wired(tmp_path, monkeypatch)
        monkeypatch.setattr(crc._host, "native_windows", lambda: True)
        config.write_text(self._table(key.replace("/", "\\"), 'trusted_hash = "%s"' % current))
        assert crc.codex_hook_trusted() is True

    def test_a_hook_switched_off_in_codex_is_not_trusted(self, tmp_path, monkeypatch):
        """Codex keeps the hash and adds enabled = false, and runs nothing."""
        config, key, current = self._wired(tmp_path, monkeypatch)
        config.write_text(self._table(key, 'trusted_hash = "%s"' % current, "enabled = false"))
        assert crc.codex_hook_trusted() is False
        config.write_text(self._table(key, 'trusted_hash = "%s"' % current, "enabled = true"))
        assert crc.codex_hook_trusted() is True

    def test_the_plugins_hook_switched_off_is_not_trusted(self, tmp_path, monkeypatch):
        monkeypatch.setenv("CODEX_HOME", str(tmp_path))
        plugin = '[plugins."%s"]\nenabled = true\n' % crc.CODEX_PLUGIN
        lines = ['trusted_hash = "a"', 'trusted_content_hash = "b"']
        config = tmp_path / "config.toml"
        config.write_text(plugin + self._table(crc.CODEX_PLUGIN_HOOK_KEY, *lines))
        assert crc.codex_hook_trusted() is True
        config.write_text(plugin + self._table(crc.CODEX_PLUGIN_HOOK_KEY, *(lines + ["enabled = false"])))
        assert crc.codex_hook_trusted() is False

    def test_a_folder_reached_through_a_link_is_the_real_one(self, tmp_path, monkeypatch):
        """Codex follows a link in CODEX_HOME before it writes the key."""
        link = tmp_path / "link"
        try:
            link.symlink_to(tmp_path / "codex", target_is_directory=True)
        except OSError:
            pytest.skip("this computer allows no links")
        config, key, current = self._wired(tmp_path, monkeypatch, home=link)
        config.write_text(self._table(key, 'trusted_hash = "%s"' % current))
        assert crc.codex_hook_trusted() is True
