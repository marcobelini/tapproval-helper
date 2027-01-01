# -*- coding: utf-8 -*-
"""What the helper's topic test files share: imports, helpers and the
autouse fixtures that keep every test off the owner's real files, relay and
simulators.

Until 2026-12-18 the suite was one file, test_claude_risk_classifier.py.
It was split by topic (#1117) and each file starts with
``from tests_common import *``, which hands it this whole namespace,
underscored names included, as the one file had. The fixtures live here
rather than in conftest.py so they reach exactly the tests they reached
before, and not the other test files beside them.
"""

import ast
import importlib.util
import base64
import io
import hashlib
import json
import os
import plistlib
import socket
from pathlib import Path
import glob
import re
import shlex
import signal
import stat
import shutil
import subprocess
import sys
import tempfile
import sysconfig
import time

import pytest

import json as _json
import threading
import urllib.error
import uuid
import urllib.request
from unittest import mock

import bridge_install
import crash_report
import watch_permission_tool as wpt
import relay_network
import relay_state
import relay_tunnel
import risk_reading
import watch_relay
import watch_dashboard
import tapproval_wire

import ClaudeRiskClassifier as crc
from ClaudeRiskClassifier import Risk

# No test, and no thread a test leaves running, finds the real cloudflared:
# started, it opens a public address to this computer and stays running after
# the suite. Set here for the whole run, because a fixture is off between two
# tests, which is when a thread's turn can come (2026-12-30).
find_cloudflared = relay_tunnel._cloudflared
relay_tunnel._cloudflared = lambda: None
# Nor does any of them see, and so stop, the real relay's running tunnel.
relay_tunnel._tunnel_pids = lambda port: []

# serve_forever() checks for shutdown every poll_interval; the default is
# half a second, and shutdown() blocks until that check comes round. With
# fifty-odd relay tests that is ~27 s of the suite spent waiting for a
# server to notice it was told to stop. Nothing observable changes.
_POLL = 0.02


_HOOKS = threading.excepthook, sys.excepthook
_LAST_TEST = [None]


def _no_since(conditions):
    """Conditions without the time each was first noted, which no test of
    their words or tone has a reason to pin."""
    return [{k: v for k, v in c.items() if k != "since"} for c in conditions]


def _crash_hooks_put_back(test):
    """Put back the excepthooks the suite started with; fail, naming
    ``test``, if they had been changed."""
    left = (threading.excepthook, sys.excepthook) != _HOOKS
    threading.excepthook, sys.excepthook = _HOOKS
    if left:
        pytest.fail("%s left the relay's crash hooks installed; patch "
                    "install_crash_reporting or both excepthooks" % test)


@pytest.fixture(autouse=True)
def _no_crash_hooks_left_behind(request):
    """A test that runs the relay's main() installs its crash hooks, and
    they outlive the test: every later thread that dies — test_codex_approvals'
    fake sockets among them — then writes into the owner's real crash log,
    where the desk counted six such "Empty" crashes as the helper's own
    (2026-10-30). Checked as the next test starts, because only then has
    every monkeypatch of the last one been undone."""
    blamed, _LAST_TEST[0] = _LAST_TEST[0], request.node.nodeid
    _crash_hooks_put_back(blamed)
    yield


@pytest.fixture(autouse=True, scope="module")
def _no_crash_hooks_left_at_the_end():
    """The same for the file's last test, which has no next one here."""
    yield
    _crash_hooks_put_back(_LAST_TEST[0])


@pytest.fixture(autouse=True)
def _no_real_simulator_turn(tmp_path, monkeypatch):
    """The turn on this Mac's simulators (WatchApp/sim-turn.sh) is one lock
    for every run on the Mac, CI's and Tapmerge's included. A test that runs
    a script which takes it gets a folder of its own, or the suite would
    wait behind a real run, and a real run behind the suite."""
    monkeypatch.setenv("SIM_TURN_DIR", str(tmp_path / "sim-turn"))


@pytest.fixture(autouse=True)
def _no_leftover_conditions():
    """The relay's condition registry is module-wide, like SITE_RULES: a
    condition left behind by one test would make the next pass for the
    wrong reason. Cleared around every test, once, here — two classes
    used to carry their own copy, one of them rebinding the dict out
    from under the lock that guards it."""
    relay_state._CONDITIONS.clear()
    yield
    relay_state._CONDITIONS.clear()


def _serve(server):
    """Run a test relay on a daemon thread; returns the thread. The one
    place the poll interval is set — thirteen call sites each carried
    the lambda, which is how a tuning knob gets missed at one of them."""
    thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=_POLL),
                              daemon=True)
    thread.start()
    return thread


def _set_home(monkeypatch, path):
    """The home folder for this test, on every host: Windows' expanduser
    reads USERPROFILE and never HOME."""
    monkeypatch.setenv("HOME", str(path))
    monkeypatch.setenv("USERPROFILE", str(path))


def _owner_only(path, mode=0o600):
    """Readable by this user alone. On macOS and Linux that is exactly
    ``mode``; on Windows a mode says nothing about other users, so the
    grants are read instead (tapproval_host.owner_only)."""
    import tapproval_host
    if tapproval_host.native_windows():
        # Says what it read when it fails: the grants are not visible otherwise.
        assert tapproval_host.owner_only(str(path)) is True, (
            str(path), tapproval_host._windows_dacl(str(path)),
            tapproval_host._windows_user_sid())
        return True
    return os.stat(path).st_mode & 0o777 == mode


def _mode_chmod_gives(folder, mode):
    """What a chmod to ``mode`` reads back as here: itself on POSIX, and
    on Windows only the read-only bit, so 0o666."""
    probe = os.path.join(str(folder), ".mode-probe")
    with open(probe, "w"):
        pass
    os.chmod(probe, mode)
    try:
        return oct(os.stat(probe).st_mode & 0o777)
    finally:
        os.unlink(probe)


# What a Windows test run cannot run: install.sh, uninstall.sh and their
# kin are the macOS and Linux installers (Windows has install.ps1, whose
# round trip e2e_host_roundtrip.py makes), and there "bash" can name WSL.
posix_scripts = pytest.mark.skipif(
    os.name == "nt", reason="a POSIX installer script; Windows runs install.ps1")
_BASH = shutil.which("bash") or "bash"


@pytest.fixture
def _mac_uid(monkeypatch):
    """launchd's gui/<uid> domain, for the Mac-only tests on a host
    without uids: a fake stands in where os.getuid does not exist."""
    if not hasattr(os, "getuid"):
        monkeypatch.setattr(os, "getuid", lambda: 501, raising=False)


def _wait_until(predicate, timeout=5.0, interval=0.02, what=None):
    """Poll ``predicate`` until it returns something truthy; return that.

    The one way a test waits for another thread, a server or a file: it
    returns the moment the condition holds, where a fixed sleep always
    costs its full length and still guesses wrong on a loaded runner. On
    timeout it fails the test and says what it was waiting for — a
    hand-rolled loop that ran out used to fall through to an IndexError
    two lines later. A sleep whose point is that time passes (a window, a
    probe clock) is not a wait and does not belong here."""
    deadline = time.monotonic() + timeout
    while True:
        value = predicate()
        if value:
            return value
        if time.monotonic() >= deadline:
            pytest.fail("waited %.1f s for %s, and it never came"
                        % (timeout, what or getattr(predicate, "__name__", "a condition")))
        time.sleep(interval)


def _behavior(payload):
    """What Claude Code will actually do with a hook response.

    Accepts the whole response or just its hookSpecificOutput block.
    Returns "allow", "deny", or "escalate" — escalate being the *absence*
    of a decision, which is how the question is left with the human.
    The CLI validates the shape: a bare string is rejected outright, and
    a rejected hook is non-blocking, so the old string form silently did
    nothing at all.
    """
    out = payload.get("hookSpecificOutput", payload)
    decision = out.get("decision")
    return decision.get("behavior") if isinstance(decision, dict) else "escalate"


def _decision_message(payload):
    out = payload.get("hookSpecificOutput", payload)
    decision = out.get("decision")
    return decision.get("message", "") if isinstance(decision, dict) else ""



@pytest.fixture(autouse=True)
def _no_real_self_update(tmp_path, monkeypatch):
    """No test may run `git pull` on the working tree.

    The SessionStart hook fast-forwards a git install on its way past, and
    this repository is one — so without this the suite pulled the very
    checkout it was testing. It also made an unrelated test order-dependent:
    the first test to run wrote the daily stamp, and every test after it
    silently skipped the update. Point the stamp somewhere disposable and
    mark it fresh, so the "asked recently" branch short-circuits before any
    subprocess is reached. Tests that mean to exercise the update override
    this themselves.
    """
    stamp = tmp_path / "last-update"
    stamp.write_text("now", encoding="utf-8")
    # The env var reaches subprocesses; the attribute covers in-process calls
    # made before a subprocess re-imports the module.
    monkeypatch.setenv("TAPPROVAL_UPDATE_STAMP", str(stamp))
    monkeypatch.setattr(watch_relay, "_UPDATE_STAMP", str(stamp))


@pytest.fixture(autouse=True)
def _no_real_wrist_briefings(tmp_path, monkeypatch):
    """No test may mark a session as briefed in the real helper's folder:
    the live relay would then send that session the words alone."""
    monkeypatch.setenv("TAPPROVAL_WRIST_BRIEFED_DIR", str(tmp_path / "wrist-briefed"))
    monkeypatch.setattr(watch_relay, "WRIST_BRIEFED_DIR", str(tmp_path / "wrist-briefed"))
    monkeypatch.setattr(crc, "WRIST_BRIEFED_DIR", str(tmp_path / "wrist-briefed"))
    # Nor write down or take messages in the real relay's list (2026-12-02).
    monkeypatch.setenv("TAPPROVAL_WRIST_SENT_DIR", str(tmp_path / "wrist-sent"))
    monkeypatch.setattr(watch_relay, "WRIST_SENT_DIR", str(tmp_path / "wrist-sent"))
    monkeypatch.setattr(crc, "WRIST_SENT_DIR", str(tmp_path / "wrist-sent"))
    # Nor read the real settings or the plugin beside this copy for the
    # seal gate (2026-12-02).
    monkeypatch.setattr(watch_relay, "GATE_PLACES", [str(tmp_path / "no-hooks.json")])


@pytest.fixture(autouse=True)
def _no_real_tunnel_record(tmp_path, monkeypatch):
    """No test may write the real relay's tunnel record or log.

    The record is how the next relay adopts the running tunnel and keeps
    the travel address. On 2026-10-01 it held a test's fake (pid 5151) on
    the owner's Mac, where CI runs too, and three restarts in a row minted
    new addresses. Tests that mean to use these files point them
    somewhere of their own on top of this.
    """
    monkeypatch.setenv("TAPPROVAL_TUNNEL_STATE", str(tmp_path / "tunnel.json"))
    monkeypatch.setattr(relay_tunnel, "TUNNEL_STATE", str(tmp_path / "tunnel.json"))
    monkeypatch.setattr(relay_tunnel, "TUNNEL_LOG", str(tmp_path / "tunnel.log"))
    # Nor ask the internet whether this computer is on it.
    monkeypatch.setattr(relay_tunnel, "_computer_online", lambda: True)


@pytest.fixture(autouse=True)
def _no_live_relay(monkeypatch):
    """No test may ask the relay this computer really runs. ``--status``
    does: fourteen tests read the owner's live one, most of them signed
    with its real key, and then its away address over the internet
    (2026-12-25). Refused here, as on a computer with no relay running."""
    connect = socket.create_connection

    def unless_live(address, *args, **kwargs):
        if address[1] == crc.RELAY_PORT:
            raise ConnectionRefusedError("a test asked for the live relay")
        return connect(address, *args, **kwargs)
    monkeypatch.setattr(socket, "create_connection", unless_live)


@pytest.fixture(autouse=True)
def _no_real_release_check(monkeypatch):
    """No test, and no relay a test starts, asks GitHub for the newest
    helper: a worktree has no .git directory, so its relay would."""
    monkeypatch.setenv("TAPPROVAL_RELEASES_URL", "")
    monkeypatch.setattr(watch_relay, "RELEASES_URL", "")


@pytest.fixture(autouse=True)
def _no_real_claude_config(tmp_path, monkeypatch):
    """No test may write Claude Code's own config: starting a session in a
    folder it has never trusted records the trust there (#942's gap).
    Each test gets an empty one of its own."""
    config = tmp_path / "claude.json"
    config.write_text("{}", encoding="utf-8")
    monkeypatch.setenv("TAPPROVAL_CLAUDE_CONFIG", str(config))
    monkeypatch.setattr(watch_relay, "CLAUDE_CONFIG", str(config))


# Every module-level cache or memo in the relay and the dashboard, found
# by name, so a new one is covered the day it is added rather than the
# day it leaks. Seven were never reset by any test until 2026-10-17
# (_SKILLS_CACHE, _TAILSCALE_CACHE, _RECAP_CACHE…), and #362 showed what
# a test's value surviving into the real world costs.
_CACHE_NAME = re.compile(r"^_[A-Z_]*(CACHE|MEMO)$")


def _module_caches(module):
    return {name: value for name, value in vars(module).items() if _CACHE_NAME.match(name)}


# The product files that hold a cache; the test of this looks for others.
CACHED_MODULES = (watch_relay, relay_network, watch_dashboard)


def _reset_module_caches(monkeypatch, modules=CACHED_MODULES):
    """Give each cache a fresh, empty value of its own kind for this test;
    monkeypatch puts the originals back after. A kind it does not know is
    an error, not a skip: a cache left alone is the leak this prevents."""
    for module in modules:
        for name, value in _module_caches(module).items():
            if isinstance(value, dict):
                monkeypatch.setattr(module, name, type(value)())
            elif isinstance(value, tuple):
                monkeypatch.setattr(module, name, (None,) * len(value))
            else:
                raise TypeError("%s.%s is a %s: teach _reset_module_caches to empty it"
                                % (module.__name__, name, type(value).__name__))


@pytest.fixture(autouse=True)
def _fresh_module_caches(monkeypatch):
    _reset_module_caches(monkeypatch)
    # The live travel listener, which _start_tunnel records and nothing
    # undoes: its secret then replaced the one a later test passed to
    # start_tunnel. Hidden while those tests ran first in one file; the
    # split by topic ran them later (#1117, 2026-12-18).
    monkeypatch.setattr(relay_tunnel, "_TUNNEL_HANDLER", None)


@pytest.fixture
def settings(tmp_path, monkeypatch):
    """The throwaway settings.json every test already has, as a Path.

    The isolation itself — no ambient wrist-approval settings, and the
    file and audit log pointed at a throwaway — is `_no_ambient_policy`,
    which runs for every test whether it asks or not. This fixture only
    hands the installer tests the path so they can read it back.
    """
    return Path(os.environ["CLAUDE_SETTINGS_PATH"])


@pytest.fixture
def fresh_auth(tmp_path, monkeypatch):
    """A real Auth on a throwaway path. Two suites used to assemble one with Auth.__new__
    and ten hand-set private fields — every new field on Auth then had to
    be added in both places, and a handler thread crashed when it was
    not. The real initialiser cannot get out of step with itself."""
    auth = watch_relay.Auth(path=str(tmp_path / "auth.json"))
    auth.save = lambda: None
    return auth


def _known_watch(auth):
    """The fixture's one paired watch: fixed secrets the tests can type."""
    auth.tunnel_secret = "tunnelsecret"
    auth.bootstrap = "bootstraptoken"
    auth.devices = [{"id": "w1", "token": "devicetoken",
                     "label": "Watch", "issued": 0, "last_seen": 0,
                     "source": "test"}]
    auth.paired_ever = True
    auth.close_window()
    return auth


# The real one, kept before any fixture stubs it: the tests about signing
# in are the tests that must run it.
_REAL_SIGNED_IN = watch_relay.signed_in
_REAL_ASK_OWNER_TO_PAIR = watch_relay.ask_owner_to_pair


def _watch_present(queue):
    """What /health's watch_seen_seconds_ago means to the wrist: seen
    within WATCH_PRESENT_SECONDS. The queue used to carry this as a
    method nothing in production called."""
    seen = queue.watch_seen_seconds_ago()
    return seen is not None and seen <= queue.WATCH_PRESENT_SECONDS


# How long a test client waits for a test relay's answer. The wait ends the
# moment the answer comes, so only a broken relay ever spends it all; five
# seconds failed relays that did nothing wrong on a loaded Mac (#1066).
PATIENCE = 60


def relay_call(url, token=None, method="GET", body=None):
    """One HTTP call to a test relay: (status, parsed body). An HTTP
    error is an answer here, not an exception."""
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Tapproval-Token"] = token
    data = json.dumps(body or {}).encode() if method == "POST" else None
    request = urllib.request.Request(url, data=data, headers=headers,
                                     method=method)
    try:
        with urllib.request.urlopen(request, timeout=PATIENCE) as reply:
            return reply.status, _json.loads(reply.read().decode())
    except urllib.error.HTTPError as error:
        try:
            return error.code, _json.loads(error.read().decode())
        except Exception:
            return error.code, {}



def signed_call(url, key, body=None, method="POST"):
    """One call signed v2 with ``key``, as the hook signs /card: (status,
    parsed body, raw body, nonce, the reply's X-Tapproval-Proof2)."""
    import uuid
    from urllib.parse import urlsplit
    data = json.dumps(body or {}).encode()
    stamp, nonce = int(time.time()), uuid.uuid4().hex
    split = urlsplit(url)
    mac = watch_relay.sign_request(key, method, split.path, stamp, nonce, data,
                                   query=split.query)
    request = urllib.request.Request(url, data=data, method=method, headers={
        "Content-Type": "application/json",
        "X-Tapproval-Signature": "v2 %d %s %s" % (stamp, nonce, mac)})
    try:
        # PATIENCE, as relay_call: five seconds failed healthy relays on a
        # loaded Mac (#1066), and the cure had reached only that helper.
        with urllib.request.urlopen(request, timeout=PATIENCE) as reply:
            raw, status, headers = reply.read(), reply.status, reply.headers
    except urllib.error.HTTPError as error:
        raw, status, headers = error.read(), error.code, error.headers
    try:
        parsed = _json.loads(raw.decode())
    except ValueError:
        parsed = {}
    return status, parsed, raw, nonce, headers.get("X-Tapproval-Proof2")


@pytest.fixture(autouse=True)
def _no_real_home_files(tmp_path, monkeypatch):
    """No test may read or write the owner's own Tapproval files.

    Found 2026-09-17: the real crash log held 57 copies of one test's
    "decode failed: /sessions", a test created the real pairing file with
    fresh secrets when it was missing, and the say and relay logs were
    written on every run. Each path is fixed at import, so HOME alone
    would not have redirected them.
    """
    home = tmp_path / "home-files"
    home.mkdir()
    monkeypatch.setattr(crash_report, "CRASH_LOG", str(home / "crashes.jsonl"))
    monkeypatch.setattr(crash_report, "KEY_FILE", str(home / "no-resend-key"))
    crash_report._reset_for_tests()
    monkeypatch.setattr(watch_relay, "AUTH_FILE", str(home / "auth.json"))
    # The hook signs each card with that same file's key: the suite's own,
    # never the owner's (the env var reaches a hook run as a subprocess).
    monkeypatch.setattr(crc, "AUTH_FILE", str(home / "auth.json"))
    monkeypatch.setenv("CLAUDE_RISK_AUTH_FILE", str(home / "auth.json"))
    monkeypatch.setattr(watch_relay, "RELAY_LOG", str(home / "relay.log"))
    monkeypatch.setattr(watch_relay, "SAY_LOG", str(home / "say.log"))
    # The folder the helper keeps its files in, and the home folder they
    # once lay loose in: a relay a test starts makes the one and moves out
    # of the other.
    for module in (relay_state, watch_relay):       # both read them (#717)
        monkeypatch.setattr(module, "TAPPROVAL_DIR", str(home / "tapproval"))
        monkeypatch.setattr(module, "LEGACY_HOME", str(home / "loose"))
    # And no test may read the owner's own Claude Code transcripts. Routes
    # that list sessions walked ~/.claude/projects — on this machine a
    # 97 MB transcript among them — so a routing test could time out
    # because of what the owner had been working on. A test's world is
    # its tmp_path; one that wants transcripts writes them there.
    projects = home / "projects"
    projects.mkdir()
    monkeypatch.setattr(watch_dashboard, "CLAUDE_PROJECTS", str(projects))
    sessions = home / "sessions"
    sessions.mkdir()
    monkeypatch.setattr(watch_dashboard, "CLAUDE_SESSIONS", str(sessions))
    # Nor the owner's code folders: with no transcripts, the projects
    # picker falls back to ~/Developer and its kin, and a test's empty
    # world must not fill up with his repositories.
    monkeypatch.setattr(watch_relay, "FIRST_SESSION_HOME", str(home / "home"))
    # And no test asks the real CLI whether it is signed in: /health does
    # that now, so a routing test would otherwise start a subprocess — and
    # one such test asserts that nothing was spawned at all. The tests
    # about signing in put the real function back.
    monkeypatch.setattr(watch_relay, "_SIGNIN", {"at": 0.0, "in": None})
    monkeypatch.setattr(watch_relay, "signed_in", lambda *a, **k: None)
    # A limited pass in this computer's own shell profile would make the
    # tests about signing in ask the real CLI a second time.
    monkeypatch.delenv(watch_relay.LIMITED_PASS, raising=False)
    # A send remembered by one test must not be answered as a repeat in
    # the next.
    monkeypatch.setattr(watch_relay, "_RECENT_SENDS", {})


@pytest.fixture(autouse=True)
def _the_watch_shows_forms(monkeypatch):
    """The suite's hook asks a watch that shows question forms; what an
    older one gets is test_older_watch.py's."""
    monkeypatch.setattr(crc, "_watches_show_forms", lambda policy: True)


@pytest.fixture(autouse=True)
def _no_real_bridge(tmp_path, monkeypatch):
    """Whether this Mac has the iCloud bridge installed decides whether the
    network pairing door opens. Tests say which world they are in; the
    default is a machine without it, where the door is the only way in."""
    monkeypatch.setattr(watch_relay, "_BRIDGE_ICLOUD", None)
    # And the installer (route B): its home, its login job and its pin are
    # temporary, launchd is never touched (an overridden agent path turns
    # it off), and no command it runs reaches the real system. A repository
    # that pins a bridge must not make the suite download it.
    home = tmp_path / "bridge-home"
    monkeypatch.setenv("TAPPROVAL_BRIDGE_DIR", str(home))
    monkeypatch.setenv("TAPPROVAL_BRIDGE_LEGACY_DIR", str(tmp_path / "legacy-bridge-home"))
    monkeypatch.setenv("TAPPROVAL_BRIDGE_AGENT_PATH",
                       str(tmp_path / "com.tapproval.bridge.plist"))
    monkeypatch.setenv("TAPPROVAL_BRIDGE_PIN", str(tmp_path / "no-bridge.json"))
    # The file that hands the relay's wake-up to the bridge: never the real one.
    monkeypatch.setenv("TAPPROVAL_RELAY_START", str(tmp_path / "relay-start.json"))

    def no_commands(command, timeout=60):
        raise AssertionError("a test ran %r for real" % (command,))
    monkeypatch.setattr(bridge_install, "RUN", no_commands)


@pytest.fixture(autouse=True)
def _no_real_pairing_dialog(monkeypatch):
    """No test may put "Allow a watch to pair?" on the screen of the Mac
    running the suite. The default answer is no, the safe one; tests about
    the question say which answer they want."""
    monkeypatch.setattr(watch_relay, "ask_owner_to_pair", lambda client_ip: False)


@pytest.fixture(autouse=True)
def _no_real_codex(tmp_path, monkeypatch):
    """No test may read or write the owner's real ~/.codex. The first run
    of the Codex installer's tests, before this existed, wrote our hook
    into it and left five backups (2026-10-04). The default world is a
    machine without Codex; tests that are about Codex create the folder."""
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "no-codex"))
    # Activity now reads conversation history too, including closed sessions.
    monkeypatch.setattr(watch_dashboard, "CLAUDE_PROJECTS", str(tmp_path / "no-projects"))


@pytest.fixture(autouse=True)
def _no_real_launch_agent(tmp_path, monkeypatch):
    """No test may ever touch the real LaunchAgents dir or launchctl —
    same isolation rule as CLAUDE_SETTINGS_PATH."""
    monkeypatch.setenv("CLAUDE_LAUNCH_AGENT_PATH",
                       str(tmp_path / "com.tapproval.relay.plist"))
    monkeypatch.setattr(crc, "_launchctl", lambda *args: None)


@pytest.fixture(autouse=True)
def _no_real_short_command(monkeypatch):
    """No test may put a ``tapproval`` command on this machine's PATH: empty
    means nowhere. A test that wants one names a folder of its own."""
    monkeypatch.setenv("TAPPROVAL_COMMAND_DIR", "")


@pytest.fixture(autouse=True)
def _temporary_projects_count(monkeypatch):
    """The suite's projects live in a temporary folder, which on Linux is
    under /tmp — the very place the projects picker leaves out. Tests that
    are about that rule set SCRATCH_ROOTS themselves."""
    monkeypatch.setattr(watch_relay, "SCRATCH_ROOTS", ())


@pytest.fixture(autouse=True)
def _no_ambient_policy(tmp_path, monkeypatch):
    """Every test starts from the machine CI has: no wrist-approval
    settings in the environment, and the settings file and audit log
    pointed at a throwaway.

    Twenty-two tests set CLAUDE_SETTINGS_PATH by hand and none of them
    cleared CLAUDE_RISK_MODE — so the same test could pass on a machine
    with enforce mode exported and fail on a fresh checkout, which is
    precisely what the `settings` fixture's docstring warned about, in
    the tests that did not use it. CLAUDE_RISK_AUTO_ALLOW was cleared by
    nothing at all: an exported threshold would have changed what a
    classifier test observed. One autouse fixture is the isolation rule
    itself; a test that wants a mode sets it, after this has run, and
    gets exactly that mode and nothing ambient underneath.

    The two paths are defaults, not overrides: a test that names its own
    settings file or audit log still wins. They exist so that a test
    which forgets can never write to ~/.claude.
    """
    for key in ("CLAUDE_RISK_MODE", "CLAUDE_RISK_RELAY", "CLAUDE_RISK_RELAY_WAIT",
                "CLAUDE_RISK_CONFIG", "CLAUDE_RISK_AUTO_ALLOW"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "settings.json"))
    monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    # Nor this computer's plugins. A Codex hook with no mode set falls back
    # to an installed plugin's hook line, which carries enforce mode and
    # the live relay's address: on a Mac with the helper installed as a
    # plugin, such a test would have asked the real wrist (2026-12-20).
    monkeypatch.setenv("CLAUDE_PLUGINS_DIR", str(tmp_path / "no-plugins"))
    monkeypatch.delenv("CLAUDE_PLUGIN_ROOT", raising=False)


def _dns_question(*asked, ident=0, flags=0, known=()):
    """A multicast-DNS query as a watch sends one."""
    import struct
    import tapproval_host as host
    name = host._dns_name
    return (struct.pack(">6H", ident, flags, len(asked), len(known), 0, 0)
            + b"".join(name(n) + struct.pack(">2H", kind, group) for n, kind, group in asked)
            + b"".join(name(n) + struct.pack(">2HIH", 12, 1, ttl, len(name(to))) + name(to)
                       for n, to, ttl in known))


def _dns_records(packet):
    """(id, flags, [(labels, type, group, ttl, data)]) of an answer."""
    import struct
    import tapproval_host as host
    ident, flags, asked, count, _, _ = struct.unpack(">6H", packet[:12])
    at, out = 12, []
    for _ in range(asked):
        at = host._dns_read_name(packet, at)[1] + 4
    for _ in range(count):
        labels, at = host._dns_read_name(packet, at)
        kind, group, ttl, size = struct.unpack(">2HIH", packet[at:at + 10])
        out.append((labels, kind, group, ttl, packet[at + 10:at + 10 + size]))
        at += 10 + size
    assert at == len(packet), "bytes left over"
    return ident, flags, out



def _write_transcript(tmp_path, folder, name, lines):
    """The one way tests write a fake Claude transcript."""
    pdir = tmp_path / folder
    pdir.mkdir(parents=True, exist_ok=True)
    path = pdir / name
    path.write_text(
        "\n".join(line if isinstance(line, str) else json.dumps(line)
                   for line in lines) + "\n",
        encoding="utf-8")
    return path
def _fake_cloudflared(monkeypatch, url, calls=None):
    """Stand-in for starting cloudflared: it writes its address banner into
    the file descriptor the relay handed it as stderr, as the real one does,
    and records how it was started."""
    import tempfile
    log = os.path.join(tempfile.mkdtemp(), "tunnel.log")
    monkeypatch.setattr(relay_tunnel, "TUNNEL_LOG", log)

    class Proc:
        pid = 5151

        def poll(self):
            return None

    def popen(args, **kwargs):
        if calls is not None:
            calls.append(kwargs)
        fd = kwargs.get("stderr")
        if isinstance(fd, int) and fd >= 0:
            os.write(fd, ("INF starting\nINF |  %s  |\n" % url).encode())
        return Proc()
    monkeypatch.setattr(watch_relay.subprocess, "Popen", popen)


def _signing_vectors():
    path = os.path.join(_ROOT, "WatchApp", "Shared", "signing-vectors.json")
    if not os.path.isfile(path):
        pytest.skip("no watch app in this layout")
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _no_cryptokit(tmp_path):
    """Why a test that compiles RelaySigning.swift must skip, or None.
    Linux and Windows can have swiftc without Apple's CryptoKit: GitHub's
    ubuntu runner does, and both signing tests failed there on 2026-10-30
    with "no such module 'CryptoKit'". Only that exact refusal skips; any
    other compiler failure is left for the test itself to report."""
    import shutil
    import subprocess
    if not shutil.which("swiftc"):
        return "no Swift compiler on this machine"
    probe = tmp_path / "cryptokit_probe.swift"
    probe.write_text("import CryptoKit\n")
    tried = subprocess.run(["swiftc", "-typecheck", str(probe)],
                           capture_output=True, text=True, timeout=300)
    if tried.returncode and "no such module 'CryptoKit'" in tried.stderr:
        return "this Swift has no CryptoKit (it is Apple's)"
    return None


@pytest.fixture
def live_relay():
    """One live relay on a random loopback port, watch already present.

    Shared by every hook-through-relay test so the env handling and the
    server teardown cannot drift apart between copies."""
    queue = watch_relay.CardQueue()
    server, _ = watch_relay.serve("127.0.0.1", 0, queue=queue, auth=watch_relay.Auth())
    _serve(server)
    queue.pending(from_watch=True)
    yield server.server_address[1], queue
    server.shutdown()
    server.server_close()


# ---------------------------------------------------------------------------
# The plugin path
#
# `/plugin install` registers the hooks from the plugin's own manifest and
# writes nothing to settings.json. Nothing here had ever opened a file under
# helper/, which is how the manifest once shipped a 3600-second wait while the
# installer wrote 86400 — the card really did expire after an hour, and the
# tests stayed green.

_ROOT = os.path.dirname(os.path.abspath(crc.__file__))
# helper/ in the product repo; the same files sit at the root of the public
# repo the sync script produces, and this suite runs there too.
HELPER_DIR = (os.path.join(_ROOT, "helper")
              if os.path.isdir(os.path.join(_ROOT, "helper")) else _ROOT)


def _helper_manifest(*parts):
    with open(os.path.join(HELPER_DIR, *parts), encoding="utf-8") as handle:
        return json.load(handle)


def _wcag_ratio(a, b):
    """WCAG 2 contrast between two sRGB colours (0–1), as Apple's label measures it."""
    def lum(rgb):
        lin = [v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4 for v in rgb]
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]
    la, lb = lum(a), lum(b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


def log_lines(path):
    with open(path, encoding="utf-8") as handle:
        return [line for line in handle if line.strip()]


_RealAuth = watch_relay.Auth


def _throwaway_auth(tmp_path):
    auth = _RealAuth(path=str(tmp_path / "auth.json"))
    auth.save = lambda: None
    return auth


def _tracked_files(root):
    """Every path git tracks under ``root``, NUL-separated so a space in a
    name cannot split it, and checked so a missing git fails the test
    rather than emptying it. Files deleted but not yet staged are
    skipped. Two tests walk the tree; this is the one walk."""
    listed = subprocess.run(["git", "-C", root, "ls-files", "-z"],
                            capture_output=True, check=True).stdout
    names = [rel for rel in listed.decode("utf-8", "replace").split("\0")
             if rel and os.path.exists(os.path.join(root, rel))]
    assert names, "git ls-files returned nothing — not a checkout?"
    return names


def _ci_files(*names):
    """The release machinery's files, or a skip.

    sync-helper.sh runs this suite in the layout it publishes, and the
    public repo gets the hook and the tests but none of the release
    tooling — no workflow, no ci-local.sh, no ci-runner.sh. Read blindly,
    fourteen tests turned that absence into fourteen failures and stopped
    a sync that was not broken.
    """
    root = os.path.dirname(os.path.abspath(__file__))
    out = []
    for name in names:
        path = os.path.join(root, name)
        if not os.path.isfile(path):
            pytest.skip("%s is not in this layout (the public repo)" % name)
        with open(path, encoding="utf-8") as handle:
            out.append(handle.read())
    return out


def _xctest_suite(name, executed, skipped, failures=0):
    """The two lines xcodebuild prints when a test class finishes."""
    tail = ("with %d test%s skipped and " % (skipped, "" if skipped == 1 else "s")
            if skipped else "with ")
    return ("Test Suite '%s' %s at 2026-10-12 10:00:00.000.\n"
            "\t Executed %d test%s, %s%d failures (0 unexpected) in 1.0 (1.0) seconds\n"
            % (name, "failed" if failures else "passed", executed,
               "" if executed == 1 else "s", tail, failures))


def _doc_paragraphs(path):
    """(first line number, text) for each paragraph of a markdown file,
    its lines joined. Prose is wrapped at about 72 columns, so a guard
    that read line by line missed "1.6.1, live" / "since 2026-10-14"
    split across two lines in CLAUDE.md. A list item, table row or
    heading starts a paragraph of its own."""
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().split("\n")
    start, chunk = 1, []
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        starts_block = stripped.startswith(("- ", "* ", "|", "#")) or re.match(r"\d+\. ", stripped)
        if not stripped or (starts_block and chunk):
            if chunk:
                yield start, " ".join(chunk)
            chunk = []
            if not stripped:
                continue
        if not chunk:
            start = number
        chunk.append(stripped)
    if chunk:
        yield start, " ".join(chunk)


def _unreported_none_returns(func):
    """Lines in `func` returning None with no note_condition before them.

    "Before" means earlier in the same block, or earlier in any block
    enclosing it — a note ahead of the `if` counts for a return inside it.
    """
    parents = {}
    for node in ast.walk(func):
        for child in ast.iter_child_nodes(node):
            parents[child] = node

    def notes(node):
        return any(isinstance(sub, ast.Call)
                   and "note_condition" in (getattr(sub.func, "id", None),
                                            getattr(sub.func, "attr", None))
                   for sub in ast.walk(node))

    def announced(stmt):
        node = stmt
        while node in parents:
            parent = parents[node]
            for field in ("body", "orelse", "finalbody"):
                block = getattr(parent, field, None)
                if isinstance(block, list) and node in block:
                    if any(notes(earlier) for earlier in block[:block.index(node)]):
                        return True
            node = parent
        return False

    lines = []
    for node in ast.walk(func):
        if not isinstance(node, ast.Return):
            continue
        if node.value is not None and not (isinstance(node.value, ast.Constant)
                                           and node.value.value is None):
            continue
        if not announced(node):
            lines.append(node.lineno)
    return lines


def _codex_plugin_fingerprint(folder):
    """One hash over the Codex plugin's files: names and contents, line
    endings folded, so a checkout on Windows reads the same."""
    import hashlib
    files = sorted(os.path.relpath(os.path.join(d, f), folder).replace(os.sep, "/")
                   for d, _dirs, names in os.walk(folder) for f in names
                   if "__pycache__" not in d and not f.endswith(".pyc"))
    digest = hashlib.sha256()
    for name in files:
        with open(os.path.join(folder, name), "rb") as handle:
            data = handle.read().replace(b"\r\n", b"\n")
        digest.update(name.encode() + b"\0" + hashlib.sha256(data).hexdigest().encode() + b"\n")
    return digest.hexdigest()


CODEX_PLUGIN_DIR = os.path.join(HELPER_DIR, "codex-plugin")


def _codex_plugin_script():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "tapproval_codex_plugin", os.path.join(CODEX_PLUGIN_DIR, "tapproval.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---- Route B: the helper installs the Mac bridge (#378) ---------------------

def _bridge_zip_pin(payload=b"pretend zip of TapprovalBridge.app", version="1.0.0",
                    **changes):
    """A pin as release-bridge.sh writes it, with its zip in bridge/ beside
    the suite's own pin file (the fixture's temporary TAPPROVAL_BRIDGE_PIN):
    the helper's layout, in a folder no real install reads."""
    root = os.path.dirname(os.environ["TAPPROVAL_BRIDGE_PIN"])
    file = "bridge/TapprovalBridge-%s.zip" % version
    os.makedirs(os.path.join(root, "bridge"), exist_ok=True)
    with open(os.path.join(root, file), "wb") as handle:
        handle.write(payload)
    pin = {"version": version, "file": file,
           "sha256": hashlib.sha256(payload).hexdigest(), "size": len(payload),
           "team": "K2RX2Y5896", "identifier": "app.tapproval.bridge",
           "path": os.path.join(root, file)}
    pin.update(changes)
    return pin


def _write_pin(pin):
    """bridge.json as the helper ships it, where the suite's pin points."""
    with open(os.environ["TAPPROVAL_BRIDGE_PIN"], "w", encoding="utf-8") as handle:
        json.dump({k: v for k, v in pin.items() if k != "path"}, handle)


# Taken before any fixture stands in for them.
_REAL_MAC_SUPPORTED = bridge_install.mac_supported


def _make_app(path, version, item_label=None):
    """A bridge bundle as the installer reads it; ``item_label`` seals a
    login item under that label, as bridges from 1.1.0 carry."""
    import plistlib
    contents = os.path.join(path, "Contents")
    os.makedirs(os.path.join(contents, "MacOS"), exist_ok=True)
    with open(os.path.join(contents, "Info.plist"), "wb") as handle:
        plistlib.dump({"CFBundleShortVersionString": version}, handle)
    if item_label:
        agents = os.path.join(contents, "Library", "LaunchAgents")
        os.makedirs(agents, exist_ok=True)
        with open(os.path.join(agents, bridge_install.SEALED_JOB), "wb") as handle:
            plistlib.dump({"Label": item_label}, handle)


# What macOS does that _FakeMac imitates, and the day somebody last saw a real
# Mac do it (#917). A fake keeps an assumption alive after Apple changes it:
# helper 1.1.80 passed its tests and failed every Mac moving from bridge
# 1.0.3. e2e_login_item.py asks the real macOS; move a date when it has.
MAC_QUIRKS = {
    "stale_enabled":
        ("enabled", "With the old job file of the same label booted out and "
         "deleted, --login-status still says this though launchd holds no job.",
         "2026-10-24"),
    "managed_by":
        ("managed_by = com.apple.xpc.ServiceManagement", "What launchctl print "
         "says of a job only when the app registered it as a login item.",
         "2026-10-24"),
}


def mac_quirk(name):
    return MAC_QUIRKS[name][0]


class _FakeMac:
    """ditto, codesign and spctl as a Developer ID, notarized bridge would
    answer them, each answer changeable to the failure a test is about."""

    def __init__(self, version="1.0.0"):
        self.version = version
        self.verify = 0
        # What the app is signed with; the requirement codesign is asked
        # to test must name exactly this, as the real one does.
        self.team, self.ident, self.developer_id = "K2RX2Y5896", "app.tapproval.bridge", True
        self.gatekeeper = (0, "x: accepted\nsource=Notarized Developer ID")
        self.ran = []
        # A bridge from 1.1.0 registering its own login item: which bundles
        # are registered, what macOS says (the user may have switched it
        # off), and whether macOS takes a registration at all.
        # Registered login items by label, as macOS keeps them: label -> bundle.
        self.registered, self.switched_off, self.refuses = {}, False, False
        self.login_calls = []
        # macOS's quirk (2026-10-24): with an old job file of the same label
        # booted out and deleted, the status still reads "enabled" though
        # launchd holds no job. A Mac moving from 1.0.3 starts this way.
        self.stale_enabled = False
        # The label the next unpacked bridge seals its login item under.
        self.item_label = None

    def _login_item(self, command):
        app = command[0].split(os.sep + os.path.join("Contents", "MacOS", ""))[0]
        action = command[1]
        self.login_calls.append((os.path.basename(app), action))
        if action == "--register" and not self.refuses:
            self.registered[bridge_install.item_label(app)] = app
        elif action == "--unregister":
            self.registered.pop(bridge_install.item_label(app), None)
            self.stale_enabled = False
        if bridge_install.item_label(app) not in self.registered:
            return 0, mac_quirk("stale_enabled") if self.stale_enabled else "not-registered"
        return 0, "requires-approval" if self.switched_off else "enabled"

    def _launchctl_print(self, command):
        label = command[2].rsplit("/", 1)[-1]
        held = set(self.registered)
        if label in held and not self.switched_off:
            return 0, "\t%s\n" % mac_quirk("managed_by")
        return 113, 'Could not find service "%s"' % label

    def __call__(self, command, timeout=60):
        self.ran.append(command[0])
        if "/Contents/MacOS/" in command[0].replace(os.sep, "/"):
            return self._login_item(command)
        if command[0] == "ditto":
            _make_app(os.path.join(command[-1], bridge_install.APP_NAME), self.version,
                      self.item_label)
            return 0, ""
        if command[:2] == ["codesign", "--verify"]:
            if self.verify:
                return self.verify, "invalid signature"
            req = command[command.index("-R") + 1]
            met = (req.startswith("=anchor apple generic")
                   and self.developer_id
                   and '[subject.OU] = "%s"' % self.team in req
                   and 'identifier "%s"' % self.ident in req)
            return (0, "") if met else (3, "failed to satisfy specified code requirement(s)")
        if command[0] == "spctl":
            return self.gatekeeper
        if command[:2] == ["launchctl", "print"]:
            return self._launchctl_print(command)     # reads only
        if command[0] == "launchctl":
            raise AssertionError("launchd must not be touched with the agent path overridden")
        raise AssertionError("unexpected command %r" % (command,))


_REAL_END_SESSION = watch_relay.end_session

# ---- the encrypted listener (#645 S4) --------------------------------------

_HAS_OPENSSL = os.path.exists("/usr/bin/openssl")


def _parses_as_json(raw):
    try:
        json.loads(raw)
    except ValueError:  # UnicodeDecodeError included
        return False
    return True


def _shared_update_child(tmp_path, mode, name):
    code = r'''
import os, pathlib, sys, time
sys.path.insert(0, sys.argv[1])
import watch_relay as w
root = pathlib.Path(sys.argv[2]); mode = sys.argv[3]; name = sys.argv[4]
w._UPDATE_STAMP = str(root / 'stamp')
w.__file__ = str(root / 'watch_relay.py')
def log(event):
    with open(root / 'events', 'a') as out:
        out.write(event + '\n')
def hold():
    log(name)
    (root / 'entered').touch()
    end = time.monotonic() + 15
    while not (root / 'release').exists():
        if time.monotonic() > end: raise RuntimeError('parent did not release test')
        time.sleep(.01)
if mode == 'schedule':
    original = w.os.path.getmtime
    def delayed(path):
        try: value = original(path)
        except OSError:
            time.sleep(.2)
            raise
        time.sleep(.2)
        return value
    w.os.path.getmtime = delayed
    w._spawn_detached = lambda *args: log('spawn')
    print('ready', flush=True)
    while not (root / 'gate').exists(): time.sleep(.005)
    w._self_update()
elif mode == 'worker':
    def pull():
        hold()
        return True
    w._pull_update = pull
    w.ensure_running = lambda **kwargs: log('replace') or 0
    w.main(['--update'])
elif mode == 'start':
    w._ensure_running = lambda **kwargs: hold() or 0
    w.ensure_running()
'''
    return subprocess.Popen([sys.executable, '-u', '-c', code,
                             str(Path(watch_relay.__file__).resolve().parent),
                             str(tmp_path), mode, name],
                            env=dict(os.environ, HOME=str(tmp_path / "home")),
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)


def _finish_shared_update(child):
    out, error = child.communicate(timeout=10)
    assert child.returncode == 0, out + error


# --------------------------------------------------------------------------
# Every host: macOS, Linux and Windows (owner, 2026-10-28)
# --------------------------------------------------------------------------

import tapproval_host  # noqa: E402


def _signing_tools_missing():
    """Why this machine cannot run the signed-update tests, or None."""
    if os.name == "nt":
        return "SSH signing is checked on macOS and Linux"
    if not shutil.which("ssh-keygen") or not shutil.which("git"):
        return "needs git and ssh-keygen"
    reply = subprocess.run(["git", "version"], capture_output=True, text=True)
    found = re.search(r"(\d+)\.(\d+)", reply.stdout)
    if not found or (int(found.group(1)), int(found.group(2))) < (2, 34):
        return "needs git 2.34 or newer"
    return None


# What `from tests_common import *` hands every test file: all of the
# above, underscored names included, as when the suite was one file.
__all__ = [
    'MAC_QUIRKS',
    'CODEX_PLUGIN_DIR',
    'HELPER_DIR',
    'PATIENCE',
    'Path',
    'Risk',
    '_BASH',
    'CACHED_MODULES',
    '_CACHE_NAME',
    '_FakeMac',
    '_HAS_OPENSSL',
    '_HOOKS',
    '_LAST_TEST',
    '_POLL',
    '_REAL_ASK_OWNER_TO_PAIR',
    '_REAL_END_SESSION',
    '_REAL_MAC_SUPPORTED',
    '_REAL_SIGNED_IN',
    '_ROOT',
    '_RealAuth',
    '_behavior',
    '_bridge_zip_pin',
    '_ci_files',
    '_codex_plugin_fingerprint',
    '_codex_plugin_script',
    '_crash_hooks_put_back',
    '_decision_message',
    '_dns_question',
    '_dns_records',
    '_doc_paragraphs',
    '_fake_cloudflared',
    '_finish_shared_update',
    '_fresh_module_caches',
    '_helper_manifest',
    '_json',
    '_known_watch',
    '_mac_uid',
    '_make_app',
    '_mode_chmod_gives',
    '_module_caches',
    '_no_ambient_policy',
    '_no_crash_hooks_left_at_the_end',
    '_no_crash_hooks_left_behind',
    '_no_cryptokit',
    '_no_leftover_conditions',
    '_no_live_relay',
    '_no_real_bridge',
    '_the_watch_shows_forms',
    '_no_real_claude_config',
    '_no_real_codex',
    '_no_real_home_files',
    '_no_real_launch_agent',
    '_no_real_pairing_dialog',
    '_no_real_release_check',
    '_no_real_self_update',
    '_no_real_short_command',
    '_no_real_simulator_turn',
    '_no_real_tunnel_record',
    '_no_real_wrist_briefings',
    '_no_since',
    '_owner_only',
    '_parses_as_json',
    '_reset_module_caches',
    '_serve',
    '_set_home',
    '_shared_update_child',
    '_signing_tools_missing',
    '_signing_vectors',
    '_temporary_projects_count',
    '_throwaway_auth',
    '_tracked_files',
    '_unreported_none_returns',
    '_wait_until',
    '_watch_present',
    '_wcag_ratio',
    '_write_pin',
    '_write_transcript',
    '_xctest_suite',
    'ast',
    'base64',
    'bridge_install',
    'crash_report',
    'crc',
    'find_cloudflared',
    'fresh_auth',
    'glob',
    'hashlib',
    'importlib',
    'io',
    'json',
    'live_relay',
    'log_lines',
    'mock',
    'os',
    'plistlib',
    'posix_scripts',
    'pytest',
    're',
    'relay_call',
    'relay_network',
    'relay_state',
    'relay_tunnel',
    'risk_reading',
    'settings',
    'shlex',
    'shutil',
    'signal',
    'signed_call',
    'socket',
    'stat',
    'subprocess',
    'sys',
    'sysconfig',
    'tapproval_host',
    'tapproval_wire',
    'tempfile',
    'threading',
    'time',
    'urllib',
    'uuid',
    'watch_dashboard',
    'watch_relay',
    'wpt',
]
