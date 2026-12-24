# -*- coding: utf-8 -*-
"""
relay_state — what every part of the relay shares.

In plain words: where the helper keeps its files, the list of what is
quietly wrong right now (it rides to the watch), and the careful ways of
writing a log line or a private file.

It is a file of its own because the relay runs as ``__main__``: a part of
the relay that imported ``watch_relay`` back would get a second copy, with a
second, empty list of conditions the watch never sees (ADR-1, #717). So the
parts import this, and this imports none of them.

Standard library only.
"""

from __future__ import annotations

import os
import sys
import threading
import time
import uuid

import tapproval_host as _host
import tapproval_wire as wire

# The helper's own files live in ~/.tapproval/data and ~/.tapproval/logs,
# beside its code. Until 1.1.60 they lay loose in the home folder as
# ~/.tapproval-*; the relay moves each one once (move_loose_files), and
# until it has, every reader and writer uses the file where it is.
# ClaudeRiskClassifier.py and crash_report.py spell the same rule out
# again, because each must stand alone.
TAPPROVAL_DIR = os.path.expanduser("~/.tapproval")
LEGACY_HOME = os.path.expanduser("~")


def home_file(folder, name, legacy):
    """Where one of the helper's files is: ~/.tapproval/<folder>/<name>,
    unless only the old loose file ~/<legacy> exists yet."""
    return wire.home_file(folder, name, legacy, TAPPROVAL_DIR, LEGACY_HOME)


# Every file the helper once left loose in the home folder: (folder, name,
# the old loose name). The key, the away address and the logs are the ones
# that matter; the pid file and the update stamp only tidy up.
LOOSE_FILES = (
    ("data", "auth.json", ".tapproval-auth.json"),
    ("data", "tunnel.json", ".tapproval-tunnel.json"),
    ("data", "relay.pid", ".tapproval-relay.pid"),
    ("data", "last-update", ".tapproval-last-update"),
    ("data", "crashes.jsonl", ".tapproval-crashes.jsonl"),
    ("logs", "relay.log", ".tapproval-relay.log"),
    ("logs", "tunnel.log", ".tapproval-tunnel.log"),
    ("logs", "say.log", ".tapproval-say.log"),
)

# The paths the relay holds, by global name: (its file in LOOSE_FILES,
# the environment variable that may choose it instead). Read at import and
# again by _use_moved_files once the files have moved, so the two can
# never disagree about where a file is.
_HOME_PATHS = {
    "AUTH_FILE": ("auth.json", None),
    "PID_FILE": ("relay.pid", "TAPPROVAL_PID_FILE"),
    "RELAY_LOG": ("relay.log", None),
    "SAY_LOG": ("say.log", None),
    "_UPDATE_STAMP": ("last-update", "TAPPROVAL_UPDATE_STAMP"),
    "TUNNEL_STATE": ("tunnel.json", "TAPPROVAL_TUNNEL_STATE"),
    "TUNNEL_LOG": ("tunnel.log", None),
}


def _loose_file(name):
    """home_file() for one of LOOSE_FILES, by its name."""
    for folder, file_name, legacy in LOOSE_FILES:
        if file_name == name:
            return home_file(folder, file_name, legacy)
    raise KeyError(name)


def _home_path(global_name):
    """Where the file a global names is now. A variable's choice wins."""
    name, variable = _HOME_PATHS[global_name]
    return (variable and os.environ.get(variable)) or _loose_file(name)


def one_log_line(text):
    """``text`` with every character a log reader takes for a line end, or
    cannot show, written as its escape. A request line is logged before
    anyone has proved anything, and a carriage return in it began a new,
    time-stamped line saying whatever the sender liked: "accepted allow",
    in the log the owner's checks read (2026-12-20 review)."""
    return "".join(ch if ch.isprintable() else ch.encode("unicode_escape").decode("ascii")
                   for ch in str(text))


# --------------------------------------------------------------------------
# Conditions: what is quietly wrong right now
# --------------------------------------------------------------------------
#
# Several things degrade this relay without breaking it — Bonjour not
# advertising, the off-Wi-Fi tunnel missing, the helper not importable. Each
# was reported by one line on stderr, which lands in a log file on a Mac
# nobody is looking at. That is the same as not reporting it, and it is what
# issue #38 is about: the whole presentation of the failure is nothing
# happening.
#
# A condition recorded here rides /health to the watch, which is the only
# screen the user actually looks at. The relay sends the sentence and not
# only a key, so a condition invented by a newer relay still reads correctly
# on a watch app that has never heard of it.
#
# Each also carries a tone, so the watch can draw it as what it is:
#   "needs_you" — only the person can fix it, and the sentence says how.
#                 The default, and where anything unrecognised lands.
#   "in_hand"   — news: the relay is already dealing with it and nothing is
#                 asked of the person. Used sparingly, and only at the sites
#                 TestConditionsCarryATone lists, so a condition that needs
#                 somebody is never drawn as one that does not.

CONDITION_TONES = ("needs_you", "in_hand")

_CONDITIONS = {}
_CONDITIONS_LOCK = threading.Lock()
# When a condition noted with `expires_in` leaves on its own. A key not
# here stays until it is cleared.
_CONDITION_EXPIRES = {}
CRASH_ROW_SECONDS = 3600     # a crashed request's row, after the last one


def note_condition(key, detail, tone="needs_you", expires_in=None, repair=None):
    """Record something degraded, and say it on stderr the first time.

    Re-noting the same detail is silent: a warning that repeats on every
    retry teaches the reader to skip warnings. A tone nobody defined is
    read as needs_you: fail toward the person's attention.

    ``expires_in``: seconds after which the condition leaves by itself,
    for a problem that is over once it happened (a request that crashed).
    It never shortens one that stays until cleared: that one is kept as it
    was.

    ``repair``: the sentence for a watch that has a Repair button, set only
    where ``/repair`` can put this right. A watch without the button shows
    ``detail``, which says what to do without it.
    """
    if tone not in CONDITION_TONES:
        tone = "needs_you"
    with _CONDITIONS_LOCK:
        _drop_expired_conditions()
        before = _CONDITIONS.get(key)
        if expires_in is not None and before is not None and key not in _CONDITION_EXPIRES:
            return
        if expires_in is None:
            _CONDITION_EXPIRES.pop(key, None)
        else:
            _CONDITION_EXPIRES[key] = time.time() + expires_in
        repeated = before is not None and before[0] == detail
        # Since when: the first time this key was noted and not yet
        # cleared. A sentence that changes meanwhile keeps the time, so
        # the wrist can say how long a problem has stood (2026-11-19: a
        # Codex warning stood six hours and read as if it were new).
        since = before[2] if before is not None else time.time()
        _CONDITIONS[key] = (detail, tone, since, repair)
    if not repeated:
        print("relay: %s" % detail, file=sys.stderr)


def clear_condition(key):
    """Withdraw a condition that has since resolved. Never raises."""
    with _CONDITIONS_LOCK:
        _CONDITIONS.pop(key, None)
        _CONDITION_EXPIRES.pop(key, None)


def _drop_expired_conditions():
    """Under _CONDITIONS_LOCK: let go of what has run its time."""
    now = time.time()
    for key, deadline in list(_CONDITION_EXPIRES.items()):
        if now >= deadline:
            _CONDITION_EXPIRES.pop(key, None)
            _CONDITIONS.pop(key, None)


def conditions():
    """Everything currently wrong, key order, for /health and the tests."""
    with _CONDITIONS_LOCK:
        _drop_expired_conditions()
        return [dict({"key": key, "detail": detail, "tone": tone, "since": int(since)},
                     **({"repair": repair} if repair else {}))
                for key, (detail, tone, since, repair) in sorted(_CONDITIONS.items())]


def _log(line):
    """A line for the relay log that can never cost a card: with the disk
    full, the "queued" line raised before the card's cleanup was armed, and
    left a card on the wrist that took taps nothing acted on (2026-11-21
    review)."""
    try:
        print(line, file=sys.stderr)
    except (OSError, ValueError):
        pass


def _write_private_atomic(path, text):
    """Write ``text`` to ``path`` (0600) whole or not at all: a temporary
    file beside it, flushed, then renamed over. Raises on failure, with the
    old file intact and no temporary left behind."""
    # Unique per call and created exclusively: two writers in one relay
    # must never share, or truncate, each other's half-written file.
    tmp = "%s.%d.%s.tmp" % (path, os.getpid(), uuid.uuid4().hex[:8])
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def _private_log(path):
    """Make a log this user's alone (0600), creating it so if it is not
    there yet. say.log holds Claude's replies to the wrist and relay.log
    the cards' headlines; both were readable by every account on the Mac
    (#1414). Only the file: a log may lie loose in the home folder, whose
    mode is not ours to change. Never raises."""
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.close(descriptor)
        os.chmod(path, 0o600)
        _host.restrict_to_owner(path)
    except OSError:
        pass
