"""Reading what Claude Code is doing: sessions, threads, usage, activity.

This is the half of the bridge that answers "what is happening on my
computer" — the session list, one session's live conversation, the day's
totals, and the Markdown flattener that makes a terminal's output legible
on a wrist. It is separate from the relay because the relay's job is small
and dangerous (carry a permission question, carry an answer back) while
this one is large and harmless (read files the user already owns).
Nothing here writes or spawns anything — say_to_session lives in the relay
precisely because it acts.

`watch_relay` imports these names and re-exports them, so it remains the
one module anything else needs to know about.

Standard library only, like everything else here.
"""
from __future__ import annotations

import base64
import bisect
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections import OrderedDict

import tapproval_host as _host
import tapproval_wire as wire

def _read_appended(path, offset, limit=None, starts=None, each=None):
    """Lines appended since ``offset`` -> (lines, new_offset, shrunk).
    At most ``limit`` lines when given; the offset stops after the last.
    ``starts``, a list when given, receives each line's byte offset, in
    step with ``lines``: where a line begins is its name for as long as
    the file is only appended to.

    ``each``, when given, is called as ``each(line, start)`` for every
    line as it is read, and ``lines`` stays empty, so a whole history is
    read in the memory of one line (the activity count read every
    transcript whole into a list after each relay start, the largest
    363 MB, 2026-12-03 review). It returns False to stop before that
    line, which is then left for the next call. Lines it has been given
    are consumed even if a later read fails.

    The one owner of the append-follow rules every transcript follower
    needs: only whole lines are consumed (a mid-append partial tail waits
    for the next call), and a shrunken file — rewrite, rotation — resets
    to byte zero and says so. ``shrunk`` is the caller's cue to reset its
    own accumulated state before folding in the returned lines: acting on
    a rewritten file's content while keeping state from the old one is
    how turns duplicate and counts double. Never raises; on error the
    offset stands still.
    """
    shrunk = False
    # Before the try: the error path below reads ``read``, and a file gone
    # before its size was asked raised UnboundLocalError out of a function
    # that says it never raises (2026-12-20 review).
    lines, read = [], 0
    try:
        size = os.path.getsize(path)
        if size < offset:
            offset, shrunk = 0, True
        if size == offset:
            return [], offset, shrunk
        with open(path, "rb") as handle:
            handle.seek(offset)
            # Line by line: the first read after a start is the whole log,
            # and one read() of it sat in memory twice over (2026-10-05).
            for raw in handle:
                if not raw.endswith(b"\n"):
                    break                      # a line still being written
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                if each is not None:
                    if each(line, offset + read) is False:
                        break
                    read += len(raw)
                    continue
                if starts is not None:
                    starts.append(offset + read)
                read += len(raw)
                lines.append(line)
                if limit is not None and len(lines) >= limit:
                    break
    except OSError:
        if each is not None:
            return [], offset + read, shrunk
        return [], offset, shrunk
    return lines, offset + read, shrunk



CLAUDE_PROJECTS = os.path.expanduser("~/.claude/projects")


CLAUDE_SESSIONS = os.path.expanduser("~/.claude/sessions")

# Claude Code's usage limits run on a rolling five-hour window, so that is
# the number worth putting on a wrist.
USAGE_WINDOW_HOURS = 5

# One lock for the small caches below. The relay serves each request on
# its own thread, and an OrderedDict moved and trimmed from two at once
# raises (2026-10-05 review). Held only around the dict, never around the
# work that fills it.
_CACHE_LOCK = threading.RLock()


def _bounded_put(cache, key, value, limit):
    """Store under the cache lock, then drop the oldest entries past
    ``limit``: the relay runs for weeks and must not grow with every
    transcript it ever saw."""
    with _CACHE_LOCK:
        cache[key] = value
        while len(cache) > limit:
            cache.pop(next(iter(cache)), None)


def _stat_cached(cache, path, compute, extra=None, limit=64):
    """Memoize ``compute()`` per path until the file's (mtime, size) changes.

    One helper serves every transcript cache in the relay, so the key rule
    and the eviction cannot drift apart between copies. ``extra`` joins the
    key for callers whose answer depends on more than the file (a parse
    limit). At most ``limit`` paths are kept, oldest first out — the relay
    runs for weeks and must not grow with every transcript it ever saw.
    """
    try:
        st = os.stat(path)
        key = (st.st_mtime, st.st_size, extra)
    except OSError:
        return compute()
    with _CACHE_LOCK:
        cached = cache.get(path)
    if cached and cached[0] == key:
        return cached[1]
    result = compute()
    _bounded_put(cache, path, (key, result), limit)
    return result


def _tail_text(path, n):
    """The last ``n`` bytes of a file as text (undecodable bytes replaced),
    the whole file when it is shorter. Raises what ``open`` raises, so each
    reader keeps its own answer to a missing or unreadable file."""
    with open(path, "rb") as handle:
        handle.seek(0, os.SEEK_END)
        handle.seek(max(0, handle.tell() - n))
        return handle.read().decode("utf-8", "replace")


# Parsed usage entries per transcript — a transcript that has not changed
# is never read twice.
_USAGE_FILES = {}   # path -> {"offset": bytes read, "entries": [(stamp, inp, out, cache_read, model)]}


def _parse_moment(text):
    """An ISO-8601 stamp (a trailing "Z" allowed) as a datetime, naive when
    the stamp carried no zone. None when unparseable."""
    if not text:
        return None
    try:
        from datetime import datetime
        return datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def _parse_stamp(text):
    """ISO-8601 from a transcript to epoch seconds. None when unparseable."""
    moment = _parse_moment(text)
    return None if moment is None else moment.timestamp()


_USAGE_LOCK = threading.Lock()


def _usage_entries(path, horizon=None):
    """All usage records in one transcript, read once and then followed.

    An active transcript changes every few seconds, and a cache keyed on
    (mtime, size) re-read it from the first byte each time: 2.2 s per
    /usage over ten minutes' worth of files (2026-09-25 review). Only what
    was appended is read now, line by line so a big file never sits in
    memory whole; a file that shrank is read again from the start."""
    with _USAGE_LOCK:
        state = _USAGE_FILES.get(path) or {"offset": 0, "entries": []}
        try:
            size = os.path.getsize(path)
        except OSError:
            return state["entries"]
        if size < state["offset"]:
            state = {"offset": 0, "entries": []}
        if size > state["offset"]:
            try:
                with open(path, "rb") as handle:
                    handle.seek(state["offset"])
                    for raw in handle:
                        if not raw.endswith(b"\n"):
                            break              # a line still being written
                        state["offset"] += len(raw)
                        if b'"usage"' in raw:
                            entry = _usage_entry(raw.decode("utf-8", "replace"))
                            if entry is not None:
                                state["entries"].append(entry)
            except OSError:
                pass
        if horizon is not None:
            # Nothing reads past a day, and a transcript that stays active
            # for weeks kept every entry it ever had (2026-10-05 review).
            state["entries"] = [e for e in state["entries"] if e[0] >= horizon]
        _USAGE_FILES[path] = state
        return state["entries"]


_json_object = wire.json_object


def _message_of(entry):
    """An entry's message, as a dict whatever the line held — and none at
    all for a copy of a request, whose `message` repeats a turn the
    transcript already holds (record.request_copy)."""
    if entry.get("type") == shape("record.request_copy"):
        return {}
    message = entry.get("message")
    return message if isinstance(message, dict) else {}


def _usage_entry(line):
    """One usage record, or None — for a line of any shape at all. A usage
    block that was not numbers raised here and broke /usage until the file
    aged out of the window (2026-09-30 review)."""
    try:
        return _usage_entry_of(line)
    except (AttributeError, TypeError, ValueError):
        return None


def _a_word(value):
    """``value`` when it is a non-empty string, else None. Another
    product's file can hold any type where a word is expected, and a list
    or an object used as a key crashed the reader (2026-11-21 review)."""
    return value if isinstance(value, str) and value else None


# How far ahead of this computer's clock a transcript line may be and still
# be waited for: two clocks a little apart, or a line written this second.
FUTURE_WAIT_SECONDS = 300


def _usage_entry_of(line):
    entry = _json_object(line)
    if entry is None:
        return None
    message = _message_of(entry)
    usage = message.get("usage") or {}
    if not usage:
        return None
    stamp = _parse_stamp(entry.get("timestamp"))
    if stamp is None:
        return None
    return (stamp,
            int(usage.get("input_tokens") or 0),
            int(usage.get("output_tokens") or 0),
            int(usage.get("cache_read_input_tokens") or 0),
            # A word only: a list here crashed the whole usage page.
            _a_word(message.get("model")) or "unknown")


def usage_summary(projects_dir=None, now=None, background=False):
    """Token consumption measured from the transcripts themselves.

    Every assistant message records its own ``usage`` block, so this is a
    true count of what this machine spent — not an estimate. It is NOT the
    subscription quota: Anthropic keeps that server-side, and Claude Code
    shows it with /usage. Never raises.
    """
    now = now or time.time()
    root = projects_dir or CLAUDE_PROJECTS
    window_start = now - USAGE_WINDOW_HOURS * 3600
    day_start = now - 24 * 3600
    totals = {
        "window_hours": USAGE_WINDOW_HOURS,
        "window_input": 0, "window_output": 0, "window_cache_read": 0,
        "day_input": 0, "day_output": 0,
        "window_messages": 0, "day_messages": 0,
        "models": {},
        "measured": True,
    }
    paths = [path for mtime, path, _, _ in transcripts_newest_first(root)
             if mtime >= day_start]

    with _USAGE_LOCK:
        for stale in set(_USAGE_FILES) - set(paths):
            _USAGE_FILES.pop(stale, None)   # fell out of the 24h window

    for path in paths:
        for stamp, inp, out, cached_read, model in _usage_entries(path, day_start):
            if stamp < day_start:
                continue
            totals["day_input"] += inp
            totals["day_output"] += out
            totals["day_messages"] += 1
            if stamp >= window_start:
                totals["window_input"] += inp
                totals["window_output"] += out
                totals["window_cache_read"] += cached_read
                totals["window_messages"] += 1
                totals["models"][model] = totals["models"].get(model, 0) + out

    totals["models"] = dict(sorted(totals["models"].items(),
                                   key=lambda kv: kv[1], reverse=True)[:4])
    history = _overview_history(projects_dir=projects_dir, now=now, background=background)
    totals["agents"] = history["usage"] if history else []
    totals["today_output"] = sum(row["today_output"] or 0 for row in history["usage"]) if history else None
    totals["output_complete"] = all(row["measured"] for row in history["usage"]) if history else False
    return totals


_CONVERSATION_CACHE = OrderedDict()
_CONVERSATION_LOCK = threading.RLock()
_OVERVIEW_CACHE = {}
_OVERVIEW_LOCK = threading.Lock()


def _overview_history(projects_dir=None, now=None, background=False):
    """Never hold a watch request for the initial lifetime-history scan.

    Freeze the roots, clock and cache entry before starting the reader.
    A reader finishing after the day (or a test's cache) changed cannot
    publish its answer into another day's entry.
    """
    if not background:
        return conversation_activity(projects_dir=projects_dir, now=now)
    import codex_sessions as codex
    now = time.time() if now is None else now
    root = projects_dir or CLAUDE_PROJECTS
    codex_root = os.path.join(codex._home(), "sessions")
    key = (root, codex_root, time.strftime("%Y-%m-%d", time.localtime(now)))
    with _OVERVIEW_LOCK:
        state = _OVERVIEW_CACHE.get(key)
        if state is None:
            state = {"result": None, "reading": False, "updated": None}
            _OVERVIEW_CACHE.clear()
            _OVERVIEW_CACHE[key] = state
        if not state["reading"] and (state["updated"] is None
                                     or time.monotonic() - state["updated"] >= 10):
            state["reading"] = True

            def read():
                try:
                    result = conversation_activity(projects_dir=root, codex_dir=codex_root, now=now)
                    with _OVERVIEW_LOCK:
                        state["result"] = result
                finally:
                    with _OVERVIEW_LOCK:
                        state["reading"] = False
                        state["updated"] = time.monotonic()

            threading.Thread(target=read, name="activity-history", daemon=True).start()
        return state["result"]


_STAMP = re.compile(r'"timestamp":\s*"(\d{4}-\d\d-\d\dT\d\d:\d\d):[\d.]+Z"')
_SESSION_ID = re.compile(r'"sessionId":\s*"([^"\\]*)"')


def _values_of(line, key, pattern):
    """What each ``key`` on the line holds, or None for one of another form.
    ``str.find`` first: it is many times faster than a pattern over a line
    that carries a picture or a whole file."""
    at = line.find(key)
    while at >= 0:
        found = pattern.match(line, at)
        yield found and found.group(1)
        at = line.find(key, at + len(key))


def _already_counted(line, state, agent, before, minutes):
    """Whether a transcript line can add nothing to ``state``, told without
    parsing it: every stamp on it is older than ``before`` and on a day
    already counted, and it holds no new session id and no first or running
    token count. Anything unclear is False, and the line is parsed.

    The first count after each relay start parsed every line ever written:
    32 seconds of a whole processor for two million lines (2026-12-31).
    ``minutes`` keeps what each minute came to while one file is read."""
    for minute in _values_of(line, '"timestamp"', _STAMP):
        known = minutes.get(minute)
        if known is None:
            stamp = _parse_stamp(minute and minute + ":00Z")
            if stamp is None:
                return False
            known = minutes[minute] = (stamp + 60, time.strftime("%Y-%m-%d", time.localtime(stamp)))
        if known[0] >= before or known[1] not in state["days"]:
            return False
    if agent == "codex":
        import codex_sessions as codex
        # Its totals run on from line to line, so each one is read.
        return not (codex.shape("record.meta") in line or codex.shape("event.usage") in line)
    return (all(sid == state["id"] for sid in _values_of(line, '"sessionId"', _SESSION_ID))
            and (state["measured"] or '"output_tokens"' not in line))


def _conversation_file(path, agent, fallback_id, now):
    """Follow complete lines, keeping session days and at most a day of usage.

    Sessions come from messages, never permission settings, live-process
    discovery or the transcript's mtime. Codex token_count records carry
    cumulative output, so repeated snapshots must not be added together.
    """
    try:
        stat = os.stat(path)
    except OSError:
        return None
    state = _CONVERSATION_CACHE.get(path)
    identity = (stat.st_dev, stat.st_ino)
    if (state is None or state["identity"] != identity
            or stat.st_size < state["offset"]
            or (stat.st_size == state["offset"] and stat.st_mtime_ns != state["mtime"])):
        state = {"identity": identity, "mtime": stat.st_mtime_ns, "offset": 0,
                 "id": fallback_id, "days": set(), "usage": {}, "previous": 0,
                 "measured": False}

    minutes = {}

    def fold(line, start):
        """One complete line into the state; False leaves it for later."""
        if _already_counted(line, state, agent, now - 86400, minutes):
            return True
        row = _json_object(line)
        if not row:
            return True
        stamp = _parse_stamp(row.get("timestamp"))
        if stamp is not None and stamp > now + FUTURE_WAIT_SECONDS:
            # Far ahead of this clock: a wrong stamp, not a line written a
            # moment early. Waiting for it held every later line back until
            # that day came (2026-11-21 review); it is read past, uncounted.
            return True
        if stamp is not None and stamp > now:
            # Leave a future/just-appended record for the next clock tick,
            # rather than consuming it without ever counting its message.
            return False
        if agent == "codex":
            import codex_sessions as codex
            payload = row.get("payload")
            if not isinstance(payload, dict):
                return True
            if row.get("type") == codex.shape("record.meta"):
                sid = payload.get("id") or payload.get("session_id")
                if isinstance(sid, str) and sid:
                    state["id"] = sid
            is_message = (row.get("type") == codex.shape("record.item")
                          and payload.get("type") == codex.shape("item.message")
                          and payload.get("role") in ("user", "assistant")
                          and payload.get("channel") != codex.shape("channel.private"))
            content = payload.get("content")
            text = "\n".join(part.get("text", "") for part in content
                             if isinstance(part, dict) and isinstance(part.get("text"), str)
                             ) if isinstance(content, list) else ""
            if payload.get("role") == "user" and text.startswith((
                    codex.shape("user.environment"), codex.shape("user.agents"))):
                is_message = False
            is_message = is_message and bool(text.strip())
            if (row.get("type") == codex.shape("record.event")
                    and payload.get("type") == codex.shape("event.usage")):
                info = payload.get("info")
                usage = info.get("total_token_usage") if isinstance(info, dict) else None
                output = usage.get("output_tokens") if isinstance(usage, dict) else None
                if isinstance(output, int) and not isinstance(output, bool) and output >= 0:
                    previous = state["previous"]
                    delta = output - previous if output >= previous else output
                    state["previous"] = output
                    state["measured"] = True
                    if stamp is not None and stamp <= now and delta:
                        state["usage"][start] = (stamp, delta)
        else:
            session_id = row.get("sessionId")
            if isinstance(session_id, str) and session_id:
                state["id"] = session_id
            message = _message_of(row)
            is_message = (message.get("role") in ("user", "assistant")
                          and bool(message.get("content")) and not row.get(shape("key.is_meta")))
            usage = message.get("usage")
            output = usage.get("output_tokens") if isinstance(usage, dict) else None
            if isinstance(output, int) and not isinstance(output, bool) and output >= 0:
                state["measured"] = True
                if stamp is not None and stamp <= now:
                    # Streaming snapshots of the same assistant message are
                    # one billable message, not independent usage events.
                    message_id = message.get("id") or row.get("uuid")
                    key = message_id if isinstance(message_id, str) and message_id else start
                    old = state["usage"].get(key, (stamp, 0))
                    state["usage"][key] = (stamp, max(output, old[1]))
        if is_message and stamp is not None and stamp <= now:
            state["days"].add(time.strftime("%Y-%m-%d", time.localtime(stamp)))
        return True

    _lines, offset, _shrunk = _read_appended(path, state["offset"], each=fold)
    state["offset"], state["mtime"] = offset, stat.st_mtime_ns
    state["usage"] = {key: value for key, value in state["usage"].items()
                      if value[0] >= now - 86400}
    # No count here: a fixed limit below the number of transcripts made
    # each read push out the one the same pass needed next, so every file
    # was read from its first byte each time (2026-11-14 review).
    # conversation_activity forgets what its walk no longer finds.
    with _CACHE_LOCK:
        _CONVERSATION_CACHE[path] = state
    return state


def conversation_activity(projects_dir=None, codex_dir=None, now=None):
    """Per-agent sessions and output usage, including closed conversations.

    Today is the computer's calendar day. The legacy /usage rolling-day
    fields remain unchanged; the new per-agent today_output means Today.
    A missing token counter is unknown, not a measured zero.
    """
    import codex_sessions as codex
    now = time.time() if now is None else now
    today = time.strftime("%Y-%m-%d", time.localtime(now))
    midnight = time.mktime(time.strptime(today, "%Y-%m-%d"))
    paths = [(mtime, path, "claude", sid) for mtime, path, _folder, sid
             in transcripts_newest_first(projects_dir)]
    root = codex_dir or os.path.join(codex._home(), "sessions")
    for base, dirs, names in os.walk(root):
        dirs.sort()
        for name in names:
            if name.startswith("rollout-") and name.endswith(".jsonl"):
                path = os.path.join(base, name)
                try:
                    paths.append((os.path.getmtime(path), path, "codex", name[:-6]))
                except OSError:
                    continue
    today_counts, all_counts, usage_rows, first_day = [], [], [], ""
    with _CONVERSATION_LOCK:
        seen = set()
        for _mtime, path, agent, fallback in sorted(paths, reverse=True):
            state = _conversation_file(path, agent, fallback, now)
            if not state or not state["days"] or (agent, state["id"]) in seen:
                continue
            seen.add((agent, state["id"]))
            first = min(state["days"])
            first_day = min(first_day, first) if first_day else first
            all_counts.append(agent)
            if today in state["days"]:
                today_counts.append(agent)
            usage_rows.append((agent, state))
        # What is remembered is what the walk found: the relay runs for
        # weeks and must not grow with every transcript it ever saw.
        walked = {path for _mtime, path, _agent, _fallback in paths}
        with _CACHE_LOCK:
            for path in [known for known in _CONVERSATION_CACHE if known not in walked]:
                _CONVERSATION_CACHE.pop(path, None)
        agents = sorted(set(all_counts), key=lambda agent: (agent != "codex", agent))
        usage = []
        for agent in agents:
            states = [state for name, state in usage_rows if name == agent]
            recent = [state for state in states if any(
                stamp >= now - 86400 for stamp, _out in state["usage"].values())
                or today in state["days"]]
            if not recent:
                continue
            measured = bool(recent) and all(state["measured"] for state in recent)
            usage.append({"agent": agent, "measured": measured,
                          "window_output": sum(out for state in recent for stamp, out
                                               in state["usage"].values()
                                               if stamp >= now - USAGE_WINDOW_HOURS * 3600)
                          if measured else None,
                          "today_output": sum(out for state in recent for stamp, out
                                              in state["usage"].values() if stamp >= midnight)
                          if measured else None})
    def counts(rows):
        return [{"agent": agent, "sessions": rows.count(agent)}
                for agent in sorted(set(rows), key=lambda agent: (agent != "codex", agent))]
    return {"sessions": len(today_counts), "agents": counts(today_counts),
            "all_sessions": len(all_counts), "all_agents": counts(all_counts),
            "first_day": first_day, "usage": usage}

# Where a session is being driven from, in the words the app uses.
ENTRYPOINTS = {
    "claude-vscode": "VS Code",
    "claude-desktop": "Desktop",
    "claude-code": "Terminal",
    "cli": "Terminal",
}


# The Claude app keeps one file per Code-tab session, and its own archive
# is a field in it. Read only, to tell the watch an archive it asked for
# has happened (design/session-archive.md, wrist test 3).
CLAUDE_APP_SESSIONS = os.path.join(os.path.expanduser("~"), "Library", "Application Support",
                                   "Claude", "claude-code-sessions")
CLAUDE_APP_FILES_READ = 400
CLAUDE_APP_FILE_BYTES = 4 * 1024 * 1024


def claude_app_archived(session_id, root=None):
    """True or False from the app's own record of the session Claude Code
    calls ``session_id``; None when there is no record (not this app, not
    a Mac, unreadable). Newest files first, and a bounded number of them:
    an answer that takes too long to find is not one."""
    if not session_id:
        return None
    import glob
    root = root or CLAUDE_APP_SESSIONS
    paths = glob.glob(os.path.join(glob.escape(root), "*", "*", "local_*.json"))
    def changed(path):
        # The app deletes these as it goes; one gone mid-sort must not
        # undo the order of the rest.
        try:
            return os.path.getmtime(path)
        except OSError:
            return 0.0
    paths.sort(key=changed, reverse=True)
    for path in paths[:CLAUDE_APP_FILES_READ]:
        try:
            if os.path.getsize(path) > CLAUDE_APP_FILE_BYTES:
                continue
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and data.get(shape("claude_app.cli_session")) == session_id:
            return data.get(shape("claude_app.archived")) is True
    return None


# A Claude app session the wrist asked to archive itself, by id: when it
# was asked, and what the app's file last said. The app's Claude gets to
# the ask only when its turn ends, so the session stays live meanwhile and
# the watch put the row straight back: one session was asked eight times
# (relay log, 2026-11-12). Kept here, in memory, because the list is where
# the wearer learns what became of the ask; a restart forgets, and the
# worst of that is one ask more.
ARCHIVE_ASK_HOLD = 300          # a tap inside this asks nothing new
ARCHIVE_CHECK_EVERY = 3         # the app's file is read no oftener, per session
ARCHIVE_RECHECK_EVERY = 30      # ...and once it says archived, this seldom
_ARCHIVE_ASKED = {}
_ARCHIVE_LOCK = threading.Lock()

# Sessions the wrist's New session started, by the id the relay gave each
# (`--session-id`). Listed while live even without Remote Control: a
# terminal whose sign-in Remote Control refuses, or with Remote Control
# off, otherwise started sessions the wearer could never see (2026-12-11).
# In memory, like the archive asks: a restart forgets, and the worst of
# that is the phone's own rule again.
_STARTED_ON_WRIST = set()


def note_started_on_wrist(session_id):
    """The relay started this session for the wearer: keep it listed."""
    if session_id:
        _STARTED_ON_WRIST.add(session_id)


def note_archive_asked(session_id, now=None):
    """The ask reached the session's inbox."""
    now = time.time() if now is None else now
    with _ARCHIVE_LOCK:
        _ARCHIVE_ASKED[session_id] = {"asked": now, "checked": now, "archived": False}


def archive_asked(session_id, now=None):
    """True while an ask is recent enough that another would only repeat it."""
    now = time.time() if now is None else now
    with _ARCHIVE_LOCK:
        entry = _ARCHIVE_ASKED.get(session_id)
        return bool(entry) and now - entry["asked"] < ARCHIVE_ASK_HOLD


def archive_progress(session_id, now=None):
    """What became of an ask: "archived" once the app's own file says so,
    "archiving" while the ask is still fresh, "" otherwise or when nobody
    asked. The file is read at most every few seconds. Never raises."""
    now = time.time() if now is None else now
    with _ARCHIVE_LOCK:
        entry = _ARCHIVE_ASKED.get(session_id)
        if entry is None:
            return ""
        every = ARCHIVE_RECHECK_EVERY if entry["archived"] else ARCHIVE_CHECK_EVERY
        due = now - entry["checked"] >= every
        if due:
            entry["checked"] = now
    if due:
        try:
            archived = claude_app_archived(session_id) is True
        except Exception:  # noqa: BLE001 — a list must not fail over a mark
            archived = entry["archived"]
        entry["archived"] = archived
    if entry["archived"]:
        return "archived"
    return "archiving" if now - entry["asked"] < ARCHIVE_ASK_HOLD else ""


def forget_archive_ask(session):
    """The wearer said no to a card of this session, perhaps the archive's
    own: the next tap on Archive asks again, where it used to ask nothing
    for the rest of the hold (2026-11-14 review). ``session`` is a card's
    id for it, which may be the first characters only. At worst a deny of
    something else costs one ask more."""
    session = str(session or "")
    if not session:
        return
    with _ARCHIVE_LOCK:
        for session_id in [s for s in _ARCHIVE_ASKED
                           if s.startswith(session) or session.startswith(s)]:
            del _ARCHIVE_ASKED[session_id]


def _forget_archive_asks(alive):
    """An ask is about a live session; with its process gone there is
    nothing left to mark or to hide."""
    with _ARCHIVE_LOCK:
        for session_id in [s for s in _ARCHIVE_ASKED if s not in alive]:
            del _ARCHIVE_ASKED[session_id]


def session_registry(sessions_dir=None):
    """What Claude Code records about each live session, by id: where it
    runs, whether the phone can see it (Remote Control gave it a bridge
    id), and the name a person gave it with /rename, if any. Dead pids and
    unattended SDK runs are left out. Never raises."""
    registry = {}
    root = sessions_dir or CLAUDE_SESSIONS
    try:
        names = os.listdir(root)
    except OSError:
        return registry
    for name in names:
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(root, name), encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError, RecursionError):
            continue
        if not isinstance(data, dict):
            continue
        session_id, pid = data.get("sessionId"), data.get("pid")
        if not session_id or not pid or not isinstance(session_id, str):
            continue
        # Unattended SDK runs (claude agents, headless drivers) never
        # appear in the phone app's session list — and the wrist mirrors
        # the phone, so they don't belong on the watch either.
        if data.get("entrypoint") == shape("entrypoint.sdk_cli"):
            continue
        if not _host.pid_alive(pid):     # "are you there?"
            continue
        registry[session_id] = {
            "status": ENTRYPOINTS.get(_a_word(data.get("entrypoint")) or "", "Connected"),
            "bridged": bool(data.get(shape("registry.bridged"))),
            # The title the phone and the desktop app show. A name the CLI
            # derived from the folder ("acme-3f") is not a title, so that
            # one is left out; a /rename and the desktop app's own title
            # (which carries no nameSource at all) are what a person reads
            # everywhere else, and the wrist showed neither for desktop
            # sessions until 2026-09-23 — it showed "Base directory for this
            # skill…", the first line a skill injected.
            "name": (str(data.get("name") or "").strip()
                     if data.get(shape("registry.name_source"))
                     != shape("registry.name_derived") else ""),
            "cwd": str(data.get("cwd") or ""),
            "pid": int(pid),
            "started_at": _started_seconds(data.get(shape("registry.started_at"))),
            "socket": str(data.get(shape("registry.messaging_socket")) or ""),
            "session_id": session_id,
            "turn": _registry_turn(data),
        }
    return registry


def _registry_turn(data):
    """Claude Code's own word on whether a turn is running: "busy",
    "idle" or "asking", or None where it says nothing this helper reads.
    "shell" (a command the person runs in the session) is busy. Its
    waiting status is "asking": the person's move, a permission dialog, a
    question, a sandbox request.
    It used to be left to the audit log, and a question nobody escalated
    read as Claude working (2026-11-05)."""
    status = data.get(shape("registry.status"))
    if status in (shape("registry.status_busy"), shape("registry.status_shell")):
        return "busy"
    if status == shape("registry.status_idle"):
        return "idle"
    if status == shape("registry.status_waiting"):
        return "asking"
    return None


def registry_turn(session_id, sessions_dir=None):
    """_registry_turn for a session the watch names by its short id, or
    None. Never raises."""
    if not session_id:
        return None
    for full, entry in session_registry(sessions_dir).items():
        if full.startswith(session_id):
            return entry.get("turn")
    return None


def _started_seconds(value):
    """The registry's startedAt (ms) as seconds, or None when absent."""
    try:
        return float(value) / 1000.0 if value else None
    except (TypeError, ValueError):
        return None


def live_sessions(sessions_dir=None):
    """Sessions running right now: id -> where it is being driven from.
    The status-only view of :func:`session_registry`. Never raises.
    """
    return {sid: entry["status"]
            for sid, entry in session_registry(sessions_dir).items()}


_MODE_TAIL_BYTES = 262144
_MODE_CACHE = {}   # path -> ((mtime, size, tail), mode)


def permission_mode(path, tail=_MODE_TAIL_BYTES):
    """The permission mode of a session's latest turn, from the end of its
    transcript; "" when it cannot be told. Never raises.

    Asked for every live session on every /sessions poll, so the answer is
    kept per path until the transcript's size or time changes: an unchanged
    file is not opened again."""
    def read():
        text = _tail_text(path, tail)
        found = re.findall(r'"%s"\s*:\s*"([A-Za-z]+)"' % shape("key.permission_mode"), text)
        return found[-1] if found else ""
    try:
        return _stat_cached(_MODE_CACHE, path, read, extra=tail)
    except (OSError, TypeError):
        return ""


# Only a turn the person typed records its mode, so a session driven from
# the wrist and by other sessions' messages can go a long way without one:
# this one's last was 815 KB from the end (2026-11-24). A tap on Archive is
# rare, so it reads further back than a poll does; a live session's mode
# is searched this deep once, then followed (session_mode).
ARCHIVE_MODE_TAIL_BYTES = 8 * 1024 * 1024

_MODE_WORD = re.compile(r"[A-Za-z]+")


def session_mode(path):
    """The permission mode of a live session's latest typed turn, kept in
    its thread state; "" when it cannot be told. Never raises.

    Only a typed turn records the mode, so a session driven from the
    wrist can go far without one: a 256 KB tail read every poll lost a
    bypass session's mode, and its next wrist message went into an inbox
    Claude Code holds for a click (2026-12-03 review). The thread state
    follows each appended line; the first time a session is asked, a
    tail as deep as an archive tap's is searched once, up to where the
    thread has read."""
    if not path:
        return ""
    try:
        with _thread_lock(path):
            _parse_thread_locked(path, THREAD_TURN_LIMIT)
            state = _thread_state_for(path)
            if state.get("mode") is None:
                end = state["offset"]
                with open(path, "rb") as handle:
                    handle.seek(max(0, end - ARCHIVE_MODE_TAIL_BYTES))
                    text = handle.read(min(end, ARCHIVE_MODE_TAIL_BYTES))
                found = re.findall(r'"%s"\s*:\s*"([A-Za-z]+)"' % shape("key.permission_mode"),
                                   text.decode("utf-8", "replace"))
                state["mode"] = found[-1] if found else ""
            return state["mode"]
    except Exception:  # noqa: BLE001 — a mode not told is "", as before
        return ""


def side_reason(entry, transcript):
    """Why a wrist message cannot go into this live session's own inbox,
    or "" when it can: "no_inbox" (it has none), or "plan" or "bypass", the
    modes in which Claude Code would hold a message from outside for a
    click (#246, 2026-10-22). The watch words its line from this, so a
    new reason is a new word here and a general line there."""
    if not (entry or {}).get("socket"):
        return "no_inbox"
    mode = session_mode(transcript)
    if mode == shape("mode.plan"):
        return "plan"
    if mode == shape("mode.bypass"):
        return "bypass"
    return ""


# The Claude app's tool a session archives itself with, and the server it
# belongs to: an allow rule may name either (Claude Code's rule syntax).
ARCHIVE_TOOL = "mcp__ccd_session_mgmt__archive_session"
_ARCHIVE_TOOL_RULES = (ARCHIVE_TOOL, "mcp__ccd_session_mgmt", "mcp__ccd_session_mgmt__*")


def _archive_tool_allowed(cwd, user_settings=None):
    """Whether the person's own settings let the archive tool run without
    asking: its name, or its server's, in ``permissions.allow`` of the user
    settings or the project's ``.claude/settings.json`` or
    ``settings.local.json``. Read-only, and an unreadable file allows
    nothing. Never raises."""
    if user_settings is None:
        user_settings = os.path.expanduser(os.environ.get(
            "CLAUDE_SETTINGS_PATH", os.path.join("~", ".claude", "settings.json")))
    paths = [user_settings]
    if cwd:
        paths += [os.path.join(cwd, ".claude", name)
                  for name in ("settings.json", "settings.local.json")]
    for path in paths:
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
            allow = (data.get("permissions") or {}).get("allow") or []
        except (OSError, ValueError, AttributeError):
            continue
        if isinstance(allow, list) and any(rule in _ARCHIVE_TOOL_RULES for rule in allow):
            return True
    return False


def _archive_hook_wired(user_settings=None, manifest=None):
    """Whether this install puts the archive call to the person in every
    mode: the hook's PreToolUse "ask" for the archive tool, in the user's
    settings (a terminal install) or in the plugin's own hooks.json beside
    this file. Read-only; never raises."""
    if user_settings is None:
        user_settings = os.path.expanduser(os.environ.get(
            "CLAUDE_SETTINGS_PATH", os.path.join("~", ".claude", "settings.json")))
    if manifest is None:
        manifest = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hooks", "hooks.json")
    paths = [user_settings]
    # The manifest counts only for a plugin install. A terminal install is a
    # checkout that carries hooks.json too, which Claude Code never reads:
    # on the owner's Mac the relay took it as wired, and asked (2026-11-26).
    if not os.path.exists(os.path.join(os.path.dirname(os.path.dirname(manifest)), ".git")):
        paths.append(manifest)
    for path in paths:
        try:
            with open(path, encoding="utf-8") as handle:
                entries = (json.load(handle).get("hooks") or {}).get("PreToolUse") or []
        except (OSError, ValueError, AttributeError):
            continue
        for entry in entries if isinstance(entries, list) else []:
            if not isinstance(entry, dict) or entry.get("matcher") != ARCHIVE_TOOL:
                continue
            if any(isinstance(h, dict) and "ClaudeRiskClassifier.py" in str(h.get("command", ""))
                   for h in (entry.get("hooks") or [])):
                return True
    return False


def archive_ask_refused(entry, transcript, user_settings=None, manifest=None):
    """Whether asking this Claude app session to archive itself would only
    be refused. In auto mode no card comes to the wrist: the app's own
    safety check judges the call, and it refuses a request that came
    through another session's message ("Unsanctioned Communication",
    2026-11-24), so the watch said "Archiving" for minutes and then put
    the row back. The hook's PreToolUse "ask" now puts that call to the
    person in auto mode too, so only an install without it (or a person
    who has not allowed the tool) is told at once to archive in the app.
    Never raises."""
    try:
        if permission_mode(transcript, tail=ARCHIVE_MODE_TAIL_BYTES) != shape("mode.auto"):
            return False
        if _archive_hook_wired(user_settings, manifest):
            return False
        return not _archive_tool_allowed(str((entry or {}).get("cwd") or ""), user_settings)
    except Exception:  # noqa: BLE001 — an archive tap must not fail over a read
        return False


def inbox_ready(entry, transcript):
    """Whether a wrist message can go into this live session's own inbox:
    side_reason has nothing against it. One decision, so the row the watch
    reads and the route the relay takes cannot disagree."""
    return not side_reason(entry, transcript)


_REPO_SLUG_CACHE = OrderedDict()
_REPO_SLUG_MAX = 128


def _remember_repo_slug(cwd, slug):
    """Bounded cache: a project's remote rarely changes, but the map must
    not grow for the life of a process that runs for weeks."""
    with _CACHE_LOCK:
        _REPO_SLUG_CACHE[cwd] = slug
        _REPO_SLUG_CACHE.move_to_end(cwd)
        while len(_REPO_SLUG_CACHE) > _REPO_SLUG_MAX:
            _REPO_SLUG_CACHE.popitem(last=False)


def repo_slug(cwd):
    """``Owner/repo`` from the git remote — what the Claude app shows.

    Cached per directory: this shells out to git, and a project's remote
    does not change while the relay runs. Never raises.
    """
    if not cwd:
        return ""
    with _CACHE_LOCK:
        if cwd in _REPO_SLUG_CACHE:
            _REPO_SLUG_CACHE.move_to_end(cwd)
            return _REPO_SLUG_CACHE[cwd]
    slug = ""
    try:
        out = subprocess.run(["git", "-C", cwd, "remote", "get-url", "origin"],
                             capture_output=True, timeout=3, **_host.UTF8)
        url = (out.stdout or "").strip()
        match = re.search(r"[:/]([^/:]+/[^/]+?)(?:\.git)?/?$", url)
        if match:
            slug = match.group(1)
    except (OSError, subprocess.SubprocessError):
        pass
    _remember_repo_slug(cwd, slug)
    return slug


def card_session_title(session_id, projects_dir=None, registry=None):
    """The title a wrist card shows after its repository: the name the app
    gave the session, else a title from its opening ask, at most 60
    characters; "" when neither is known. Never raises."""
    session_id = str(session_id or "").strip()
    if not session_id:
        return ""
    try:
        registry = session_registry() if registry is None else registry
        name = str((registry.get(session_id) or {}).get("name") or "").strip()
        if not name:
            path = _find_transcript(session_id[:12], projects_dir)
            if path:
                _, opening, _ = session_meta(path, scan_lines=40)
                name = derive_title(opening)
        name = " ".join(name.split())
        return name if len(name) <= 60 else name[:59].rstrip() + "…"
    except Exception:
        return ""


def derive_title(text):
    """A short title from the opening ask, the way the app titles sessions."""
    if not text:
        return ""
    title = re.sub(r"^/\S+\s*", "", str(text).strip())   # drop /slash-commands
    title = re.split(r"[.!?\n]", title)[0].strip(" ,;:-")
    if len(title) > 44:
        title = title[:43].rstrip() + "…"
    return title[:1].upper() + title[1:] if title else ""


_META_CACHE = OrderedDict()   # (path, scan_lines) -> what session_meta has read so far
_ORIGIN_CACHE = {}  # path -> ((mtime, size), (cwd, entrypoint))


def project_root(cwd):
    """The repository a directory belongs to, when it is a session's own
    worktree; otherwise the directory itself. The desktop app and the phone
    name the repository ("ClaudeWatch"), never the worktree it made for one
    session ("app-store-version-update-b03a35")."""
    cwd = str(cwd or "")
    marker = shape("path.worktree")
    # Either separator: a Windows cwd says .claude\\worktrees\\.
    for mark in dict.fromkeys((marker, marker.replace("/", os.sep))):
        if mark in cwd:
            return cwd.split(mark, 1)[0]
    # Any other worktree or subfolder ("wt-push", "ios") belongs to the
    # repository git says it does — found, not rebuilt. "Parent of the
    # folder plus the repository's name" made /x/proj/ios into /x/proj/proj,
    # and a project New Session could not open dropped out of its list
    # without a word (2026-10-05 review).
    try:
        from ClaudeRiskClassifier import repository_root
        root = repository_root(cwd)
    except Exception:
        root = None
    return root or cwd


def transcript_origin(path, scan_lines=60):
    """Where a transcript was written and what started it: (cwd, entrypoint).
    Both sit on its first lines, so this reads a handful, and it is cached
    for many more paths than the list screen's parse — the projects picker
    walks every transcript on the machine. Never raises."""
    def read():
        cwd = entry_point = ""
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                for index, line in enumerate(handle):
                    if index >= scan_lines or (cwd and entry_point):
                        break
                    entry = _json_object(line)
                    if entry is None:
                        continue
                    cwd = cwd or str(entry.get("cwd") or "")
                    entry_point = entry_point or str(entry.get("entrypoint") or "")
        except OSError:
            pass
        return cwd, entry_point
    return _stat_cached(_ORIGIN_CACHE, path, read, extra=scan_lines, limit=4096)


def transcripts_newest_first(projects_dir=None, only=None):
    """Every transcript on the machine as (mtime, path, folder, session_id),
    newest first. Never raises.

    ``only``, a set of session ids, leaves the rest out before they are
    stat-ed: the session list polls every few seconds and shows a handful
    of live sessions out of some 900 transcripts on this Mac."""
    root = projects_dir or CLAUDE_PROJECTS
    found = []
    try:
        for project in os.listdir(root):
            pdir = os.path.join(root, project)
            if not os.path.isdir(pdir):
                continue
            for entry in os.listdir(pdir):
                if not entry.endswith(".jsonl"):
                    continue
                if only is not None and entry[:-6] not in only:
                    continue
                path = os.path.join(pdir, entry)
                try:
                    mtime = os.path.getmtime(path)
                except OSError:
                    continue
                found.append((mtime, path, project, entry[:-6]))
    except OSError:
        return []
    found.sort(reverse=True)
    return found



# --------------------------------------------------------------------------
# What we know about Claude Code's transcript
#
# Every line below is a shape this file reads out of a file another product
# writes, in a format with no version number and no promise. When one of
# them changes upstream, the thread on the wrist quietly loses something —
# that is how "No response requested." became a reply bubble and how a
# /recap once showed nothing at all. So each shape is named here with the
# date it was last seen with our own eyes, and the code below refers to
# this table rather than repeating the string. A test fails if any of them
# is spelled out a second time somewhere else in this file.
#
# Seen means seen: each date is a transcript on this machine that contained
# it, not a date from documentation.
UPSTREAM_SHAPES = {
    "tag.task_notification":
        ("<task-notification>", "The wrapper around a background task's news "
         "in the transcript; its </…> closes it.", "2026-12-02"),
    "record.request_copy":
        ("api-request-blob", "A copy of what was sent to the model, from "
         "Claude Code 2.1.301: its message repeats a turn already in the "
         "transcript, and read as one it doubled every thread.", "2026-10-16"),
    "review.summary":
        ("summary", "Each finding /code-review prints, from Claude Code "
         "2.1.301, as a JSON list in its output: summary, with file and "
         "line beside it.", "2026-10-16"),
    "tag.local_command_stderr":
        ("<local-command-stderr>", "A slash command that failed inside the "
         "CLI, written as a user line, not a system one: /security-review "
         "without an origin to compare against.", "2026-10-16"),
    "key.is_meta":
        ("isMeta", "Marks a user line the CLI wrote, not the person: a "
         "skill's whole SKILL.md after its slash command.", "2026-10-16"),
    "system.subtype.local_command":
        ("local_command", "A slash command the CLI answered itself; its "
         "output is a system line, not an assistant turn.", "2026-10-11"),
    "system.level.error":
        ("error", "A system line the CLI marks as a failure. The phone "
         "paints both of these red; the watch is told which is which, by "
         "a notice's tone.", "2026-09-08"),
    "tag.command_name":
        ("<command-name>", "The echo of a slash command a person sent, "
         "carried as a user turn.", "2026-09-08"),
    "tag.command_args":
        ("<command-args>", "Its arguments, in a second tag.", "2026-09-08"),
    "tag.local_command_out":
        ("<local-command-", "What the command printed: stdout and stderr are "
         "the same tag with a different word, which is why the reader below "
         "matches the stem.", "2026-10-11"),
    "text.auth_failed":
        ("Failed to authenticate", "What Claude Code writes when its own "
         "sign-in has expired. It is the CLI's fault line, not Claude "
         "speaking — the wrist showed it as a reply, in a thread, under a "
         "working pulse. It also opens a slash command's local_command "
         "output when the CLI is signed out (a wrist /recap, "
         "2026-10-11).", "2026-10-11"),
    "text.nothing_to_add":
        ("No response requested.", "What Claude says when the CLI already "
         "answered and its own turn has nothing to add. Not a reply.",
         "2026-09-08"),
    "text.continue_nudge":
        ("Continue from where you left off.", "What Claude Code itself writes "
         "as a user turn when a headless run resumes a session mid-answer. "
         "Nobody said it; the wrist showed it as the owner's own message, "
         "each time answered by the filler above.", "2026-09-24"),
    "registry.bridged":
        ("bridgeSessionId", "The session registry's mark of a session "
         "Remote Control carries to the phone.", "2026-09-03"),
    "registry.started_at":
        ("startedAt", "When the registry says a session's process started, "
         "in milliseconds: a task output file born after it belongs to the "
         "live process, which writes the exit marker itself.", "2026-10-14"),
    "claude_app.cli_session":
        ("cliSessionId", "In the Claude app's per-session file under "
         "claude-code-sessions/: the Claude Code session id the registry "
         "and the transcript use.", "2026-11-01"),
    "claude_app.archived":
        ("isArchived", "In the same file: true once the session is archived "
         "in the app, which also stops it and archives its phone copy "
         "(wrist test 3, the app's archive_session tool).", "2026-11-01"),
    "registry.status":
        ("status", "The session registry's word on the turn, rewritten as "
         "it changes: busy from a prompt until the turn ends, idle after, "
         "also waiting and shell (Claude Code 2.1.308). The transcript says "
         "nothing while the model thinks.", "2026-10-25"),
    "registry.status_busy":
        ("busy", "A turn is running, thinking included.", "2026-10-25"),
    "registry.status_idle":
        ("idle", "The turn is over: a tool call it left unanswered is a "
         "leftover, not work.", "2026-10-25"),
    "registry.status_shell":
        ("shell", "A command the person runs in the session.", "2026-10-25"),
    "registry.status_waiting":
        ("waiting", "Waiting for the person: a permission dialog, a question "
         "(\"input needed\"), a sandbox request (Claude Code 2.1.317, "
         "with waitingFor saying which). Busy, by contrast, also covers a "
         "background agent or workflow after the turn has ended "
         "(delegatedActive).", "2026-11-04"),
    "key.stop_reason":
        ("stop_reason", "On an assistant line's message: why the model "
         "stopped. tool_use means the turn goes on.", "2026-11-04"),
    "stop.end_turn":
        ("end_turn", "The model finished its turn.", "2026-11-04"),
    "stop.stop_sequence":
        ("stop_sequence", "The model stopped on a stop sequence; the turn "
         "is over too (30 of about 5,000 turn ends on this Mac).",
         "2026-11-04"),
    "registry.name_source":
        ("nameSource", "How the registry says a session's name came about.",
         "2026-09-03"),
    "registry.name_derived":
        ("derived", "The nameSource of a name the CLI made from the folder "
         "(\"acme-3f\"): not a title anybody chose.", "2026-09-03"),
    "key.tool_use_result":
        ("toolUseResult", "Beside a tool's answer in a user line: what the "
         "tool did, as data. Read only for the receipt of a file Claude "
         "sent to the person.", "2026-11-17"),
    "receipt.attachments":
        ("attachments", "In SendUserFile's toolUseResult: one entry per "
         "file delivered, with its path on this computer.", "2026-11-17"),
    "receipt.is_image":
        ("isImage", "On such an entry: true when the file is a picture the "
         "phone draws in the conversation.", "2026-11-17"),
    "receipt.path":
        ("path", "On such an entry: where the file is on this computer. "
         "The picture itself is never in the transcript.", "2026-11-17"),
    "receipt.caption":
        ("caption", "In SendUserFile's toolUseResult: the line Claude wrote "
         "to go with the files.", "2026-11-17"),
    "key.compact_summary":
        ("isCompactSummary", "Marks the user line /compact writes: the whole "
         "summary of the conversation so far, which the terminal folds away. "
         "Read as a message it showed as the owner's own words, 30 KB of "
         "them, pinned at the head of the thread.", "2026-10-22"),
    "text.peer_trailer":
        ("This came from another Claude session", "The opening of the "
         "paragraph Claude Code writes under a message from another "
         "session. A wrist message in its short form is the watch sign and "
         "the words, so this is where the words end; unseen, the paragraph "
         "would read as the wearer's own.", "2026-11-16"),
    "text.interrupted":
        ("[Request interrupted", "The user line written when the person "
         "stops Claude (\"[Request interrupted by user]\", \"… for tool "
         "use]\"). The terminal says Interrupted; the wrist said nothing, "
         "and an answer seemed to stop mid-way.", "2026-10-22"),
    "text.caveat_opener":
        ("Caveat:", "How a slash command's local-command note opens, as a "
         "user turn nobody typed.", "2026-08-27"),
    "text.request_opener":
        ("[Request", "How an interruption notice opens (\"[Request "
         "interrupted by user]\"), as a user turn.", "2026-08-27"),
    "tag.system_reminder":
        ("system-reminder", "The tag of the notes Claude Code prepends to "
         "the very text a person typed.", "2026-09-24"),
    "task.exited":
        ("[exited", "The last words of a background task's output file "
         "when it has finished.", "2026-08-27"),
    "task.killed":
        ("[killed]", "…and when it was stopped.", "2026-08-27"),
    "task.launched":
        ("background with ID", "The tool result that says a background "
         "command started.", "2026-08-27"),
    "task.agent_id":
        ("agentId", "The same, for a background agent.", "2026-08-27"),
    "task.monitor_started":
        ("Monitor started (task", "The tool result that says a Monitor "
         "started; it is a background task like a command.", "2026-10-01"),
    "task.workflow_launched":
        ("Workflow launched in background. Task ID:", "The tool result that "
         "says a Workflow started; the phone counts it as a running task, "
         "like an agent.", "2026-10-22"),
    "wakeup.scheduled":
        ("Next wakeup scheduled for", "ScheduleWakeup's result when it took: "
         "\"Next wakeup scheduled for 07:42:00 (in 257s)\". The session "
         "comes back by itself then.", "2026-10-01"),
    "wakeup.stopped":
        ("Loop stopped", "ScheduleWakeup's result for stop: the pending "
         "wake-up is cancelled.", "2026-10-01"),
    "tag.task_id":
        ("<task-id>", "The id inside a task notification. A Monitor sends "
         "one with every event, so on its own it does not mean finished.",
         "2026-10-01"),
    "tag.task_status":
        ("<status>", "What makes a task notification an ending: completed, "
         "failed, killed. A Monitor's events carry none.", "2026-10-01"),
    "part.tool_result":
        ('"tool_result"', "A tool has answered, so nothing is running now.",
         "2026-09-04"),
    # The parsed forms of a content part's type, as the readers compare
    # them: the relay matches a card's call to its answer by these, and a
    # rename upstream would leave every answered-at-the-desk card on the
    # wrist (2026-10-17 tech-debt review, item 6).
    "type.tool_use":
        ("tool_use", "A content part calling a tool; the id it carries "
         "comes back on the answer.", "2026-10-17"),
    "type.tool_result":
        ("tool_result", "A content part answering a tool call, read as the "
         "parsed type rather than the raw text the line check above uses.",
         "2026-10-17"),
    # Read by the hook (ClaudeRiskClassifier.py), which cannot import this
    # module — it runs on every prompt, and this module imports it — so it
    # spells them out, and a test holds its spelling to these entries.
    "key.plan_file_path":
        ("planFilePath", "Where plan mode keeps the plan: attachment."
         "planFilePath on a transcript line, and in ExitPlanMode's input.",
         "2026-10-17"),
    "key.permission_mode":
        ("permissionMode", "The mode a turn ran in, on each transcript "
         "line; the hook watches for \"auto\".", "2026-10-17"),
    "mode.auto":
        ("auto", "Auto mode: no permission card, the app's own safety check "
         "decides, and it refuses an archive asked through another "
         "session's message.", "2026-11-24"),
    "mode.bypass":
        ("bypassPermissions", "The permission mode that skips every prompt. "
         "Claude Code holds a message from outside for a click in such a "
         "session, so a wrist message goes the old way there.", "2026-10-22"),
    "mode.plan":
        ("plan", "Plan mode, which Claude Code counts as bypassing when it "
         "decides whether to hold a message from outside.", "2026-10-17"),
    "registry.messaging_socket":
        ("messagingSocketPath", "The session's inbox socket, in its "
         "registry file: where a wrist message is posted so the open "
         "session itself reads it (Claude Code 2.1.303).", "2026-10-22"),
    "entrypoint.sdk_cli":
        ("sdk-cli", "What a transcript and the session registry call a run "
         "nobody is sitting at: `claude -p`, the Agent SDK, a scheduled "
         "loop. The phone never lists them, and nobody starts a session "
         "in the folder a loop works in.", "2026-09-23"),
    "path.worktree":
        ("/.claude/worktrees/", "Where Claude Code, and the desktop app, "
         "put a session's own worktree inside the repository it belongs "
         "to. The app names the repository, not the worktree.", "2026-09-23"),
}


def shape(name):
    """The upstream string named in UPSTREAM_SHAPES. Reading them through
    one door is what makes the table true rather than decorative."""
    return UPSTREAM_SHAPES[name][0]


# System subtypes we have no reading for. Not an error — Claude Code emits
# plenty this file has no business rendering — but a new one is the first
# sign that a transcript has grown a shape we do not know, so the relay log
# gets one line the first time each is seen rather than nothing at all.
_UNKNOWN_SUBTYPES = set()


def note_unknown_subtype(subtype):
    if not subtype or subtype in _UNKNOWN_SUBTYPES:
        return False
    _UNKNOWN_SUBTYPES.add(subtype)
    print("watch_dashboard: transcript has a system line this helper does "
          "not read: subtype %r" % subtype, file=sys.stderr)
    return True


# Prefixes the harness injects as a "user" turn that no human typed. Both
# the session list (its title) and the thread (its first turn) skip them;
# they used to each carry this tuple, and a prefix Claude Code adds
# tomorrow would have been skipped on one screen and shown on the other.
_SYSTEM_OPENERS = ("<", shape("text.caveat_opener"), shape("text.request_opener"))


# Claude Code rides its own notes INTO the person's message: memory recall,
# pending notifications, CLAUDE.md on a first turn arrive as a
# <system-reminder> block prepended to the very text the person typed.
# Seen 2026-09-24 in front of "proceed", "Merged #580", "Trigger a new
# TestFlight build": one string, reminder first, so the turn opened with
# "<" and both screens skipped it as harness noise — the person's own
# words, gone from their own thread, whenever the CLI had a note to attach.
_SYSTEM_REMINDER = re.compile(r"<{0}>.*?</{0}>\s*".format(
    re.escape(shape("tag.system_reminder"))), re.S)

def _tag_pattern(tag, inner, flags=0):
    """A reader for a tag out of UPSTREAM_SHAPES, so a tag that changes
    upstream is changed in one place: ``<x>`` opens, ``</x>`` closes,
    ``inner`` between."""
    return re.compile(re.escape(tag) + inner + re.escape("</" + tag[1:]), flags)


_COMMAND_NAME = _tag_pattern(shape("tag.command_name"), r"\s*(/?[\w:-]+)\s*")
_COMMAND_ARGS = _tag_pattern(shape("tag.command_args"), r"(.*?)", re.S)
# A stem, not a whole tag: stdout and stderr share it, so the word and the
# closing ">" follow it on both ends.
_STEM = re.escape(shape("tag.local_command_out"))
_CLOSE_STEM = re.escape("</" + shape("tag.local_command_out")[1:])
_TAGGED_OUT = re.compile(_STEM + r"(?:stdout|stderr)>(.*?)" + _CLOSE_STEM + r"(?:stdout|stderr)>",
                         re.S)


def _command_sent(lead):
    """"/recap" — or "/loop 5m /x" — from the tagged echo of a slash
    command, or None when this is not one."""
    m = _COMMAND_NAME.search(lead)
    if not m:
        return None
    args = _COMMAND_ARGS.search(lead)
    tail = " ".join(args.group(1).split()) if args else ""
    # The desktop app's /wrap-up and /recap pass their session as JSON
    # ({"session_id": …}): the app's to read, never words the person typed.
    if tail[:1] in "{[":
        try:
            json.loads(tail)
            tail = ""
        except ValueError:
            pass
    return (m.group(1) + " " + tail).strip()


def _system_text(entry):
    """What a system line says, with the CLI's own tags peeled off.

    This is the whole output of a slash command — a /recap is several
    paragraphs — and it used to be flattened to one line and cut at 200
    characters with no marker, before it ever left the Mac. The cap was
    written for the one-line notices ("Unknown command: /verify") that
    share this shape, and the test fixture for a recap was 58 characters
    long, which is why nobody saw it. On the wrist the tap that opens a
    collapsed bubble then revealed the same 200 characters, so the
    truncation looked like the command's own answer.

    Same rule as an assistant reply now: keep the lines, bound the work
    rather than the sentence, and if something truly enormous is ever
    cut, cut at a word and say so.
    """
    for key in ("content", "message", "text"):
        value = entry.get(key)
        if isinstance(value, dict):
            value = value.get("content")
        if isinstance(value, str) and value.strip():
            inner = "\n".join(m.group(1) for m in _TAGGED_OUT.finditer(value))
            text = plain_text(_findings_as_lines((inner or value)[:32768]))
            if len(text) > TURN_CHARS:
                text = text[:TURN_CHARS].rsplit(" ", 1)[0] + " …"
            return text
    return ""


_JSON_FENCE = re.compile(r"```json[ \t]*\n(.*?)\n```", re.S)


def _findings_as_lines(text):
    """A review's JSON findings as one line each — "calc.py:2 — what is
    wrong" — in place of the block. Any other code is left for
    plain_text to box: only a list whose every item carries a summary
    is a review's findings."""
    def lines(match):
        try:
            found = json.loads(match.group(1))
        except ValueError:
            return match.group(0)
        key = shape("review.summary")
        if not (isinstance(found, list) and found
                and all(isinstance(f, dict) and f.get(key) for f in found)):
            return match.group(0)
        out = []
        for f in found:
            where = ":".join(str(p) for p in (f.get("file"), f.get("line")) if p not in (None, ""))
            summary = " ".join(str(f[key]).split())
            out.append("- %s — %s" % (where, summary) if where else "- " + summary)
        return "\n".join(out)
    return _JSON_FENCE.sub(lines, text)


# No command in it (2026-11-09): the watch draws a Sign in button beside
# a "signin" notice, and the wearer cannot run anything from the wrist.
SIGNED_OUT_NOTICE = ("Claude Code on this computer is signed out. Sign in "
                     "again on the computer.")
# What the terminal shows in place of /compact's summary and of a stop.
COMPACTED_NOTICE = "Conversation compacted"
INTERRUPTED_NOTICE = "Interrupted"


def _notice(text, tone, entry):
    """A system notice turn, carrying the tone the watch draws it in:
    "signin" (Claude Code on this Mac is signed out; the person has to act
    there, and the notice says how), "error" (a line the CLI itself marks as
    a failure) or "output" (what a slash command printed, /recap or /cost:
    ordinary output, not a fault). Claude Code's own fault lines are
    notices, never drawn as replies."""
    return {"role": "system", "kind": "notice", "tone": tone, "text": text,
            "desc": "", "at": entry.get("timestamp", "")}


# Pictures a transcript carries, kept in memory so the watch can ask for
# one by name. A screenshot pasted into Claude Code arrives as a base64
# image part, and until 2026-09-18 every screen here dropped it: a turn
# that was only a picture showed as nothing at all, which reads as the
# watch having lost the message.
#
# In memory, not on disk: these are the user's own screens, and the
# relay's promise is that nothing about a session is written anywhere new.
# (Making one wrist-sized puts it in a private temp folder for the moment
# sips takes, removed straight after: _wrist_sized.)
# Bounded twice — a count and a total size — because a long session of
# screenshots must not grow the helper until the Mac notices.
_IMAGES = OrderedDict()      # ref -> (media_type, base64 str, or bytes once wrist-sized)
IMAGE_CACHE_MAX = 24
IMAGE_CACHE_BYTES = 24 * 1024 * 1024
IMAGE_MAX_BYTES = 6 * 1024 * 1024        # one picture; a watch shows less
# What the watch is sent: the longest side at most this many pixels, as a
# JPEG. A full-size screenshot (half a megabyte, 2000 px tall) did not
# finish crossing a slow wrist link inside the watch's ten seconds, and
# the wrist said "Picture no longer held" for pictures the relay still had
# (2026-10-24). 1200 px is still sharp in the full-screen, zoomable view.
IMAGE_WRIST_EDGE = 1200
IMAGE_WRIST_QUALITY = 70
SIPS = "/usr/bin/sips"       # macOS's own; elsewhere the original is sent
# A picture Claude SENDS the person (the SendUserFile tool) is not in the
# transcript at all: the tool's receipt names a file on this computer, and
# until 2026-11-17 the phone drew it while the wrist showed a bare tool
# row. Only where the file is and how it looked is kept; it is read when
# the watch asks, and again if the cache above has let it go.
_IMAGE_FILES = OrderedDict()  # ref -> (path, size, mtime_ns)
IMAGE_FILES_MAX = 200
# Where each picture in the cache came from, so one the cache has let go
# can be read again instead of being "no longer held" for good (#893): the
# line of a transcript ("claude"), the line of a Codex chat ("codex"), or
# a file a Codex reply linked ("file"). No picture data is kept here, and
# what is read again is served only if it is the same picture: the
# reference is a hash of the picture itself.
_IMAGE_ORIGINS = OrderedDict()  # ref -> (kind, path, byte offset of the line)
IMAGE_ORIGINS_MAX = 2000
IMAGE_LINE_MAX = 48 * 1024 * 1024    # one transcript line read again
# A path in a transcript is another program's word. What is served must
# open as a picture: these first bytes, never the name or the claimed type.
_PICTURE_BRANDS = (b"heic", b"heix", b"heif", b"mif1")
# The most of one turn the thread view carries, cut at a word and marked.
# A wrist-sent message (watch_relay.SEND_CHARS) must fit in it whole, or
# the watch's echo of a long message would never find its own turn.
TURN_CHARS = 32000


def remember_image(part):
    """Keep one transcript image part and return its reference, or None if
    it is not a picture we can serve. Never raises."""
    try:
        source = part.get("source") or {}
        data = source.get("data")
        media = str(source.get("media_type") or "")
        if (source.get("type") != "base64" or not isinstance(data, str)
                or not media.startswith("image/")
                or len(data) > IMAGE_MAX_BYTES):
            return None
        ref = hashlib.sha256(data.encode("ascii", "ignore")).hexdigest()[:16]
        with _CACHE_LOCK:
            if ref in _IMAGES:
                _IMAGES.move_to_end(ref)
            else:
                _IMAGES[ref] = (media, data)
            while (len(_IMAGES) > IMAGE_CACHE_MAX
                   or sum(len(v[1]) for v in _IMAGES.values()) > IMAGE_CACHE_BYTES):
                _IMAGES.popitem(last=False)
        return ref
    except Exception:
        return None


def _picture_type(head):
    """The media type the first bytes of a file say it is, or None when
    they are not a picture the watch can draw. SVG is text, and is not."""
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if head[4:8] == b"ftyp" and head[8:12] in _PICTURE_BRANDS:
        return "image/heic"
    return None


def _picture_file(path, expect=None):
    """``(media_type, size, mtime_ns, handle)`` of a picture file, open for
    reading, or None: a regular file — a link is not followed — no larger
    than one picture may be, whose first bytes are a picture's. With
    ``expect`` (size, mtime_ns) it must also be the file that was sent.
    The caller closes the handle. Never raises."""
    handle = None
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        if os.path.islink(path):
            return None
        handle = os.fdopen(os.open(path, flags), "rb")
        found = os.fstat(handle.fileno())
        if (not stat.S_ISREG(found.st_mode) or not 0 < found.st_size <= IMAGE_MAX_BYTES
                or (expect and expect != (found.st_size, found.st_mtime_ns))):
            handle.close()
            return None
        media = _picture_type(handle.read(16))
        if media is None:
            handle.close()
            return None
        handle.seek(0)
        return media, found.st_size, found.st_mtime_ns, handle
    except Exception:
        if handle:
            try:
                handle.close()
            except Exception:
                pass
        return None


def remember_image_file(path, media=None):
    """Keep where one picture Claude sent is, and return its reference, or
    None if it is not a picture we can serve. The reference says nothing of
    the path, and nothing is read past the first bytes until the watch
    asks. Never raises."""
    try:
        if not isinstance(path, str) or not path or not os.path.isabs(path):
            return None
        if media is not None and not str(media).startswith("image/"):
            return None
        got = _picture_file(path)
        if got is None:
            return None
        _, size, mtime, handle = got
        handle.close()
        ref = hashlib.sha256(
            ("file\0%s\0%d\0%d" % (path, size, mtime)).encode("utf-8", "replace")
        ).hexdigest()[:16]
        with _CACHE_LOCK:
            _IMAGE_FILES[ref] = (path, size, mtime)
            _IMAGE_FILES.move_to_end(ref)
            while len(_IMAGE_FILES) > IMAGE_FILES_MAX:
                _IMAGE_FILES.popitem(last=False)
        return ref
    except Exception:
        return None


def _image_from_file(ref):
    """``(media_type, bytes)`` of a sent picture, read from its file,
    wrist-sized and put in the cache, or None: gone, changed since it was
    sent, or no longer a picture. Never raises."""
    try:
        kept = _IMAGE_FILES.get(ref)
        if not kept:
            return None
        path, size, mtime = kept
        got = _picture_file(path, expect=(size, mtime))
        if got is None:
            return None
        media, _, _, handle = got
        with handle:
            raw = handle.read(IMAGE_MAX_BYTES + 1)
        if not raw or len(raw) > IMAGE_MAX_BYTES:
            return None
        media, raw = _wrist_sized(media, raw)
        with _CACHE_LOCK:
            _IMAGES[ref] = (media, raw)
            _IMAGES.move_to_end(ref)
            while (len(_IMAGES) > IMAGE_CACHE_MAX
                   or sum(len(v[1]) for v in _IMAGES.values()) > IMAGE_CACHE_BYTES):
                _IMAGES.popitem(last=False)
        return media, raw
    except Exception:
        return None


def _sent_pictures(entry):
    """The turn for a receipt of pictures Claude sent the person, or None:
    Claude's caption and a reference per picture. Read from the receipt,
    not the call, so a send that failed shows nothing. Never raises."""
    try:
        receipt = entry.get(shape("key.tool_use_result"))
        if not isinstance(receipt, dict):
            return None
        attachments = receipt.get(shape("receipt.attachments"))
        if not isinstance(attachments, list):
            return None
        refs = []
        for item in attachments:
            if not isinstance(item, dict) or item.get(shape("receipt.is_image")) is not True:
                continue
            ref = remember_image_file(item.get(shape("receipt.path")), item.get("media_type"))
            if ref and ref not in refs:
                refs.append(ref)
        if not refs:
            return None
        caption = receipt.get(shape("receipt.caption"))
        text = plain_text(caption[:TURN_CHARS]).strip() if isinstance(caption, str) else ""
        return {"role": "assistant", "kind": "text", "text": text or "[image]",
                "desc": "", "at": entry.get("timestamp", ""), "images": refs}
    except Exception:
        return None


def note_image_origin(ref, kind, path, offset=0):
    """Remember where a cached picture came from: ``kind`` is "claude" or
    "codex" (a line of that transcript, starting at byte ``offset``) or
    "file" (a picture file). Never raises."""
    try:
        if not ref or not isinstance(path, str) or not path:
            return
        with _CACHE_LOCK:
            _IMAGE_ORIGINS[ref] = (kind, path, int(offset))
            _IMAGE_ORIGINS.move_to_end(ref)
            while len(_IMAGE_ORIGINS) > IMAGE_ORIGINS_MAX:
                _IMAGE_ORIGINS.popitem(last=False)
    except Exception:
        return


def _recall_image(ref):
    """Read again the line or file a picture came from, so it is back in
    the cache; True when it is. The source may have changed since — a
    transcript rewritten, a file replaced — and then whatever it holds now
    has another reference and this one stays missing. Never raises."""
    try:
        origin = _IMAGE_ORIGINS.get(ref)
        if not origin:
            return False
        kind, path, offset = origin
        if kind == "file":
            got = _picture_file(path)
            if got is None:
                return False
            media, _, _, handle = got
            with handle:
                raw = handle.read(IMAGE_MAX_BYTES + 1)
            remember_image({"source": {"type": "base64", "media_type": media,
                                       "data": base64.b64encode(raw).decode("ascii")}})
        elif kind in ("claude", "codex"):
            with open(path, "rb") as handle:
                handle.seek(offset)
                raw = handle.readline(IMAGE_LINE_MAX + 1)
            if len(raw) > IMAGE_LINE_MAX or not raw.endswith(b"\n"):
                return False
            line = raw.decode("utf-8", "replace")
            if kind == "claude":
                entry = _json_object(line)
                if entry is None:
                    return False
                _message_parts(_message_of(entry).get("content"))
            else:
                import codex_sessions
                codex_sessions.pictures_in_line(line)
        else:
            return False
        return ref in _IMAGES
    except Exception:
        return False


def image_bytes(ref):
    """``(media_type, bytes)`` for a reference the watch asks for, or None.
    Wrist-sized the first time it is asked for, and kept that way, so the
    work is done once and the cache holds the smaller copy. A picture the
    cache has let go is read again from where it came. Never raises —
    an unreadable picture is a missing one."""
    ref = str(ref or "")
    got = _IMAGES.get(ref)
    if not got:
        sent = _image_from_file(ref)
        if sent:
            return sent
        got = _IMAGES.get(ref) if _recall_image(ref) else None
    if not got:
        return None
    media, data = got
    if isinstance(data, bytes):
        return media, data
    try:
        raw = base64.b64decode(data)
    except Exception:
        return None
    media, raw = _wrist_sized(media, raw)
    with _CACHE_LOCK:
        if ref in _IMAGES:
            _IMAGES[ref] = (media, raw)
    return media, raw


def _wrist_sized(media, raw):
    """``(media_type, bytes)`` no larger than the watch can use: the longest
    side capped at IMAGE_WRIST_EDGE, as a JPEG, by macOS's ``sips``. The
    original whenever that is not smaller, or anything fails — no sips, as
    on Linux, a picture sips cannot read, a slow run. Never raises.

    sips reads and writes files, so the picture spends a moment in a
    private folder (mkdtemp: 0700, this user only) that is removed before
    returning, whatever happened."""
    if not os.path.exists(SIPS):
        return media, raw
    folder = None
    try:
        folder = tempfile.mkdtemp(prefix="tapproval-picture-")
        source = os.path.join(folder, "in")
        target = os.path.join(folder, "out.jpg")
        with open(source, "wb") as handle:
            handle.write(raw)
        sized = subprocess.run([SIPS, "-g", "pixelWidth", "-g", "pixelHeight", source],
                               capture_output=True, text=True, timeout=5)
        sides = [int(n) for n in re.findall(r"pixel(?:Width|Height):\s*(\d+)", sized.stdout)]
        if sized.returncode != 0 or len(sides) != 2:
            return media, raw
        command = [SIPS, "-s", "format", "jpeg",
                   "-s", "formatOptions", str(IMAGE_WRIST_QUALITY)]
        if max(sides) > IMAGE_WRIST_EDGE:
            command += ["-Z", str(IMAGE_WRIST_EDGE)]
        done = subprocess.run(command + [source, "--out", target],
                              capture_output=True, timeout=10)
        if done.returncode != 0 or not os.path.exists(target):
            return media, raw
        with open(target, "rb") as handle:
            small = handle.read()
        if 0 < len(small) < len(raw):
            return "image/jpeg", small
        return media, raw
    except Exception:
        return media, raw
    finally:
        if folder:
            shutil.rmtree(folder, ignore_errors=True)


def _message_parts(content):
    """``(text, tool_use part, image refs)`` of a transcript message, in one
    pass: the first NON-EMPTY text part — Claude Code does emit empty
    leading text blocks, and taking the first one would drop the real reply
    — the first tool_use part, and a reference per picture. Both screens
    that read messages go through here, so an added part type is handled
    once."""
    if isinstance(content, str):
        return _SYSTEM_REMINDER.sub("", content), None, []
    text, tool, images = "", None, []
    if isinstance(content, list):
        for part in content:
            if not isinstance(part, dict):
                continue
            kind = part.get("type")
            if kind == "text" and not text and isinstance(part.get("text"), str):
                # Without the harness's own note, so a part that is ONLY a
                # reminder counts as empty and the person's text after it
                # — same part or the next — is what both screens read.
                text = _SYSTEM_REMINDER.sub("", part["text"])
            elif kind == shape("type.tool_use") and tool is None:
                tool = part
            elif kind == "image":
                ref = remember_image(part)
                if ref:
                    images.append(ref)
    return text, tool, images

def _meta_start():
    return {"offset": 0, "lines": 0, "cwd": None, "opening": None, "turns": 0}


def _fold_meta(state, line, scan_lines):
    """One transcript line into what session_meta knows. Lines past
    ``scan_lines`` change nothing: a session of slash commands never has an
    opening, and waiting for one read the whole transcript (2026-09-30)."""
    if state["lines"] >= scan_lines:
        return
    state["lines"] += 1
    entry = _json_object(line)
    if entry is None:
        return
    if state["cwd"] is None and isinstance(entry.get("cwd"), str) and entry["cwd"]:
        state["cwd"] = entry["cwd"]
    message = _message_of(entry)
    if message.get("role") != "user" or entry.get(shape("key.is_meta")):
        return
    state["turns"] += 1
    if state["opening"] is not None:
        return
    text, _, _ = _message_parts(message.get("content"))
    lead = str(text).lstrip()
    # Skip system-injected openers; we want what the human asked.
    if lead and not lead.startswith(_SYSTEM_OPENERS):
        state["opening"] = " ".join(plain_text(text).split())[:120]


def session_meta(path, scan_lines=600):
    """``(cwd, opening ask, user turns)`` from a transcript's first
    ``scan_lines`` lines — what :func:`_session_meta` reads, followed
    instead of re-read. Each call folds in only the whole lines appended
    since the last, and once ``scan_lines`` lines are in nothing more is
    read. An active session's size changes on every poll, and a stat-keyed
    cache re-parsed its first 600 lines each time: about 80 ms a session,
    a /sessions, on a live 7.7 MB transcript (2026-10-21). Never raises."""
    key = (path, scan_lines)
    with _CACHE_LOCK:
        cached = _META_CACHE.get(key)
    # A copy: two requests following the same transcript at once each fold
    # from where the cache stood, and neither counts a turn twice.
    state = dict(cached) if cached else _meta_start()
    if state["lines"] >= scan_lines:
        try:
            if os.path.getsize(path) >= state["offset"]:
                return state["cwd"], state["opening"], state["turns"]
        except OSError:
            return state["cwd"], state["opening"], state["turns"]
        state = _meta_start()                       # shrank: a rewrite
    lines, offset, shrunk = _read_appended(path, state["offset"],
                                           limit=scan_lines - state["lines"])
    if shrunk:
        state = _meta_start()
    for line in lines:
        _fold_meta(state, line, scan_lines)
    state["offset"] = offset
    _bounded_put(_META_CACHE, key, state, 256)
    return state["cwd"], state["opening"], state["turns"]


def _session_meta(path, scan_lines=600):
    """Read what a transcript says about itself: real cwd, opening ask, size.

    Claude Code's directory names are the working directory with every
    non-alphanumeric character replaced by "-", which is lossy: a project
    called familia-gateway is indistinguishable from a folder "gateway"
    inside "familia". The transcript carries the true ``cwd``, so read it.
    Never raises.
    """
    state = _meta_start()
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if state["lines"] >= scan_lines:
                    break
                _fold_meta(state, line, scan_lines)
    except OSError:
        pass
    return state["cwd"], state["opening"], state["turns"]


_AUDIT_PATH_MEMO = (None, None)   # (what it was read from, the path)


def _audit_log_path():
    """Where the audit log lives — the hook's answer, not a second one.

    The environment variable was honoured but a path set in the policy file
    was not, so a user who moved their log saw a permanently empty Today
    screen with nothing to explain it. Ask the classifier when it is
    importable (the normal deployment) and fall back to the same default.

    Polled every few seconds, so the answer is kept until what it was read
    from changes — the config file named, that file's age, and the home
    folder — rather than reloading the whole policy on every poll.
    """
    global _AUDIT_PATH_MEMO
    explicit = os.environ.get("CLAUDE_RISK_AUDIT_LOG")
    if explicit:
        return os.path.expanduser(explicit)
    config = os.environ.get("CLAUDE_RISK_CONFIG")
    try:
        age = os.stat(os.path.expanduser(config)).st_mtime_ns if config else None
    except OSError:
        age = None
    key = (config, age, os.path.expanduser("~"))
    if _AUDIT_PATH_MEMO[0] == key:
        return _AUDIT_PATH_MEMO[1]
    try:
        from ClaudeRiskClassifier import _audit_path, load_policy
        path = _audit_path(load_policy())
    except Exception:
        return os.path.expanduser("~/.claude/risk-audit.jsonl")
    _AUDIT_PATH_MEMO = (key, path)
    return path


# What one silenced prompt is worth in seconds of somebody's attention.
#
# Deliberately mean. The real cost of a permission prompt is the context
# switch back to the laptop, which is a good deal more than five seconds —
# but a number that flatters the tool is worse than no number at all, and
# every screen that shows this must call it an estimate. Five seconds is
# the figure that survives an argument.
SECONDS_PER_SILENCED_PROMPT = 5


def _count_decision(stats, entry):
    """Fold one audit entry into the four counts the Today screen and the
    recap share. Returns whether the wrist answered it.

    Both screens used to keep this arithmetic by hand, beside a comment
    promising they could never disagree. A promise kept by a comment is
    kept until the next edit; one function keeps it structurally.
    The classifier's verdict is counted, not the mode: in shadow mode
    nothing is acted on, but "would not have bothered you" is still the
    honest measure of the triage.
    """
    if entry.get("audit_type") == "watch_receipt":
        answered = entry.get("watch") in ("allow", "deny", "answer")
        stats["answered_on_watch"] += int(answered)
        return answered
    stats["total"] += 1
    if entry.get("decision") == "allow":
        stats["silenced"] += 1
    else:
        stats["asked"] += 1
    answered = entry.get("watch") in ("allow", "deny", "answer", "always", "dont_ask")
    if answered:
        stats["answered_on_watch"] += 1
    return answered


def _finish_counts(stats):
    """The two derived numbers, from the same constant on both screens."""
    stats["silenced_percent"] = (int(round(100.0 * stats["silenced"]
                                           / stats["total"]))
                                 if stats["total"] else 0)
    stats["seconds_saved"] = stats["silenced"] * SECONDS_PER_SILENCED_PROMPT
    return stats

# Running per-day totals per audit log, so each request reads only the
# bytes appended since the last one — the audit log grows for the
# product's whole lifetime and must never be rescanned from byte zero.
_ACTIVITY_STATE = {}    # path -> {"day", "offset", ...running stats}
_ACTIVITY_LOCK = threading.Lock()


def _local_time(stamp):
    """("YYYY-MM-DD", "HH:MM") of an ISO timestamp in this machine's zone,
    or None when it does not parse or names no zone."""
    moment = _parse_moment(stamp)
    if moment is None or moment.tzinfo is None:
        return None
    local = moment.astimezone()
    return local.strftime("%Y-%m-%d"), local.strftime("%H:%M")


def activity_summary(audit_log=None, now=None, background=False):
    """What the triage actually did today, and the last few decisions.

    This is the product's own thesis made visible: how many prompts were
    handled without a human, and how few needed one. Never raises.
    """
    now = now or time.time()
    # The wearer's day, not UTC's: the log is written in UTC, and Today
    # turned over at 02:00 in Copenhagen and clocked 09:30 as 07:30.
    today = time.strftime("%Y-%m-%d", time.localtime(now))
    path = audit_log or _audit_log_path()
    # Requests run on their own threads, and this reads a file offset,
    # advances it, and adds to counters. Two overlapping calls — the watch
    # and the bridge poll independently — would each fold the same appended
    # lines into the same totals, and the day's numbers would be wrong for
    # the rest of the day with nothing to show why.
    with _ACTIVITY_LOCK:
        stats = _activity_summary_locked(path, today)
    history = _overview_history(now=now, background=background)
    stats.update(session_count=history["sessions"] if history else None,
                 agents=history["agents"] if history else [], sessions_loading=history is None)
    return stats


def _count_recorded_decision(stats, entry):
    """Actual human requests, excluding hypothetical triage and auto-allow.

    Older logs without enforce-mode evidence cannot prove a person was
    asked. A recorded wrist answer does prove it. Native answer receipts
    complement their hook request; they never create another request.
    """
    answered = entry.get("watch") in ("allow", "deny", "answer", "always", "dont_ask")
    receipt = entry.get("audit_type") == "watch_receipt"
    skipped = entry.get("watch") == "skipped-parity"
    needed = not receipt and not skipped and (answered or (
        entry.get("mode") == "enforce" and entry.get("decision") == "escalate"))
    stats["decisions_needed"] += int(needed)
    stats["recorded_watch_answers"] += int(answered)


def _activity_summary_locked(path, today):
    """The body of :func:`activity_summary`, holding ``_ACTIVITY_LOCK``."""

    def fresh_state():
        return {"day": today, "offset": 0, "total": 0, "silenced": 0,
                "asked": 0, "answered_on_watch": 0, "tiers": {}, "recent": [],
                "decisions_needed": 0, "recorded_watch_answers": 0}

    state = _ACTIVITY_STATE.get(path)
    if state is None or state["day"] != today:
        # A new day starts where the old one stopped reading: everything
        # before that offset was read before midnight, so none of it is
        # today's. Starting from byte zero read the lifetime log each night.
        carried = state["offset"] if state is not None else 0
        state = fresh_state()
        state["offset"] = carried
        _ACTIVITY_STATE[path] = state

    lines, state["offset"], shrunk = _read_appended(path, state["offset"])
    if shrunk:
        # Rewritten log: the returned lines ARE the whole new file, so the
        # counts start over — folding them into yesterday's totals would
        # double-count everything that survived the rewrite.
        offset = state["offset"]
        state = fresh_state()
        state["offset"] = offset
        _ACTIVITY_STATE[path] = state
    for line in lines:
        entry = _json_object(line)
        if entry is None:
            continue
        local = _local_time(entry.get("ts"))
        if local is None or local[0] != today:
            continue
        tier = entry.get("tier", "?")
        state["tiers"][tier] = state["tiers"].get(tier, 0) + 1
        _count_recorded_decision(state, entry)
        if _count_decision(state, entry):
            state["recent"].append({
                "verdict": entry.get("watch"),
                "tier": tier,
                "headline": entry.get("headline", ""),
                "project": entry.get("project") or "",
                "at": local[1],
                "agent": entry.get("agent") if entry.get("agent") in ("codex", "claude") else None,
            })
            state["recent"] = state["recent"][-12:]

    stats = {key: state[key] for key in
             ("total", "silenced", "asked", "answered_on_watch",
              "decisions_needed", "recorded_watch_answers")}
    stats["tiers"] = dict(state["tiers"])
    stats["recent"] = list(reversed(state["recent"]))
    return _finish_counts(stats)


# The recap is a lifetime figure, but its counts only ever add up: the
# total, the four buckets, CRITICAL and the first day. So it follows the
# audit log the way the Today screen does, reading only what was appended
# since the last ask; a rotation (the file shrank) starts it over. It used
# to re-read the whole log, at most once a minute (2026-10-21).
_RECAP_CACHE = OrderedDict()   # path -> {"offset", the running counts}


def _recap_start():
    return {"offset": 0, "total": 0, "silenced": 0, "asked": 0,
            "answered_on_watch": 0, "critical": 0, "first_day": "",
            "decisions_needed": 0, "recorded_watch_answers": 0}


def recap_summary(audit_log=None, now=None, background=False):
    """Everything the triage has done since the log began. Never raises."""
    path = audit_log or _audit_log_path()
    with _CACHE_LOCK:
        cached = _RECAP_CACHE.get(path)
    # A copy, so two requests at once never fold the same lines twice.
    running = dict(cached) if cached else _recap_start()
    lines, offset, shrunk = _read_appended(path, running["offset"])
    if shrunk:
        running = _recap_start()
    for line in lines:
        entry = _json_object(line)
        if entry is None:
            continue              # a torn line is not a reason to fail
        _count_decision(running, entry)
        _count_recorded_decision(running, entry)
        day = str(entry.get("ts", ""))[:10]
        if day and (not running["first_day"] or day < running["first_day"]):
            running["first_day"] = day
        if entry.get("tier") == "CRITICAL":
            running["critical"] += 1
    running["offset"] = offset
    _bounded_put(_RECAP_CACHE, path, running, 8)
    stats = _recap_facts(running, now)
    history = _overview_history(now=now, background=background)
    stats.update(session_count=history["all_sessions"] if history else None,
                 agents=history["all_agents"] if history else [], sessions_loading=history is None)
    if history and history["first_day"]:
        from datetime import date
        today = date.fromtimestamp(time.time() if now is None else now)
        stats["session_days"] = max(1, (today - date.fromisoformat(history["first_day"])).days + 1)
    else:
        stats["session_days"] = 0
    return stats


def _recap_facts(running, now=None):
    """The answer from the running counts: the derived numbers, and how
    many days the log covers up to today."""
    stats = {key: value for key, value in running.items() if key != "offset"}
    stats.update(days=0, silenced_percent=0, seconds_saved=0)
    _finish_counts(stats)
    if stats["first_day"]:
        from datetime import datetime, timezone
        try:
            start = datetime.strptime(stats["first_day"], "%Y-%m-%d")
            today = datetime.fromtimestamp(now or time.time(), timezone.utc)
            stats["days"] = max(1, (today.date() - start.date()).days + 1)
        except ValueError:
            pass
    return stats


_TRANSCRIPT_PATHS = {}   # full session id -> path, validated with exists()
_TRANSCRIPT_PATHS_MAX = 4096


def _remember_transcript(path):
    """Memoise where a session's transcript is, for _find_transcript, under
    its full id: a card's 12-character prefix and the resolver's full id
    then find the same entry, where each used to walk every project
    folder for itself (2026-10-21)."""
    session_id = os.path.basename(path)[:-len(".jsonl")]
    _bounded_put(_TRANSCRIPT_PATHS, session_id, path, _TRANSCRIPT_PATHS_MAX)


def _find_transcript(prefix, projects_dir=None):
    """Path of the transcript whose session id starts with ``prefix``.
    None when there is no match, or more than one session matches.
    Memoised — the watch resolves the same session every couple of
    seconds while a thread view is open. Never raises."""
    # "".startswith("") is True: an empty prefix matched the first transcript
    # seen, in the cache and on disk alike (2026-10-25 review).
    if not prefix or not str(prefix).strip():
        return None
    # A prefix two sessions share names neither: the first one listed was
    # ended, spoken to or archived in the other's place (2026-11-14
    # review). A whole id is itself, whatever longer id begins with it.
    prefix = str(prefix)
    with _CACHE_LOCK:
        cached = _TRANSCRIPT_PATHS.get(prefix)
        known = [] if cached else [
            path for session_id, path in _TRANSCRIPT_PATHS.items()
            if session_id.startswith(prefix)]
    if cached and os.path.exists(cached):
        return cached
    known = [path for path in known if os.path.exists(path)]
    if len(known) > 1:
        return None
    if known:
        return known[0]
    root = projects_dir or CLAUDE_PROJECTS
    found = {}
    try:
        for project in os.listdir(root):
            pdir = os.path.join(root, project)
            if not os.path.isdir(pdir):
                continue
            for entry in os.listdir(pdir):
                if entry.endswith(".jsonl") and entry.startswith(prefix):
                    found.setdefault(entry[:-len(".jsonl")], os.path.join(pdir, entry))
    except OSError:
        pass
    if projects_dir is None:
        for path in found.values():
            _remember_transcript(path)
    if prefix in found:
        return found[prefix]
    return next(iter(found.values())) if len(found) == 1 else None


# Markdown is noise at watch size. These turn Claude's replies into the
# plain lines a 40mm screen can show: structure kept (one line per list
# item or paragraph), markers gone.
# The patterns are tapproval_wire's, the hook's too.


def _fenced_segments(markdown):
    """Walk a reply fence by fence: ``("prose", "", lines)`` and
    ``("code", lang, lines)`` in reading order, the lines as written.

    The one fence state machine ``plain_text`` and ``blocks`` share, so a
    fix to it reaches both readers at once. An opener's length is
    remembered: four-backtick fences exist precisely to CONTAIN ``` lines,
    so only a marker at least as long closes the block, and a shorter one
    inside is content. A ``markdown`` (or ``md``) fence is prose in
    disguise: its lines join the prose around it, its markers go, and a
    shorter fence inside it is a bare marker line, dropped. A code fence
    opened and never closed is still code; one closed with nothing in it
    is still a code segment, empty. Never raises.
    """
    prose, code, lang = [], [], ""
    fence_len, fence_is_prose = 0, False
    for raw in str(markdown or "").splitlines():
        fence = wire.MD_FENCE.match(raw)
        if fence:
            marker = len(fence.group(1))
            if fence_len == 0:
                fence_len = marker
                fence_is_prose = fence.group(2).lower() in ("markdown", "md")
                if not fence_is_prose:
                    lang = fence.group(2).lower()
                    if prose:
                        yield "prose", "", prose
                        prose = []
                continue
            if marker >= fence_len:
                if not fence_is_prose:
                    yield "code", lang, code
                    code = []
                fence_len, fence_is_prose = 0, False
                continue
            if fence_is_prose:
                continue
        if fence_len and not fence_is_prose:
            code.append(raw)
            continue
        prose.append(raw)   # trailing spaces can be a hard break
    if code:
        yield "code", lang, code
    if prose:
        yield "prose", "", prose


def blocks(markdown, always=False):
    """The same reply as ``plain_text`` gives, but with its code kept.

    A list of ``{"kind": "text", "text"}`` and ``{"kind": "code", "text",
    "lang"}`` in reading order. Text blocks are flattened exactly as
    ``plain_text`` flattens them except that inline marks — ``**bold**``,
    ``*em*``, ```` `code` ```` — survive, because a watch that renders
    them natively is better than one that strips them; a watch that does
    not simply shows the marks. Code blocks are verbatim, one per fence,
    with the language the fence named. A ``markdown`` fence is prose in
    disguise and lands in a text block, as in ``plain_text``; the two
    read the fences through one walker, ``_fenced_segments``.

    Text blocks keep the reply's shape as the phone shows it (2026-10-12):
    bold, emphasis and code marks, a heading as a bold line, and nested
    points indented two spaces a level — the rules of the hook's
    ``_plan_marked``, so a thread and a plan card read alike.

    Returns ``[]`` when there is no fence, unless ``always``: a reply with
    nothing but prose still has a shape worth sending. Never raises.
    """
    lines = str(markdown or "").splitlines()
    if not always and not any(wire.MD_FENCE.match(line) for line in lines):
        return []
    out = []
    for kind, lang, segment in _fenced_segments(markdown):
        if kind == "code":
            out.append({"kind": "code", "lang": lang,
                        "text": "\n".join(segment).strip("\n")})
            continue
        text = _marked_lines(segment)
        if text:
            out.append({"kind": "text", "text": text})
    return out


def _marked_lines(lines):
    """Prose lines as the phone shows them, in what a watch can draw: the
    inline marks kept, a heading as a bold line with air above it, a
    nested point indented two spaces a level, block markup read, and a
    wrapped paragraph one line (``wire.unwrap``). The hook's ``_plan_marked``
    applies the same rules to a plan (both through ``wire.mark_line``)."""
    out = []
    for raw in wire.unwrap(lines):
        wire.mark_line(raw.expandtabs(4), out)
    while out and not out[-1]:
        out.pop()
    return "\n".join(out)


def plain_text(markdown):
    """Flatten Markdown to the plain, line-structured text a watch can show.

    Headings, quotes, bullets, rules, tables, links, images, code fences,
    emphasis and HTML tags all reduce to their readable content; list
    items and paragraphs keep their own lines so structure survives
    without markers. Fences are read by ``_fenced_segments``, the walker
    ``blocks`` uses too. Never raises; returns "" for empty input.
    """
    if not markdown:
        return ""
    out = []
    for kind, _lang, segment in _fenced_segments(markdown):
        if kind == "code":
            # A code block is unreadable at watch size — mark it instead,
            # once per block (the phone shows a box; this is our box).
            if segment and (not out or out[-1] != "[code]"):
                out.append("[code]")
            continue
        for raw in segment:
            line = raw.rstrip()
            if not line.strip() or wire.MD_HR.match(line) or wire.MD_TABLE_SEP.match(line):
                # A blank line is a paragraph break — the phone shows the gap,
                # so the wrist must too. One is enough.
                if not line.strip() and out and out[-1]:
                    out.append("")
                continue
            line = " ".join(wire.flatten_line(line).split())
            if line:
                out.append(line)
    while out and not out[-1]:
        out.pop()
    return "\n".join(out)


# How many turns the watch's thread view shows — the ONE number the
# /thread handler, session_thread and the session list all share, so a
# state warmed by the list can never hold a different depth than what is
# served.
THREAD_TURN_LIMIT = 14


def session_thread(session_id, limit=THREAD_TURN_LIMIT, projects_dir=None):
    """The tail of a session's conversation, small enough for a watch.

    Reads the transcript backwards-ish: the whole file is scanned but only
    the last ``limit`` human/assistant turns are kept, each trimmed to a
    glanceable length. Never raises.
    """
    path = _find_transcript(session_id, projects_dir)
    if not path:
        return []
    return _parse_thread(path, limit)[0]


# The phone's wording, in both the shapes it uses: one run named on its own,
# and several of a kind counted. It writes "Ran 4 commands", never
# "Ran a command, ran a command, ran a command". The first name of each
# entry is the kind's key, so two names of one kind are counted together.
_TOOL_PHRASES = (
    (("Bash", "BashOutput"), "ran a command", "ran %d commands"),
    (("Edit", "Write", "NotebookEdit", "MultiEdit"), "edited a file",
     "edited %d files"),
    (("Read",), "read a file", "read %d files"),
    (("Grep", "Glob"), "searched the code", "ran %d searches"),
    (("WebFetch", "WebSearch"), "searched the web", "ran %d web searches"),
    (("Task", "Agent"), "launched a task", "launched %d tasks"),
    (("TerminalInput",), "sent input to a terminal", "sent input %d times"),
    (("ComputerUse",), "used the computer", "used the computer %d times"),
    (("Artifact",), "published a page", "published %d pages"),
    (("AskUserQuestion",), "asked you a question", "asked you %d questions"),
    (("ExitPlanMode",), "showed you a plan", "showed you %d plans"),
    (("Skill",), "used a skill", "used %d skills"),
    (("SendUserFile",), "sent you a file", "sent you %d files"),
    (("PushNotification",), "sent you a notification",
     "sent you %d notifications"),
    (("SendMessage", "mcp__ccd_session_mgmt__send_message"),
     "messaged a session", "messaged sessions %d times"),
    (("mcp__ccd_session__start_session",), "started a session",
     "started %d sessions"),
    (("TaskStop", "KillShell"), "stopped a task", "stopped %d tasks"),
    (("Monitor", "ScheduleWakeup"), "set a check-in", "set %d check-ins"),
)

# Claude keeping its own notes: its plan, its to-do list, its wrap-up, the
# tools it loads. None of it touches your work, and it was half of every
# "used a tool" on the wrist (2026-11-01), so it is left out of the thread.
_QUIET_TOOLS = frozenset((
    "ToolSearch", "TodoWrite", "TaskCreate", "TaskUpdate", "TaskList",
    "TaskGet", "TaskOutput", "ReadNotifications",
    "mcp__ccd_session__mark_chapter", "mcp__ccd_session__dismiss_task",
))
_QUIET_PREFIXES = ("mcp__ccd_turn__",)

# A connector is named by its server; the calls inside it are counted.
_MCP_SERVERS = (
    (("github",), "used GitHub", "used GitHub %d times"),
    (("browser", "chrome"), "used the browser", "used the browser %d times"),
    (("simulator",), "used the simulator", "used the simulator %d times"),
    (("computer-use",), "used the computer", "used the computer %d times"),
    (("ccd_pr",), "checked the pull request",
     "checked the pull request %d times"),
    (("gmail",), "used mail", "used mail %d times"),
    (("visualize",), "drew a picture", "drew %d pictures"),
    # The desktop app's own servers (ccd_host, ccd_view, …), after ccd_pr.
    (("ccd_",), "used the Claude app", "used the Claude app %d times"),
)
_SERVER_IS_AN_ID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)


def _tool_family(name):
    """``(key, one, many)`` for a tool: the kind it is counted as, and the
    phone's words for one of it and for several. None for Claude's own
    bookkeeping, which the wrist does not show."""
    name = str(name or "")
    if name in _QUIET_TOOLS or name.startswith(_QUIET_PREFIXES):
        return None
    for names, one, many in _TOOL_PHRASES:
        if name in names:
            return names[0], one, many
    if name.startswith("mcp__"):
        server, sep, _ = name[len("mcp__"):].rpartition("__")
        server = server if sep else name[len("mcp__"):]
        low = server.lower()
        for keys, one, many in _MCP_SERVERS:
            if any(key in low for key in keys):
                return "mcp:" + keys[0], one, many
        if not server or _SERVER_IS_AN_ID.match(server):
            return "mcp:", "used a connector", "used connectors %d times"
        words = " ".join(server.replace("_", " ").replace("-", " ").split())
        return ("mcp:" + low, "used " + words,
                "used " + words.replace("%", "%%") + " %d times")
    # Codex pools every tool it will not name in one private bin, "tool".
    if name in ("", "tool"):
        return "tool", "used a tool", "used tools %d times"
    return name, "used " + name, "used " + name.replace("%", "%%") + " %d times"


def _tool_phrase(name, count=1):
    """The phone app's wording for one tool run, or for several of a kind;
    empty for bookkeeping the wrist leaves out."""
    family = _tool_family(name)
    if family is None:
        return ""
    _, one, many = family
    return one if count < 2 else many % count


# Background tasks announce themselves when launched and are receipted by
# a task-notification when they end; the difference is what is running.
# Built from the table, like the prefilters that precede them: spelled bare,
# a rename upstream that the table was updated for would pass the prefilter
# and extract nothing (2026-10-25 review).
_TASK_LAUNCH = re.compile(
    r"%s: ([\w-]+)|%s: ([a-f0-9]+)|%s ([\w-]+)|%s ([\w-]+)" % (
        re.escape(shape("task.launched")), re.escape(shape("task.agent_id")),
        re.escape(shape("task.monitor_started")),
        re.escape(shape("task.workflow_launched"))))
_TASK_DONE = _tag_pattern(shape("tag.task_id"), r"([\w-]+)")
_WAKEUP_IN = re.compile(re.escape(shape("wakeup.scheduled")) + r" [^(]*\(in (\d+)s\)")
# How many tool descriptions to remember, to name a task by what it is for.
_DESCRIPTIONS_KEPT = 64


def _tasks_ended(line):
    """The task ids a line says have ENDED: those whose notification carries
    a <status>. A Monitor sends a notification per event with the same
    <task-id> and no status, and reading every <task-id> as an ending
    retired a live monitor at its first event (2026-10-01)."""
    ended = set()
    opening = shape("tag.task_notification")
    for block in line.split(opening)[1:]:
        block = block.split("</" + opening[1:])[0]
        if shape("tag.task_status") in block:
            ended.update(_TASK_DONE.findall(block))
    return ended


def _task_state(session_id, task_id):
    """Ground-truth a transcript-counted task against its output file.

    Launch-minus-receipt overcounts forever for a task that dies without
    a terminal notification; the phone knows better. Each task writes
    .../<session>/tasks/<id>.output. Returns one of three verdicts:
    "done" (an exit marker — terminal, safe to remember forever),
    "running" (a fresh file with no marker), or "unknown" (no file at
    all, or a stale or unreadable one — see _judge_task_files for why a
    missing file is not "running"). "unknown" is deliberately NOT terminal: a long-quiet task that
    resumes writing, or a transient read error, must be able to come
    back — only an exit marker is forever.
    """
    return _judge_task_files(_task_output_files(session_id).get(task_id, ()),
                             _owner_started(session_id))


def _owner_started(session_id):
    """When the live process that owns this session started, in seconds,
    or None when no live process owns it."""
    return session_registry().get(session_id, {}).get("started_at")


def _born(path):
    """When a file was created: its birth time where the platform keeps
    one (macOS), else its mtime — later than birth, so never a reason to
    believe a file is newer than it is."""
    info = os.stat(path)
    return getattr(info, "st_birthtime", None) or info.st_mtime


def _task_output_files(session_id):
    """``{task_id: [paths]}`` for every task output a session has written.

    One walk of the tmp tree per session. Judging each task with its own
    glob walked the same two wildcard levels once per outstanding task,
    and the tree only grows — stale claude-* directories are never swept.

    Claude Code keeps them in <temp>/claude-<uid> on macOS and Linux and in
    <temp>\\claude on Windows. /tmp is everybody's, so only this account's
    own files count.
    """
    import glob as _glob
    session = _glob.escape(session_id)
    roots = {os.path.realpath(root) for root in (
        os.environ.get("CLAUDE_CODE_TMPDIR"), os.environ.get("TMPDIR"),
        tempfile.gettempdir(), "/tmp") if root}
    getuid = getattr(os, "getuid", None)        # Windows has none
    by_task = {}
    for root in sorted(roots):
        for folder in ("claude", "claude-*"):
            for path in _glob.glob(os.path.join(_glob.escape(root), folder, "*", session,
                                                "tasks", "*.output")):
                try:
                    if getuid is not None and os.stat(path).st_uid != getuid():
                        continue
                except OSError:
                    continue
                by_task.setdefault(os.path.basename(path)[:-7], []).append(path)
    return by_task


def _judge_task_files(found, owner_started=None):
    """The verdict for one task, from its output files (see _task_state).

    A file quiet for half an hour is still "running" when the process that
    owns the session is alive and started before the file was born: that
    process writes the exit marker itself when its task ends, so no marker
    from a live owner means not ended. A wait that sends its output to
    /dev/null ("gh run watch … >/dev/null") writes nothing until it ends,
    and the wrist called a session idle 36 minutes into one (2026-10-14).
    A dead owner, or a file older than the live one, stays "unknown"."""
    # No file at all is no evidence, and no evidence is not "running".
    #
    # This used to let the transcript's word stand, which sounds humble and
    # is actually how a phantom becomes immortal: a test fixture containing
    # the words "agentId: deadbeef99" travelled through the conversation,
    # got read as a launch, and — having never existed — could never produce
    # the file that would retire it. The wrist reported a running task for
    # the rest of the day while the phone, which tracks real tasks, showed
    # none.
    for path in found:
        try:
            tail = _tail_text(path, 300)
            if shape("task.exited") in tail or shape("task.killed") in tail:
                return "done"
            if time.time() - os.path.getmtime(path) <= 1800:
                return "running"
            if owner_started is not None and _born(path) >= owner_started:
                return "running"
        except OSError:
            continue
    return "unknown"

# Incremental per-transcript thread state: a byte offset plus the running
# accumulations, so a live session's every-2.5s poll parses only the lines
# appended since last time — the _ACTIVITY_STATE pattern applied to
# threads. A transcript rewrite (size shrink) resets the state.
_THREAD_STATE = {}   # path -> {"offset", "turns", "launched", ...}

# One lock per transcript: the pre-warmer below and the watch's own
# /thread poll may parse the same file from two handler threads, and two
# concurrent incremental reads of one offset would double-append turns.
_THREAD_LOCKS = {}
_THREAD_LOCKS_GUARD = threading.Lock()


def _thread_lock(path):
    with _THREAD_LOCKS_GUARD:
        return _THREAD_LOCKS.setdefault(path, threading.Lock())


def _fresh_thread_state():
    return {"offset": 0, "turns": [], "launched": set(),
            "finished": set(), "running_tool": None, "running_tool_id": None,
            "turn_over": None,
            "descriptions": OrderedDict(), "task_labels": {}, "running_label": None,
            "wake_at": None,
            # The permission mode of the latest typed turn: None until
            # looked for (side_reason fills it once from a deep tail),
            # then followed line by line.
            "mode": None,
            "github": None,
            "last_said": None, "floor": 0, "merged": [],
            "result": None, "result_at": 0.0, "limit": None,
            "greeted": OrderedDict()}


def _parse_thread(path, limit):
    """The turns of one transcript — (turns, running_tasks, running_tool).

    The watch polls this every 2.5 seconds; only appended complete lines
    are ever read and parsed."""
    with _thread_lock(path):
        return _parse_thread_locked(path, limit)


def _thread_state_for(path):
    """This transcript's accumulated state, created on first sight.

    Evicting under the map guard, and dropping each transcript's lock
    with its state. A thread mid-parse holds its OWN path lock, not this
    one, so evicting its dict left it accumulating into an orphan — and
    the next poll cold-parsed from byte zero, which is the "Loading…" a
    warm state exists to prevent. The lock map also grew one entry per
    transcript, forever, in a process that runs for weeks.
    """
    state = _THREAD_STATE.get(path)
    if state is not None:
        return state
    state = _fresh_thread_state()
    with _THREAD_LOCKS_GUARD:
        _THREAD_STATE[path] = state
        if len(_THREAD_STATE) > 32:
            for stale in list(_THREAD_STATE):
                if len(_THREAD_STATE) <= 32:
                    break
                if stale == path:
                    continue
                lock = _THREAD_LOCKS.get(stale)
                # Only retire a transcript nobody is reading right now.
                if lock is not None and lock.locked():
                    continue
                _THREAD_STATE.pop(stale, None)
                _THREAD_LOCKS.pop(stale, None)
    return state


class _ToolRun:
    """A bounded, growing tool summary shared by both transcript readers.

    ``turn`` is replaced on every addition: an earlier poll's snapshot must
    not change underneath the reader. The first line remains its identity.
    """

    # A single call Claude described is named by its purpose, in the verb
    # of its kind; anything else is named by kind and counted.
    _DESCRIBED = {"Bash": "ran %s", "Task": "launched %s"}

    def __init__(self):
        self.counts = OrderedDict()
        self.description = ""
        self.turn = None

    def add(self, name, at="", number=None, description=""):
        key, one, many = _tool_family(name) or _tool_family("")
        if key in self.counts:
            self.counts[key][2] += 1
        else:
            self.counts[key] = [one, many, 1]
        if self.turn is None and key in self._DESCRIBED:
            self.description = self._DESCRIBED[key] % description if description else ""
        else:
            self.description = ""
        phrase = self.description or ", ".join(
            one if count < 2 else many % count
            for one, many, count in self.counts.values())
        first = self.turn.get("n") if self.turn is not None else number
        self.turn = {"role": "assistant", "kind": "tool", "at": at,
                     "text": phrase[:1].upper() + phrase[1:]}
        if first is not None:
            self.turn["n"] = first
        return self.turn


def _merge_tool_runs(turns):
    """Phone-style aggregation: consecutive tool turns collapse into one
    phrase — "Ran a command, edited a file" — deduped, order kept. One
    call is named by what it was for, several are counted. Pure."""
    merged = []
    run = None

    for turn in turns:
        if turn["kind"] == "tool":
            if _tool_family(turn["text"]) is None:
                continue               # bookkeeping: neither shown nor a break
            if run is None:
                run = _ToolRun()
                merged.append(None)
            merged[-1] = run.add(turn["text"], turn.get("at", ""), turn.get("n"),
                                 turn.get("desc") or "")
            continue
        run = None
        merged.append(dict(turn))
    return merged


def _running_task_count(state, session_id):
    """How many launched tasks are still running, judged from files
    OUTSIDE this transcript. "done" is terminal and never re-judged;
    "unknown" counts as not running now but is asked again next time —
    quiet tasks may wake, read errors pass."""
    running = 0
    outstanding = state["launched"] - state["finished"]
    files = _task_output_files(session_id) if outstanding else {}
    owner_started = _owner_started(session_id) if outstanding else None
    labels = state.setdefault("task_labels", {})
    label = None
    # Launch order, so the label is the newest running task's.
    for tid in [t for t in labels if t in outstanding] + sorted(outstanding - set(labels)):
        verdict = _judge_task_files(files.get(tid, ()), owner_started)
        if verdict == "done":
            state["finished"].add(tid)
        elif verdict == "running":
            running += 1
            label = labels.get(tid) or label
    # What the wrist can say instead of "1 task": the description Claude
    # gave the command, monitor or agent ("Wait for build 95 to finish").
    state["running_label"] = label if running else None
    return running


# How much of a transcript's end is read the first time the watch asks
# for its thread. The thread is its last turns; reading the whole file to
# find them took 17-27 s and 1.26 GB for one 238 MB transcript on the
# first /sessions after a relay start (2026-09-25 review). What a tail
# cannot know: a background task launched before it (the running count
# may miss it until it finishes) and a message of yours older than it
# (the head of the thread then starts inside the tail).
THREAD_TAIL_BYTES = 4 * 1024 * 1024


def _tail_start(path, tail=None):
    """The offset of the first whole line in the file's last ``tail``
    bytes, or 0 when the file is no longer than that. Never raises."""
    tail = THREAD_TAIL_BYTES if tail is None else tail
    try:
        size = os.path.getsize(path)
        if size <= tail:
            return 0
        with open(path, "rb") as handle:
            handle.seek(size - tail)
            handle.readline()               # never start mid-line
            return handle.tell()
    except OSError:
        return 0


# How many raw turns a thread holds for the watch to catch up from: past
# HELD, the oldest are let go down to KEPT. It was 56 → 28 when the watch
# only ever asked for the newest 14; a watch that asks for everything since
# its last look needs the turns it missed still to be here.
THREAD_TURNS_HELD = 160
THREAD_TURNS_KEPT = 120


# Set by the relay: the code a session's wrist messages carry, or None.
# Only a message with it is shown as the wearer's words (2026-11-22).
WRIST_CODE_FOR = None
# Set by the relay too: for a session told no code, a function of a
# delivered message that says whether the relay sent exactly that
# (2026-12-02 review, A-L3); None for any other session.
WRIST_SEAL_CHECK_FOR = None


def _wrist_code(path):
    """The wrist code of the session this transcript is, or None. Never raises."""
    try:
        name = os.path.splitext(os.path.basename(path))[0]
        return WRIST_CODE_FOR(name) if WRIST_CODE_FOR else None
    except Exception:   # noqa: BLE001 — a thread is read without it
        return None


def _seal_check(path):
    """The sent-message check for this transcript's session, or None. Never raises."""
    try:
        name = os.path.splitext(os.path.basename(path))[0]
        return WRIST_SEAL_CHECK_FOR(name) if WRIST_SEAL_CHECK_FOR else None
    except Exception:   # noqa: BLE001 — a thread is read without it
        return None


def _parse_thread_locked(path, limit):
    state = _thread_state_for(path)
    state["wrist_code"] = _wrist_code(path)
    state["seal_check"] = _seal_check(path)
    if state["offset"] == 0 and not state["turns"]:
        state["offset"] = state["floor"] = _tail_start(path)
    starts = []
    lines, state["offset"], shrunk = _read_appended(path, state["offset"],
                                                    starts=starts)
    if shrunk:
        # Rewritten transcript: the returned lines are the whole new file;
        # keeping the old accumulations would duplicate every surviving turn.
        offset = state["offset"]
        state = _fresh_thread_state()
        state["offset"] = offset
        _THREAD_STATE[path] = state
        state["wrist_code"] = _wrist_code(path)
        state["seal_check"] = _seal_check(path)
    if lines:
        # By index, not zip(): zip(strict=) is 3.10, and the helper runs on 3.9.
        for index, line in enumerate(lines):
            at_byte = starts[index]
            try:
                _thread_line(state, line, limit)
                # A turn's number is where its line begins in the file, so
                # it names the same turn after a relay restart. A line that
                # made two turns numbers the second one higher.
                fresh = 0
                for turn in reversed(state["turns"]):
                    if "n" in turn:
                        break
                    fresh += 1
                for i, turn in enumerate(state["turns"][len(state["turns"]) - fresh:]):
                    turn["n"] = at_byte + i
                    for ref in turn.get("images") or ():
                        if ref not in _IMAGE_FILES:
                            note_image_origin(ref, "claude", path, at_byte)
                if len(state["turns"]) > THREAD_TURNS_HELD:
                    state["turns"] = state["turns"][-THREAD_TURNS_KEPT:]
                    state["floor"] = state["turns"][0]["n"]
            except (AttributeError, TypeError, ValueError, KeyError, IndexError) as error:
                # One line of a shape nobody expected used to end the batch
                # — and the offset had moved past it, so the rest was lost
                # for good (2026-09-30 review). Skip it, and say so once.
                if not state.get("skipped"):
                    print("dashboard: skipped a transcript line in %s (%s)"
                          % (os.path.basename(path), error), file=sys.stderr)
                state["skipped"] = state.get("skipped", 0) + 1
        state["result"] = None
    # Recompute on new lines, a new limit, or a 30s clock: the task
    # verdicts depend on files OUTSIDE this transcript, so a cached
    # result must not outlive their truth just because the session went
    # quiet.
    if (state["result"] is None or state["limit"] != limit
            or time.monotonic() - state["result_at"] > 30.0):
        merged = _merge_tool_runs(state["turns"])
        session_id = os.path.splitext(os.path.basename(path))[0]
        running = _running_task_count(state, session_id)
        state["merged"] = merged
        state["result"] = (_keep_what_was_said(merged, state["last_said"], limit),
                           running, state["running_tool"])
        state["result_at"] = time.monotonic()
        state["limit"] = limit
    return state["result"]


# The first look at a thread from a watch that catches up (`after=0`): far
# enough back that the person's last message and everything Claude said
# since are usually all there, with no jump between them.
THREAD_FIRST_LOOK = 40
# Catching up never sends more than this; past it the watch starts over
# from the newest turns, and is told so.
THREAD_CATCH_UP = 60


# How many callers a thread remembers having answered. A person has a watch
# or two; past this the oldest is forgotten and simply starts over once more.
THREAD_CALLERS_KEPT = 16


def first_ask(state, caller):
    """Is this ``caller``'s first question about a thread since its state
    was made, which is to say since this relay started (or the transcript
    was rewritten)? Notes the caller either way.

    A watch asks from the byte it had read to, and keeps the turns it was
    given before. A relay that has just replaced an older one may read
    those same lines differently, and the watch would never ask for them
    again: after helper 1.1.127 the pictures Claude had sent showed only
    once the app was restarted (#1425). So the first answer to each caller
    is a fresh start. ``caller`` is the device's id, or "" when the relay
    does not know it; all such callers share one turn."""
    greeted = state.setdefault("greeted", OrderedDict())
    first = caller not in greeted
    greeted[caller] = None
    greeted.move_to_end(caller)
    while len(greeted) > THREAD_CALLERS_KEPT:
        greeted.popitem(last=False)
    return first


def thread_after(path, mark, caller=""):
    """What a watch that has read the transcript up to byte ``mark`` has
    not seen -> (turns, running, running_tool, mark, reset).

    The thread is no longer a window of the newest 14 that the watch
    swaps in whole: a burst of turns between two looks, or a wrist down
    for a while, slid answers past the window unseen, and the person's
    pinned message sat above a gap. ``turns`` are every turn that grew or
    began at or after ``mark``, each carrying ``n``, its number; the watch
    puts each one where its number says. ``mark`` in the reply is where to
    ask from next. ``reset`` says the turns are a fresh start, not an
    addition: a first look (``mark`` 0), a file that was rewritten, a
    watch so far behind that what it missed is gone, or ``caller``'s first
    question to a relay that has just started (`first_ask`). Never raises.
    """
    with _thread_lock(path):
        try:
            _, running, tool_now = _parse_thread_locked(path, THREAD_TURN_LIMIT)
        except Exception:
            return [], 0, None, mark, False
        state = _thread_state_for(path)
        merged, now = state["merged"], state["offset"]
        first = first_ask(state, caller)
        if first or mark <= 0 or mark > now or mark < state["floor"]:
            turns = _keep_what_was_said(merged, state["last_said"], THREAD_FIRST_LOOK)
            return turns, running, tool_now, now, True
        # Each raw turn from the mark on, and the merged turn it went into:
        # a tool run that grew is sent again under the number it had.
        numbers = [turn.get("n", -1) for turn in merged]
        wanted = []
        for turn in state["turns"]:
            if turn.get("n", -1) >= mark:
                at = bisect.bisect_right(numbers, turn["n"]) - 1
                if at >= 0 and (not wanted or wanted[-1] != at):
                    wanted.append(at)
        if len(wanted) > THREAD_CATCH_UP:
            return [merged[i] for i in wanted[-THREAD_CATCH_UP:]], running, tool_now, now, True
        return [merged[i] for i in wanted], running, tool_now, now, False


def _keep_what_was_said(turns, said, limit):
    """The last `limit` turns — and the person's latest message, always.

    A run answering a message from the wrist writes a turn per step, and
    within minutes the message it is answering had scrolled out of the
    window: "messages disappear in sessions" (2026-09-24). The words are
    what the thread is about, so they stay at its head however long the
    work beneath them runs. Pure."""
    window = turns[-limit:]
    if said is None or limit < 2 or any(t is said or (t.get("at") == said.get("at") and t.get("text") == said.get("text"))
                                         for t in window):
        return window
    return [said] + turns[-(limit - 1):]


def _fold_turn(state, entry, message):
    """Is Claude's turn over? From the transcript, because the registry's
    "busy" also covers a background agent or workflow running behind a
    finished turn, and the wrist showed that as Claude working.

    Over after an assistant line that stopped for good, or after the person
    stops Claude. A new turn starts with any other user line that is not a
    tool's answer: a prompt, a task's notification, a Stop hook's feedback,
    a message from another session. A slash command the CLI answers itself
    (its echo, then its output) starts none, so the word from before it
    stands."""
    if entry.get("type") == "assistant":
        stop = message.get(shape("key.stop_reason"))
        if stop in (shape("stop.end_turn"), shape("stop.stop_sequence")):
            state["turn_over"] = True
        elif stop:
            state["turn_over"] = False
        return
    if entry.get("type") != "user" or message.get("role") != "user":
        return
    content = message.get("content")
    if isinstance(content, list):
        parts = [p for p in content if isinstance(p, dict)]
        if parts and all(p.get("type") == shape("type.tool_result") for p in parts):
            return
        lead = next((str(p.get("text") or "") for p in parts if p.get("type") == "text"), "")
    else:
        lead = str(content or "")
    lead = lead.lstrip()
    if lead.startswith(shape("text.interrupted")):
        state["turn_over"] = True
    elif lead.startswith(shape("tag.command_name")):
        state["turn_over_before_command"] = state.get("turn_over")
        state["turn_over"] = False
    elif lead.startswith(shape("tag.local_command_out")):
        if "turn_over_before_command" in state:
            state["turn_over"] = state.pop("turn_over_before_command")
    else:
        state["turn_over"] = False


def _thread_line(state, line, limit):
    """Fold one appended transcript line into the running thread state."""
    entry = _json_object(line)
    if entry is None:
        return
    mode = entry.get(shape("key.permission_mode"))
    if isinstance(mode, str) and _MODE_WORD.fullmatch(mode):
        state["mode"] = mode
    message = _message_of(entry)
    role = message.get("role")
    _fold_turn(state, entry, message)
    if role != "assistant":
        _note_tasks(state, entry, message, line)
    if shape("part.tool_result") in line:
        state["running_tool"] = None
        state["running_tool_id"] = None
    if entry.get("type") == "system":
        _system_line(state, entry)
        return
    if role not in ("user", "assistant"):
        return
    # /compact's summary of everything so far: the terminal folds it into
    # one line, and so does the wrist. It is never the person's message.
    if role == "user" and entry.get(shape("key.compact_summary")):
        state["turns"].append(_notice(COMPACTED_NOTICE, "output", entry))
        return
    # The receipt of pictures Claude sent the person: the phone draws them
    # in the conversation, so the wrist does too.
    if role == "user":
        sent = _sent_pictures(entry)
        if sent:
            state["turns"].append(sent)
            return
    inbox = False
    if role == "user" and entry.get(shape("key.is_meta")):
        words = _inbox_words(state, message)
        if words is None:
            return
        message, inbox = {"content": words}, True
    text, part, pictures = _message_parts(message.get("content"))
    tool, tool_description = _tool_called(state, part)
    kind = "text"
    lead = str(text).lstrip()
    description = ""
    if not lead and tool:
        lead, kind = tool, "tool"
        description = " ".join(str(tool_description or "").split())[:60]
    if not lead and pictures:
        # A turn that is only a picture: give it words, so a watch that
        # cannot show the picture still says one arrived.
        lead, text, kind = "[image]", "[image]", "text"
    if _not_a_turn(state, entry, role, kind, lead):
        return
    turn = _turn_shown(state, entry, role, kind, lead, text, description)
    if turn is None:
        return
    if pictures:
        turn["images"] = pictures
    # A turn the wrist sent — appended by a headless run, which the live
    # process has not seen, or posted into the session's inbox (#246) —
    # is named, so the thread shows where it came from.
    if role == "user" and kind == "text" and (
            inbox or entry.get("entrypoint") == shape("entrypoint.sdk_cli")):
        turn["origin"] = "headless"
    state["turns"].append(turn)
    if role == "user" and kind == "text":
        state["last_said"] = turn


def _note_tasks(state, entry, message, line):
    """Background tasks started and ended, and the wake-up a session set."""
    # Task launches and receipts arrive as user-role tool results and
    # notifications — never in Claude's own prose. An assistant message
    # QUOTING an id (writing tests, discussing a task) must not count.
    if (shape("task.launched") in line or shape("task.agent_id") in line
            or shape("task.monitor_started") in line
            or shape("task.workflow_launched") in line):
        asked = [part.get("tool_use_id") for part in
                 (message.get("content") if isinstance(message.get("content"), list) else [])
                 if isinstance(part, dict) and part.get("type") == shape("type.tool_result")]
        description = next((state.get("descriptions", {}).get(i) for i in asked
                            if state.get("descriptions", {}).get(i)), None)
        for groups in _TASK_LAUNCH.findall(line):
            tid = next(g for g in groups if g)
            state["launched"].add(tid)
            if description:
                state.setdefault("task_labels", {})[tid] = description
    if shape("tag.task_id") in line:
        state["finished"].update(_tasks_ended(line))
    # A wake-up the session set for itself: when it comes back.
    if shape("wakeup.scheduled") in line:
        found = _WAKEUP_IN.search(line)
        if found:
            said = _parse_stamp(entry.get("timestamp")) or time.time()
            state["wake_at"] = said + int(found.group(1))
    elif shape("wakeup.stopped") in line:
        state["wake_at"] = None


def _system_line(state, entry):
    """A line the CLI wrote itself: shown as a notice, never as a reply."""
    # A slash command the CLI answered itself — /recap, /cost, an
    # unknown command — writes its output here, not as an assistant
    # turn. The watch shows it as a notice; it used to drop the line,
    # and a send that bounced showed nothing, which read as the watch
    # being broken. Each notice carries a tone (see _notice): a
    # /recap is ordinary "output", a line the CLI marks as failed is an
    # "error", and Claude Code's own sign-in failure is "signin" — on
    # 2026-10-11 that arrived here, as a local_command, and reached the
    # wrist raw, because the rewrite below only looked at prose.
    subtype = entry.get("subtype")
    if subtype not in (shape("system.subtype.local_command"), None):
        note_unknown_subtype(subtype)
    if (subtype == shape("system.subtype.local_command")
            or entry.get("level") == shape("system.level.error")):
        text = _system_text(entry)
        if text.startswith(shape("text.auth_failed")):
            state["turns"].append(_notice(SIGNED_OUT_NOTICE, "signin", entry))
        elif text:
            failed = entry.get("level") == shape("system.level.error")
            state["turns"].append(_notice(text, "error" if failed else "output", entry))


def _inbox_words(state, message):
    """The wearer's words in a hidden line, or None when it is not theirs."""
    # A wrist message delivered into the session's inbox is filed as a
    # hidden line from "another session"; its words are the wearer's.
    content = message.get("content")
    if isinstance(content, list):
        content = "\n".join(str(block.get("text", "")) for block in content
                             if isinstance(block, dict))
    return wire.wrist_words(content, trailer=shape("text.peer_trailer"),
                             code=state.get("wrist_code"),
                             sealed=state.get("seal_check"))


def _tool_called(state, part):
    """(name, description) of the tool a line calls, kept as the one running;
    two empty strings when it calls none."""
    if part is None:
        return "", ""
    tool = part.get("name", "")
    inp = part.get("input") or {}
    tool_description = inp.get("description")
    phrase = _tool_phrase(tool)
    # Which call: a prompt for it at the terminal is "needs you".
    call_id = _a_word(part.get("id"))
    state["running_tool_id"] = call_id
    if call_id and tool_description:
        kept = state.setdefault("descriptions", OrderedDict())
        kept[call_id] = " ".join(str(tool_description).split())[:80]
        while len(kept) > _DESCRIPTIONS_KEPT:
            kept.popitem(last=False)
    if phrase:
        state["running_tool"] = (
            " ".join(str(tool_description or "").split())
            or phrase[:1].upper() + phrase[1:])
    return tool, tool_description


def _not_a_turn(state, entry, role, kind, lead):
    """True when the line is not a turn of its own: a command's echo or a
    notice, added here in its own form, or nothing worth showing."""
    # The echo of a slash command the user sent — "/recap" — arrives
    # wrapped in <command-name> tags, which used to be dropped with every
    # other "<"-prefixed line. It is the user's own bubble, like any send;
    # the command's OUTPUT follows as a system line (_system_line).
    command = _command_sent(lead)
    if command:
        state["turns"].append({"role": "user", "kind": "text", "text": command,
                               "desc": "", "at": entry.get("timestamp", "")})
        return True
    # A command that failed inside the CLI says so as a user line in a
    # tag, which the "<" rule below would drop: the wrist then showed the
    # command and nothing after it. It is the CLI's fault line — a notice.
    if role == "user" and lead.startswith(shape("tag.local_command_stderr")):
        said = _system_text({"content": lead})
        if said:
            state["turns"].append(_notice(said, "error", entry))
        return True
    # The person stopped Claude: the terminal says so, and so does the
    # wrist, or the answer above reads as cut off for no reason.
    if role == "user" and lead.startswith(shape("text.interrupted")):
        state["turns"].append(_notice(INTERRUPTED_NOTICE, "output", entry))
        return True
    # Only a USER line can be the harness's own note. Claude's reply may
    # open with "<" — HTML, XML, a generic — and was dropped whole.
    if not lead or (role == "user" and lead.startswith(_SYSTEM_OPENERS)):
        return True
    # After the CLI has answered a slash command itself, the headless run
    # still gives Claude a turn, and Claude — having nothing to add —
    # says exactly this. It is not a reply; on the wrist it read as one,
    # right under a Recap that had already been answered in red.
    if (role == "assistant" and kind == "text"
            and lead.strip() == shape("text.nothing_to_add")):
        return True
    # Its twin on the other side: the CLI's own nudge, not the person's.
    if role == "user" and kind == "text" and lead.strip() == shape("text.continue_nudge"):
        return True
    # Claude Code's own authentication failure. It arrives as prose, so it
    # reads as a reply; it is the CLI's fault, not Claude speaking, and the
    # fix is on the Mac — a "signin" notice, never a reply bubble.
    if kind == "text" and lead.startswith(shape("text.auth_failed")):
        state["turns"].append(_notice(SIGNED_OUT_NOTICE, "signin", entry))
        return True
    return False


def _turn_shown(state, entry, role, kind, lead, text, description):
    """The bubble for one message, or None when only the echo of the wrist's
    own words was in it."""
    # The watch shows the FULL text of a message, like the phone — a 2KB
    # cap here once cut a real reply mid-sentence on the wrist. Bound the
    # WORK, not the sentence: flatten up to 32KB of raw input and keep up
    # to TURN_CHARS flattened (far beyond any real reply, and the whole of
    # the longest message the wrist may send); if something truly
    # enormous is ever cut, cut at a word and say so.
    # A reply to a wrist message opens with "*⌚ their words*" for the
    # terminal and the phone; the wrist already shows the words as the
    # wearer's own bubble, so it reads on from the line after.
    if role == "assistant" and kind == "text":
        text = wire.strip_wrist_echo(str(text))
        if not text.strip():
            return None
    raw_text = text
    text = (plain_text(str(text)[:32768]) if kind == "text" else lead)
    if len(text) > TURN_CHARS:
        text = text[:TURN_CHARS].rsplit(" ", 1)[0] + " …"
    if role == "assistant" and kind == "text":
        fact = _last_github_fact(text)
        if fact:
            state["github"] = fact
    turn = {
        "role": role,
        "kind": kind,
        "text": text,
        "desc": description,
        "at": entry.get("timestamp", ""),
    }
    # The phone shows code in a box; "[code]" in ``text`` is the wrist's
    # box for a watch that cannot do better. One that can gets the code
    # itself, alongside — never instead — so an older watch keeps reading.
    # And a reply without code carries its shape the same way — bold,
    # nesting, air between points — but only when it has one: a plain
    # sentence would only be sent twice (2026-10-12).
    if kind == "text" and role == "assistant":
        parts = blocks(str(raw_text)[:32768], always=True)
        if parts and ("[code]" in text or parts != [{"kind": "text", "text": text}]):
            turn["blocks"] = parts
    return turn


# A GitHub fact is a LAST-MENTIONED claim parsed from what Claude wrote —
# never API truth. Only verb+number shapes count, so a bare "PR #14"
# reference in prose cannot masquerade as an event.
_GH_FACT = re.compile(
    r"(?:(opened|merged|created|closed)\s+PR\s+#(\d+)"
    r"|PR\s+#(\d+)\s+(?:is\s+|was\s+|er\s+|blev\s+)?"
    r"(opened|merged|created|closed|\u00e5ben|\u00e5bnet|merget|lukket))",
    re.I)
_GH_VERB = {"\u00e5ben": "opened", "\u00e5bnet": "opened",
            "merget": "merged", "lukket": "closed"}


def _last_github_fact(text):
    """"PR #142 opened" from the last event-shaped mention, or None."""
    fact = None
    if "#" not in text:
        return None
    for match in _GH_FACT.finditer(text):
        verb = (match.group(1) or match.group(4) or "").lower()
        number = match.group(2) or match.group(3)
        fact = "PR #%s %s" % (number, _GH_VERB.get(verb, verb))
    return fact


def _thread_activity(path):
    """The list row's share of the thread state: (running_tasks,
    running_tool, github). Same limit as /thread, so the list and the
    detail screen share one incremental parse per transcript. (A topic
    from your latest message was computed here too, and dropped by the
    only caller since titles come from the opening ask.)"""
    _, running, running_tool = _parse_thread(path, THREAD_TURN_LIMIT)
    state = _THREAD_STATE.get(path) or {}
    return running, running_tool, state.get("github")


def resolve_session(prefix, projects_dir=None, registry=None):
    """Full session id and working directory from a truncated id.

    The watch carries short ids; resuming a session needs the whole one.
    Returns (session_id, cwd) or (None, None). Never raises.

    An empty prefix names nobody: `""` matched every transcript, and the
    first the directory listed was resumed (2026-09-25 review).
    """
    if not str(prefix or "").strip():
        return None, None
    path = _find_transcript(prefix, projects_dir)
    if not path:
        return None, None
    session_id = os.path.basename(path)[:-6]
    began, _, _ = session_meta(path, scan_lines=40)
    # Where the session is now wins: a desktop session can move, and a
    # wrist run started in the folder it began in edits the wrong tree
    # (found 2026-09-24: "HOV Testflight timeline" had moved from a
    # worktree to the repository). `--resume` finds the transcript from
    # any folder, so only the working directory is at stake. A worktree
    # deleted after its merge falls back to the repository it was in.
    now = (session_registry() if registry is None else registry).get(session_id, {}).get("cwd", "")
    for cwd in (now, began, project_root(now), project_root(began)):
        if cwd and os.path.isdir(cwd):
            return session_id, cwd
    return session_id, now or began


def tasks_shown(reason, running_tasks):
    """The task count a row carries: at least one when the state says
    background work, because Claude Code's own "busy" behind a finished
    turn means some is running even when the transcript gave this helper
    nothing to count."""
    return max(1, running_tasks or 0) if reason == "tasks" else running_tasks


# A transcript written this recently means Claude is writing now.
STATE_WRITING_SECONDS = 20
# A tool call unanswered this long after the transcript last moved is a
# leftover of an interrupted turn, not work in flight.
STATE_TOOL_SECONDS = 1800


def session_state(active_seconds_ago, running_tool, running_tasks,
                  card_waiting, waiting_at_mac, wake_at=None, turn=None,
                  turn_over=None):
    """The one state a session is in, and why: ``(state, reason)``.

    ``running`` — Claude writing (``writing``), a tool call in flight
    (``tool``), or tasks still running behind a quiet transcript
    (``tasks``). ``asking`` — a card on the wrist (``card``) or a prompt
    waiting at the Mac (``terminal``). ``scheduled`` — nothing running,
    but the session set a wake-up that is still ahead (``wakeup``), so it
    comes back by itself. ``idle`` otherwise.

    Decided here, once, by the side that can see the transcript, the task
    files and the audit log. The watch used to decide "working" alone from
    20 seconds of transcript silence: a session with background tasks
    still running read as idle, and so did a prompt that went to the
    terminal (2026-10-01).

    ``turn`` is Claude Code's own word from the registry ("busy", "idle"
    or None). Where it says one, it decides whether a turn is running:
    nothing is written while the model thinks, so a 91-second think read
    idle, and a turn that ended on an unanswered tool call read running
    (2026-10-25). Background tasks and wake-ups outlive a turn and are
    still read from the transcript.

    "busy" is not always a turn: Claude Code says busy while a background
    agent or workflow runs, after the turn has ended. ``turn_over`` is the
    transcript's word on that (True, False or None), and busy behind a
    finished turn is background work (``tasks``), never Claude working
    (2026-11-05). "asking" (the registry's waiting) is the person's move:
    a tool call open then is a prompt at the Mac, and nothing written is
    Claude writing.
    """
    if card_waiting:
        return "asking", "card"
    if turn == "busy" and turn_over is True:
        return "running", "tasks"
    quiet = active_seconds_ago if active_seconds_ago is not None else float("inf")
    tool_live = bool(running_tool) and (
        turn in ("busy", "asking") if turn else quiet <= STATE_TOOL_SECONDS)
    if turn in ("idle", "asking"):
        quiet = float("inf")
    if tool_live and (waiting_at_mac or turn == "asking"):
        return "asking", "terminal"
    if quiet < STATE_WRITING_SECONDS:
        return "running", "writing"
    if tool_live:
        return "running", "tool"
    if turn == "busy":
        return "running", "turn"
    if running_tasks:
        return "running", "tasks"
    if wake_at and wake_at > time.time():
        return "scheduled", "wakeup"
    return "idle", ""


_AT_MAC_CACHE = {}


def prompts_at_the_mac(audit_log=None, tail=128 * 1024):
    """The tool calls the hook left with the person at the terminal.

    The audit log records every PermissionRequest with its tool_use_id and
    what was done with it; "escalate" means the prompt is on the screen at
    the Mac (a SAFE call Claude Code answers itself is "skipped-parity",
    not a prompt). Whether it is still waiting is the transcript's to say:
    its tool_result has not arrived. Reads the log's tail, cached on its
    size and time. Never raises."""
    path = audit_log or _audit_log_path()

    def read():
        found = set()
        try:
            for raw in _tail_text(path, tail).splitlines():
                entry = _json_object(raw)
                if (entry and entry.get("effective") == "escalate"
                        and entry.get("watch") != "skipped-parity"
                        and entry.get("tool_use_id")):
                    found.add(str(entry["tool_use_id"]))
        except OSError:
            return set()
        return found
    return _stat_cached(_AT_MAC_CACHE, path, read, limit=1)


def thread_wake_at(path):
    """When this transcript's session comes back by itself (a wake-up it
    set), epoch seconds, or None. Read from the parse state, never raises."""
    return (_THREAD_STATE.get(path) or {}).get("wake_at") if path else None


def thread_turn_over(path):
    """True once this transcript's turn is over, False while one runs,
    None before anything was read. From the parse state, never raises."""
    return (_THREAD_STATE.get(path) or {}).get("turn_over") if path else None


def thread_tool_id(path):
    """The id of the tool call this transcript is waiting on, or None —
    after _parse_thread or _thread_activity has read it."""
    return (_THREAD_STATE.get(path) or {}).get("running_tool_id")


def _sessions_to_list(limit, projects_dir, include_idle, waiting, live, registry):
    """Which transcripts recent_sessions() shows, newest first, and how far
    each one asked to archive itself has come: ``(found, leaving)``."""
    # Only what the filter below could keep is stat-ed; the filter still
    # runs, so the answer is the same.
    found = transcripts_newest_first(
        projects_dir, only=None if include_idle else set(live) | set(waiting))
    if not include_idle:
        # A card waiting on the wrist keeps its session listed even when
        # the liveness check missed its process: cards live only inside
        # sessions on the watch, so a card with no row has nowhere to be.
        found = [f for f in found if f[3] in live or f[3] in waiting]
        # Mirror the phone: when Remote Control has any session, the phone
        # lists exactly those, so the wrist does too. A watch whose owner
        # never turned Remote Control on still sees every live session.
        if any(entry["bridged"] for entry in registry.values()):
            # ...except a session with a card waiting on the wrist: the
            # card came from it, so the list must have somewhere to go.
            # A terminal session without Remote Control otherwise sent
            # cards to a watch that could not show where they came from.
            found = [f for f in found
                     if f[3] not in registry or registry[f[3]]["bridged"]
                     or f[3] in waiting or f[3] in _STARTED_ON_WRIST]
    # A Claude app session the wrist asked to archive itself: gone from the
    # list once the app's own file says archived, though its process may
    # live on; marked while its Claude gets to the ask. A card still keeps
    # its row.
    _forget_archive_asks(registry)
    leaving = {f[3]: archive_progress(f[3]) for f in found} if _ARCHIVE_ASKED else {}
    found = [f for f in found if leaving.get(f[3]) != "archived" or f[3] in waiting]
    # One row per session. A session that left its worktree writes on in
    # the repository's folder, and the worktree's copy of its transcript
    # stays: the list sent both under one id, the watch drew one row per id
    # and left a row-sized hole (2026-10-21). Newest first, so the copy kept
    # is the one still being written.
    seen = set()
    found = [f for f in found if not (f[3] in seen or seen.add(f[3]))]
    # The cap keeps the list short, never a card's session out of it.
    found = found[:limit] + [f for f in found[limit:] if f[3] in waiting]
    return found, leaving


def _session_row(found, waiting, live, registry, leaving, at_mac, remember):
    """One session as the watch's list shows it; ``remember`` keeps where its
    transcript is, for the first open of the thread."""
    mtime, path, project, session_id = found
    # Only the ones we actually return are worth opening.
    cwd, opening, turns = session_meta(path)
    # The repository, as the app names it: the registry knows where the
    # session is now (a desktop session can move), the transcript where
    # it began, and a worktree folds into the repository it is part of.
    where = project_root(registry.get(session_id, {}).get("cwd") or cwd)
    name = os.path.basename(where.rstrip("/")) if where else ""
    if not name:
        name = project.rstrip("-").rsplit("-", 1)[-1] or project
    running_tasks, running_tool, github = _thread_activity(path)
    if remember:
        # The row's short id is what the watch opens the thread by, so
        # that first open finds the transcript without walking every
        # project folder — and the thread state is already warm, parsed
        # just now for this row.
        _remember_transcript(path)
    wake_at = (_THREAD_STATE.get(path) or {}).get("wake_at")
    state, reason = session_state(
        max(0, int(time.time() - mtime)), running_tool, running_tasks,
        card_waiting=session_id in waiting,
        waiting_at_mac=thread_tool_id(path) in at_mac,
        wake_at=wake_at, turn=registry.get(session_id, {}).get("turn"),
        turn_over=thread_turn_over(path))
    running_tasks = tasks_shown(reason, running_tasks)
    repo = repo_slug(cwd)
    # The app's own title wins outright — a /rename, or the title the
    # desktop app gave it, which is what the phone shows too. Otherwise
    # the opening ask: the phone titles a session once, from how it
    # began, and a wrist that re-titled by the newest message showed a
    # different name for the same session — which read as a different
    # session.
    named = registry.get(session_id, {}).get("name", "")
    beside = (side_reason(registry.get(session_id), path)
              if session_id in live else "")
    return {
        "title": named or derive_title(opening) or name,
        "project": name,
        "repo": repo,
        "status": live.get(session_id, ""),
        "live": session_id in live,
        # A process on this computer holds the session open, so a
        # message from the wrist runs beside it — a side thread the
        # open session does not read. Said per row, by the side that
        # knows, so a route that does reach a live session can turn it
        # off without a new watch build.
        "side_thread": bool(beside),
        # And why, so the watch can say what to do about it: "plan",
        # "bypass" or "no_inbox"; "" when the message reaches it.
        "side_reason": beside,
        # Asked from the wrist to archive itself, and not there yet:
        # the watch shows the row on its way out, not as it was.
        "archiving": leaving.get(session_id) == "archiving",
        "path": cwd or "",
        "session_id": session_id[:12],
        "opening": opening or "",
        "turns": turns,
        "modified": int(mtime),
        "minutes_ago": max(0, int((time.time() - mtime) / 60)),
        # The ring's truth, same sources as the detail screen: the
        # list must tell "working now" from "connected but quiet".
        "active_seconds_ago": max(0, int(time.time() - mtime)),
        "running_tool": running_tool,
        "running_tasks": running_tasks,
        # What is running, in Claude's own words, when anything is.
        "running_label": ((_THREAD_STATE.get(path) or {}).get("running_label")
                          if running_tasks else None),
        "github": github,
        # The state itself, decided here (session_state). A watch
        # older than this field keeps its own 20-second rule.
        "state": state,
        "state_reason": reason,
        # When a scheduled session comes back, epoch seconds.
        "wake_at": int(wake_at) if state == "scheduled" else None,
    }


def recent_sessions(limit=12, projects_dir=None, include_idle=False,
                    waiting=()):
    """The user's ACTIVE Claude Code sessions, straight from local storage.

    ``include_idle`` lifts the liveness filter. The session LIST never wants
    that — it mirrors the phone, which shows active sessions — but the
    "start a new session where?" list does: a project you worked in
    yesterday is exactly where you might start one today.

    Claude Code keeps transcripts at ~/.claude/projects/<munged-path>/<id>.jsonl
    — the only sanctioned way to enumerate sessions today (no remote API).
    Only sessions with a live Claude process are returned: the phone app's
    list shows the active sessions, and the wrist mirrors the phone —
    never a graveyard of every transcript on disk. Newest first.
    Never raises.
    """
    # Two reads of the same directory, on purpose: live_sessions() is the
    # seam the tests patch to stage a live set, and a registry read costs
    # about 2 ms — not worth taking that seam away.
    live = live_sessions()
    registry = session_registry()
    found, leaving = _sessions_to_list(limit, projects_dir, include_idle, waiting,
                                       live, registry)
    at_mac = prompts_at_the_mac()
    return [_session_row(f, waiting, live, registry, leaving, at_mac,
                         remember=projects_dir is None) for f in found]


def active_sessions(limit=12, projects_dir=None, waiting=(), codex_rows=None):
    """The one watch list: active Claude Code and Codex Remote's local chats.

    Claude's reader remains authoritative for its own sessions.  Codex rows
    come from the native interactive catalog, including unloaded chats.
    With no Codex rows
    this returns Claude's existing answer unchanged, which keeps a
    Claude-only installation byte-for-byte as it was.
    """
    claude = recent_sessions(limit=limit if limit is not None else 12,
                             projects_dir=projects_dir, waiting=waiting)
    if codex_rows is None:
        try:
            from codex_sessions import active_sessions as codex_active_sessions
            codex_rows = codex_active_sessions(limit=limit)
        except Exception:  # a read-only optional source must not hide Claude
            codex_rows = []
    if not codex_rows:
        return claude
    # A card waiting on the wrist must retain its row even beyond the visual
    # cap.  The Claude reader already applies this rule; repeat it after the
    # cross-agent merge so a newer Codex row cannot evict a decision.
    def is_waiting(row):
        return any(str(session_id).startswith(str(row.get("session_id") or ""))
                   for session_id in waiting)
    codex_rows = [dict(row, state="asking", state_reason="card")
                  if is_waiting(row) else row for row in codex_rows]
    combined, seen = [], set()
    for row in sorted(claude + list(codex_rows),
                      key=lambda row: int(row.get("modified") or 0), reverse=True):
        session_id = str(row.get("session_id") or "")
        key = (row.get("agent") or "claude", session_id)
        if not session_id or key in seen:
            continue
        seen.add(key)
        combined.append(row)
    if limit is None:
        return combined
    visible = combined[:limit]
    return visible + [row for row in combined[limit:]
                      if is_waiting(row) and row not in visible]
