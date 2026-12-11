"""Turns the wearer started from the wrist, and the moment each one ends.

Two features ask the same question (owner, 2026-12-10): did the answer to
what I sent from the watch arrive? With Tapproval open, one light tap
(#722 D); with it closed, one "Claude finished" notification (#1009). Both
are answered here, once, by the side that can read the transcript, and
travel in /pending: the open watch reads it on its card poll, and the Mac
bridge mirrors it into iCloud, where the closed watch is told.

Only a turn the wrist started counts. ``note()`` is called when a wrist
message was delivered (the session's inbox, the headless run, or Codex's
own turn/start), never for anything typed at the computer, so a session
driven at the desk never makes the watch buzz.

A turn is over when its transcript says so: Claude's last assistant line
stopped for good (``end_turn``), Codex's rollout said ``task_complete``.
One event per wrist message, after the wearer's words appear in the
transcript and a reply follows them, so a turn that was already running
when the message went into the inbox is not mistaken for its answer.

Standard library only; never raises past its callers.
"""

import threading
import time

# A wrist message whose turn has not ended in this long is forgotten: a
# /recap or a run that died leaves nothing to wait for.
HELD_SECONDS = 2 * 3600
# How long a finished event is offered in /pending. The bridge polls every
# 2 s and the open watch every 2-30 s; ten minutes covers a relay that was
# busy or a bridge that was restarting, and no more.
EVENT_SECONDS = 600
# The transcripts are read at most this often, whoever asks.
CHECK_EVERY = 2.0
# The wearer's words are written after the send; a line stamped a little
# earlier is clock rounding, not a turn typed at the computer.
SLACK_SECONDS = 5.0
# The first line of the answer, as a notification shows it.
LINE_CHARS = 120

_LOCK = threading.Lock()
_WAITING = {}     # (agent, session_id) -> [sent_at, ...]
_EVENTS = []      # newest last
_CHECKED = [0.0]


def reset():
    """Forget everything (tests)."""
    with _LOCK:
        _WAITING.clear()
        del _EVENTS[:]
        _CHECKED[0] = 0.0


def note(session_id, agent="claude", now=None):
    """A message from the wrist reached this session. Never raises."""
    try:
        session_id = str(session_id or "")
        if not session_id or agent not in ("claude", "codex"):
            return
        with _LOCK:
            _WAITING.setdefault((agent, session_id), []).append(
                time.time() if now is None else now)
            _CHECKED[0] = 0.0
    except Exception:  # noqa: BLE001 — a send must never fail for this
        pass


def first_line(text, limit=LINE_CHARS):
    """The first line with words in it, cut at a word near ``limit``."""
    for line in str(text or "").splitlines():
        line = " ".join(line.split())
        if line and line != "[code]":
            if len(line) > limit:
                cut = line[:limit].rsplit(" ", 1)[0] or line[:limit]
                line = cut.rstrip(" ,;:") + "…"
            return line
    return ""


def _stamp(turn):
    from watch_dashboard import _parse_stamp
    return _parse_stamp(turn.get("at"))


def answered(turns, over, sent_at):
    """The reply to a message sent at ``sent_at``: ``(stamp, text)`` of the
    last assistant line after the wearer's words, once the turn is over;
    None while it runs, or when nothing answered it yet. Pure."""
    if over is not True:
        return None
    asked = None
    for index, turn in enumerate(turns):
        if turn.get("role") == "user" and turn.get("kind", "text") == "text":
            stamp = _stamp(turn)
            if stamp is not None and stamp >= sent_at - SLACK_SECONDS:
                asked = index
                break
    if asked is None:
        return None
    reply = None
    for turn in turns[asked + 1:]:
        if (turn.get("role") == "assistant" and turn.get("kind", "text") == "text"
                and str(turn.get("text") or "").strip()):
            reply = turn
    if reply is None:
        return None
    return _stamp(reply) or sent_at, str(reply.get("text") or "")


def _claude_read(session_id):
    import watch_dashboard as dash
    path = dash._find_transcript(session_id)
    if not path:
        return None
    turns = dash._parse_thread(path, dash.THREAD_TURN_LIMIT)[0]
    return turns, dash.thread_turn_over(path), path


def _claude_title(session_id, path):
    import watch_dashboard as dash
    try:
        named = dash.session_registry().get(session_id, {}).get("name", "")
        if named:
            return named
        cwd, opening, _ = dash.session_meta(path)
        return (dash.derive_title(opening)
                or (dash.project_root(cwd).rstrip("/").rsplit("/", 1)[-1] if cwd else ""))
    except Exception:  # noqa: BLE001
        return ""


def _codex_read(session_id):
    import codex_sessions
    path = codex_sessions.find_rollout(session_id)
    if not path:
        return None
    info = codex_sessions.thread_info(path)
    state = info.get("state")
    return info.get("turns") or [], state == "idle", path


def _codex_title(session_id):
    try:
        import codex_sessions
        for row in codex_sessions.catalog_snapshot().get("sessions") or ():
            if str(row.get("session_id") or "") == session_id:
                return str(row.get("title") or "")
    except Exception:  # noqa: BLE001
        pass
    return ""


def _read(agent, session_id):
    """``(turns, over, title_for)`` for one session, or None."""
    if agent == "codex":
        found = _codex_read(session_id)
        return None if found is None else (found[0], found[1],
                                           lambda: _codex_title(session_id))
    found = _claude_read(session_id)
    return None if found is None else (found[0], found[1],
                                       lambda: _claude_title(session_id, found[2]))


def _event(agent, session_id, stamp, text, title):
    who = "Codex" if agent == "codex" else "Claude"
    return {
        "id": "done-%s-%d" % (session_id[:12], int(stamp * 1000)),
        "agent": agent,
        "session_id": session_id,
        "heading": who + " finished",
        "title": " ".join(str(title or "").split())[:60],
        "line": first_line(text),
        "at": int(stamp),
    }


def finished(now=None, reader=None):
    """Every wrist-started turn that ended in the last EVENT_SECONDS, oldest
    first, as /pending carries it. Reads transcripts at most every
    CHECK_EVERY seconds; a caller that finds another reading gets the last
    answer. Never raises."""
    now = time.time() if now is None else now
    reader = reader or _read
    try:
        if _LOCK.acquire(blocking=False):
            try:
                if now - _CHECKED[0] >= CHECK_EVERY:
                    _CHECKED[0] = now
                    _check(now, reader)
                _EVENTS[:] = [e for e in _EVENTS if now - e["at"] <= EVENT_SECONDS]
            finally:
                _LOCK.release()
        return [dict(e) for e in _EVENTS if now - e["at"] <= EVENT_SECONDS]
    except Exception:  # noqa: BLE001 — /pending carries cards first
        return []


def _check(now, reader):
    for key in list(_WAITING):
        agent, session_id = key
        sends = [t for t in _WAITING[key] if now - t <= HELD_SECONDS]
        if not sends:
            del _WAITING[key]
            continue
        _WAITING[key] = sends
        try:
            found = reader(agent, session_id)
        except Exception:  # noqa: BLE001 — one unreadable session, not all
            found = None
        if found is None:
            continue
        turns, over, title_for = found
        reply = answered(turns, over, sends[0])
        if reply is None:
            continue
        stamp, text = reply
        if not any(e["session_id"] == session_id and e["at"] == int(stamp) for e in _EVENTS):
            _EVENTS.append(_event(agent, session_id, stamp, text, title_for()))
        # Every message this reply came after is answered; one sent later
        # waits for its own.
        later = [t for t in sends if t > stamp]
        if later:
            _WAITING[key] = later
        else:
            del _WAITING[key]
