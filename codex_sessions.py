"""Read Codex's local chat catalog and conversation without changing Codex.

Codex's native interactive chat catalog decides list membership, including
idle and unloaded chats visible in Remote. Rollouts supply conversation
content; an open file descriptor is not evidence of catalog membership.

The module is intentionally independent of Claude Code's transcript reader.
It owns only the small amount of Codex-specific file format knowledge needed
to make a session-list row.
"""
from __future__ import annotations

import base64
import os
import re
import subprocess
import stat
import sys
import threading
import time
from collections import OrderedDict

import tapproval_host as _host
import tapproval_wire as wire


_MAX_CANDIDATES = 128

# Observed in the owner's Codex 0.162.0-alpha.2 rollouts (2026-10-14).
# response_item is the conversation; event_msg also repeats completed
# items, so reading both as messages would duplicate the whole thread.
UPSTREAM_SHAPES = {
    "record.meta": ("session_meta", "Durable session identity", "2026-10-14"),
    "record.item": ("response_item", "Conversation items", "2026-10-14"),
    "record.event": ("event_msg", "Turn lifecycle, not message copies", "2026-10-14"),
    "record.context": ("turn_context", "Per-turn directory and permission policy", "2026-10-27"),
    "item.message": ("message", "A role and typed content parts", "2026-10-14"),
    "item.call": ("function_call", "Named tool call with call_id", "2026-10-14"),
    "item.custom_call": ("custom_tool_call", "Freeform tool call", "2026-10-14"),
    "item.output": ("function_call_output", "Receipt for call_id", "2026-10-14"),
    "item.custom_output": ("custom_tool_call_output", "Freeform receipt", "2026-10-14"),
    "part.input": ("input_text", "User text", "2026-10-14"),
    "part.output": ("output_text", "Assistant text", "2026-10-14"),
    "part.image": ("input_image", "A picture the person pasted into the chat: "
                   "image_url holds it whole, as a data: address", "2026-11-17"),
    "event.started": ("task_started", "Turn is in progress", "2026-10-14"),
    "event.complete": ("task_complete", "Turn has ended", "2026-10-14"),
    "event.aborted": ("turn_aborted", "Turn was interrupted", "2026-10-14"),
    "rpc.background_terminals": ("thread/backgroundTerminals/list",
        "Paginated live terminal data: processId, itemId, command, cwd", "2026-11-18"),
    "event.usage": ("token_count", "Cumulative total_token_usage counter", "2026-10-27"),
    "origin.cli": ("codex-tui", "Terminal session", "2026-10-14"),
    "origin.desktop": ("Codex Desktop", "ChatGPT desktop session", "2026-10-14"),
    "user.environment": ("<environment_context>", "Harness context, not a user message", "2026-10-14"),
    "user.agents": ("# AGENTS.md instructions for ", "The project's AGENTS.md, sent as a "
                    "user message: harness context, not the person", "2026-11-29"),
    "channel.private": ("analysis", "A message's private channel: the model's own notes, "
                        "never shown; read since M3, not seen in a rollout here since",
                        "2026-10-27"),
    "channel.summary": ("summary", "Private conversation summary: exclude defensively, "
                        "whether or not the current app emits it", "2026-12-27"),
    "assistant.memory_open": ("<oai-mem-citation>", "Internal memory provenance, hidden by "
                              "the native chat but present in final message text", "2026-12-24"),
    "assistant.memory_close": ("</oai-mem-citation>", "End of internal memory provenance",
                               "2026-12-24"),
    "call.metadata": ("internal_chat_message_metadata_passthrough", "Where an apply_patch "
                      "call keeps its turn_id", "2026-11-29"),
}


def shape(name):
    return UPSTREAM_SHAPES[name][0]


def _home():
    # Read per call: profiles and the test suite isolate CODEX_HOME.
    return os.path.expanduser(os.environ.get("CODEX_HOME") or "~/.codex")


def control_socket():
    """The shared server Codex's own Terminal and the phone both reach."""
    return os.path.join(_home(), "app-server-control", "app-server-control.sock")


_json_object = wire.json_object


def _rollouts(root):
    """Newest rollout paths under *root*, with their filesystem mtime."""
    found = []
    try:
        for base, _dirs, names in os.walk(root):
            for name in names:
                if not (name.startswith("rollout-") and name.endswith(".jsonl")):
                    continue
                path = os.path.join(base, name)
                try:
                    found.append((os.path.getmtime(path), path))
                except OSError:
                    continue
    except OSError:
        return []
    return sorted(found, reverse=True)[:_MAX_CANDIDATES]


def _index_titles(path):
    """``session id -> saved Codex title``.  Bad lines are ignored."""
    titles = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                row = _json_object(line)
                if not row:
                    continue
                session_id = str(row.get("id") or "").strip()
                title = str(row.get("thread_name") or "").strip()
                if session_id and title:
                    titles[session_id] = title
    except OSError:
        pass
    return titles


# A rollout's identity, per file: every catalog row asks for it every 4 s,
# and Codex writes the session_meta record once, at the top. Keyed by the
# file itself (real path, device, inode), so a file replaced is read again;
# the byte its record ends at guards one cut short and written anew. Only a
# found identity is kept: a file Codex has only just created has none yet.
_META_CACHE = OrderedDict()   # (real, dev, ino) -> (end, meta)
_META_CACHE_MAX = 8192        # above the catalog's 6,400-row bound
_META_LOCK = threading.Lock()


def _read_rollout_meta(path):
    """(meta, the byte its record ends at), or (None, 0)."""
    end = 0
    try:
        with open(path, "rb") as handle:
            for raw in handle:
                end += len(raw)
                row = _json_object(raw.decode("utf-8", "replace"))
                if not row or row.get("type") != shape("record.meta"):
                    continue
                payload = row.get("payload")
                if not isinstance(payload, dict):
                    return None, 0
                session_id = str(payload.get("id") or payload.get("session_id") or "").strip()
                if not session_id:
                    return None, 0
                return {
                    "session_id": session_id,
                    "cwd": str(payload.get("cwd") or "").strip(),
                    "originator": str(payload.get("originator") or "").strip(),
                }, end
    except OSError:
        pass
    return None, 0


def _rollout_meta(path):
    """The durable identity fields from a rollout's session_meta record."""
    try:
        real = os.path.realpath(path)
        status = os.stat(real)
    except OSError:
        return None
    key = (real, status.st_dev, status.st_ino)
    with _META_LOCK:
        kept = _META_CACHE.get(key)
        if kept is not None and status.st_size >= kept[0]:
            _META_CACHE.move_to_end(key)
            return dict(kept[1])
    meta, end = _read_rollout_meta(real)
    if meta is not None:
        with _META_LOCK:
            _META_CACHE[key] = (end, dict(meta))
            _META_CACHE.move_to_end(key)
            while len(_META_CACHE) > _META_CACHE_MAX:
                _META_CACHE.popitem(last=False)
    return meta


def _lsof_query(paths):
    """One bounded inspection; retain diagnostics for callers proving closure."""
    if not paths:
        return None
    try:
        # Absolute paths need no ``--`` (macOS lsof does not consistently
        # accept it); filtering by uid makes a file held by another account
        # insufficient evidence that *this* user's Codex session is active.
        return subprocess.run(["lsof", "-a", "-F", "n", "-u", _host.current_user() or ""] + list(paths),
                              capture_output=True, text=True, timeout=3)
    except (OSError, subprocess.SubprocessError):
        return None


def _lsof_open_paths(paths, inspection=None):
    """Paths lsof sees open; optionally reuse an inspection already performed."""
    run = inspection if inspection is not None else _lsof_query(paths)
    if run is None:
        return set()
    # lsof returns 1 when none of the requested paths is open.  Its field
    # output may also include unrelated file descriptors of the same process,
    # so retain only the exact candidate names.
    candidates = {os.path.realpath(path) for path in paths}
    return {os.path.realpath(line[1:]) for line in run.stdout.splitlines()
            if line.startswith("n") and os.path.realpath(line[1:]) in candidates}


def _proc_open_paths(paths):
    """Linux fallback for ``lsof``: inspect this user's open descriptors."""
    candidates = {os.path.realpath(path) for path in paths}
    opened = set()
    try:
        processes = os.listdir("/proc")
    except OSError:
        return opened
    for pid in processes:
        if not pid.isdigit():
            continue
        proc = os.path.join("/proc", pid)
        try:
            if os.stat(proc).st_uid != os.getuid():
                continue
            descriptors = os.listdir(os.path.join(proc, "fd"))
        except OSError:
            continue
        for fd in descriptors:
            try:
                target = os.path.realpath(os.readlink(os.path.join(proc, "fd", fd)))
            except OSError:
                continue
            if target in candidates:
                opened.add(target)
    return opened


def open_rollout_paths(paths):
    """The rollout files that currently have a local owner process."""
    opened = _lsof_open_paths(paths)
    return opened or _proc_open_paths(paths)


def _entrypoint(originator):
    if originator == shape("origin.cli"):
        return "Terminal"
    if originator == shape("origin.desktop"):
        return "Desktop"
    return "Connected"


def active_sessions(limit=12, sessions_dir=None, index_path=None, open_paths=None):
    """Codex Remote's local catalog, in the relay's existing row shape.

    Explicit ``sessions_dir`` / ``open_paths`` retain the isolated legacy
    transcript-fixture seam. Production membership uses native metadata,
    never file descriptors. ``limit=None`` supplies all rows for pagination.
    """
    if sessions_dir is None and open_paths is None:
        rows = catalog_snapshot()["sessions"]
        return rows if limit is None else rows[:limit]
    root = sessions_dir or os.path.join(_home(), "sessions")
    entries = _rollouts(root)
    paths = [path for _mtime, path in entries]
    active = ({os.path.realpath(path) for path in open_paths}
              if open_paths is not None else open_rollout_paths(paths))
    if not active:
        return []
    titles = _index_titles(index_path or os.path.join(_home(), "session_index.jsonl"))
    rows, seen = [], set()
    for mtime, path in entries:
        if os.path.realpath(path) not in active:
            continue
        meta = _rollout_meta(path)
        if not meta or meta["session_id"] in seen:
            continue
        seen.add(meta["session_id"])
        cwd = meta["cwd"]
        project = os.path.basename(cwd.rstrip("/")) if cwd else "Codex"
        session_id = meta["session_id"]
        info = thread_info(path, use_catalog=False)
        rows.append({
            "title": titles.get(session_id) or "Codex session",
            "project": project or "Codex",
            "repo": "",
            "status": _entrypoint(meta["originator"]),
            "live": True,
            "side_thread": False,
            "path": cwd,
            "session_id": session_id,
            "opening": "",
            "turns": 0,
            "modified": int(mtime),
            "minutes_ago": max(0, int((time.time() - mtime) / 60)),
            "active_seconds_ago": max(0, int(time.time() - mtime)),
            "running_tool": info["running_tool"],
            "running_tasks": 0,
            "running_label": None,
            "github": None,
            "state": info["state"],
            "state_reason": info["state_reason"],
            "wake_at": None,
            "agent": "codex",
            "can_send": True,
        })
        if limit is not None and len(rows) >= limit:
            break
    return rows


def _catalog_delivery_path(thread):
    """A local transcript supports the existing queue/resume dispatcher.

    This is an affordance, never a claim that a thread is closed or a grant
    to send. The dispatcher rechecks ownership, activity and policy on tap.
    """
    path, cwd = thread.get("path"), thread.get("cwd")
    if (not isinstance(path, str) or not isinstance(cwd, str)
            or not os.path.isabs(cwd) or not os.path.isdir(cwd)):
        return None
    root = os.path.realpath(os.path.join(_home(), "sessions"))
    real = os.path.realpath(path)
    if not real.startswith(root + os.sep):
        return None
    meta = _rollout_meta(real)
    return real if meta and meta["session_id"] == thread.get("id") else None


def _catalog_row(thread):
    """Membership is the native interactive catalog, not a file descriptor."""
    if not isinstance(thread, dict):
        raise ValueError("Invalid Codex catalog row")
    sid, cwd = thread.get("id"), thread.get("cwd")
    status = thread.get("status")
    if (not isinstance(sid, str) or not re.fullmatch(r"[A-Za-z0-9-]{8,64}", sid)
            or not isinstance(cwd, str) or not isinstance(status, dict)
            or status.get("type") not in ("active", "idle", "notLoaded", "systemError")
            or type(thread.get("updatedAt")) is not int):
        raise ValueError("Invalid Codex catalog identity or status")
    if thread.get("ephemeral") or thread.get("parentThreadId"):
        return None
    source = thread.get("source")
    if isinstance(source, dict) or source in ("exec", "subAgent", "subAgentReview",
                                             "subAgentCompact", "subAgentThreadSpawn", "subAgentOther"):
        return None
    flags = status.get("activeFlags", [])
    if not isinstance(flags, list) or not all(isinstance(flag, str) for flag in flags):
        raise ValueError("Invalid Codex catalog flags")
    asking = any(flag in flags for flag in ("waitingOnApproval", "waitingOnUserInput"))
    state = "asking" if asking else "running" if status["type"] == "active" else "idle"
    stamp = thread.get("recencyAt")
    if type(stamp) is not int:
        stamp = thread["updatedAt"]
    title = thread.get("name")
    if not isinstance(title, str) or not title.strip():
        title = thread.get("preview")
    return {"session_id": sid, "title": title.strip() if isinstance(title, str) and title.strip()
            else "Codex session", "project": os.path.basename(cwd.rstrip("/")) or "Codex",
            "path": cwd, "repo": "", "status": "Terminal" if source == "cli" else "Desktop",
            "agent": "codex", "live": status["type"] in ("active", "idle"),
            "side_thread": False, "modified": stamp,
            "minutes_ago": max(0, int((time.time() - thread["updatedAt"]) / 60)),
            "active_seconds_ago": max(0, int(time.time() - thread["updatedAt"])),
            "state": state, "state_reason": "terminal" if asking else "turn" if state == "running" else "",
            "running_tool": None, "running_tasks": 0, "running_label": None, "wake_at": None,
            # Visibility never grants a send capability. The send path still
            # rechecks unique native ownership and the permission context.
            "can_send": (thread.get("canAcceptDirectInput") is True
                         or _catalog_delivery_path(thread) is not None)}


def _open_database():
    """Codex's own database, opened to read only, with two seconds to use
    it. Raises OSError or sqlite3.Error; the caller closes it."""
    import sqlite3
    from urllib.parse import quote
    home = os.path.realpath(_home())
    candidates = [(int(match.group(1)), name) for name in os.listdir(home)
                  if (match := re.fullmatch(r"state_(\d+)\.sqlite", name))]
    if not candidates:
        raise OSError("Codex catalog is unavailable")
    path = os.path.join(home, max(candidates)[1])
    if os.path.islink(path):
        raise OSError("Codex catalog is unavailable")
    deadline = time.monotonic() + 2
    address = "file:" + quote(path.replace(os.sep, "/"), safe="/:") + "?mode=ro"
    db = None
    try:
        try:
            db = sqlite3.connect(address, uri=True, timeout=0.25)
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA table_info(threads)").fetchall()
        except sqlite3.OperationalError:
            # Codex keeps this database in write-ahead mode. On the owner's
            # Mac (2026-11-16), with Codex not holding it open and its two
            # side files gone, the read-only open answered "unable to open
            # database file" and the wrist said "Codex chats are
            # unavailable" for three days. With neither side file there,
            # nothing is unwritten and nobody is writing, so the file is
            # read as it stands; this second open creates nothing.
            if db is not None:
                db.close()
                db = None
            if os.path.lexists(path + "-wal") or os.path.lexists(path + "-shm"):
                raise
            db = sqlite3.connect(address + "&immutable=1", uri=True, timeout=0.25)
            db.execute("PRAGMA query_only=ON")
        db.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
    except BaseException:
        if db is not None:
            db.close()
        raise
    return db


def stored_thread(thread_id):
    """What Codex has on record about one chat: {"name": its own name or
    None}, or None when it never kept one, because nothing was ever said in
    it. Raises OSError when the record cannot be read."""
    import sqlite3
    try:
        db = _open_database()
        try:
            columns = {row[1] for row in db.execute("PRAGMA table_info(threads)")}
            if "id" not in columns:
                raise OSError("Codex catalog schema is unavailable")
            name = "substr(name,1,4096)" if "name" in columns else "NULL"
            row = db.execute("SELECT " + name + " FROM threads WHERE id = ?",
                             (thread_id,)).fetchone()
        finally:
            db.close()
    except (OSError, ValueError, sqlite3.Error) as error:
        raise OSError("Codex catalog is unavailable") from error
    return None if row is None else {"name": row[0]}


def _read_database_catalog(open_paths=None):
    """Read the native catalog when Desktop exposes no external control socket.

    Catalog membership comes from Codex's database, including archive state,
    not rollout history. This connection cannot change the database or start
    a server. It never grants a send capability or claims native ownership.
    """
    import sqlite3
    try:
        db = _open_database()
        try:
            columns = {row[1] for row in db.execute("PRAGMA table_info(threads)")}
            required = {"id", "cwd", "rollout_path", "source", "title", "updated_at", "archived"}
            if not required <= columns:
                raise OSError("Codex catalog schema is unavailable")
            fields = [("substr(" + name + ",1,4096) AS " + name
                       if name in {"name", "preview", "title", "cwd", "rollout_path"} else name)
                      if name in columns else "NULL AS " + name for name in
                      ("id", "cwd", "rollout_path", "source", "title", "updated_at",
                       "name", "preview", "recency_at_ms", "recency_at")]
            where = "archived=0 AND source IN ('cli','vscode','appServer')"
            if "attached_thread_parent_id" in columns:
                where += " AND attached_thread_parent_id IS NULL"
            if "history_mode" in columns:
                where += " AND (history_mode IS NULL OR history_mode != 'ephemeral')"
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "thread_spawn_edges" in tables:
                where += " AND id NOT IN (SELECT child_thread_id FROM thread_spawn_edges)"
            order = ("recency_at_ms" if "recency_at_ms" in columns else
                     "recency_at" if "recency_at" in columns else "updated_at")
            db.row_factory = sqlite3.Row
            records = db.execute("SELECT " + ",".join(fields) + " FROM threads WHERE " + where
                                 + " ORDER BY " + order + " DESC,id ASC LIMIT 6401").fetchall()
            if len(records) > 6400:
                raise OSError("Codex catalog exceeded its page bound")
        finally:
            db.close()
    except (OSError, ValueError, sqlite3.Error) as error:
        raise OSError("Codex catalog is unavailable") from error
    rows, paths = [], {}
    for record in records:
        thread = dict(record)
        thread.update(updatedAt=thread.pop("updated_at"), status={"type": "notLoaded"},
                      path=thread.pop("rollout_path"))
        recency = thread.get("recency_at_ms")
        thread["recencyAt"] = (recency // 1000 if type(recency) is int else
                               thread.get("recency_at") or thread["updatedAt"])
        if not thread.get("preview"):
            thread["preview"] = thread.get("title")
        row = _catalog_row(thread)
        if row is None:
            continue
        row["can_send"] = False
        rows.append(row)
        validated = _catalog_delivery_path(thread)
        if validated:
            paths[row["session_id"]] = validated
    _mark_open(rows, paths, open_paths)
    return rows, paths


_BACKGROUND_UNAVAILABLE_REPORTED = False
# The background lookups' own time on one server, apart from the list's:
# sharing the list's fifteen seconds, a few slow lookups on idle chats lost
# the whole list (2026-11-21 review, R6).
BACKGROUND_BUDGET_SECONDS = 5.0


def _background_runtime(client, row, deadline):
    """Only the live owner's idle thread can have background-only work.

    Returns False when the connection can no longer be trusted: a timeout
    or a broken socket may leave half a frame unread, so the next answer
    read from it would be the wrong one."""
    global _BACKGROUND_UNAVAILABLE_REPORTED
    if not row["live"] or row["state"] != "idle":
        return True
    broken = False
    try:
        cursor, seen, terminals = None, set(), {}
        for _page in range(16):
            if time.monotonic() >= deadline:
                raise ValueError("Background lookup budget exhausted")
            page = client.rpc(shape("rpc.background_terminals"), {
                "threadId": row["session_id"], "cursor": cursor, "limit": 100})
            if not isinstance(page, dict) or not isinstance(page.get("data"), list):
                raise ValueError("Invalid background terminal page")
            for terminal in page["data"]:
                if (not isinstance(terminal, dict)
                        or not all(isinstance(terminal.get(key), str) and terminal[key]
                                   for key in ("processId", "command"))):
                    raise ValueError("Invalid background terminal")
                terminals[terminal["processId"]] = terminal["command"]
            cursor = page.get("nextCursor")
            if cursor is None:
                break
            if not isinstance(cursor, str) or not cursor or cursor in seen:
                raise ValueError("Invalid background terminal cursor")
            seen.add(cursor)
        else:
            raise ValueError("Background terminal page limit reached")
        if terminals:
            row.update(state="running", state_reason="tasks", running_tasks=len(terminals),
                       running_label=" ".join(next(iter(terminals.values())).split())[:80])
        # Working again: the next failure is news, and is said.
        _BACKGROUND_UNAVAILABLE_REPORTED = False
        return True
    except (OSError, EOFError, ValueError, TypeError, KeyError) as error:
        broken = isinstance(error, (OSError, EOFError))
        if not _BACKGROUND_UNAVAILABLE_REPORTED:
            _BACKGROUND_UNAVAILABLE_REPORTED = True
            try:
                print("relay: Codex background terminal status unavailable", file=sys.stderr)
            except (OSError, ValueError):
                pass
    return not broken


def _catalog_runtime(path):
    """Use the same complete native snapshot for the list and thread view."""
    if _CATALOG is None or _CATALOG_HOME != _home():
        return None
    with _CATALOG.lock:
        if _CATALOG.status != "ready":
            return None
        row = _CATALOG.row_at(os.path.realpath(path))
        if row is not None:
            return {key: row.get(key) for key in (
                "state", "state_reason", "running_tasks", "running_label", "running_tool")}
    return None


# How long the last look at other programs stands in for one that got no
# answer. On the owner's Mac (2026-11-19), busy with a build, three of
# twelve looks ran past lsof's three seconds, and each would have put the
# moon back on an open chat until the next look.
OPEN_HELD_SECONDS = 60.0
_OPEN_SEEN = {"at": None, "paths": frozenset()}


def _proc_listable():
    return os.path.isdir("/proc/self/fd")


def _inspect_open(paths):
    """The paths a program holds open, and whether the look was answered."""
    run = _lsof_query(paths)
    if run is not None:
        return _lsof_open_paths(paths, run) or _proc_open_paths(paths), True
    opened = _proc_open_paths(paths)
    return opened, bool(opened) or _proc_listable()


def _open_or_last_seen(paths):
    """No answer is not "closed": the last answer stands, for a minute."""
    opened, answered = _inspect_open(paths)
    now = time.monotonic()
    if answered:
        _OPEN_SEEN.update(at=now, paths=frozenset(os.path.realpath(path) for path in opened))
        return opened
    if _OPEN_SEEN["at"] is not None and now - _OPEN_SEEN["at"] < OPEN_HELD_SECONDS:
        return set(_OPEN_SEEN["paths"])
    return set()


def _mark_open(rows, paths, open_paths=None):
    """A listed chat whose transcript a program holds open is open.

    File ownership can inform runtime activity only for existing catalog
    members; it cannot add a chat, revive an archived one or enable sends.
    Codex Desktop opened the ordinary way keeps its chats on a server of its
    own, so the shared one lists them as not loaded: on the owner's wrist
    (2026-11-18) a chat busy in Desktop wore the moon.
    """
    asleep = [row for row in rows if not row["live"] and paths.get(row["session_id"])]
    if not asleep:
        return  # nothing to ask about: no process inspection at all
    asleep = sorted(asleep, key=lambda row: -row["modified"])[:128]
    opened = (_open_or_last_seen([paths[row["session_id"]] for row in asleep])
              if open_paths is None else open_paths)
    opened = {os.path.realpath(path) for path in opened}
    for row in asleep:
        path = paths[row["session_id"]]
        if os.path.realpath(path) in opened:
            try:
                info = thread_info(path, use_catalog=False)
            except (OSError, ValueError, TypeError, KeyError):
                continue  # an unreadable transcript proves nothing
            row.update(live=True, state=info["state"], state_reason=info["state_reason"],
                       running_tool=info["running_tool"])


def _read_catalog(client_factory=None, endpoints=None, database_reader=None, open_paths=None):
    from codex_desktop import server_sockets
    from codex_talk import Client
    use_database = database_reader is not None or (client_factory is None and endpoints is None)
    client_factory = client_factory or Client
    endpoints = server_sockets() if endpoints is None else endpoints
    rows, paths, owners, succeeded = {}, {}, {}, False
    for endpoint in endpoints:
        client = None
        try:
            client = client_factory(socket_path=endpoint)
        except (OSError, EOFError, ValueError):
            continue  # the optional managed endpoint need not exist
        try:
            cursor, seen, server_rows, server_paths = None, set(), {}, {}
            deadline = time.monotonic() + 15
            background_spent, background_ok = 0.0, True
            for _page in range(64):
                # The list's own time: the background lookups have theirs.
                if time.monotonic() - background_spent > deadline:
                    raise ValueError("Codex catalog exceeded its time bound")
                page = client.rpc("thread/list", {"cursor": cursor, "limit": 100,
                    "archived": False, "sortKey": "recency_at", "sortDirection": "desc",
                    "useStateDbOnly": True})
                if not isinstance(page, dict) or not isinstance(page.get("data"), list):
                    raise ValueError("Invalid Codex catalog page")
                for thread in page["data"]:
                    row = _catalog_row(thread)
                    if row is not None:
                        if background_ok and row["live"] and row["state"] == "idle":
                            started = time.monotonic()
                            # List pages spend the list's allowance, not the
                            # time left for checking background work.
                            background_deadline = started + BACKGROUND_BUDGET_SECONDS - background_spent
                            if not _background_runtime(client, row, background_deadline):
                                # Never read from it again: reopen for the
                                # list, and ask no more background questions.
                                background_ok = False
                                client.close()
                                client = client_factory(socket_path=endpoint)
                            background_spent += time.monotonic() - started
                        sid = row["session_id"]
                        server_rows[sid] = row
                        path = thread.get("path")
                        if isinstance(path, str):
                            server_paths[sid] = path
                cursor = page.get("nextCursor")
                if cursor is None:
                    break
                if not isinstance(cursor, str) or not cursor or cursor in seen:
                    raise ValueError("Invalid Codex catalog cursor")
                seen.add(cursor)
            else:
                raise ValueError("Codex catalog exceeded its page bound")
            succeeded = True
            for sid, row in server_rows.items():
                owners[sid] = owners.get(sid, 0) + int(row["live"])
                old = rows.get(sid)
                newest = row if old is None or row["modified"] > old["modified"] else old
                # Servers share durable metadata, but only the owner knows
                # runtime state. A notLoaded copy must not erase a live one.
                rank = {"asking": 3, "running": 2, "idle": 1}
                runtime = row if old is None or (row["live"], rank[row["state"]]) > (old["live"], rank[old["state"]]) else old
                rows[sid] = dict(newest, **{key: runtime[key] for key in
                    ("live", "state", "state_reason", "can_send", "running_tasks", "running_label", "running_tool")})
                if owners[sid] > 1:
                    rows[sid]["can_send"] = False
                if sid in server_paths:
                    paths[sid] = server_paths[sid]
        except (OSError, EOFError, ValueError, TypeError, KeyError):
            if not use_database:
                raise
            continue
        finally:
            client.close()
    if not succeeded:
        if use_database:
            return (database_reader or _read_database_catalog)()
        raise OSError("Codex chat catalog is unavailable")
    listed = sorted(rows.values(), key=lambda row: (-row["modified"], row["session_id"]))
    # Only the owner knows runtime state, and a Desktop opened the ordinary
    # way is an owner this helper cannot ask.
    _mark_open(listed, paths, open_paths)
    return listed, paths


# How long a chat Codex has just archived stays off the snapshot, whatever
# a read already under way when it was archived says (archive-e2e.sh, #1170).
FORGET_SECONDS = 30.0


class SessionCatalog:
    """A complete snapshot, refreshed off the HTTP thread; failures retain it."""

    def __init__(self, reader=None):
        self.reader = reader or _read_catalog
        self.lock = threading.Lock()
        self.rows, self.paths = [], {}
        self.status, self.checked, self.busy = "loading", None, False
        self._refresh_generation = 0
        self.forgotten = {}
        self._by_real = None   # real path -> row, made once per snapshot

    def row_at(self, real):
        """The snapshot's row whose transcript is ``real`` (a real path),
        the first in list order; called under the lock. The map is made
        once per snapshot, not two real paths per row on every poll."""
        if self._by_real is None:
            by_real = {}
            for row in self.rows:
                path = self.paths.get(row["session_id"])
                if path:
                    try:
                        by_real.setdefault(os.path.realpath(path), row)
                    except (OSError, ValueError):
                        continue
            self._by_real = by_real
        return self._by_real.get(real)

    def forget(self, session_id):
        """Codex said archived: off the snapshot now, not after the next
        read or two, which is how an archived chat came back on the wrist
        for seconds as if its archive had failed."""
        with self.lock:
            self.forgotten[session_id] = time.monotonic()
            self.rows = [row for row in self.rows if row.get("session_id") != session_id]
            self.paths.pop(session_id, None)
            self._by_real = None

    def recall(self, session_id):
        """Codex said restored: its own list decides again, read at once."""
        with self.lock:
            self.forgotten.pop(session_id, None)
            self.checked = None

    def refresh(self):
        with self.lock:
            self._refresh_generation += 1
            generation = self._refresh_generation
            self.busy = True
        started = time.monotonic()
        try:
            rows, paths = self.reader()
            with self.lock:
                # A repair can ask for a fresh read while an older poll is
                # still waiting. Only the newest read may publish a result.
                if generation != self._refresh_generation:
                    return
                # A slow read cannot outlive an archive made while it ran.
                # Only a read begun after the grace period can expire it.
                self.forgotten = {sid: at for sid, at in self.forgotten.items()
                                  if started - at < FORGET_SECONDS}
                rows = [row for row in rows if row.get("session_id") not in self.forgotten]
                paths = {sid: path for sid, path in paths.items() if sid not in self.forgotten}
                self.rows, self.paths, self._by_real = rows, paths, None
                self._status("ready")
        except (OSError, EOFError, ValueError, TypeError, KeyError, AttributeError):
            with self.lock:
                if generation == self._refresh_generation:
                    self._status("unavailable")
        finally:
            with self.lock:
                if generation == self._refresh_generation:
                    self.checked, self.busy = time.monotonic(), False

    def _status(self, status):
        """Called under the catalog lock; diagnostics never decide readiness."""
        previous, self.status = self.status, status
        if previous != status:
            try:
                print("relay: codex catalog %s -> %s (%d rows)" % (
                    previous, status, len(self.rows)), file=sys.stderr)
            except (OSError, UnicodeError, ValueError):
                pass  # A closed log must not discard a valid catalog snapshot.

    def snapshot(self):
        with self.lock:
            if not self.busy and (self.checked is None or time.monotonic() - self.checked >= 4):
                self.busy = True
                try:
                    threading.Thread(target=self.refresh, name="codex-chat-list", daemon=True).start()
                except RuntimeError:
                    # No worker will reach refresh's finally block. Keep the
                    # last snapshot read-only and retry after the normal delay.
                    self.busy = False
                    self.checked = time.monotonic()
                    self._status("unavailable")
            rows = [dict(row) for row in self.rows]
            if self.status != "ready":
                for row in rows:
                    row["can_send"] = False
            return {"sessions": rows, "status": self.status}


_CATALOG = None
_CATALOG_HOME = None
_CATALOG_LOCK = threading.Lock()


def _home_catalog():
    """Find this profile's catalog without starting a background read."""
    global _CATALOG, _CATALOG_HOME
    home = _home()
    # Claude-only installations do not need a Codex server or warning.
    if not os.path.isdir(home):
        return None
    with _CATALOG_LOCK:
        if _CATALOG is None or _CATALOG_HOME != home:
            _CATALOG, _CATALOG_HOME = SessionCatalog(), home
        return _CATALOG


def catalog_snapshot():
    catalog = _home_catalog()
    return catalog.snapshot() if catalog is not None else {"sessions": [], "status": "ready"}


def catalog_reread():
    """Read the chat list now and say what came of it: "ready" or
    "unavailable". Waits for the read; never on an HTTP thread."""
    catalog = _home_catalog()
    if catalog is None:
        return "ready"              # no Codex here: nothing to read
    catalog.refresh()
    with catalog.lock:
        return catalog.status


def forget_chat(session_id):
    """A chat Codex archived leaves this home's snapshot at once."""
    with _CATALOG_LOCK:
        catalog = _CATALOG if _CATALOG_HOME == _home() else None
    if catalog is not None:
        catalog.forget(session_id)


def recall_chat(session_id):
    """A chat Codex restored is looked for on its list at once."""
    with _CATALOG_LOCK:
        catalog = _CATALOG if _CATALOG_HOME == _home() else None
    if catalog is not None:
        catalog.recall(session_id)


def matching_rollouts(session_id, sessions_dir=None):
    """Find candidate identities so dispatch can distinguish absent from ambiguous."""
    if not re.fullmatch(r"[A-Za-z0-9-]{8,64}", session_id or ""):
        return []
    # Native metadata resolves older chats beyond the 128-recent-rollout
    # discovery window. Never trust a server-provided path outside this home.
    if sessions_dir is None and _CATALOG is not None and _CATALOG_HOME == _home():
        with _CATALOG.lock:
            path = _CATALOG.paths.get(session_id)
        if path:
            root = os.path.realpath(os.path.join(_home(), "sessions"))
            real = os.path.realpath(path)
            if real.startswith(root + os.sep):
                meta = _rollout_meta(real)
                if meta and meta["session_id"] == session_id:
                    return [real]
    matches = []
    for _mtime, path in _rollouts(sessions_dir or os.path.join(_home(), "sessions")):
        if session_id not in os.path.basename(path):
            continue
        meta = _rollout_meta(path)
        if meta and meta["session_id"].startswith(session_id):
            matches.append(path)
    return matches



def find_rollout(session_id, sessions_dir=None):
    """Resolve an unambiguous identity, never a caller-supplied path."""
    matches = matching_rollouts(session_id, sessions_dir)
    return matches[0] if len(matches) == 1 else None


_THREADS = OrderedDict()
_THREAD_LOCK = threading.Lock()


# Normalize only tools whose action is known. In particular, ``exec`` is a
# code-mode wrapper, not a shell command; its input must never be inspected
# or executed to guess what work it performed. Unknown names share ONE bin.
_TOOL_NAMES = {
    "exec_command": "Bash", "shell_command": "Bash", "shell": "Bash",
    "apply_patch": "Edit", "read_file": "Read",
    "grep": "Grep", "glob": "Grep", "web_search": "WebSearch",
    "write_stdin": "TerminalInput",
}
_TOOL_ACTIVITY = {
    "Bash": "Running a command", "Edit": "Editing files", "Read": "Reading a file",
    "Grep": "Searching the code", "WebSearch": "Searching the web",
    "TerminalInput": "Sending input to terminal", "ComputerUse": "Using the computer",
}


def _tool_category(payload):
    name = payload.get("name")
    if not isinstance(name, str):
        return "tool"
    namespace = payload.get("namespace")
    if namespace == "mcp__cua_repl" and name == "js":
        return "ComputerUse"
    if name == "mcp__cua_repl__js":
        return "ComputerUse"
    if namespace not in (None, "functions"):
        return "tool"
    if name.startswith("functions."):
        name = name[len("functions."):]
    return _TOOL_NAMES.get(name, "tool")


def _reply_images(markdown, cwd):
    """Attach bounded local raster images explicitly linked by the assistant.

    Never fetch URLs or read outside the rollout's project (including symlinks).
    Reuse the watch's bounded cache and authenticated /image route.
    """
    from watch_dashboard import remember_image, note_image_origin, IMAGE_MAX_BYTES
    if not cwd or not os.path.isabs(cwd):
        return []
    root = os.path.realpath(cwd)
    refs = []
    lines, fence = [], None
    for line in markdown.splitlines():
        marker = re.match(r'^\s*(`{3,}|~{3,})', line)
        if marker:
            token = marker.group(1)
            if fence is None:
                fence = token
            elif token[0] == fence[0] and len(token) >= len(fence):
                fence = None
            continue
        if fence is None:
            lines.append(re.sub(r'(`+).*?\1', '', line))
    prose = '\n'.join(lines)
    for match in re.finditer(r'!\[[^\]\n]*\]\(\s*(?:<([^>\n]+)>|([^\s)]+))\s*\)', prose):
        if len(refs) >= 8:
            break
        target = match.group(1) or match.group(2)
        if (re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*:', target)
                and not os.path.splitdrive(target)[0]):
            continue
        try:
            # Inside the `try`: a NUL in the path makes realpath raise on
            # Python 3.10+, and outside it that stopped the whole thread
            # from loading, every poll (2026-12-02 review).
            path = os.path.realpath(os.path.join(root, target))
            if os.path.commonpath([root, path]) != root:
                continue
            # Nonblocking open also refuses a FIFO/device without hanging.
            fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0)
                         | getattr(os, 'O_NOFOLLOW', 0))
            with os.fdopen(fd, 'rb') as handle:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_size > IMAGE_MAX_BYTES * 3 // 4:
                    continue
                data = handle.read(IMAGE_MAX_BYTES * 3 // 4 + 1)
            if len(data) > IMAGE_MAX_BYTES * 3 // 4:
                continue
            media = ('image/png' if data.startswith(b'\x89PNG\r\n\x1a\n') else
                     'image/jpeg' if data.startswith(b'\xff\xd8\xff') else
                     'image/gif' if data.startswith((b'GIF87a', b'GIF89a')) else None)
            if not media:
                continue
            ref = remember_image({'source': {'type': 'base64', 'media_type': media,
                                             'data': base64.b64encode(data).decode('ascii')}})
            if ref and ref not in refs:
                refs.append(ref)
                # Where it lies, so one the cache lets go is read again.
                note_image_origin(ref, 'file', path)
        except (OSError, ValueError):
            continue
    return refs


_PASTED = re.compile(r'^data:(image/[A-Za-z0-9.+-]+);base64,(.+)$', re.S)


def _pasted_pictures(content):
    """A reference for each picture the person pasted into a message: the
    chat holds it whole, as a data: address. Never an address to fetch."""
    from watch_dashboard import remember_image
    refs = []
    for part in content if isinstance(content, list) else ():
        if len(refs) >= 8:
            break
        if not isinstance(part, dict) or part.get("type") != shape("part.image"):
            continue
        held = part.get("image_url")
        found = _PASTED.match(held) if isinstance(held, str) else None
        if not found:
            continue
        ref = remember_image({"source": {"type": "base64", "media_type": found.group(1),
                                         "data": found.group(2)}})
        if ref and ref not in refs:
            refs.append(ref)
    return refs


def pictures_in_line(line):
    """Put the pictures pasted in one line of a chat back in the cache:
    how the dashboard reads again one it has let go. Never raises."""
    try:
        row = _json_object(line)
        payload = row.get("payload") if row else None
        if (isinstance(payload, dict) and payload.get("type") == shape("item.message")
                and payload.get("role") == "user"):
            return _pasted_pictures(payload.get("content"))
    except Exception:
        pass
    return []


def _without_memory_citations(raw):
    """Hide Codex's marked provenance before any Watch formatting or images.

    The shared HTML formatter removes tags, not their contents. Passing the
    native memory envelope through it exposed file references and notes on
    the Watch although the native chat hides them. Only standalone assistant
    envelopes are metadata: user text, inline examples, and code stay literal.
    An unfinished envelope hides its remainder, including fenced content.
    """
    opening, closing = shape("assistant.memory_open"), shape("assistant.memory_close")
    if opening not in raw:
        return raw
    openers = tuple(" " * n + opening for n in range(4))
    visible, hidden, fence = [], False, None
    for line in raw.splitlines(keepends=True):
        if hidden:
            _body, ended, line = line.partition(closing)
            if not ended:
                continue
            hidden = False
            if not line.strip():
                continue
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)", line)
        if fence is not None:
            if (marker and marker[1][0] == fence[0] and len(marker[1]) >= len(fence)
                    and not marker[2].strip()):
                fence = None
            visible.append(line)
            continue
        if marker:
            fence = marker[1]
            visible.append(line)
            continue
        if line.startswith(openers):
            _body, ended, tail = line.partition(closing)
            hidden = not ended
            if ended and tail.strip():
                visible.append(tail)
            continue
        visible.append(line)
    return "".join(visible)


def _fold(state, row, number):
    """Read Codex shapes only; formatting below is shared with Claude."""
    payload = row.get("payload")
    if not isinstance(payload, dict):
        return
    kind = payload.get("type")
    if row.get("type") == shape("record.event"):
        if kind == shape("event.started"):
            state["busy"] = True
            state["tool_run"] = None
        elif kind in (shape("event.complete"), shape("event.aborted")):
            state["busy"] = False
            state["calls"].clear()
            state["tool_run"] = None
        return
    if row.get("type") != shape("record.item"):
        return
    call_id = payload.get("call_id")
    if kind in (shape("item.output"), shape("item.custom_output")):
        if isinstance(call_id, str):
            state["calls"].pop(call_id, None)
        return
    at = row.get("timestamp")
    at = at if isinstance(at, str) else ""
    if kind in (shape("item.call"), shape("item.custom_call")):
        # Tool arguments/results may contain large blobs and private data;
        # the thread shows activity, using only the tool's name.
        category = _tool_category(payload)
        if isinstance(call_id, str) and call_id:
            if call_id in state["seen_calls"]:
                return
            state["seen_calls"][call_id] = None
            while len(state["seen_calls"]) > 512:
                state["seen_calls"].popitem(last=False)
            state["calls"][call_id] = _TOOL_ACTIVITY.get(category)
            while len(state["calls"]) > 64:
                state["calls"].pop(next(iter(state["calls"])))
        from watch_dashboard import _ToolRun
        run = state["tool_run"]
        if run is None:
            run = state["tool_run"] = _ToolRun()
            state["turns"].append(None)
        # Store summaries rather than raw calls: a long burst must retain
        # its first identity and full count even past the history limit.
        state["turns"][-1] = run.add(category, at, number)
        # The first byte is the row's identity; the newest call determines
        # whether a delta poll must resend that row with its updated count.
        state["changed"][run.turn["n"]] = number
        return
    if kind != shape("item.message"):
        return                         # includes private reasoning records
    role = payload.get("role")
    if (role not in ("user", "assistant")
            or payload.get("channel") in (shape("channel.private"), shape("channel.summary"))):
        return
    content = payload.get("content")
    if not isinstance(content, list):
        return
    parts = [part["text"] for part in content if isinstance(part, dict)
             and part.get("type") in (shape("part.input"), shape("part.output"))
             and isinstance(part.get("text"), str)]
    raw = "\n".join(parts)
    if role == "assistant":
        raw = _without_memory_citations(raw)
    raw = raw.strip()
    if role == "user" and raw.startswith((shape("user.environment"), shape("user.agents"))):
        return
    if role == "user":
        decoder = getattr(wire, "codex_wrist_words", None)
        words = decoder(raw) if decoder else None
        if words is not None:
            raw = words
    pasted = _pasted_pictures(content) if role == "user" else []
    if not raw and pasted:
        # Only a picture: words for a watch that cannot show it, which the
        # watch hides when it can.
        raw = "[image]"
    if not raw:
        return
    from watch_dashboard import blocks, plain_text, note_image_origin
    raw = raw[:32768] + ("\n[…]" if len(raw) > 32768 else "")
    text = plain_text(raw)
    if not text:
        return
    state["tool_run"] = None
    turn = {"role": role, "kind": "text", "text": text, "at": at, "n": number}
    if pasted:
        turn["images"] = pasted
        for ref in pasted:
            note_image_origin(ref, "codex", state.get("path"), number)
    if role == "assistant":
        pictures = _reply_images(raw, state.get('cwd'))
        if pictures:
            turn['images'] = pictures
        marked = blocks(raw, always=True)
        if marked != [{"kind": "text", "text": text}]:
            turn["blocks"] = marked
    state["turns"].append(turn)
    if role == "user":
        state["last_said"] = turn


def thread_info(path, mark=None, limit=14, card_waiting=False, caller="", use_catalog=True):
    """The watch's existing thread wire shape, from complete rollout lines.

    Byte marks and turn numbers survive relay restarts; a relay that has just
    started still answers each caller's first question with a fresh start
    (``watch_dashboard.first_ask``, #1425). Only appended lines
    are parsed on a warm poll; a replaced/shrunken file resets the thread.
    The cache and cold read are bounded, as for Claude's transcript reader.
    """
    from watch_dashboard import (THREAD_CATCH_UP, THREAD_FIRST_LOOK, THREAD_TURNS_HELD,
                                 THREAD_TURNS_KEPT, _keep_what_was_said, _read_appended,
                                 _tail_start, first_ask)
    reply = {"turns": [], "running_tasks": 0, "running_tool": None,
             "modified_seconds_ago": None, "state": "idle",
             "state_reason": "", "wake_at": None}
    if mark is not None:
        reply.update(mark=0, reset=True)
    try:
        stat = os.stat(path)
    except OSError:
        return reply
    with _THREAD_LOCK:
        state = _THREADS.get(path)
        identity = (stat.st_dev, stat.st_ino)
        replaced = state is not None and (
            state["identity"] != identity or stat.st_size < state["offset"])
        if state is None or replaced:
            floor = _tail_start(path)
            meta = _rollout_meta(path) or {}
            state = {"identity": identity, "offset": floor, "floor": floor,
                     "cwd": meta.get("cwd"), "path": path,
                     "turns": [], "calls": {}, "busy": None, "last_said": None,
                     "tool_run": None, "changed": {}, "seen_calls": OrderedDict()}
            _THREADS[path] = state
        _THREADS.move_to_end(path)
        while len(_THREADS) > 32:
            _THREADS.popitem(last=False)
        starts = []
        lines, offset, _shrunk = _read_appended(path, state["offset"], starts=starts)
        if _shrunk:                  # truncated between stat and the read
            state.update(turns=[], calls={}, busy=None, floor=0, last_said=None,
                         tool_run=None, changed={}, seen_calls=OrderedDict())
            replaced = True
        for index, line in enumerate(lines):
            row = _json_object(line)
            if row:
                try:
                    _fold(state, row, starts[index])
                except (ValueError, TypeError, KeyError, AttributeError, OSError):
                    # One line Codex wrote in a shape this cannot read is
                    # skipped, not read again on every poll while the rest
                    # of the chat never loads (2026-12-02 review).
                    continue
            if len(state["turns"]) > THREAD_TURNS_HELD:
                state["turns"] = state["turns"][-THREAD_TURNS_KEPT:]
                state["floor"] = state["turns"][0]["n"]
                state["changed"] = {n: changed for n, changed in state["changed"].items()
                                    if n >= state["floor"]}
        state["offset"] = offset
        turns = state["turns"]
        said = state["last_said"]
        if mark is None:
            visible = _keep_what_was_said(turns, said, limit)
        else:
            first = first_ask(state, caller)
            reset = first or replaced or mark <= 0 or mark > offset or mark < state["floor"]
            visible = (_keep_what_was_said(turns, said, THREAD_FIRST_LOOK) if reset
                       else [t for t in turns
                             if state["changed"].get(t["n"], t["n"]) >= mark])
            if len(visible) > THREAD_CATCH_UP:
                visible, reset = visible[-THREAD_CATCH_UP:], True
            reply.update(mark=offset, reset=reset)
        reply["turns"] = list(visible)
        active = max(0, int(time.time() - stat.st_mtime))
        reply["modified_seconds_ago"] = active
        tool = next(reversed(state["calls"].values()), None) if state["calls"] else None
        # Open does not mean working: task_complete/turn_aborted wins even
        # when the file was written a moment ago. An unknown lifecycle uses
        # the same short freshness window as an older Claude transcript.
        # Catalog refresh must read the transcript, not feed its old snapshot
        # back into the next one when Desktop owns the open file.
        runtime = _catalog_runtime(path) if use_catalog else None
        if card_waiting:
            reply.update(state="asking", state_reason="card", running_tool=tool)
        elif runtime is not None:
            reply.update(runtime)
        elif state["busy"] is True or (state["busy"] is None and active < 20):
            reply.update(state="running", state_reason="tool" if state["calls"] else "turn",
                         running_tool=tool)
        return reply
