"""Mirror Codex's own pending approvals, without holding its permission hook.

The private local app-server socket speaks WebSocket JSON-RPC. A metadata-only
resume of a *loaded* thread attaches another client to the same running session;
it neither starts a turn nor creates a second Codex process. The server owns the
first answer and broadcasts serverRequest/resolved to clear every client's UI.
Standard library only. No account tokens or public listener are involved.
"""
from __future__ import annotations

import base64
import hashlib
import inspect
import json
import os
import socket
import struct
import sys
import threading
import time
from collections import OrderedDict

import tapproval_host as _host
import tapproval_wire as wire


MAX_MESSAGE = 2 * 1024 * 1024
# A message the approval watcher throws away rather than keep: large is a
# long command's output; past this it is no longer a message at all.
SKIP_CEILING = 256 * 1024 * 1024
APPROVAL_METHODS = {
    "item/commandExecution/requestApproval",
    "item/fileChange/requestApproval",
    "item/permissions/requestApproval",
    "mcpServer/elicitation/request",
}
USER_INPUT_METHOD = "item/tool/requestUserInput"


def user_input_form(message):
    """All native question fields, including Other and typed answers."""
    params = message.get("params")
    if (message.get("method") != USER_INPUT_METHOD or not isinstance(params, dict)
            or set(params) - {"threadId", "turnId", "itemId", "questions", "isBlocking", "autoResolutionMs", "cwd"}
            or ("isBlocking" in params and type(params["isBlocking"]) is not bool)
            or (params.get("autoResolutionMs") is not None
                and (type(params["autoResolutionMs"]) is not int or params["autoResolutionMs"] < 0))
            or not all(isinstance(params.get(k), str) and params[k]
                       for k in ("threadId", "turnId", "itemId"))):
        return None
    questions = params.get("questions")
    if not isinstance(questions, list) or not questions:
        return None
    fields = []
    for question in questions:
        if (not isinstance(question, dict)
                or set(question) - {"id", "header", "question", "options", "isOther", "isSecret"}
                or not isinstance(question.get("header", ""), str)
                or not isinstance(question.get("question"), str) or not question["question"].strip()
                or any(type(question.get(k, False)) is not bool for k in ("isOther", "isSecret"))
                or question.get("isSecret", False)):
            return None
        label, header = question["question"], question.get("header", "")
        if header and header != label:
            label = header + "\n" + label
        field = {"id": question.get("id"), "label": label,
                 "kind": "text", "required": True, "min_length": 1,
                 "max_length": wire.ANSWER_CHARS}
        options = question.get("options")
        if options is not None:
            if not isinstance(options, list):
                return None
            if options:
                if any(not isinstance(option, dict) or set(option) - {"label", "description"}
                       for option in options):
                    return None
                field.update(kind="single", options=[o.get("label") for o in options],
                             option_details=[o.get("description", "") for o in options],
                             allow_other=question.get("isOther", False))
        fields.append(field)
    schema = wire.interaction_schema(fields)
    if schema is None:
        return None
    return {"agent": "codex", "kind": "handoff", "tier": "MEDIUM", "can_always": False,
            "session_id": params["threadId"], "project": _project(params),
            "headline": "Your agent has a question", "interaction": schema,
            "detail": "Answer the questions on an updated Watch, or continue on your computer or iPhone."}


def connector_input_form(message, item):
    """Native choices with the complete matching tool request, never a guessed grant.

    Tool arguments are literal context, not Markdown or an effects summary.
    Interactive tool visuals and unknown metadata still require the native UI.
    """
    card = user_input_form(message)
    if card is None or not isinstance(item, dict):
        return None
    required = {"id", "type", "status", "server", "tool", "arguments"}
    optional = {"appContext", "durationMs", "environmentId", "error", "mcpAppResourceUri",
                "mcpAppUi", "pluginId", "readOnlyHint", "result"}
    if (not required <= set(item) or set(item) - required - optional
            or item["id"] != message["params"]["itemId"]
            or item["type"] != "mcpToolCall" or item["status"] != "inProgress"
            or not isinstance(item["arguments"], dict)
            or not all(isinstance(item[k], str) and item[k] for k in ("server", "tool"))
            or any(item.get(k) is not None for k in ("result", "error", "mcpAppUi", "mcpAppResourceUri"))
            or any(item.get(k) is not None and not isinstance(item[k], str) for k in ("environmentId", "pluginId"))
            or (item.get("readOnlyHint") is not None and type(item["readOnlyHint"]) is not bool)
            or (item.get("durationMs") is not None and (type(item["durationMs"]) is not int or item["durationMs"] < 0))):
        return None
    app = item.get("appContext")
    if app is not None and (not isinstance(app, dict)
            or set(app) - {"connectorId", "appName", "actionName", "linkId", "resourceUri"}
            or not isinstance(app.get("connectorId"), str) or not app["connectorId"]
            or any(value is not None and not isinstance(value, str) for value in app.values())
            or app.get("resourceUri") is not None):
        return None
    try:
        context = "Server: " + item["server"] + "\nTool: " + item["tool"]
        if app is not None:
            context += "\nConnection details:\n" + json.dumps(app, ensure_ascii=False, sort_keys=True, indent=2)
        for key, label in (("environmentId", "Registration"), ("pluginId", "Plugin")):
            if item.get(key) is not None:
                context += "\n" + label + ": " + item[key]
        context += "\nTool arguments:\n" + json.dumps(item["arguments"], ensure_ascii=False,
                                                      sort_keys=True, indent=2, allow_nan=False)
    except (ValueError, TypeError, RecursionError, OverflowError):
        return None
    form = wire.interaction_schema(card["interaction"]["fields"], context=context)
    if form is None:
        return None
    return dict(card, tier="HIGH", headline="Review connected tool request", interaction=form,
                detail="Review the complete tool request and its choices on your computer if your Watch cannot show them.")


def _status_callback(callback):
    """Adapt the old one-argument seam without retrying a callback's exception."""
    callback = callback or (lambda error: None)
    try:
        inspect.signature(callback).bind(None, scope=None, title=None)
        detailed = True
    except (TypeError, ValueError):
        detailed = False

    def report(error, scope=None, title=None):
        if detailed:
            callback(error, scope=scope, title=title)
        else:
            callback(error)
    return report


class LocalWebSocket:
    """A bounded RFC 6455 client for Codex's user-private Unix socket."""

    def __init__(self, path, timeout=3, max_message=MAX_MESSAGE, skip_oversized=False):
        self.max_message = max_message
        # The approval watcher's link reads past one message too large to
        # keep instead of closing (2026-12-02 review): closing withdrew
        # every Codex card waiting on this computer, and the next attach
        # met the same message again.
        self.skip_oversized = skip_oversized
        self.skipped = 0
        connected = False
        if hasattr(socket, "AF_UNIX"):
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        elif _host.native_windows():
            self.sock = _host.windows_unix_stream(path)
            connected = True
        else:
            raise OSError("this computer's Python has no Unix sockets")
        self.sock.settimeout(timeout)
        self._buffer = b""
        self._ready = False
        self._receive_deadline = None
        self._write_lock = threading.Lock()
        try:
            if not connected:
                self.sock.connect(path)
            key = base64.b64encode(os.urandom(16)).decode("ascii")
            self.sock.sendall((
                "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                "Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n" % key).encode("ascii"))
            while b"\r\n\r\n" not in self._buffer:
                self._buffer += self._read()
                if len(self._buffer) > 16384:
                    raise ValueError("oversized WebSocket handshake")
            header, self._buffer = self._buffer.split(b"\r\n\r\n", 1)
            lines = header.decode("ascii").split("\r\n")
            fields = {name.lower(): value.strip() for name, value in
                      (line.split(":", 1) for line in lines[1:] if ":" in line)}
            expected = base64.b64encode(hashlib.sha1(
                (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")
            ).digest()).decode("ascii")
            status = lines[0].split()
            # A status line with no code (`HTTP/1.1`) raised IndexError,
            # which no watcher caught: the one Codex watcher died for good
            # (2026-11-21 review). It is a refused handshake.
            if (len(status) < 2 or status[1] != "101"
                    or fields.get("sec-websocket-accept") != expected
                    or fields.get("upgrade", "").lower() != "websocket"):
                raise ValueError("invalid WebSocket handshake")
            self._ready = True
        except BaseException:
            self.close()
            raise

    def _read(self):
        while True:
            if self._receive_deadline is not None:
                remaining = self._receive_deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Codex RPC deadline expired")
                self.sock.settimeout(remaining)
            try:
                data = self.sock.recv(65536)
                break
            except socket.timeout:
                if not self._ready:
                    raise
        if not data:
            raise EOFError("Codex disconnected")
        return data

    def _take(self, size):
        while len(self._buffer) < size:
            self._buffer += self._read()
        data, self._buffer = self._buffer[:size], self._buffer[size:]
        return data

    def _discard(self, size):
        """Read ``size`` bytes and keep none of them."""
        while size:
            if not self._buffer:
                self._buffer = self._read()
            step = min(size, len(self._buffer))
            self._buffer = self._buffer[step:]
            size -= step

    def _send(self, payload, opcode=1):
        if len(payload) > self.max_message:
            raise ValueError("oversized WebSocket message")
        length = len(payload)
        prefix = (bytes([128 | opcode, 128 | length]) if length < 126
                  else bytes([128 | opcode, 254]) + struct.pack("!H", length)
                  if length <= 65535 else
                  bytes([128 | opcode, 255]) + struct.pack("!Q", length))
        mask = os.urandom(4)
        masked = bytes(value ^ mask[i % 4] for i, value in enumerate(payload))
        with self._write_lock:
            self.sock.sendall(prefix + mask + masked)

    def send(self, message):
        self._send(json.dumps(message, ensure_ascii=False).encode("utf-8"))

    def receive(self):
        fragments = bytearray()
        started = False
        thrown = 0      # bytes of a message too large to keep, read past
        while True:
            if (self._receive_deadline is not None
                    and time.monotonic() >= self._receive_deadline):
                raise TimeoutError("Codex RPC deadline expired")
            first, second = self._take(2)
            opcode, final = first & 15, bool(first & 128)
            if first & 112 or second & 128:
                raise ValueError("unsupported WebSocket frame")
            length = second & 127
            if length == 126:
                length = struct.unpack("!H", self._take(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._take(8))[0]
            if opcode >= 8 and (not final or length > 125):
                raise ValueError("invalid WebSocket control frame")
            if opcode < 8 and (thrown or length + len(fragments) > self.max_message):
                thrown += len(fragments) + length
                fragments = bytearray()
                if not self.skip_oversized or thrown > SKIP_CEILING:
                    raise ValueError("oversized WebSocket message")
                if opcode == 1 and not started:
                    started = True
                elif opcode != 0 or not started:
                    raise ValueError("unexpected WebSocket opcode")
                self._discard(length)
                if final:
                    self.skipped += 1
                    started, thrown = False, 0
                continue
            payload = self._take(length)
            if opcode == 8:
                raise EOFError("Codex closed WebSocket")
            if opcode == 9:
                self._send(payload, opcode=10)
                continue
            if opcode == 10:
                continue
            if opcode == 1 and not started:
                started = True
            elif opcode != 0 or not started:
                raise ValueError("unexpected WebSocket opcode")
            fragments.extend(payload)
            if final:
                value = json.loads(fragments.decode("utf-8"))
                if not isinstance(value, dict):
                    raise ValueError("expected a JSON-RPC object")
                return value

    def receive_until(self, deadline):
        """Bound the whole receipt, including silence and partial frames.

        Ordinary approval listeners retain their long-lived receive loop.
        An RPC caller closes after a timeout: a partial frame is uncertain.
        """
        previous_timeout = self.sock.gettimeout()
        self._receive_deadline = deadline
        try:
            return self.receive()
        finally:
            self._receive_deadline = None
            self.sock.settimeout(previous_timeout)

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


def denial_action(params):
    """Use the refusal Codex actually offers, preserving its turn semantics."""
    decisions = params.get("availableDecisions")
    if decisions is None:
        return "decline"
    if not isinstance(decisions, list) or "accept" not in decisions:
        return None
    return "decline" if "decline" in decisions else "cancel" if "cancel" in decisions else None


def file_hook_input(params, event):
    """Bind a hook's patch to the exact native call, before its item is persisted.

    Codex 0.162 omits a call ID from PermissionRequest and pending file items
    from history pages. Its already-written model call supplies that missing ID.
    Neither a matching path nor the most recent edit is sufficient evidence.
    """
    if (not isinstance(event, dict) or event.get("tool_name") != "apply_patch"
            or event.get("session_id") != params["threadId"]
            or event.get("turn_id") != params["turnId"]):
        return None
    tool_input = event.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    path = event.get("transcript_path")
    if not isinstance(command, str) or not command or not isinstance(path, str):
        return None
    from codex_sessions import shape
    try:
        with open(path, "rb") as source:
            first = json.loads(source.readline(MAX_MESSAGE))
            if first.get("type") != shape("record.meta") or (
                    first.get("payload") or {}).get("id") != params["threadId"]:
                return None
            source.seek(0, os.SEEK_END)
            start = max(0, source.tell() - MAX_MESSAGE)
            source.seek(start)
            if start:
                source.readline()  # discard the incomplete leading record
            # Only whole records: the last piece has no newline yet when
            # Codex is still writing it, and is dropped with the rest.
            records = source.read(MAX_MESSAGE).split(b"\n")[:-1]
        matches = []
        for raw in records:
            # One unreadable record (half-written, blank) is skipped, not
            # the end of the file card (2026-12-03 review).
            try:
                row = json.loads(raw)
            except ValueError:
                continue
            call = row.get("payload") if isinstance(row, dict) else None
            if not isinstance(call, dict):
                continue
            if (row.get("type") != shape("record.item") or call.get("name") != "apply_patch"
                    or call.get("call_id") != params["itemId"]
                    or (call.get(shape("call.metadata")) or {}).get(
                        "turn_id") != params["turnId"]):
                continue
            patch = call.get("input") if call.get("type") == shape("item.custom_call") else None
            if call.get("type") == shape("item.call"):
                patch = json.loads(call.get("arguments") or "{}").get("input")
            matches.append(patch)
        return dict(event) if matches == [command] else None
    except (OSError, ValueError, TypeError, AttributeError):
        return None


def _project(params):
    """The name above a card's question: the chat's folder, named as
    Claude's cards name theirs (its repository's name where it has one).
    Only Claude's hook ever added it, so every Codex card read "Codex"
    (2026-12-18). With no folder known, the agent's name, as before."""
    import ClaudeRiskClassifier as classifier
    cwd = params.get("cwd") if isinstance(params, dict) else None
    return (classifier.repository_name(cwd) if isinstance(cwd, str) and cwd else None) or "Codex"


def approval_card(message, item=None, hook_event=None):
    """Render only native approval types with known one-shot answer semantics.

    Unsupported prompts stay with Codex. A missing file diff is never guessed:
    the native item or an exactly correlated hook must supply the patch.
    """
    import ClaudeRiskClassifier as classifier

    method, params = message.get("method"), message.get("params")
    if method not in {"item/commandExecution/requestApproval", "item/fileChange/requestApproval"} or not isinstance(params, dict):
        return None
    if not all(isinstance(params.get(k), str) and params[k]
               for k in ("threadId", "turnId", "itemId")):
        return None
    refusal = denial_action(params)
    if refusal is None:
        return None
    # Scope belongs to the native request, regardless of whether its patch
    # came from history or the correlated hook. Neither can represent a
    # grant for the entire folder as a one-shot file approval.
    if method == "item/fileChange/requestApproval" and params.get("grantRoot"):
        return None
    if method == "item/commandExecution/requestApproval":
        command = params.get("command")
        kind = params.get("kind", "command")
        # Managed-network requests aren't shell-command approvals.
        if (params.get("networkApprovalContext") or params.get("additionalPermissions")
                or kind not in ("command", "writeStdin")
                or not isinstance(command, str) or not command):
            return None
        event = {"tool_name": "write_stdin" if kind == "writeStdin" else "Bash",
                 "tool_input": {"command": command}}
    elif hook_event is not None:
        event = file_hook_input(params, hook_event)
        if event is None:
            return None
    else:
        changes = (item or {}).get("changes")
        if not isinstance(changes, list) or not changes:
            return None
        paths = [change.get("path") for change in changes if isinstance(change, dict)]
        if len(paths) != len(changes) or not all(
                isinstance(p, str) and p and "\n" not in p for p in paths):
            return None
        if not all(isinstance(change.get("kind"), dict)
                   and change["kind"].get("type") in ("add", "delete", "update")
                   and isinstance(change.get("diff"), str) for change in changes):
            return None
        # The classifier's native apply_patch path parser accepts this syntax.
        patch = "*** Begin Patch\n"
        for change in changes:
            patch += "*** %s File: %s\n" % (change["kind"]["type"].title(), change["path"])
            move = change["kind"].get("move_path")
            if move:
                if not isinstance(move, str) or "\n" in move:
                    return None
                patch += "*** Move to: %s\n" % move
            diff = change["diff"]
            if change["kind"]["type"] == "add":
                # Codex gives an added file's contents as its diff, without
                # the `+` the patch form puts on each line, so the content
                # scan read nothing: DROP TABLE in a new app.py was MEDIUM
                # (2026-11-21 review). A line already marked stays as it is.
                diff = "\n".join(line if line.startswith("+") else "+" + line
                                  for line in diff.split("\n"))
            patch += diff + "\n"
        patch += "*** End Patch"
        event = {"tool_name": "apply_patch", "tool_input": {"command": patch}}
    event.update(session_id=params["threadId"], cwd=params.get("cwd"))
    policy = classifier.load_policy(dict(classifier._shared_settings_env(), **os.environ))
    _response, _audit, card = classifier.build_response(event, policy, agent="codex")
    if event["tool_name"] == "write_stdin":
        card["headline"] = "Send input to terminal"
        card["detail"] = classifier._fit_lines(
            "Codex terminal input approval\n" + command, classifier.DETAIL_CHARS)
        card["facts"] = [["Approval", "command"], ["Action", "Send input to terminal?"],
                         ["Command", classifier._approval_code(command)],
                         ["Caution", "No effects summary"]]
        # Input to a live shell runs there: never marked below what the
        # same text would be as a command (`rm -rf ~` read MEDIUM, and its
        # notification offered Allow; 2026-11-21 review).
        typed = classifier.classify({"tool_name": "Bash", "tool_input": {"command": command},
                                     "cwd": params.get("cwd")})["risk"]
        if typed > classifier.Risk[card["tier"]]:
            card["tier"] = classifier.Risk(typed).name
    card["can_always"] = False
    if refusal == "cancel":
        card["deny_label"] = "No, stop this turn"
    reason = params.get("reason")
    if isinstance(reason, str) and reason:
        # Capped like every other card text: uncapped, one reason grew the
        # card past what the bridge and iCloud carry (2026-11-21 review).
        card["detail"] += "\n\n" + classifier._fit_lines(reason, classifier.DETAIL_CHARS)
        if card.get("facts") and card["facts"][0][0] == "Approval":
            card["facts"] = [row for row in card["facts"] if row[0] != "Purpose"]
            card["facts"].append(["Purpose", classifier._fit_lines(reason, classifier.TEXT_CHARS)])
    card["project"] = _project(params)
    return card


def _permission_summary(profile):
    """Accept only permission fields whose entire scope we can show."""
    if not isinstance(profile, dict) or not profile or set(profile) - {"network", "fileSystem"}:
        return None
    network = profile.get("network")
    if network is not None and (not isinstance(network, dict) or set(network) != {"enabled"}
                                or type(network["enabled"]) is not bool):
        return None
    files = profile.get("fileSystem")
    if files is not None:
        if not isinstance(files, dict) or set(files) - {"read", "write", "entries", "globScanMaxDepth"}:
            return None
        for access in ("read", "write"):
            paths = files.get(access)
            if paths is not None and (not isinstance(paths, list) or not all(
                    isinstance(p, str) and p for p in paths)):
                return None
        depth = files.get("globScanMaxDepth")
        if depth is not None and (type(depth) is not int or depth < 1):
            return None
        entries = files.get("entries")
        if entries is not None:
            if not isinstance(entries, list):
                return None
            for entry in entries:
                if (not isinstance(entry, dict) or set(entry) != {"access", "path"}
                        or entry["access"] not in ("read", "write", "deny")):
                    return None
                path = entry["path"]
                if not isinstance(path, dict):
                    return None
                kind = path.get("type")
                if not isinstance(kind, str):
                    return None
                field = {"path": "path", "glob_pattern": "pattern", "special": "value"}.get(kind)
                if field is None or set(path) != {"type", field}:
                    return None
                value = path[field]
                if kind == "special":
                    if (not isinstance(value, dict) or value.get("kind") not in (
                            "root", "minimal", "project_roots", "tmpdir", "slash_tmp")
                            or set(value) - {"kind", "subpath"}
                            or (value.get("subpath") is not None and not isinstance(value["subpath"], str))):
                        return None
                elif not isinstance(value, str) or not value:
                    return None
    text = json.dumps(profile, ensure_ascii=False, sort_keys=True, indent=2)
    return text if len(text) <= 1400 else None


def mcp_input_form(message):
    """A complete MCP form; authentication and unknown constraints stay native."""
    if message.get("method") != "mcpServer/elicitation/request":
        return None
    params = message.get("params")
    if (not isinstance(params, dict)
            or params.get("mode") not in ("form", "openai/form", "openaiForm")
            or not all(isinstance(params.get(k), str) and params[k]
                       for k in ("threadId", "serverName", "message"))):
        return None
    requested = params.get("requestedSchema")
    schema = wire.mcp_form_schema(requested, nullable=params["mode"] == "form")
    if schema is None:
        return None
    context = params["serverName"] + ": " + params["message"]
    for key in ("title", "description"):
        annotation = requested.get(key)
        if annotation is not None:
            if not isinstance(annotation, str):
                return None
            if annotation:
                context += "\n" + annotation
    # Question cards show the headline. Never hide/truncate the tool's
    # request or terms in a detail field that the wearer cannot review.
    if len(context) > 1500:
        return None
    return {"agent": "codex", "kind": "handoff", "tier": "HIGH",
            "can_always": False, "session_id": params["threadId"],
            "project": _project(params), "headline": context,
            "detail": "Review the connected tool's form on your computer if your Watch cannot show it.",
            "interaction": schema}


def native_consent(message):
    """A displayed native scope and its exact, server-side answer payloads.

    Response data never travels on the card. No session/persistent grants,
    implicit form defaults, browser tokens or device-verification proofs.
    """
    method, params = message.get("method"), message.get("params")
    if not isinstance(params, dict) or not isinstance(params.get("threadId"), str):
        return None
    card = {"agent": "codex", "tier": "HIGH", "can_always": False,
            "session_id": params["threadId"], "project": _project(params),
            "allow_label": "Allow once", "deny_label": "Deny"}
    reason = params.get("message") or params.get("reason") or ""
    if not isinstance(reason, str):
        return None
    detail = reason
    answers = None
    if method == "mcpServer/elicitation/request":
        if params.get("mode") not in ("form", "openai/form", "openaiForm"):
            return None
        if not isinstance(params.get("message"), str) or not params["message"]:
            return None
        server, schema = params.get("serverName"), params.get("requestedSchema")
        if (not isinstance(server, str) or not server or not isinstance(schema, dict)
                or schema.get("type") != "object"
                or set(schema) - {"type", "properties", "required", "$schema", "additionalProperties", "title", "description"}
                or (schema.get("additionalProperties") is not None and schema["additionalProperties"] is not False)):
            return None
        properties, required = schema.get("properties"), schema.get("required")
        if required is None:
            required = []
        if (not isinstance(properties, dict) or not isinstance(required, list)
                or not all(isinstance(k, str) and k in properties for k in required)):
            return None
        card["headline"] = "Approve connected tool?"
        detail = server + "\n" + reason
        for annotation in ("title", "description"):
            value = schema.get(annotation)
            if value is not None:
                if not isinstance(value, str):
                    return None
                detail += "\n" + value
        answers = {("deny", None): {"action": "decline"}}
        # Every nonempty form uses the shared Review/Send path, including
        # one boolean or enum. Legacy choice cards hid field descriptions,
        # could not omit an optional value, and bypassed schema validation.
        if properties:
            return None
        answers[("allow", None)] = {"action": "accept", "content": {}}
    elif method == "item/permissions/requestApproval":
        summary = _permission_summary(params.get("permissions"))
        if summary is None or not all(isinstance(params.get(k), str) and params[k]
                                     for k in ("turnId", "itemId", "cwd")):
            return None
        card.update(headline="Allow extra permissions?", allow_label="Allow for this turn")
        detail += "\nFor this turn only\n" + params["cwd"] + "\n" + summary
        answers = {("allow", None): {"permissions": params["permissions"], "scope": "turn"},
                   ("deny", None): {"permissions": {}, "scope": "turn"}}
    elif method == "item/commandExecution/requestApproval":
        network, extra = params.get("networkApprovalContext"), params.get("additionalPermissions")
        refusal = denial_action(params)
        if (not (network or extra) or refusal is None or params.get("kind", "command") not in ("command", "writeStdin")
                or not all(isinstance(params.get(k), str) and params[k] for k in ("turnId", "itemId"))):
            return None
        command = params.get("command")
        if ((command is not None and not isinstance(command, str))
                or (params.get("cwd") is not None and not isinstance(params["cwd"], str))):
            return None
        if not command and not network:
            return None
        if extra and not params.get("cwd"):
            return None
        card["headline"] = "Allow network access?" if network else "Allow command permissions?"
        detail += "\n" + (command or "") + "\n" + (params.get("cwd") or "")
        if network:
            if (not isinstance(network, dict) or set(network) != {"host", "protocol"}
                    or not isinstance(network["host"], str) or not network["host"]
                    or network["protocol"] not in ("http", "https", "socks5Tcp", "socks5Udp")):
                return None
            detail += "\n" + network["protocol"] + ": " + network["host"]
        if extra:
            summary = _permission_summary(extra)
            if summary is None:
                return None
            detail += "\nAdditional permissions for this command:\n" + summary
        if refusal == "cancel":
            card["deny_label"] = "No, stop this turn"
        answers = {("allow", None): {"decision": "accept"}, ("deny", None): {"decision": refusal}}
    else:
        return None
    if len(detail) > 2000:
        return None  # Never grant a scope that was truncated on its way to the wrist.
    card["detail"] = detail.strip()
    return card, {key: json.loads(json.dumps(value)) for key, value in answers.items()}


def handoff_card(message):
    """Keep native consent visible without inventing a compatible answer."""
    params = message["params"]
    method = message["method"]
    network = params.get("networkApprovalContext") or {}
    title = ("Allow network access?" if network else
             "Approve permissions?" if method == "item/permissions/requestApproval" else
             "Approve connected tool?" if method == "mcpServer/elicitation/request" else
             "Codex needs your approval")
    detail = params.get("message") or params.get("reason") or ""
    if not isinstance(detail, str):
        detail = ""
    if isinstance(network, dict) and isinstance(network.get("host"), str):
        detail = network["host"] + ("\n" + detail if detail else "")
    if not detail and isinstance(params.get("command"), str):
        detail = params["command"]
    if not detail and isinstance(params.get("serverName"), str):
        detail = params["serverName"]
    if method == "mcpServer/elicitation/request":
        mode = params.get("mode")
        if mode in ("openai/userVerification", "url"):
            parts = []
            server = params.get("serverName")
            if isinstance(server, str) and server:
                parts.append("Requested by: " + server)
            for name in (("title", "description", "message") if mode == "openai/userVerification" else ("message",)):
                value = params.get(name)
                if isinstance(value, str) and value and value not in parts:
                    parts.append(value)
            # Only public display fields, never challenge, URL or metadata.
            detail = "\n".join(parts)
            title = "Device verification required" if mode == "openai/userVerification" else "Browser step required"
            next_step = ("\nThis approval needs device authentication on your computer or phone."
                         if mode == "openai/userVerification" else
                         "\nComplete the browser step on your computer or phone.")
            if len(detail) + len(next_step) > 2000:
                more = "…\nFull details are in the session."
                detail = detail[:2000 - len(next_step) - len(more)] + more
            detail += next_step
        else:
            detail += "\nThis form needs fields the Watch cannot collect yet."
    elif method == USER_INPUT_METHOD:
        title = "Your agent has a question"
        questions = params.get("questions")
        questions = questions if isinstance(questions, list) else []
        if any(isinstance(q, dict) and q.get("isSecret") for q in questions):
            detail = "This question requests private input. Answer on your computer or iPhone."
        else:
            preview = [q["question"] for q in questions
                       if isinstance(q, dict) and isinstance(q.get("question"), str)]
            detail = "\n\n".join(preview) or "Open the session to answer this question."
            detail += "\n\nContinue on your computer or iPhone."
    return {"agent": "codex", "kind": "handoff", "tier": "MEDIUM",
            "headline": title, "detail": detail[:2000], "can_always": False,
            "session_id": params["threadId"], "project": _project(params)}


class _RpcError(OSError):
    """Keep the failed method/code without logging the server's private text."""

    def __init__(self, method, error):
        self.method = method
        self.code = error.get("code") if isinstance(error, dict) else None
        if type(self.code) is not int:
            self.code = None
        message = error.get("message") if isinstance(error, dict) else None
        super().__init__("Codex rejected %s: %s" % (method, message) if message else
                         "Codex did not accept %s" % method)


class _NoAnswer(_RpcError):
    """Codex did not reply in time: neither a refusal nor a lost connection."""


def stored_thread(thread_id):
    """What Codex has on record about a chat, None when it never kept one.
    Raises OSError when that cannot be read."""
    from codex_sessions import stored_thread as read
    return read(thread_id)


class ApprovalSync:
    """One local Codex connection, with Codex as the authority for resolution."""

    ANSWER_SECONDS = 3          # how long one question waits for Codex
    SILENT_AGAIN_SECONDS = 30   # how long a chat that did not answer is left alone

    def __init__(self, queue, connect=None, card_title=None, status=None, socket_path=None,
                 ownership_guard=None, keep_open=False):
        self.queue = queue
        self.ownership_guard = ownership_guard
        self.keep_open = keep_open
        if socket_path is None:
            from codex_sessions import control_socket
            socket_path = control_socket()
        self.socket_path = socket_path
        self.connect = connect or (lambda: LocalWebSocket(self.socket_path, skip_oversized=True))
        self._custom_connect = connect is not None
        self.card_title = card_title or (lambda card: card)
        self.status = _status_callback(status)
        self._lock = threading.RLock()
        self._rpc_lock = threading.RLock()
        self._socket = None
        self._responses = {}
        self._attached = set()
        self._failed_attachments = set()
        self._seen_loaded = set()
        self._silent = {}       # chat -> (when to ask it again, whether to say so)
        self._titles = {}
        self._generations = {}
        self._pending = {}
        self._items = {}
        self._cwd = {}
        self._hook_events = {}
        self._sequence = 0
        self._finished = OrderedDict()
        self._request_items = {}
        self._instance = None
        self._stop = threading.Event()
        self._monitor = None
        self._ever_connected = False
        self._healthy = None
        self._last_diagnostic = None
        self.last_error = None

    def _remember_title(self, thread_id, info):
        thread = info.get("thread") if isinstance(info, dict) else None
        if not isinstance(thread, dict) or thread.get("id") != thread_id:
            with self._lock:
                self._titles.pop(thread_id, None)
            return
        name = thread.get("name")
        # Only an explicit native name, never a prompt preview or error text.
        title = (" ".join("".join(c for c in name[:512]
                                 if c.isprintable() or c.isspace()).split())[:160]
                 if isinstance(name, str) else "")
        with self._lock:
            self._titles.pop(thread_id, None)
            if title:
                self._titles[thread_id] = title
            while len(self._titles) > 256:
                self._titles.pop(next(iter(self._titles)))

    def _report_failure(self, error, operation, report=True, thread_id=None):
        with self._lock:
            if self._stop.is_set():
                return
            self.last_error = str(error) or type(error).__name__
            self._healthy = False
            diagnostic = {"event": "unavailable", "operation": operation,
                          "error_type": type(error).__name__}
            if isinstance(error, _RpcError):
                diagnostic.update(rpc_method=error.method, rpc_code=error.code)
            signature = tuple(diagnostic.items())
            if signature != self._last_diagnostic:
                print("codex observer: " + json.dumps(diagnostic), file=sys.stderr)
                self._last_diagnostic = signature
            if report:
                self.status(self.last_error, scope="chat" if thread_id else "server",
                            title=self._titles.get(thread_id)
                            if thread_id and operation != "ownership" else None)

    def _ensure_connection(self):
        """Called under the RPC lock, never changes session configuration."""
        with self._lock:
            if self._socket is not None:
                return
            if self._custom_connect:
                instance = "injected"
            else:
                identity = os.stat(self.socket_path)
                instance = str((identity.st_dev, identity.st_ino))
            sock = self.connect()
            if instance != self._instance:
                self._finished.clear()
                self._seen_loaded.clear()
                self._silent.clear()
                self._titles.clear()
                self._instance = instance
            self._socket = sock
            threading.Thread(target=self._read, args=(sock,),
                             name="codex-approvals", daemon=True).start()
        self._rpc("initialize", {
            "clientInfo": {"name": "tapproval", "version": "1"},
            # Opt in to extended MCP forms; the adapter preserves supported
            # schemas and leaves unsupported fields with the native client.
            # Standard forms still use the server's typed MCP projection.
            "capabilities": {"experimentalApi": True, "mcpServerOpenaiFormElicitation": True}})
        sock.send({"method": "initialized"})
        self._ever_connected = True

    def start(self):
        """Observe loaded sessions even when an approval has no hook."""
        with self._lock:
            if self._monitor is not None:
                return
            self._monitor = threading.Thread(target=self._observe, name="codex-approval-look",
                                             daemon=True)
            self._monitor.start()

    def _observe(self):
        while not self._stop.is_set():
            try:
                self.reconcile()
            except (OSError, ValueError, EOFError, TypeError, KeyError, AttributeError) as error:
                self.close()
                self._report_failure(error, "observe", report=self._ever_connected)
            self._stop.wait(1)

    @staticmethod
    def _loaded_page(page):
        if not isinstance(page, dict):
            raise ValueError("Codex returned an invalid loaded-thread page")
        data, cursor = page.get("data"), page.get("nextCursor")
        if (not isinstance(data, list) or not all(isinstance(sid, str) for sid in data)
                or (cursor is not None and not isinstance(cursor, str))):
            raise ValueError("Codex returned an invalid loaded-thread page")
        return data, cursor

    @classmethod
    def _loaded_pages(cls, rpc):
        """Each page of ``thread/loaded/list``, as the thread ids it names,
        following the cursor; a listing longer than 64 pages raises."""
        cursor = None
        for _page in range(64):
            data, cursor = cls._loaded_page(rpc("thread/loaded/list", {"cursor": cursor}))
            yield data
            if not cursor:
                return
        raise ValueError("Codex loaded-thread listing exceeded its bound")

    def reconcile(self):
        """Recover pending requests, not historical/stored conversations."""
        with self._rpc_lock:
            self._ensure_connection()
            loaded = set()
            for data in self._loaded_pages(self._rpc):
                loaded.update(data)
            with self._lock:
                for sid in self._failed_attachments - loaded:
                    if sid in self._seen_loaded:
                        self._finish_thread(sid)
                self._seen_loaded = loaded | (self._seen_loaded & self._failed_attachments)
                self._titles = {sid: title for sid, title in self._titles.items() if sid in loaded}
                self._silent = {sid: kept for sid, kept in self._silent.items() if sid in loaded}
            for sid in loaded:
                with self._lock:
                    attached = sid in self._attached
                if attached:
                    if self.ownership_guard and not self.ownership_guard(sid):
                        self._suspend_thread(sid)
                        self._report_failure(OSError("Codex thread ownership is unavailable"),
                                             "ownership", thread_id=sid)
                        return
                    continue
                if self._is_silent(sid):
                    continue
                try:
                    info = self._rpc("thread/read", {"threadId": sid, "includeTurns": False})
                except _NoAnswer:
                    self._note_silent(sid)
                    continue
                with self._lock:
                    was_silent = self._silent.pop(sid, None) is not None
                self._remember_title(sid, info)
                thread = info.get("thread") if isinstance(info, dict) else None
                status = thread.get("status") if isinstance(thread, dict) else None
                if (not isinstance(status, dict) or thread.get("id") != sid
                        or status.get("type") not in ("idle", "active")
                        or not isinstance(status.get("activeFlags", []), list)
                        or not all(isinstance(flag, str) for flag in status.get("activeFlags", []))
                        or (status.get("type") == "idle" and status.get("activeFlags"))):
                    raise ValueError("Codex returned an invalid loaded-thread status")
                if any(flag in status.get("activeFlags", [])
                       for flag in ("waitingOnApproval", "waitingOnUserInput")):
                    if self.ownership_guard and not self.ownership_guard(sid):
                        self._suspend_thread(sid)
                        self._report_failure(OSError("Codex thread ownership is unavailable"),
                                             "ownership", thread_id=sid)
                        return
                    if not self.attach(sid):
                        return  # attach already reported failure; do not clear it
                elif was_silent:
                    with self._lock:
                        self._failed_attachments.discard(sid)
            with self._lock:
                for sid in self._attached - loaded:
                    self._finish_thread(sid)
                # A handshake or a successful attachment alone does not prove
                # that all loaded threads can be observed. Recover only after
                # the whole poll, with the same connection still available.
                if self._socket is None:
                    raise OSError("Codex disconnected during reconciliation")
                quiet = next((sid for sid, (_again, said) in self._silent.items() if said), None)
                if quiet is not None:
                    self._report_failure(OSError("Thread is not answering on this Codex server"),
                                         "observe", thread_id=quiet)
                elif not self._stop.is_set() and not self._failed_attachments:
                    self.last_error = None
                    self._last_diagnostic = None
                    if self._healthy is not True:
                        self._healthy = True
                        self.status(None)

    def stop(self):
        self._stop.set()
        self.close()

    def _card_id(self, key):
        # JSON preserves integer vs string request IDs. The server socket
        # inode distinguishes a new server reusing an old numeric ID.
        raw = json.dumps([self._instance, *key], ensure_ascii=False).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:12]

    def _trace(self, action, key, method=None):
        print("codex approval: " + json.dumps({"event": action, "at_ms": int(time.time() * 1000),
              "server": self._instance, "thread_id": key[0],
              "request_id": key[1], "card_id": self._card_id(key), "method": method},
              ensure_ascii=False), file=sys.stderr)

    def _finish(self, key, terminal=True):
        pending = self._pending.pop(key, None)
        self._request_items.pop(key, None)
        if terminal:
            self._finished[key] = None
        if pending:
            pending[0].set()
            self.queue.withdraw(self._card_id(key))
            self._trace("resolved" if terminal else "disconnected", key)
        if len(self._finished) > 4096:
            # The oldest answered request is long settled: forget it.
            # Closing here to replay the pending set never emptied this
            # table, so past 4,096 answers every further answer closed the
            # connection, every waiting card left and came back, and a tap
            # in that second was lost (2026-11-21 review).
            self._finished.popitem(last=False)

    def _is_silent(self, thread_id):
        """Whether this chat did not answer a moment ago: asking it at every
        look would hold up the chats that do."""
        with self._lock:
            kept = self._silent.get(thread_id)
        return kept is not None and time.monotonic() < kept[0]

    def _note_silent(self, thread_id):
        """One chat did not answer. Only that chat is in doubt, once Codex
        itself is seen to answer: on 2026-12-17 a chat nobody had ever used
        went silent, and dropping the connection for it kept every other
        chat's approvals off the watch. Raises when Codex is silent too.

        A chat Codex never put on record has had no message, so it has
        nothing to ask and the watch is not told. One whose record cannot be
        read is told: never assumed empty."""
        for _page in self._loaded_pages(self._rpc):
            pass
        try:
            record = stored_thread(thread_id)
            say = record is not None
        except OSError:
            record, say = None, True
        if record and thread_id not in self._titles:
            self._remember_title(thread_id, {"thread": {"id": thread_id, "name": record.get("name")}})
        with self._lock:
            first = thread_id not in self._silent
            self._silent[thread_id] = (time.monotonic() + self.SILENT_AGAIN_SECONDS, say)
        if first:
            print("codex observer: one chat does not answer (%s); the others carry on"
                  % ("in use" if say else "never used"), file=sys.stderr)

    def _finish_thread(self, thread_id):
        self._titles.pop(thread_id, None)
        for key in list(self._pending):
            if key[0] == thread_id:
                self._finish(key)
        self._attached.discard(thread_id)
        self._failed_attachments.discard(thread_id)
        self._generations.pop(thread_id, None)
        self._cwd.pop(thread_id, None)
        self._hook_events.pop(thread_id, None)
        self._items = {key: item for key, item in self._items.items() if key[0] != thread_id}

    def _suspend_thread(self, thread_id):
        """Withdraw ambiguous ownership without inventing native resolution."""
        with self._lock:
            for key in list(self._pending):
                if key[0] == thread_id:
                    self._finish(key, terminal=False)
            self._attached.discard(thread_id)
            self._generations.pop(thread_id, None)
            self._cwd.pop(thread_id, None)
            self._hook_events.pop(thread_id, None)
            self._items = {key: item for key, item in self._items.items() if key[0] != thread_id}
            self._failed_attachments.add(thread_id)

    def _rpc(self, method, params, timeout=None):
        timeout = self.ANSWER_SECONDS if timeout is None else timeout
        with self._lock:
            self._sequence += 1
            request_id = "tapproval-%d" % self._sequence
            done, result = threading.Event(), {}
            self._responses[request_id] = (done, result)
            sock = self._socket
        try:
            if sock is None:
                raise OSError("Codex disconnected")
            sock.send({"id": request_id, "method": method, "params": params})
            if not done.wait(timeout):
                raise _NoAnswer(method, None)
            if "result" not in result:
                raise _RpcError(method, result.get("error"))
            return result["result"]
        finally:
            with self._lock:
                self._responses.pop(request_id, None)

    def attach(self, thread_id, approval=None):
        """True only after this client has joined that already-loaded thread."""
        if not isinstance(thread_id, str) or not thread_id or len(thread_id) > 64:
            return False
        # Serialize initial handshakes/resumes, not the reader or watch answers.
        with self._rpc_lock:
            try:
                with self._lock:
                    if (isinstance(approval, dict) and approval.get("session_id") == thread_id
                            and approval.get("tool_name") == "apply_patch"):
                        events = self._hook_events.setdefault(thread_id, [])
                        if approval not in events:
                            events.append(approval)
                            del events[:-32]
                    if thread_id in self._attached and self._socket is not None:
                        self._generations[thread_id] += 1
                        self._failed_attachments.discard(thread_id)
                        return True
                if approval is None and self._is_silent(thread_id):
                    return False        # a retry, not a hook: leave it be
                self._ensure_connection()
                for data in self._loaded_pages(self._rpc):
                    if thread_id in data:
                        with self._lock:
                            self._seen_loaded.add(thread_id)
                        break
                else:
                    self._failed_attachments.add(thread_id)
                    self._report_failure(OSError("Thread is not loaded on this Codex server"),
                                         "attach", thread_id=thread_id)
                    return False
                # No config/model/permission overrides: join the live session.
                # Register the lease before sending: resume can replay a request
                # and its resolution immediately after its response, before the
                # waiting caller gets CPU time to observe that response.
                with self._lock:
                    self._attached.add(thread_id)
                    self._generations[thread_id] = self._generations.get(thread_id, 0) + 1
                info = self._rpc("thread/resume", {"threadId": thread_id, "excludeTurns": True})
                self._remember_title(thread_id, info)
                with self._lock:
                    if self._socket is None:
                        self._failed_attachments.add(thread_id)
                        return False
                    self._failed_attachments.discard(thread_id)
                return True
            except (OSError, ValueError, EOFError, TypeError, KeyError, AttributeError) as error:
                if isinstance(error, _NoAnswer) and error.method == "thread/resume":
                    try:
                        self._note_silent(thread_id)
                    except (OSError, ValueError, EOFError):
                        pass            # Codex itself: the whole link, below
                    else:
                        self._suspend_thread(thread_id)
                        self._report_failure(
                            OSError("Thread is not answering on this Codex server"),
                            "attach", thread_id=thread_id)
                        return False
                self.close()
                self._failed_attachments.add(thread_id)
                affected = (thread_id if isinstance(error, _RpcError)
                            and error.method == "thread/resume" else None)
                self._report_failure(error, "attach", thread_id=affected)
                return False

    def owns(self, thread_id):
        """Read-only ownership check; never resumes a stored thread."""
        with self._rpc_lock:
            self._ensure_connection()
            for data in self._loaded_pages(self._rpc):
                if thread_id in data:
                    with self._lock:
                        self._seen_loaded.add(thread_id)
                    return True
            return False

    def _retire_idle(self, thread_id):
        """Forget a failed attachment only after this server confirms idle.

        The hub has just verified unique ownership. A live subscription or
        pending card is never retired by a status snapshot; its native
        resolution still owns that lifecycle.
        """
        with self._rpc_lock:
            with self._lock:
                sock = self._socket
                if (sock is None or self._stop.is_set() or thread_id in self._attached
                        or self._is_silent(thread_id)
                        or any(key[0] == thread_id for key in self._pending)):
                    return False
            try:
                result = self._rpc("thread/read", {"threadId": thread_id, "includeTurns": False})
                thread = result.get("thread") if isinstance(result, dict) else None
                status = thread.get("status") if isinstance(thread, dict) else None
                if (not isinstance(status, dict) or thread.get("id") != thread_id
                        or status.get("type") != "idle" or status.get("activeFlags", []) != []):
                    return False
            except (OSError, EOFError, ValueError, TypeError, KeyError, AttributeError):
                return False
            with self._lock:
                if (self._socket is not sock or self._stop.is_set()
                        or thread_id in self._attached
                        or any(key[0] == thread_id for key in self._pending)):
                    return False
                self._finish_thread(thread_id)
                self._healthy = None  # server recovery still needs a complete poll
                return True

    def _read(self, sock):
        try:
            while True:
                self.handle(sock.receive(), sock)
        except (OSError, ValueError, EOFError, TypeError, KeyError, AttributeError) as error:
            with self._lock:
                if self._socket is sock:
                    self.close()
                    self._report_failure(error, "receive", report=self._ever_connected)
        finally:
            with self._lock:
                if self._socket is sock:
                    self.close()

    def handle(self, message, sock):
        with self._lock:
            if self._socket is not sock:
                return
            request_id = message.get("id")
            if "method" not in message:
                waiting = self._responses.get(request_id)
                if waiting:
                    result = message.get("result")
                    if isinstance(result, dict) and isinstance(result.get("thread"), dict):
                        identity, cwd = result["thread"].get("id"), result.get("cwd")
                        if isinstance(identity, str) and isinstance(cwd, str):
                            self._cwd[identity] = cwd
                    waiting[1].update(message)
                    waiting[0].set()
                return
            method, params = message["method"], message.get("params") or {}
            if not isinstance(params, dict):
                raise ValueError("expected JSON-RPC params object")
            thread_id = params.get("threadId")
            if method == "serverRequest/resolved":
                identity = params.get("requestId")
                if isinstance(thread_id, str) and type(identity) in (str, int):
                    self._finish((thread_id, identity))
            elif method == "item/started" and isinstance(params.get("item"), dict):
                item = params["item"]
                if item.get("type") in ("fileChange", "mcpToolCall"):
                    self._items[(thread_id, item.get("id"))] = item
            elif method == "item/completed":
                item_id = (params.get("item") or {}).get("id")
                self._items.pop((thread_id, item_id), None)
                for key, item in list(self._request_items.items()):
                    if key[0] == thread_id and item == item_id:
                        self._finish(key)
            elif method == "thread/closed":
                self._finish_thread(thread_id)
            elif method == "turn/completed" and thread_id in self._attached:
                turn_id = (params.get("turn") or {}).get("id")
                self._hook_events[thread_id] = [event for event in self._hook_events.get(thread_id, [])
                                                if event.get("turn_id") != turn_id]
                for key, (_done, pending_turn) in list(self._pending.items()):
                    if key[0] == thread_id and pending_turn == turn_id:
                        self._finish(key)
                # Don't keep a closed desktop conversation loaded merely
                # because its last permission request once visited a watch.
                generation = self._generations[thread_id]
                threading.Thread(target=self._release, args=(thread_id, generation),
                                 name="codex-detach", daemon=True).start()
            elif (method in APPROVAL_METHODS or method.endswith("/requestApproval")
                  or method == USER_INPUT_METHOD):
                if (type(request_id) not in (str, int) or not isinstance(thread_id, str)
                        or not thread_id or thread_id not in self._attached):
                    return
                key = (thread_id, request_id)
                if key in self._pending or key in self._finished:
                    return
                if not params.get("cwd"):
                    message = dict(message, params=dict(params, cwd=self._cwd.get(thread_id)))
                if method == USER_INPUT_METHOD:
                    done = threading.Event()
                    self._pending[key] = (done, params.get("turnId"))
                    self._request_items[key] = params.get("itemId")
                    self._trace("received", key, method)
                    # Remember known consent so a missing history item can
                    # never downgrade it into an ordinary question.
                    is_consent = self._items.get((thread_id, params.get("itemId")), {}).get("type") == "mcpToolCall"
                    threading.Thread(target=self._mirror_questions,
                                     args=(key, message, done, sock, is_consent),
                                     name="codex-question", daemon=True).start()
                    return
                if (method == "item/fileChange/requestApproval"
                        and all(isinstance(params.get(k), str) and params[k]
                                for k in ("turnId", "itemId")) and (
                        thread_id, params.get("itemId")) not in self._items):
                    done = threading.Event()
                    self._pending[key] = (done, params.get("turnId"))
                    self._request_items[key] = params.get("itemId")
                    self._trace("received", key, method)
                    threading.Thread(target=self._fetch_file, args=(key, message, done, sock),
                                     name="codex-file-card", daemon=True).start()
                    return
                consent = native_consent(message)
                form = None if consent else mcp_input_form(message)
                if form is not None:
                    done = threading.Event()
                    self._pending[key] = (done, params.get("turnId"))
                    self._request_items[key] = params.get("itemId")
                    self._trace("received", key, method)
                    threading.Thread(target=self._mirror_form, args=(key, form, done, sock, True),
                                     name="codex-tool-form", daemon=True).start()
                    return
                card = consent[0] if consent else approval_card(message, self._items.get((thread_id, params.get("itemId"))))
                if card is None:
                    card = handoff_card(message)
                done = threading.Event()
                self._pending[key] = (done, params.get("turnId"))
                self._request_items[key] = params.get("itemId")
                self._trace("received", key, method)
                threading.Thread(target=self._mirror, args=(key, card, done, sock, denial_action(params),
                                                          consent[1] if consent else None),
                                 name="codex-card", daemon=True).start()

    def _fetch_file(self, key, message, done, sock):
        # Joining during a permission hook may miss the earlier item/started.
        # Read that exact native item; never borrow another concurrent edit's
        # paths or reconstruct a second session from a rollout file.
        params = message["params"]
        cursor = None
        try:
            for _ in range(4):
                if done.is_set():
                    return
                page = self._rpc("thread/items/list", {
                    "threadId": key[0], "turnId": params["turnId"],
                    "limit": 100, "sortDirection": "desc", "cursor": cursor})
                for entry in page.get("data", []):
                    item = entry.get("item") or {}
                    if item.get("id") == params["itemId"] and item.get("type") == "fileChange":
                        card = approval_card(message, item)
                        if not done.is_set():
                            self._mirror(key, card or handoff_card(message), done, sock, denial_action(params))
                        return
                cursor = page.get("nextCursor")
                if not cursor:
                    break
            with self._lock:
                events = list(self._hook_events.get(key[0], []))
            for event in events:
                card = approval_card(message, hook_event=event)
                if card is not None:
                    if not done.is_set():
                        self._mirror(key, card, done, sock, denial_action(params))
                    return
        except (OSError, EOFError, ValueError, TypeError, AttributeError):
            pass
        # Missing/unrenderable details are not a reason to silently omit
        # an actual native approval. Never guess an answer from hook text.
        self._mirror(key, handoff_card(message), done, sock)

    def _release(self, thread_id, generation):
        with self._rpc_lock:
            with self._lock:
                # A newer permission hook may already have re-used this
                # subscription for the next turn. Its lease must survive.
                if self._generations.get(thread_id) != generation:
                    return
                if any(key[0] == thread_id for key in self._pending):
                    return
                self._attached.discard(thread_id)
                self._generations.pop(thread_id, None)
                self._cwd.pop(thread_id, None)
                self._hook_events.pop(thread_id, None)
                self._items = {key: value for key, value in self._items.items()
                               if key[0] != thread_id}
                if not self._attached and self._monitor is None and not self.keep_open:
                    self.close()
                    return
            try:
                self._rpc("thread/unsubscribe", {"threadId": thread_id})
            except (OSError, EOFError, ValueError):
                # Older servers may not support unsubscribe. Closing the
                # shared socket after its last active turn still detaches all.
                pass

    def _mirror_questions(self, key, message, done, sock, is_consent=False):
        """One reviewable form; only a complete answer reaches the native request."""
        # A late attach can miss item/started for connector consent. Read
        # its native item before treating a tool's consent as a question.
        form = user_input_form(message)
        if form is not None:
            verified, item = self._question_context(message, done)
            if not verified or (is_consent and item is None):
                form = None
            elif item is not None:
                form = connector_input_form(message, item)
        if form is not None:
            self._mirror_form(key, form, done, sock)
        else:
            self._mirror(key, handoff_card(message), done, sock)

    def _question_context(self, message, done):
        params, cursor = message["params"], None
        found = None
        matched = False
        try:
            for _ in range(4):
                if done.is_set():
                    return False, None
                page = self._rpc("thread/items/list", {
                    "threadId": params["threadId"], "turnId": params["turnId"],
                    "limit": 100, "sortDirection": "desc", "cursor": cursor})
                entries = page.get("data")
                if not isinstance(entries, list):
                    return False, None
                for entry in entries:
                    item = entry.get("item") if isinstance(entry, dict) else None
                    if not isinstance(item, dict) or entry.get("turnId") != params["turnId"]:
                        return False, None
                    if item.get("id") == params["itemId"]:
                        if matched or entry.get("completedAtMs") is not None:
                            return False, None
                        matched = True
                        if item.get("type") == "mcpToolCall":
                            found = item
                cursor = page.get("nextCursor")
                if cursor is None:
                    return True, found
                if not isinstance(cursor, str) or not cursor:
                    return False, None
        except (OSError, EOFError, ValueError, TypeError, AttributeError):
            pass
        return False, None

    def _mirror_form(self, key, raw_card, done, sock, mcp=False):
        """Preserve the native form response, never synthesize command permission."""
        try:
            card = dict(self.card_title(raw_card), post_id=self._card_id(key))
            _, decision, answer = self.queue.submit(
                card, float("inf"), resolved_elsewhere=done.is_set, admission_lock=self._lock)
            if done.is_set():
                return
            if decision == "answer":
                values = wire.interaction_values(card["interaction"], answer)
                result = ({"action": "accept", "content": values} if mcp else
                          {"answers": {name: {"answers": [value]} for name, value in values.items()}})
            elif mcp and decision == "deny" and card["interaction"].get("can_decline"):
                result = {"action": "decline"}
            else:
                return
            if self.ownership_guard and not self.ownership_guard(key[0]):
                self._suspend_thread(key[0])
                return
            with self._lock:
                if (not done.is_set() and self._socket is sock
                        and self._pending.get(key, (None, None))[0] is done):
                    sock.send({"id": key[1], "result": result})
                    self._audit_answer(card, decision)
        except (OSError, EOFError):
            self.close()
        except (ValueError, TypeError, RecursionError, OverflowError):
            # The relay validated this before accepting it. If an older
            # transport bypassed validation, leave native ownership intact.
            self._mirror(key, dict(raw_card, interaction=None), done, sock)

    def _mirror(self, key, card, done, sock, refusal="decline", native_answers=None):
        try:
            if done.is_set():
                return
            card = dict(self.card_title(card), post_id=self._card_id(key))
            _card_id, decision, _answer = self.queue.submit(
                card, float("inf"), resolved_elsewhere=done.is_set, admission_lock=self._lock)
            result = (native_answers.get((decision, _answer if decision == "answer" else None))
                      if native_answers is not None else
                      {"decision": "accept" if decision == "allow" else refusal}
                      if decision in ("allow", "deny") else None)
            # Ownership checks may query other servers. Never perform them
            # under this server's lock, and recheck the native lease below.
            if (result is not None and not done.is_set()
                    and card.get("kind") != "handoff" and self.ownership_guard
                    and not self.ownership_guard(key[0])):
                self._suspend_thread(key[0])
                return
            with self._lock:
                if (result is not None and not done.is_set()
                        and card.get("kind") != "handoff"
                        and self._socket is sock
                        and self._pending.get(key, (None, None))[0] is done):
                    sock.send({"id": key[1], "result": result})
                    self._audit_answer(card, decision)
        except (OSError, ValueError, EOFError):
            self.close()

    @staticmethod
    def _audit_answer(card, decision):
        """The native hook returns before the wrist answers; record its receipt.

        This is not a second permission request. The dashboard joins it to
        its counts as a watch answer only, including for older watch clients.
        """
        from datetime import datetime, timezone
        import ClaudeRiskClassifier as classifier
        classifier.write_audit({
            "ts": datetime.now(timezone.utc).isoformat(), "agent": "codex",
            "audit_type": "watch_receipt", "session_id": card.get("session_id"),
            "decision": "receipt", "mode": "enforce", "watch": decision,
            "tier": card.get("tier"), "headline": card.get("headline", ""),
            "project": card.get("project", ""),
        }, classifier.load_policy())

    def close(self):
        with self._lock:
            sock, self._socket = self._socket, None
            self._attached.clear()
            self._generations.clear()
            self._items.clear()
            self._cwd.clear()
            self._hook_events.clear()
            for key in list(self._pending):
                self._finish(key, terminal=False)
            for done, _result in self._responses.values():
                done.set()
            if sock is not None:
                sock.close()


class ApprovalHub:
    """Observe servers independently and recover only the affected targets."""

    # A chat no reachable server has ever listed as loaded has no owner whose
    # poll can clear its error. Kept for this long, then let go as a passing
    # fault: until 2026-11-21 it stayed until the relay restarted, and was
    # asked about every second (review R1). The newest are kept, at most this
    # many.
    TARGET_ERROR_SECONDS = 300
    TARGET_ERRORS_MAX = 32
    RECONNECT_WAIT_SECONDS = 8
    RECONNECT_UNAVAILABLE = "Codex is still not reachable. Open Codex on your computer."
    RECONNECT_WAITING = "Still checking Codex. Try again shortly."
    RECONNECT_STOPPED = "Tapproval's Codex connection has stopped. Restart the helper."

    def __init__(self, queue, card_title=None, status=None, paths=None):
        from codex_desktop import server_sockets
        self.queue, self.card_title = queue, card_title
        self.status = _status_callback(status)
        self.paths = paths or server_sockets
        self._lock = threading.RLock()
        self._syncs = {}
        self._tokens = {}
        self._states = {}
        self._state_context = {}
        self._target_errors = {}
        self._target_context = {}
        self._recovering = {}
        self._known_owners = {}
        self._target_at = {}
        self._target_tokens = {}
        self._clock = time.monotonic
        self._reported = object()
        self._wake = threading.Event()
        self._reconnect_request = None
        self._reconnect_error = None
        self._poll_tokens = None
        self._stop = threading.Event()
        self._monitor = None
        self.last_error = None

    def _publish(self):
        # Called under the hub lock. Status callbacks only report conditions;
        # no server operation is performed while this lock is held.
        # A server's own state first: when the server is down, that is the
        # news, not one chat of it (2026-11-21 review).
        errors = []
        for path, error in self._states.items():
            if not error:
                continue
            scope, title, instance = self._state_context.get(path, ("server", None, None))
            owner = self._syncs.get(path)
            if title and (owner is None or owner._instance != instance):
                title = None
            errors.append((error, scope, title))
        for sid, error in self._target_errors.items():
            if not error:
                continue
            title, path, token, instance = self._target_context.get(sid, (None, None, None, None))
            owner = self._syncs.get(path)
            if title and (owner is None or self._tokens.get(path) is not token
                          or owner._instance != instance):
                title = None
            errors.append((error, "chat", title))
        if self._reconnect_error and not errors:
            errors.append((self._reconnect_error, "server", None))
        servers = [row for row in errors if row[1] == "server"]
        event = next(iter(servers or errors), (None, None, None))
        error, scope, title = event
        if self._reconnect_request is not None and error is None:
            return
        self.last_error = error
        if event != self._reported:
            self._reported = event
            self.status(error, scope=scope, title=title)

    def _state(self, path, token, error, scope=None, title=None):
        with self._lock:
            if self._tokens.get(path) is not token or self._stop.is_set():
                return
            self._states[path] = error
            instance = getattr(self._syncs.get(path), "_instance", None)
            self._state_context[path] = (("chat", title, instance) if scope == "chat"
                                         else ("server", None, instance))
            if not error:
                # ApprovalSync reports healthy only after its complete poll.
                # An unrelated server cannot discharge these target failures.
                for sid, owner in list(self._recovering.items()):
                    if owner == path:
                        self._forget_target(sid)
            self._publish()

    def _refresh(self):
        stops = []
        with self._lock:
            if self._stop.is_set():
                return []
            paths = self.paths()
            for path in paths:
                if path not in self._syncs:
                    token = object()
                    self._tokens[path] = token
                    sync = ApprovalSync(
                        self.queue, card_title=self.card_title, socket_path=path,
                        status=lambda error, scope=None, title=None, p=path, t=token:
                            self._state(p, t, error, scope, title),
                        ownership_guard=lambda sid, p=path, t=token: self._can_own(sid, p, t),
                        keep_open=True)
                    self._syncs[path] = sync
            for path in list(self._syncs):
                if path not in paths:
                    stops.append(self._syncs.pop(path))
                    self._tokens.pop(path, None)
                    self._states.pop(path, None)
                    self._state_context.pop(path, None)
                    for sid, owner in list(self._recovering.items()):
                        if owner == path:
                            self._recovering.pop(sid, None)
            result = [self._syncs[path] for path in paths]
        # Readers report health under their own lock. Never take a server lock
        # while holding the hub lock, including during discovery and shutdown.
        for sync in stops:
            sync.stop()
        return result

    def _owners(self, thread_id):
        with self._lock:
            candidates = list(self._syncs.items())
        owners, uncertain, verified = [], False, {}
        for path, sync in candidates:
            try:
                if sync.owns(thread_id):
                    owners.append((path, sync))
                verified[path] = sync
            except (OSError, EOFError, ValueError) as error:
                absent = (isinstance(error, (FileNotFoundError, ConnectionRefusedError))
                          and not sync._ever_connected)
                uncertain = uncertain or not absent
        with self._lock:
            if owners:
                paths = {path for path, _sync in owners}
                if uncertain:
                    self._known_owners.setdefault(thread_id, set()).update(paths)
                else:
                    self._known_owners[thread_id] = paths
        return owners, uncertain, verified

    def _problem(self, thread_id, owners, uncertain):
        title = path = owner = instance = None
        if not uncertain and len(owners) == 1:
            path, owner = owners[0]
            with owner._lock:
                title = owner._titles.get(thread_id)
                instance = owner._instance
        error = ("Codex server ownership could not be verified" if uncertain else
                 "Thread is loaded on multiple Codex servers" if len(owners) > 1 else
                 "Thread is not loaded on an accessible Codex server")
        with self._lock:
            if not self._stop.is_set():
                if title and (self._syncs.get(path) is not owner or owner._instance != instance):
                    title = None
                token = self._tokens.get(path) if self._syncs.get(path) is owner else None
                self._target_errors.pop(thread_id, None)
                self._target_errors[thread_id] = error
                self._target_context[thread_id] = (title, path, token, instance)
                self._target_at[thread_id] = self._clock()
                self._target_tokens[thread_id] = object()
                self._recovering.pop(thread_id, None)
                while len(self._target_errors) > self.TARGET_ERRORS_MAX:
                    oldest = next(iter(self._target_errors))
                    self._forget_target(oldest)
                self._publish()
        return False

    def _forget_target(self, thread_id):
        # Called under the hub lock.
        self._target_errors.pop(thread_id, None)
        self._target_context.pop(thread_id, None)
        self._target_at.pop(thread_id, None)
        self._target_tokens.pop(thread_id, None)
        self._recovering.pop(thread_id, None)

    def _mark_recovering(self, thread_id, path, owner):
        with owner._lock:
            with self._lock:
                if self._syncs.get(path) is not owner or self._stop.is_set():
                    return False
                self._recovering[thread_id] = path
                owner._healthy = None  # require a fresh complete poll
                return True

    def _can_own(self, thread_id, path, token):
        with self._lock:
            if self._tokens.get(path) is not token or self._stop.is_set():
                return False
        owners, uncertain, _verified = self._owners(thread_id)
        if not uncertain and len(owners) == 1 and owners[0][0] == path:
            return self._mark_recovering(thread_id, path, owners[0][1])
        return self._problem(thread_id, owners, uncertain)

    def _attach_owner(self, thread_id, approval, owners, uncertain):
        if not uncertain and len(owners) == 1:
            path, owner = owners[0]
            if owner.attach(thread_id, approval):
                return self._mark_recovering(thread_id, path, owner)
        return self._problem(thread_id, owners, uncertain)

    def attach(self, thread_id, approval=None):
        if not isinstance(thread_id, str) or not 0 < len(thread_id) <= 64:
            return False
        self._refresh()
        owners, uncertain, _verified = self._owners(thread_id)
        return self._attach_owner(thread_id, approval, owners, uncertain)

    def _retry_targets(self):
        with self._lock:
            failed = list(self._target_errors)
        for sid in failed:
            if self._stop.is_set():
                return
            with self._lock:
                previous = set(self._known_owners.get(sid, ()))
                since = self._target_at.get(sid)
                target_token = self._target_tokens.get(sid)
                if (not previous and since is not None
                        and self._clock() - since > self.TARGET_ERROR_SECONDS):
                    self._forget_target(sid)
                    self._publish()
                    continue
            owners, uncertain, verified = self._owners(sid)
            if not uncertain and len(owners) == 1:
                path, owner = owners[0]
                if owner._retire_idle(sid):
                    with self._lock:
                        # A newer hook failure or a replaced server must not
                        # be dismissed by the earlier status read.
                        if (not self._stop.is_set() and self._syncs.get(path) is owner
                                and self._target_tokens.get(sid) is target_token):
                            self._forget_target(sid)
                            self._known_owners.pop(sid, None)
                            self._publish()
                else:
                    self._attach_owner(sid, None, owners, uncertain)
            elif not owners and not uncertain and previous and previous <= verified.keys():
                # Every previously verified owner now authoritatively lists
                # this target as unloaded. Unknown targets cannot use this path.
                for path in previous:
                    sync = verified[path]
                    with sync._lock:
                        sync._finish_thread(sid)
                        sync._healthy = None
                with self._lock:
                    if all(self._syncs.get(path) is verified[path] for path in previous):
                        self._forget_target(sid)
                        self._known_owners.pop(sid, None)
                        self._publish()

    def start(self):
        with self._lock:
            if self._monitor is None:
                self._monitor = threading.Thread(target=self._observe,
                                                 name="codex-desktop-look", daemon=True)
                try:
                    self._monitor.start()
                except Exception:
                    self._monitor = None
                    raise

    def reconnect(self):
        """Share one recovery attempt, bounded for the caller; never answer a card."""
        try:
            deadline = time.monotonic() + self.RECONNECT_WAIT_SECONDS
            if not self._lock.acquire(timeout=self.RECONNECT_WAIT_SECONDS):
                return {"ok": False, "reason": self.RECONNECT_WAITING}
            try:
                if self._stop.is_set():
                    return {"ok": False, "reason": self.RECONNECT_STOPPED}
                if self._reconnect_request is None:
                    self._reconnect_request = {"done": threading.Event(), "result": None}
                request = self._reconnect_request
                self.start()
                self._wake.set()
            finally:
                self._lock.release()
            if request["done"].wait(max(0, deadline - time.monotonic())):
                return dict(request["result"])
            # The existing monitor still owns this attempt. Another tap joins
            # it rather than creating another worker or closing another socket.
            return {"ok": False, "reason": self.RECONNECT_WAITING}
        except Exception:
            return {"ok": False, "reason": self.RECONNECT_UNAVAILABLE}

    def _reset_connections(self):
        with self._lock:
            syncs = list(self._syncs.values())
            for sid in list(self._target_errors):
                self._forget_target(sid)
            self._recovering.clear()
            self._known_owners.clear()
        for sync in syncs:
            # Keep each observer and its resolved-request tombstones. Replacing
            # it could replay a card whose native answer was already settled.
            with sync._rpc_lock:
                with sync._lock:
                    sync.close()
                    sync._failed_attachments.clear()
                    sync._silent.clear()
                    sync._healthy = None

    def _poll_once(self):
        syncs = self._refresh()
        absent = set()
        for sync in syncs:
            if self._stop.is_set():
                return False
            try:
                sync.reconcile()
            except (OSError, ValueError, EOFError, TypeError, KeyError, AttributeError) as error:
                sync.close()
                sync._report_failure(error, "observe", report=sync._ever_connected)
                if (isinstance(error, (FileNotFoundError, ConnectionRefusedError))
                        and not sync._ever_connected):
                    absent.add(sync)
        self._retry_targets()
        observed, healthy = False, True
        for sync in syncs:
            if sync in absent:
                continue  # a default socket that has never existed is optional
            with sync._lock:
                observed = True
                healthy = healthy and (sync._healthy is True and sync._socket is not None
                                       and not sync._stop.is_set())
        with self._lock:
            healthy = (observed and healthy and not self._stop.is_set()
                       and set(syncs) == set(self._syncs.values())
                       and not self._target_errors and not any(self._states.values()))
            if healthy:
                self._reconnect_error = None
            self._poll_tokens = dict(self._tokens) if healthy else None
            self._publish()
            return healthy

    def _observe(self):
        while not self._stop.is_set():
            self._wake.clear()
            with self._lock:
                request = self._reconnect_request
            healthy = False
            try:
                # One reconciler handles resets and ownership censuses. Native
                # readers and watch answers remain independent of its RPC work.
                if request is not None:
                    self._reset_connections()
                healthy = self._poll_once()
            except Exception as error:
                print("codex observer: " + json.dumps({"event": "unavailable",
                      "operation": "reconnect" if request else "observe",
                      "error_type": type(error).__name__}), file=sys.stderr)
                with self._lock:
                    self._reconnect_error = self.RECONNECT_UNAVAILABLE
            finally:
                with self._lock:
                    if request is not None and self._reconnect_request is request:
                        # A native reader or discovery may have changed state
                        # after the poll released the hub lock. Never return an
                        # older success over a newly reported failure or server.
                        healthy = (healthy and not self._stop.is_set()
                                   and self._poll_tokens == self._tokens
                                   and not self._target_errors and not any(self._states.values()))
                        if not healthy:
                            self._reconnect_error = self.RECONNECT_UNAVAILABLE
                        request["result"] = ({"ok": True} if healthy else
                                             {"ok": False, "reason": self.RECONNECT_UNAVAILABLE})
                        self._reconnect_request = None
                        try:
                            self._publish()
                        finally:
                            request["done"].set()
                    else:
                        self._publish()
            self._wake.wait(1)

    def stop(self):
        self._stop.set()
        self._wake.set()
        with self._lock:
            request, self._reconnect_request = self._reconnect_request, None
            if request is not None:
                request["result"] = {"ok": False, "reason": self.RECONNECT_STOPPED}
                request["done"].set()
            syncs = list(self._syncs.values())
            self._syncs.clear()
            self._tokens.clear()
            self._states.clear()
            self._state_context.clear()
            self._recovering.clear()
        for sync in syncs:
            sync.stop()
