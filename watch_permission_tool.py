"""The wrist answers a permission prompt that has no terminal to appear in.

    claude --resume <id> -p "..." \
      --mcp-config '{"mcpServers":{"tapproval":{"command":"python3",
                     "args":["~/.tapproval/watch_permission_tool.py"]}}}' \
      --permission-prompt-tool mcp__tapproval__approve

Every quick send from the watch runs `claude --resume -p`, and a headless
run never fires the PermissionRequest hook: the hook belongs to the
interactive terminal. So a wrist instruction that needed a yes had
nowhere to ask — it stopped at the first risky command and said nothing
about why. That is what this closes: Claude Code hands the question to
this tool instead, and this tool hands it to the same wrist that sent the
instruction, through the same relay and the same card the hook uses.

It speaks MCP over stdin/stdout — JSON-RPC 2.0, three methods — because
that is the shape Claude Code expects a permission tool to arrive in. No
dependencies: hooks and helpers here run under whatever python3 is on
PATH.

**It fails closed, and differently from the hook.** The hook may answer
"none" and let the ordinary prompt appear, because a person is sitting at
the terminal. Here nobody is: the run was started from a wrist, and if
the wrist does not answer there is no second surface to fall back to. So
silence, a relay that is down, a malformed reply and an unreadable
request all become **deny**, with a sentence saying which — a denial that
explains itself is a message; a hang is not.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

PROTOCOL = "2024-11-05"
TOOL = "approve"
VERSION = "1"


def _classifier():
    """The classifier, or None. Imported lazily so a broken install still
    speaks MCP well enough to deny in words rather than dying on stdin."""
    try:
        import ClaudeRiskClassifier
        return ClaudeRiskClassifier
    except Exception:                                   # pragma: no cover
        return None


def deny(message):
    return {"behavior": "deny", "message": message}


def allow(crc, tool_input):
    """An allow, built by the classifier's one decision builder
    (``_permission_output``), as the hook's are."""
    return crc._permission_output("allow", updated_input=tool_input)["decision"]


def decide(tool_name, tool_input, crc=None, cwd=None):
    """Ask the wrist about one tool call. Returns the permission decision.

    Never raises: a permission tool that throws is a session that stops
    with a stack trace where an answer should be. Reading the wrist's
    answer sat outside the guard (2026-10-24 review), so the guard is here,
    around all of it.
    """
    try:
        return _decide(tool_name, tool_input, crc, cwd)
    except Exception as error:                          # never a stack trace
        return deny("Tapproval could not ask your watch (%s). Answer this at "
                    "the keyboard." % error)


def _decide(tool_name, tool_input, crc, cwd):
    crc = crc or _classifier()
    # Claude Code sends no cwd; this server runs in the session's folder,
    # and without one no write was ever "outside the project" (2026-10-24).
    if not cwd:
        try:
            cwd = os.getcwd()
        except OSError:             # a folder deleted under the run
            cwd = None
    if crc is None:
        return deny("Tapproval could not read its own classifier on this "
                    "computer, so it cannot describe this command to your "
                    "watch. Answer it at the keyboard.")
    if not isinstance(tool_input, dict):
        # Read as `{}`, a malformed call was judged as an empty one, which
        # a threshold could allow (2026-10-24 review). Unreadable is no.
        return deny("Tapproval could not read this tool call. Answer it at "
                    "the keyboard.")
    try:
        policy = crc.load_policy()
        if not str(policy.get("relay") or "").strip():
            return deny("Tapproval has no relay address configured, so there "
                        "is no watch to ask. Answer this at the keyboard.")
        # The hook's own reading, card and decision (#848): its threshold,
        # its shadow mode, the user's own "ask" rules. The copies kept here
        # drifted apart from it more than once. Claude Code hands this tool
        # only the tool's name, input and id (2.1.301, read 2026-10-16): no
        # session and no suggestions, so its card offers no "don't ask
        # again", and a plan is found from the input alone (#578).
        event = {"tool_name": tool_name, "tool_input": tool_input, "cwd": cwd}
        _response, audit, card = crc.build_response(event, policy)
        if audit["effective"] == "allow":
            return allow(crc, tool_input)
        if audit["decision"] == "deny":
            # Blocked by the policy, in shadow mode too: the hook leaves a
            # shadow deny to the terminal, and here there is none.
            return deny("Blocked by your Tapproval policy: classified %s."
                        % audit["tier"])
        if tool_name == "AskUserQuestion" and crc.questions_need_typing(tool_input):
            # The wrist only chooses, and this run has no terminal to leave
            # a typed answer to: say so, so Claude can ask it another way.
            return deny("This question wants a typed answer, and the watch "
                        "can only choose among options. Ask it again with "
                        "options to choose from.")
        output, note = crc.wrist_decision(event, card, policy,
                                          project=audit.get("project"))
    except Exception as error:                          # never a stack trace
        return deny("Tapproval could not ask your watch (%s). Answer this at "
                    "the keyboard." % error)
    if output:
        decision = output["decision"]
        if decision["behavior"] == "allow":
            # A permission-prompt tool's allow must say what it allows; the
            # hook's may leave it out.
            decision.setdefault("updatedInput", tool_input)
        return decision
    if note["watch"] == "unoffered-answer":
        return deny("Your watch answered with a choice this plan did "
                    "not offer. Nothing was run.")
    return deny("Your watch did not answer in time, and a message sent from "
                "the wrist has no terminal to fall back to. Nothing was run.")


def _result(request_id, payload):
    return {"jsonrpc": "2.0", "id": request_id, "result": payload}


def handle(message, crc=None):
    """One JSON-RPC message in, one reply out — or None for a notification,
    which by the protocol is answered with silence, not with an error."""
    if not isinstance(message, dict):
        # Valid JSON that is not a request used to raise here and end the
        # server, leaving the rest of the run with no permission tool.
        return {"jsonrpc": "2.0", "id": None,
                "error": {"code": -32600, "message": "not a request"}}
    method = message.get("method")
    request_id = message.get("id")
    if request_id is None:
        return None
    if method == "initialize":
        return _result(request_id, {
            "protocolVersion": PROTOCOL,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "tapproval", "version": VERSION}})
    if method == "tools/list":
        return _result(request_id, {"tools": [{
            "name": TOOL,
            "description": ("Ask the watch that sent this instruction whether "
                            "one tool call may go ahead."),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tool_name": {"type": "string"},
                    "input": {"type": "object"},
                    "tool_use_id": {"type": "string"}},
                "required": ["tool_name", "input"]}}]})
    if method == "tools/call":
        params = message.get("params")
        params = params if isinstance(params, dict) else {}
        if params.get("name") != TOOL:
            return {"jsonrpc": "2.0", "id": request_id,
                    "error": {"code": -32601,
                              "message": "no tool named %r" % params.get("name")}}
        arguments = params.get("arguments")
        if not isinstance(arguments, dict):
            return _result(request_id, {"content": [{"type": "text", "text": json.dumps(
                deny("Tapproval could not read this permission request. Answer it "
                     "at the keyboard."))}]})
        # The input is taken as sent, whatever its shape: `or {}` turned an
        # empty string, list, zero or null into {} before decide() could
        # refuse it, and `{"input": ""}` was allowed at a LOW threshold
        # (2026-10-25 review). Unreadable is no, and so is absent.
        if "input" in arguments:
            tool_input = arguments["input"]
        else:
            tool_input = arguments.get("toolInput")
        decision = decide(arguments.get("tool_name") or arguments.get("toolName") or "",
                          tool_input, crc=crc, cwd=arguments.get("cwd"))
        # The decision rides as JSON inside a text block: that is how a
        # permission tool answers, and Claude Code parses the text.
        return _result(request_id, {
            "content": [{"type": "text", "text": json.dumps(decision)}]})
    return {"jsonrpc": "2.0", "id": request_id,
            "error": {"code": -32601, "message": "unknown method %r" % method}}


def serve(stdin=None, stdout=None, crc=None):
    """Read messages until the pipe closes. One JSON object per line."""
    # Bytes, read as UTF-8 here: Claude Code writes UTF-8, and a text stdin
    # is decoded by the console's code page. On Windows that turned "é"
    # into "Ã©", and an Allow handed the altered text back as the input to
    # run; some bytes ended the tool outright (2026-11-15 review).
    stdin = stdin or getattr(sys.stdin, "buffer", sys.stdin)
    stdout = stdout or sys.stdout
    for line in stdin:
        try:
            if isinstance(line, bytes):
                line = line.decode("utf-8")
            line = line.strip()
            if not line:
                continue
            message = json.loads(line)
        except (ValueError, RecursionError):
            # UnicodeDecodeError is a ValueError: a line that is not UTF-8
            # is refused like any other that cannot be read, never guessed.
            # Unanswered, a request Claude Code thinks it sent waits out its
            # own timeout. JSON-RPC's parse error answers it at once. A
            # message nested too deep to follow is one more that cannot be
            # read, and must not end the tool.
            reply = {"jsonrpc": "2.0", "id": None,
                     "error": {"code": -32700, "message": "not JSON"}}
        else:
            try:
                reply = handle(message, crc=crc)
            except Exception as error:      # one bad message never ends the server
                reply = {"jsonrpc": "2.0",
                         "id": message.get("id") if isinstance(message, dict) else None,
                         "error": {"code": -32603, "message": str(error)}}
        if reply is None:
            continue
        stdout.write(json.dumps(reply) + "\n")
        stdout.flush()


if __name__ == "__main__":
    serve()
