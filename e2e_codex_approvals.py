"""Exercise real Codex approval arbitration against a local scripted model.

No account, model credits, real conversations, or installed helper are used.
An isolated Codex app-server and two clients stand in for phone and watch.
Only temporary marker files can be changed. Pass the Codex binary as argv[1].

With --service the server is Codex's own background service, reached as the
helper reaches it, because that is the one a Windows chat shares; the
disposable CODEX_HOME keeps it away from any real one. Codex refuses to
start it for an administrator on Windows. "stdin" is a Unix shell's case and
is left out on Windows; so is "permissions": the answer arrives there, but
the sandboxed command Codex then runs never ended on GitHub's Windows
machine (2026-12-22), so that case is unproven.
"""
import json
import os
from pathlib import Path
import queue
import re
import shlex
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from codex_approvals import ApprovalSync, LocalWebSocket
import codex_talk
import ClaudeRiskClassifier as classifier
import watch_relay
import tapproval_host as host
import tapproval_wire as wire
from watch_relay import Auth, CardQueue, serve


WINDOWS = host.native_windows()


def write_marker(marker):
    """The command that writes "approved" to *marker* in Codex's own shell."""
    if WINDOWS:
        return "Set-Content -NoNewline -LiteralPath %s -Value approved" % classifier._quote_path(marker)
    return "printf approved > " + shlex.quote(marker)


def hook_command(words):
    """A hook command as the installer writes one on this host."""
    if WINDOWS:
        return classifier._run_prefix() + " ".join(map(classifier._quote_path, words))
    return shlex.join(words)


def relay_request(base, key, method, path, value=None):
    from urllib.parse import urlsplit
    payload = json.dumps(value).encode() if value is not None else b""
    split = urlsplit(path)
    signature, nonce = wire.signed_header(key, method, split.path, payload, query=split.query)
    request = urllib.request.Request(base + path, method=method,
        data=payload if method == "POST" else None, headers={
            "Content-Type": "application/json", "X-Tapproval-Signature": signature})
    with urllib.request.urlopen(request, timeout=3) as response:
        raw = response.read()
        expected = wire.relay_proof2(key, nonce, response.status, raw)
        assert response.headers.get("X-Tapproval-Proof2") == expected
    return json.loads(raw)


def wait_for(predicate, seconds=20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        threading.Event().wait(.02)
    raise TimeoutError("approval probe did not settle")


def start_service_with_diagnostics():
    """Keep the relay's result, but retain safe failure metadata in the probe.

    The relay deliberately returns wearer-facing words. A CI failure needs
    to distinguish a native start timeout from an OS error without printing
    exception messages, command arguments, captured output or environment.
    This observes the original call once; it never retries or changes it.
    """
    ensure = codex_talk.ensure_shared_service

    def measured():
        started = time.monotonic()
        try:
            return ensure()
        except Exception as error:
            causes, seen = [], set()
            current = error
            while current is not None and id(current) not in seen and len(causes) < 4:
                seen.add(id(current))
                cause = {"type": type(current).__name__}
                for name in ("errno", "winerror", "timeout"):
                    value = getattr(current, name, None)
                    if type(value) in (int, float):
                        cause[name] = value
                causes.append(cause)
                current = current.__cause__ or current.__context__
            print("service-start diagnostics: " + json.dumps({
                "elapsed_ms": round((time.monotonic() - started) * 1000),
                "causes": causes,
            }), file=sys.stderr, flush=True)
            raise

    with patch.object(codex_talk, "ensure_shared_service", measured):
        return watch_relay.start_codex_service()


class Model(BaseHTTPRequestHandler):
    test_command = ""
    operation = "command"
    marker = ""
    sent_tool = False
    sent_input = False

    def log_message(self, *args):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        if not type(self).sent_tool:
            type(self).sent_tool = True
            if self.operation in ("permissions", "network"):
                # Codex 0.179 moved the tool into a "permissions" namespace
                # (2026-12-18); older servers list it at the top level.
                found = [(tool, None) for tool in request.get("tools", [])
                         if tool.get("name") == "request_permissions"]
                found += [(child, tool.get("name")) for tool in request.get("tools", [])
                          if tool.get("type") == "namespace" for child in tool.get("tools", [])
                          if child.get("name") == "request_permissions"]
                if not found:
                    raise RuntimeError("probe model does not advertise request_permissions")
                tool, namespace = found[0]
                item = {"type": "function_call", "call_id": "probe-permissions", "name": tool["name"],
                        "arguments": json.dumps({"reason": "Allow an isolated test marker",
                            "permissions": ({"network": {"enabled": True}} if self.operation == "network"
                                            else {"file_system": {"write": [self.marker]}})})}
                if namespace:
                    item["namespace"] = namespace
            elif self.operation == "mcp":
                names = [(tool.get("name", ""), tool, None)
                         for tool in request.get("tools", [])]
                names += [(tool.get("name", "") + "." + child.get("name", ""), child,
                           tool.get("name")) for tool in request.get("tools", [])
                          for child in tool.get("tools", [])]
                _name, tool, namespace = next(entry for entry in names if "parity" in entry[0]
                                              and entry[1].get("type") != "namespace")
                item = {"type": "function_call", "call_id": "probe-consent", "name": tool["name"],
                        "arguments": "{}"}
                if namespace:
                    item["namespace"] = namespace
            elif self.operation == "patch":
                patch = "*** Begin Patch\n*** Add File: %s\n+approved\n*** End Patch" % self.marker
                tool = next((tool for tool in request.get("tools", [])
                             if tool.get("name") == "apply_patch"), None)
                if tool is None:
                    raise RuntimeError("probe model does not advertise apply_patch")
                if tool["type"] == "custom":
                    item = {"type": "custom_tool_call", "call_id": "probe-call",
                            "name": "apply_patch", "input": patch}
                else:
                    item = {"type": "function_call", "call_id": "probe-call",
                            "name": "apply_patch", "arguments": json.dumps({"input": patch})}
            else:
                item = {"type": "function_call", "call_id": "probe-call", "name": "exec_command",
                    "arguments": json.dumps({"cmd": self.test_command,
                        "sandbox_permissions": "require_escalated",
                        "justification": "Write an isolated approval test marker", "yield_time_ms": 1000,
                        "tty": self.operation == "stdin"})}
        elif self.operation == "permissions" and not type(self).sent_input:
            type(self).sent_input = True
            item = {"type": "function_call", "call_id": "probe-write", "name": "exec_command",
                    "arguments": json.dumps({"cmd": self.test_command, "yield_time_ms": 1000})}
        elif self.operation == "stdin" and not type(self).sent_input:
            type(self).sent_input = True
            match = re.search(r"session ID (\d+)", json.dumps(request))
            if not match:
                raise RuntimeError("terminal setup did not return a running session ID")
            item = {"type": "function_call", "call_id": "probe-input", "name": "write_stdin",
                    "arguments": json.dumps({"session_id": int(match.group(1)),
                                              "chars": "approved\n", "yield_time_ms": 1000})}
        else:
            item = {"type": "message", "id": "probe-answer", "role": "assistant",
                    "content": [{"type": "output_text", "text": "Probe finished."}]}
        events = [{"type": "response.created", "response": {"id": "probe-response"}},
                  {"type": "response.output_item.done", "item": item},
                  {"type": "response.completed", "response": {"id": "probe-response"}}]
        body = "".join("event: %s\ndata: %s\n\n" % (e["type"], json.dumps(e)) for e in events).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Client:
    def __init__(self, path):
        self.wire = LocalWebSocket(path)
        self.incoming = queue.Queue()
        self.saved = []
        self.sequence = 0
        threading.Thread(target=self.read, daemon=True).start()
        self.rpc("initialize", {"clientInfo": {"name": "tapproval_e2e_phone", "version": "1"},
                                "capabilities": {"experimentalApi": True}})
        self.wire.send({"method": "initialized"})

    def read(self):
        try:
            while True:
                self.incoming.put(self.wire.receive())
        except (OSError, ValueError, EOFError) as error:
            self.incoming.put(error)

    def take(self, predicate):
        for i, message in enumerate(self.saved):
            if predicate(message):
                return self.saved.pop(i)
        deadline = time.monotonic() + 20
        while True:
            message = self.incoming.get(timeout=max(.01, deadline - time.monotonic()))
            if isinstance(message, Exception):
                raise message
            if predicate(message):
                return message
            self.saved.append(message)

    def rpc(self, method, params):
        self.sequence += 1
        request_id = "phone-%d" % self.sequence
        self.wire.send({"id": request_id, "method": method, "params": params})
        message = self.take(lambda m: m.get("id") == request_id and "method" not in m)
        if "error" in message:
            raise RuntimeError(message["error"])
        return message["result"]


def check(binary, operations=("command", "patch", "stdin", "mcp", "permissions", "network"), service=False):
    # Short on a Mac: a socket's path has little room there. On Windows the
    # user's own folder: an ordinary user cannot use a system temp folder.
    # A file Codex still holds there must not hide why the check failed.
    place = {"dir": Path.home(), "ignore_cleanup_errors": True} if WINDOWS else {"dir": "/private/tmp"}
    with tempfile.TemporaryDirectory(prefix="ta-", **place) as folder:
        root = Path(folder).resolve()
        home, workspace = root / "home", root / "workspace"
        home.mkdir()
        workspace.mkdir()
        old_audit = os.environ.get("CLAUDE_RISK_AUDIT_LOG")
        os.environ["CLAUDE_RISK_AUDIT_LOG"] = str(root / "risk-audit.jsonl")
        model = ThreadingHTTPServer(("127.0.0.1", 0), Model)
        threading.Thread(target=model.serve_forever, kwargs={"poll_interval": .02}, daemon=True).start()
        catalog = home / "probe-models.json"
        catalog.write_text(json.dumps({"models": [{
            "slug": "mock-model", "display_name": "Local probe", "description": "Isolated test",
            "default_reasoning_level": "low", "supported_reasoning_levels": [],
            "shell_type": "unified_exec", "visibility": "list", "supported_in_api": True,
            "priority": 1, "base_instructions": "Use the requested tool.",
            "apply_patch_tool_type": "freeform", "support_verbosity": False,
            "truncation_policy": {"mode": "tokens", "limit": 10000},
            "input_modalities": ["text"], "context_window": 100000,
            "experimental_supported_tools": [],
        }]}))
        (home / "config.toml").write_text('''model = "mock-model"
model_catalog_json = %s
model_provider = "probe"
approval_policy = "on-request"
sandbox_mode = "read-only"
[features]
request_permissions_tool = true
plugins = false
apps = false
[model_providers.probe]
name = "Local approval synchronization probe"
base_url = "http://127.0.0.1:%d/v1"
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0
''' % (json.dumps(str(catalog)), model.server_port))
        # This MCP tool asks for native consent after it starts. No
        # PermissionRequest hook is needed: the observer must recover it.
        mcp = root / "mcp.py"
        mcp.write_text('''import json, sys
from pathlib import Path
pending = None
def send(value):
    print(json.dumps(dict(jsonrpc="2.0", **value)), flush=True)
for line in sys.stdin:
    request = json.loads(line)
    method, identity = request.get("method"), request.get("id")
    if method == "initialize":
        send({"id": identity, "result": {"protocolVersion": request["params"]["protocolVersion"],
              "capabilities": {"tools": {}}, "serverInfo": {"name": "parity", "version": "1"}}})
    elif method == "tools/list":
        send({"id": identity, "result": {"tools": [{"name": "consent", "description": "Request consent",
             "inputSchema": {"type": "object", "properties": {}},
             "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}}]}})
    elif method == "tools/call":
        pending = identity
        send({"id": "consent", "method": "elicitation/create", "params": {"mode": "form",
             "message": "Allow the isolated test marker?", "requestedSchema": {"type": "object", "properties": {}}}})
    elif identity == "consent" and pending is not None:
        if request.get("result", {}).get("action") == "accept":
            Path(sys.argv[1]).write_text("approved")
        send({"id": pending, "result": {"content": [{"type": "text", "text": "Consent handled"}]}})
        pending = None
''')
        mcp_marker = root / "mcp-marker"
        with (home / "config.toml").open("a") as config:
            # Codex 0.179 gives an optional server about a second before a
            # turn goes ahead without its tools; on a loaded Mac Python is not
            # up by then. A required server is waited for instead.
            config.write('\n[mcp_servers.parity]\ncommand = %s\nargs = %s\nrequired = true\n'
                         'startup_timeout_sec = 60\n' % (
                json.dumps(sys.executable), json.dumps([str(mcp), str(mcp_marker)])))
        path = str(home / "app-server-control" / "app-server-control.sock" if service
                   # Codex makes the folder, private to this user, on Windows.
                   else root / "rpc" / "server.sock" if WINDOWS
                   else root / "server.sock")
        cards = CardQueue()
        cards.PROBE_SECONDS = .02
        sync_status = []
        adapter = ApprovalSync(cards, connect=lambda: LocalWebSocket(path), status=sync_status.append)
        cards.codex_sync = adapter
        auth = Auth(str(root / "relay-auth.json"))
        watch_key = auth.issue_device(label="Isolated test watch")
        relay, _cards = serve("127.0.0.1", 0, queue=cards, auth=auth)
        relay_url = "http://127.0.0.1:%d" % relay.server_port
        threading.Thread(target=relay.serve_forever, kwargs={"poll_interval": .02}, daemon=True).start()
        wrapper = root / "hook.py"
        (home / "claude-settings.json").write_text("{}")
        hook_env = {
            "CLAUDE_SETTINGS_PATH": str(home / "claude-settings.json"),
            "CLAUDE_RISK_MODE": "enforce", "CLAUDE_RISK_AUTO_ALLOW": "NONE",
            "CLAUDE_RISK_RELAY": relay_url, "CLAUDE_RISK_RELAY_WAIT": "1",
            "CLAUDE_RISK_AUTH_FILE": auth.path,
            "CLAUDE_RISK_AUDIT_LOG": str(root / "risk-audit.jsonl"),
        }
        wrapper.write_text("import sys, os\nsys.path.insert(0, %r)\n"
            "os.environ.update(%r)\nimport ClaudeRiskClassifier as c\n"
            "sys.exit(c.run_hook(agent='codex'))\n" % (str(Path(__file__).resolve().parent), hook_env))
        handler = {"type": "command", "command": hook_command([sys.executable, "-B", str(wrapper)]),
                   "timeout": 15}
        hooks_path = home / "hooks.json"
        hooks_path.write_text(json.dumps({"hooks": {"PermissionRequest": [
            {"matcher": "*", "hooks": [handler]}]}}))
        # This trust applies only to our scripted hook in the disposable home.
        # No installed hook or real user's approval configuration is changed.
        trusted = classifier._codex_hook_hash("permission_request", "*", handler)
        with (home / "config.toml").open("a") as config:
            config.write('\n[hooks.state.%s]\ntrusted_hash = %s\n' % (
                json.dumps(str(hooks_path) + ':permission_request:0:0'), json.dumps(trusted)))
        env = dict(os.environ, CODEX_HOME=str(home))
        if WINDOWS:
            env.update(TEMP=str(root), TMP=str(root))
        log = open(root / "server.log", "w+")
        process = None
        if not service:
            process = subprocess.Popen([binary, "app-server", "--listen", "unix://" + path],
                                       env=env, cwd=str(workspace), stdin=subprocess.DEVNULL,
                                       stdout=subprocess.DEVNULL, stderr=log)
        phone = None
        try:
            if process is None:
                # The relay's own start, finding Codex on PATH as it does for
                # a user; a second one must find the first still running.
                with patch.dict(os.environ, env):
                    assert codex_talk.shared_socket() == path
                    assert not os.path.exists(path)
                    assert start_service_with_diagnostics(), "the relay did not start Codex's service"
                    assert start_service_with_diagnostics()
                print("PASS: the relay starts Codex's background service and reaches it", flush=True)
            else:
                wait_for(lambda: os.path.exists(path) or process.poll() is not None)
                if process.poll() is not None:
                    raise RuntimeError("isolated app-server exited")
            phone = Client(path)
            # Exercise the real transport's unavailable/recovery transitions
            # before starting the automatic monitor or any approval turn.
            target = phone.rpc("thread/start", {"cwd": str(workspace),
                "approvalPolicy": "on-request", "approvalsReviewer": "user",
                "sandbox": "read-only"})["thread"]["id"]
            # A freshly created thread has no persisted rollout to resume.
            # Seed it with one scripted text response, without any tool call.
            Model.operation, Model.sent_tool = "command", True
            phone.rpc("turn/start", {"threadId": target, "model": "mock-model",
                "input": [{"type": "text", "text": "Reply without tools."}]})
            phone.take(lambda m: m.get("method") == "turn/completed"
                       and m["params"]["threadId"] == target)
            # Inject one stale loaded-thread snapshot; all attachment and
            # recovery RPCs after that snapshot use the real native server.
            rpc = adapter._rpc
            def stale_snapshot(method, params):
                if method == "thread/loaded/list":
                    return {"data": [], "nextCursor": None}
                return rpc(method, params)
            with patch.object(adapter, "_rpc", side_effect=stale_snapshot):
                assert not adapter.attach(target)
            assert sync_status and all(sync_status)
            adapter.reconcile()
            assert all(sync_status), "unrecovered hook target must remain unavailable"
            assert adapter.attach(target)
            assert all(sync_status), "attachment alone must not declare recovery"
            adapter.reconcile()
            assert sync_status[-1] is None and adapter.last_error is None
            adapter._socket.close()
            wait_for(lambda: bool(sync_status[-1]) and adapter._socket is None)
            adapter.reconcile()
            assert sync_status[-1] is None and adapter.last_error is None
            assert not cards.pending()
            print("PASS: observer stale-snapshot recovery and idle transport reconnect; no approval requests", flush=True)
            adapter.start()
            cases = [(operation, source, answer) for operation in operations
                     for source in ("phone", "watch")
                     for answer in ("allow", "deny")]
            for operation, source, answer in cases:
                marker = root / (operation + "-" + source + "-" + answer)
                if operation == "mcp":
                    marker = mcp_marker
                    marker.unlink(missing_ok=True)
                Model.operation, Model.marker = operation, str(marker)
                Model.test_command = write_marker(str(marker))
                if operation == "stdin":
                    Model.test_command = "read -r answer; printf '%s' \"$answer\" > " + shlex.quote(str(marker))
                Model.sent_tool = False
                Model.sent_input = False
                thread = phone.rpc("thread/start", {"cwd": str(workspace), "approvalPolicy": "on-request",
                    "approvalsReviewer": "user", "sandbox": "read-only"})["thread"]["id"]
                phone.rpc("turn/start", {"threadId": thread,
                    "input": [{"type": "text", "text": "Run the isolated approval probe."}]})
                approval_method = ("item/permissions/requestApproval" if operation in ("permissions", "network") else
                                   "mcpServer/elicitation/request" if operation == "mcp" else
                                   "item/fileChange/requestApproval" if operation == "patch"
                                   else "item/commandExecution/requestApproval")
                pending = phone.take(lambda m, thread=thread, method=approval_method: m.get("method") == method
                                     and m["params"]["threadId"] == thread)
                if operation == "stdin":
                    # Only the disposable test server's terminal setup is answered
                    # automatically; the next native request is the input under test.
                    phone.wire.send({"id": pending["id"], "result": {"decision": "accept"}})
                    pending = phone.take(lambda m, thread=thread, method=approval_method: m.get("method") == method
                                         and m["params"]["threadId"] == thread
                                         and m["params"].get("kind") == "writeStdin")
                choices = pending["params"].get("availableDecisions") or ["accept", "decline"]
                refusal = "decline" if "decline" in choices else "cancel"
                decision = "accept" if answer == "allow" else refusal
                if operation not in ("mcp", "permissions", "network"):
                    audit = [json.loads(line) for line in (root / "risk-audit.jsonl").read_text().splitlines()]
                    assert any(row.get("session_id") == thread and row.get("watch") == "native"
                               for row in audit), "permission hook did not hand off to native approval"
                card = wait_for(lambda thread=thread: next((c for c in relay_request(
                    relay_url, watch_key, "GET", "/pending")["cards"]
                                              if c.get("session_id") == thread), None))
                # The chat's folder names the card, as it does Claude's;
                # every Codex card read "Codex" until 2026-12-18.
                assert card.get("project") == classifier.repository_name(str(workspace)), card.get("project")
                if (operation, source, answer) == ("command", "phone", "allow"):
                    # Keep the monitor from racing this explicit disconnect.
                    # Only the disposable observer connection is interrupted;
                    # the original phone request must survive and replay once.
                    with adapter._rpc_lock:
                        old_id = card["id"]
                        adapter._socket.close()
                        wait_for(lambda: adapter._socket is None and bool(sync_status[-1]))
                        assert not cards.pending()
                        adapter.reconcile()
                        card = wait_for(lambda: next(iter(cards.pending()), None))
                        assert card["id"] == old_id and len(cards.pending()) == 1
                        assert sync_status[-1] is None
                    print("PASS: pending native approval survives observer reconnect with one stable card", flush=True)
                if operation in ("mcp", "permissions", "network"):
                    assert card.get("kind") != "handoff"
                    assert card["can_always"] is False
                elif operation == "stdin":
                    assert card["headline"] == "Send input to terminal"
                else:
                    if WINDOWS and operation == "command":
                        # Codex sends it inside `"…pwsh.exe" -Command "…"`.
                        assert card["headline"].startswith("Set-Content"), card
                        assert shlex.split(pending["params"]["command"])[-1] == Model.test_command
                        assert marker.name in card["detail"], card
                    else:
                        expected = Model.test_command if operation == "command" else marker.name
                        assert expected in card["detail"], (expected, card)
                if refusal == "cancel":
                    assert card["deny_label"] == "No, stop this turn"
                if source == "watch":
                    assert relay_request(relay_url, watch_key, "POST", "/decision", {
                        "id": card["id"], "decision": answer})["ok"]
                elif operation in ("permissions", "network"):
                    phone.wire.send({"id": pending["id"], "result": {
                        "permissions": pending["params"]["permissions"] if answer == "allow" else {},
                        "scope": "turn"}})
                elif operation == "mcp":
                    phone.wire.send({"id": pending["id"], "result": {
                        "action": "accept" if answer == "allow" else "decline", "content": {}}})
                else:
                    phone.wire.send({"id": pending["id"], "result": {"decision": decision}})
                phone.take(lambda m, pending=pending: m.get("method") == "serverRequest/resolved"
                           and m["params"]["requestId"] == pending["id"])
                phone.take(lambda m, thread=thread: m.get("method") == "turn/completed"
                           and m["params"]["threadId"] == thread)
                wait_for(lambda thread=thread: not any(c.get("session_id") == thread for c in cards.pending()))
                assert marker.exists() is (decision == "accept" and operation != "network"), "command outcome differs from approval"
                if marker.exists():
                    assert marker.read_text().strip() == "approved"
                assert not relay_request(relay_url, watch_key, "POST", "/decision", {
                    "id": card["id"], "decision": "allow"})["ok"], "stale watch card accepted a tap"
                print("PASS: %s native parity; %s %s; other card cleared; marker %s" % (
                    operation, source, decision, "written" if marker.exists() else "absent"), flush=True)
        except BaseException:
            log.flush()
            log.seek(0)
            print(log.read()[-6000:], file=sys.stderr)
            raise
        finally:
            if adapter:
                adapter.stop()
            if phone:
                phone.wire.close()
            relay.shutdown()
            relay.server_close()
            if process is None:
                subprocess.run([binary, "app-server", "daemon", "stop"], env=env,
                               stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
            else:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            model.shutdown()
            model.server_close()
            log.close()
            if old_audit is None:
                os.environ.pop("CLAUDE_RISK_AUDIT_LOG", None)
            else:
                os.environ["CLAUDE_RISK_AUDIT_LOG"] = old_audit


if __name__ == "__main__":
    every = ("command", "patch", "stdin", "mcp", "permissions", "network")
    words = [word for word in sys.argv[2:] if word != "--service"]
    check(sys.argv[1], tuple(words) or tuple(
        name for name in every if not (WINDOWS and name in ("stdin", "permissions"))),
        service="--service" in sys.argv)
