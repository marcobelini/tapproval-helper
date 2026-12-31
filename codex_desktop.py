"""Opt-in Desktop stdio connection to the phone's shared Codex owner.

Desktop initialization and approvals pass through unchanged. Its startup
defaults and app-tool binding travel with its own thread requests instead
of creating another process that competes for the thread's writer lock.
"""
from __future__ import annotations

import copy
import json
import math
import os
import plistlib
import re
import select
import shlex
import stat
import subprocess
import sys
import threading
from pathlib import Path

import tapproval_host as host


def _diagnostic(line):
    """Keep native startup and exit codes independent of the adapter's log."""
    stream = sys.stderr
    if stream is None:
        return  # The native stdio connection must never carry diagnostics.
    try:
        print(line, file=stream)
    except (OSError, ValueError):
        pass


def codex_home():
    return Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex").resolve()


def _private_directory(path):
    info = path.lstat()
    return (stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and info.st_mode & 0o077 == 0)


def desktop_sockets():
    """Only live, same-user endpoints explicitly created by this adapter."""
    if host.native_windows():
        return []
    root = codex_home() / "tapproval-desktop"
    found = []
    try:
        if not _private_directory(root):
            return []
        for folder in sorted(root.glob("s-*"))[:32]:
            try:
                if not _private_directory(folder):
                    continue
                record = folder / "owner.json"
                info = record.lstat()
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or info.st_mode & 0o077 or info.st_size > 1024):
                    continue
                owner = json.loads(record.read_text())
                if (not isinstance(owner, dict) or type(owner.get("pid")) is not int
                        or not 0 < owner["pid"] < 2 ** 31
                        or owner.get("home") != str(codex_home())):
                    continue
                os.kill(owner["pid"], 0)
                lease = folder / "live.lock"
                info = lease.lstat()
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or info.st_mode & 0o077):
                    continue
                descriptor = os.open(lease, os.O_RDWR)
                try:
                    if host.try_lock(descriptor):
                        host.unlock(descriptor)
                        continue  # A dead wrapper must not expose an orphan server.
                finally:
                    os.close(descriptor)
                path = folder / "rpc.sock"
                info = path.lstat()
                if stat.S_ISLNK(info.st_mode):
                    # Codex can shorten a Unix endpoint with an alias into
                    # its own private socket directory. Validate that target,
                    # not merely an arbitrary symlink in our registry.
                    target = path.resolve(strict=True)
                    if info.st_uid != os.getuid() or not _private_directory(target.parent):
                        continue
                    info = target.lstat()
                if stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid():
                    found.append(str(path))
            except (OSError, ValueError, TypeError):
                continue
    except OSError:
        pass
    return found


def server_sockets():
    default = str(codex_home() / "app-server-control" / "app-server-control.sock")
    return desktop_sockets() + [default]


def bridge_args(args):
    """Intercept only ordinary app-server starts; preserve all other CLI uses."""
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in ("-c", "--config", "--enable", "--disable"):
            index += 2
        elif arg.startswith(("--config=", "--enable=", "--disable=")):
            index += 1
        else:
            break
    if index >= len(args) or args[index] != "app-server":
        return False
    tail = args[index + 1:]
    if tail and not tail[0].startswith("-"):
        return False
    for offset, arg in enumerate(tail):
        if arg in ("--print-startup-config", "--startup-sign-out", "--help", "-h"):
            return False
        if arg == "--listen" and (offset + 1 == len(tail) or tail[offset + 1] != "stdio://"):
            return False
        if arg.startswith("--listen=") and arg != "--listen=stdio://":
            return False
    return True


def _config_key(key):
    """Dotted CLI keys, including quoted plugin names, without a TOML dependency."""
    parts = []
    while key:
        match = re.match(r'''(?:"(?:[^"\\]|\\.)*"|'[^']*'|[A-Za-z0-9_@/-]+)(?=\.|$)''', key)
        if not match:
            raise ValueError("Codex shared connection cannot translate a Desktop config key")
        part = match[0]
        parts.append(json.loads(part) if part.startswith('"') else part.strip("'"))
        key = key[len(part):]
        if key:
            key = key[1:]
            if not key:
                raise ValueError("Codex shared connection cannot translate a Desktop config key")
    if not parts:
        raise ValueError("Codex shared connection cannot translate a Desktop config key")
    return parts


_BARE_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_.:/@+-]*\Z")


def _config_value(text):
    # Desktop currently supplies booleans. Also retain ordinary JSON/TOML
    # scalar/array overrides; refuse richer TOML instead of silently losing
    # a setting or starting a private server behind the phone's back.
    if text.startswith("'") and text.endswith("'") and "'" not in text[1:-1]:
        return text[1:-1]
    try:
        value = json.loads(text)
    except ValueError as error:
        # Codex's own `-c` takes a value TOML cannot read as a plain
        # string (`-c model=o3`); refusing it ended the whole Desktop
        # connection (2026-11-09 review). Only a bare word, and never one
        # TOML reads as a number: anything richer is still refused.
        if _BARE_WORD.match(text) and text.lower().lstrip("+-") not in ("inf", "nan"):
            return text
        raise ValueError("Codex shared connection cannot translate a Desktop config value") from error
    def valid(item):
        if isinstance(item, list):
            return all(valid(part) for part in item)
        return (isinstance(item, (str, bool, int)) or
                isinstance(item, float) and math.isfinite(item))
    if not valid(value):
        raise ValueError("Codex shared connection cannot translate a Desktop config value")
    return value


# What Desktop hands its own server for app tools; carried per thread, never
# into the long-lived shared service.
DESKTOP_BINDINGS = ("CODEX_APP_TOOLS_PIPE_PATH", "CODEX_MCP_NODE_PATH",
                    "CODEX_BROWSER_USE_NODE_PATH", "CODEX_ELECTRON_RESOURCES_PATH")


def shared_overrides(args, env):
    """Translate Desktop CLI defaults into native per-thread JSON config.

    A managed server cannot inherit Desktop's pipe environment. Carry only
    the app's existing tool-runtime variables with the enabled app-tools
    server; do not copy arbitrary environment values or global config.
    """
    config = {}
    index = 0
    while index < len(args):
        arg = args[index]
        index += 1
        if arg in ("app-server", "--analytics-default-enabled", "--stdio", "--listen=stdio://"):
            continue
        if arg == "--listen" and index < len(args) and args[index] == "stdio://":
            index += 1
            continue
        if arg in ("-c", "--config", "--enable", "--disable"):
            if index >= len(args):
                raise ValueError("Codex shared connection is missing a Desktop option value")
            value = args[index]
            index += 1
            value = ("features." + value + "=" + ("true" if arg == "--enable" else "false")
                     if arg in ("--enable", "--disable") else value)
        elif arg.startswith(("--config=", "--enable=", "--disable=")):
            option, value = arg.split("=", 1)
            if option != "--config":
                value = "features." + value + "=" + ("true" if option == "--enable" else "false")
        else:
            raise ValueError("Codex shared connection cannot apply this Desktop startup option")
        if "=" not in value:
            raise ValueError("Codex shared connection is missing a Desktop config value")
        key, value = value.split("=", 1)
        parts = _config_key(key.strip())
        current = config
        for part in parts[:-1]:
            current = current.setdefault(part, {})
            if not isinstance(current, dict):
                raise ValueError("Codex shared connection has conflicting Desktop config keys")
        current[parts[-1]] = _config_value(value.strip())
    bindings = {key: env[key] for key in DESKTOP_BINDINGS + ("CODEX_CLI_PATH",)
                if env.get(key)}
    plugins = config.get("plugins", {})
    if not isinstance(plugins, dict):
        raise ValueError("Codex shared connection has invalid Desktop plugin defaults")
    servers = [config.get("mcp_servers", {})]
    servers += [plugin.get("mcp_servers", {}) for plugin in plugins.values()
                if isinstance(plugin, dict)]
    for entries in servers:
        server = entries.get("codex_app") if isinstance(entries, dict) else None
        if isinstance(server, dict) and server.get("enabled") is True:
            existing = server.setdefault("env", {})
            if not isinstance(existing, dict):
                raise ValueError("Codex shared connection has invalid Desktop app-tool bindings")
            existing.update(bindings)
    return config


def thread_request(message, overrides):
    """Defaults on this Desktop connection, with explicit request settings winning."""
    if not overrides or message.get("method") not in ("thread/start", "thread/resume", "thread/fork"):
        return message
    params = message.get("params")
    if (not isinstance(params, dict) or
            params.get("config") is not None and not isinstance(params["config"], dict)):
        raise ValueError("Invalid Desktop thread configuration on shared connection")
    def merge(low, high):
        result = copy.deepcopy(low)
        for key, value in high.items():
            result[key] = (merge(result[key], value)
                           if isinstance(result.get(key), dict) and isinstance(value, dict)
                           else copy.deepcopy(value))
        return result
    # Native versions differ on precedence when a dotted explicit key and
    # a nested startup default address the same setting. Send one nested
    # representation so an older managed owner cannot keep the default.
    explicit = {}
    for key, value in (params.get("config") or {}).items():
        if not isinstance(key, str):
            raise ValueError("Invalid Desktop thread configuration key")
        parts = _config_key(key) if "." in key else [key]
        entry = copy.deepcopy(value)
        for part in reversed(parts):
            entry = {part: entry}
        explicit = merge(explicit, entry)
    return dict(message, params=dict(params, config=merge(overrides, explicit)))


def proxy_stdio(path, overrides=None):
    """One shared owner, preserving framing and the connection's thread defaults."""
    from codex_approvals import LocalWebSocket
    limit = 16 * 1024 * 1024
    try:
        wire = LocalWebSocket(path, max_message=limit)
    except (OSError, ValueError) as error:
        raise NotJoined(error) from error
    done = threading.Event()
    failed = threading.Event()
    written = threading.Lock()
    def read():
        try:
            while not done.is_set():
                message = wire.receive()
                with written:
                    sys.stdout.buffer.write(json.dumps(message, ensure_ascii=False).encode() + b"\n")
                    sys.stdout.buffer.flush()
        except (OSError, EOFError, ValueError):
            if not done.is_set():
                failed.set()
            done.set()
    def refuse(message, error):
        # One request Desktop sent that cannot be carried is refused alone;
        # raising here ended the whole Desktop connection (2026-11-09
        # review). A notification has no id and nobody to tell.
        if "id" not in message:
            return
        answer = {"id": message["id"], "error": {"code": -32602, "message": str(error)}}
        with written:
            sys.stdout.buffer.write(json.dumps(answer, ensure_ascii=False).encode() + b"\n")
            sys.stdout.buffer.flush()
    reader = threading.Thread(target=read, name="desktop-stdio", daemon=True)
    reader.start()
    buffered = b""
    try:
        while not done.is_set():
            if not select.select([sys.stdin], [], [], .25)[0]:
                continue
            chunk = os.read(sys.stdin.fileno(), 65536)
            if not chunk:
                return 1 if buffered.strip() else 0
            buffered += chunk
            while b"\n" in buffered:
                line, buffered = buffered.split(b"\n", 1)
                if len(line) > limit:
                    raise ValueError("oversized Desktop message")
                if line.strip():
                    message = json.loads(line)
                    if not isinstance(message, dict):
                        raise ValueError("expected Desktop JSON-RPC object")
                    try:
                        outgoing = thread_request(message, overrides)
                    except ValueError as error:
                        refuse(message, error)
                        continue
                    wire.send(outgoing)
            if len(buffered) > limit:
                raise ValueError("oversized Desktop message")
        return 1 if failed.is_set() else 0
    finally:
        done.set()
        wire.close()
        reader.join(timeout=2)


class NotJoined(Exception):
    """The shared engine could not be reached before Desktop sent anything."""


def own_engine(cli, args, env, why):
    """Start the app's own Codex engine, as a launch without Tapproval does.

    Since every launch of the ChatGPT app comes through here (2026-11-27),
    a refusal would leave the app with no Codex at all. The chat then
    cannot ask on the watch, which is today's state for a plain launch,
    so it is said once on stderr and nothing else changes."""
    _diagnostic("Tapproval Desktop adapter: %s. Starting the app's own Codex, so "
                "its questions stay on this computer and the phone." % why)
    os.execve(cli, [cli, *args], env)


# Interactive CLI starts with overrides can select a private server, just as
# Desktop does. Use the CLI's own --remote transport so the existing approval
# observer sees the same native owner. Never rewrite a caller-selected route.
_TERMINAL_VALUE_OPTIONS = {
    '-c', '--config', '--enable', '--disable', '-m', '--model', '-p', '--profile',
    '-s', '--sandbox', '-a', '--ask-for-approval', '-C', '--cd', '--add-dir',
    '-i', '--image', '--local-provider',
}
_TERMINAL_FLAGS = {
    '--oss', '--approve-for-me', '--dangerously-bypass-approvals-and-sandbox',
    '--dangerously-bypass-hook-trust', '--search', '--no-alt-screen',
    '--strict-config', '--worktree', '--last', '--all', '--include-non-interactive',
}
_TERMINAL_OTHER_COMMANDS = {
    'exec', 'e', 'review', 'login', 'logout', 'mcp', 'plugin', 'app-server',
    'remote-control', 'app', 'completion', 'update', 'doctor', 'sandbox', 'debug',
    'apply', 'queue', 'archive', 'delete', 'migrate-rollouts', 'migrate-nfs-db',
    'unarchive', 'cloud', 'exec-server', 'features', 'help',
}


def terminal_option_offset(args):
    """Insertion point before literal input, or None for a passthrough call."""
    index, first_position = 0, True
    while index < len(args):
        arg = args[index]
        if arg == '--':
            break  # Every remaining token is literal positional input.
        name, equal, value = arg.partition('=')
        if name in _TERMINAL_VALUE_OPTIONS:
            if equal:
                if not value:
                    return None
                index += 1
            else:
                if index + 1 >= len(args):
                    return None
                index += 2
            continue
        if len(arg) > 2 and arg[:2] in {'-c', '-m', '-p', '-s', '-a', '-C', '-i'}:
            index += 1
            continue
        if arg.startswith('-'):
            # Includes explicit --remote/--no-daemon, cloud/auth options,
            # help/version and future options whose value rules we do not know.
            if arg not in _TERMINAL_FLAGS:
                return None
        elif first_position:
            if arg in _TERMINAL_OTHER_COMMANDS:
                return None
            first_position = False
        index += 1
    return index


def shared_terminal_args(cli, args, env):
    """Join only a real local TUI; keep native settings and fallback behavior."""
    if host.native_windows() or not sys.stdin.isatty() or not sys.stdout.isatty():
        return args
    offset = terminal_option_offset(args)
    if offset is None:
        return args
    try:
        help_result = subprocess.run([cli, '--help'], env=env, capture_output=True,
                                     text=True, timeout=5)
        if help_result.returncode or not re.search(r'(?m)^\s+--remote\s', help_result.stdout):
            return args
        from codex_talk import _shared_client, shared_socket
        service_env = {key: value for key, value in env.items() if key not in DESKTOP_BINDINGS}
        client = _shared_client(binary=cli, env=service_env)
        client.close()
        return args[:offset] + ['--remote', 'unix://' + shared_socket()] + args[offset:]
    except (OSError, ValueError, EOFError, subprocess.SubprocessError) as error:
        _diagnostic('Tapproval terminal connection unavailable: %s. Starting Codex normally; '
                    'this chat may not ask on the watch.' % error)
        return args


def run(cli, args):
    """Join the phone's owner; never spawn a competing Desktop app-server.

    Anything that stops the join before Desktop's first message falls back
    to the app's own engine (own_engine). Once messages flow, a failure
    ends this connection as before: Desktop restarts its engine, and the
    next start falls back if the shared one is still out of reach."""
    cli = str(Path(cli).resolve(strict=True))
    env = dict(os.environ)
    # Child tools must resolve the real CLI rather than recurse into the adapter.
    env.pop("TAPPROVAL_CODEX_REAL_CLI", None)
    env["CODEX_CLI_PATH"] = cli
    env["CODEX_APP_RUNTIME_CLI_PATH"] = cli
    if not bridge_args(args):
        return subprocess.call([cli, *shared_terminal_args(cli, args, env)], env=env)
    try:
        if host.native_windows():
            raise ValueError("The Desktop socket adapter currently requires a POSIX host")
        overrides = shared_overrides(args, env)
        from codex_talk import _shared_client, shared_socket
        # Should this start the shared service, the service outlives this
        # Desktop and serves the phone and the watch: it gets the real CLI and
        # none of this connection's own bindings, which go per thread above
        # and go stale once Desktop quits (2026-11-09 review).
        service_env = {key: value for key, value in env.items() if key not in DESKTOP_BINDINGS}
        client = _shared_client(binary=cli, env=service_env)
        client.close()
        path = shared_socket()
    except Exception as error:  # noqa: BLE001 — nothing sent yet: the app's own engine
        return own_engine(cli, args, env, error)
    # Disconnecting the Desktop closes only its client, never the shared
    # server or a phone/watch turn. No writer ownership needs transferring.
    try:
        return proxy_stdio(path, overrides=overrides)
    except NotJoined as error:
        return own_engine(cli, args, env, error)


def prepare_launcher(cli, app):
    """Prepare reviewable files only. Never quit or launch the active app."""
    if not host.is_mac():
        raise ValueError("The prepared Desktop launcher currently requires macOS")
    cli, app = Path(cli).resolve(strict=True), Path(app).resolve(strict=True)
    if not cli.is_file() or not (app / "Contents/Info.plist").is_file():
        raise ValueError("Select the installed CLI executable and Desktop application")
    root = Path.home() / ".tapproval/data/codex-desktop-launcher"
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    if not _private_directory(root):
        raise ValueError("Desktop launcher directory must be private and owned by this user")
    module = str(Path(__file__).resolve())
    wrapper, launcher = root / "codex", root / "Launch Codex.command"
    common = "%s %s" % (shlex.quote(sys.executable), shlex.quote(module))
    real = shlex.quote(str(cli))
    contents = {
        # With Python or this file gone, the app still gets its own Codex:
        # every launch comes through here (keep_every_launch).
        wrapper: ('#!/bin/sh\nexport TAPPROVAL_CODEX_REAL_CLI=%s\n'
                  'if [ -x %s ] && [ -f %s ]; then exec %s "$@"; fi\n'
                  'exec %s "$@"\n'
                  % (real, shlex.quote(sys.executable), shlex.quote(module), common, real)),
        launcher: ("#!/bin/sh\nexport CODEX_CLI_PATH=%s\nexport TAPPROVAL_CODEX_REAL_CLI=%s\n"
                   "exec %s --launch %s\n") % (
                       shlex.quote(str(wrapper)), shlex.quote(str(cli)), common, shlex.quote(str(app))),
    }
    for path, text in contents.items():
        if path.is_symlink():
            raise ValueError("Refusing a symlinked Desktop launcher")
        with path.open("w") as output:
            os.chmod(path, 0o700)
            output.write(text)
    return launcher


def launch(app, cli):
    app = Path(app).resolve(strict=True)
    with (app / "Contents/Info.plist").open("rb") as source:
        executable = app / "Contents/MacOS" / plistlib.load(source)["CFBundleExecutable"]
    running = subprocess.run(["ps", "-axo", "comm="], capture_output=True, text=True, check=True)
    if any(line.strip() == str(executable) for line in running.stdout.splitlines()):
        _diagnostic("Quit Codex, then run this launcher again. No app was stopped.")
        return 2
    wrapper = str(Path.home() / ".tapproval/data/codex-desktop-launcher/codex")
    args = ["open", "--env", "CODEX_CLI_PATH=" + wrapper,
            "--env", "TAPPROVAL_CODEX_REAL_CLI=" + cli]
    if os.environ.get("CODEX_HOME"):
        args += ["--env", "CODEX_HOME=" + os.environ["CODEX_HOME"]]
    return subprocess.call(args + ["-a", str(app)])


#: The ChatGPT app (Codex's desktop app until its 2026 rename) keeps this
#: bundle identifier, and the Codex it runs at this place inside it.
DESKTOP_BUNDLE_ID = "com.openai.codex"
DESKTOP_CLI = "Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
#: What the prepared launcher hands the app, made permanent for the login.
LAUNCH_VARIABLES = ("CODEX_CLI_PATH", "TAPPROVAL_CODEX_REAL_CLI")


def desktop_app(candidates=None):
    """The installed ChatGPT app and the Codex inside it, or None."""
    if candidates is None:
        candidates = [base / name for base in (Path("/Applications"), Path.home() / "Applications")
                      for name in ("ChatGPT.app", "Codex.app")]
    for app in candidates:
        try:
            with (Path(app) / "Contents/Info.plist").open("rb") as source:
                info = plistlib.load(source)
        except (OSError, ValueError):
            continue
        cli = Path(app) / DESKTOP_CLI
        if (isinstance(info, dict) and info.get("CFBundleIdentifier") == DESKTOP_BUNDLE_ID
                and cli.is_file() and os.access(cli, os.X_OK)):
            return Path(app), cli
    return None


def _launchctl(*args):
    """launchctl, for this login's environment. Tests replace this, and a
    test that forgets cannot reach the real login: the relay's main() runs
    in the suite, and its setenv would outlive the run (as crash_report's
    hooks once did)."""
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return ""
    done = subprocess.run(["launchctl", *args], capture_output=True, text=True, timeout=10)
    return done.stdout.strip() if done.returncode == 0 else ""


def launcher_wrapper():
    return str(Path.home() / ".tapproval/data/codex-desktop-launcher/codex")


def installed_copy():
    """True only for Base as installed for this account: this file inside
    the account's own ~/.tapproval (or a Claude Code plugin's copy), with
    HOME the account's real home.

    launchctl's settings belong to the whole login, whatever HOME says. A
    copy run from a test home, a CI checkout or a work folder would hand
    the login a wrapper that is about to vanish, and the next ChatGPT
    launch would find no Codex: e2e_plugin_install.py did exactly that on
    the Mac mini on 2026-11-27."""
    try:
        import pwd
        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
        if Path.home().resolve() != home:
            return False
        here = Path(__file__).resolve().parent
    except (ImportError, KeyError, OSError):
        return False
    return any(here == root or root in here.parents
               for root in (home / ".tapproval", home / ".claude" / "plugins"))


def keep_every_launch(wired, candidates=None):
    """Make every launch of the ChatGPT app join the shared Codex engine.

    In plain words: the prepared launcher's two settings, given to this
    login rather than to one launch, so the Dock, Spotlight and a login
    item open the app the launcher's way too, and its chats can ask on the
    watch (#1010). The app reads them only when it starts, so one already
    open keeps its own engine until it is reopened. If the join fails, the
    adapter starts the app's own engine (own_engine).

    ``wired`` says Codex has Tapproval's hook. Without it, or without the
    app, the settings are taken back if they are ours. A CODEX_CLI_PATH
    someone else set is left alone. Returns a sentence for the relay log
    when something changed or was left alone, else None."""
    if not host.is_mac() or not installed_copy():
        return None
    wrapper = launcher_wrapper()
    current = _launchctl("getenv", "CODEX_CLI_PATH")
    found = desktop_app(candidates) if wired else None
    if found is None:
        if current != wrapper:
            return None
        forget_every_launch()
        return "the ChatGPT app opens with its own Codex again"
    if current and current != wrapper:
        return ("CODEX_CLI_PATH is set to something else, so the ChatGPT app "
                "opens with that, not with Tapproval's connection")
    app, cli = found
    # Written on every start, so an update's wrapper (its fallback among
    # it) reaches a login whose settings are already in place.
    prepare_launcher(str(cli), str(app))
    real = str(cli.resolve())
    if current == wrapper and _launchctl("getenv", "TAPPROVAL_CODEX_REAL_CLI") == real:
        return None
    _launchctl("setenv", "TAPPROVAL_CODEX_REAL_CLI", real)
    _launchctl("setenv", "CODEX_CLI_PATH", wrapper)
    if _launchctl("getenv", "CODEX_CLI_PATH") != wrapper:
        return ("could not give this login Tapproval's connection for the "
                "ChatGPT app, so its chats ask on this computer and the phone only")
    return ("the ChatGPT app now opens with Tapproval's connection, so its "
            "chats can ask on the watch (one already open: reopen it once)")


def forget_every_launch():
    """Take keep_every_launch's settings back, if they are ours. True if so."""
    if not host.is_mac() or _launchctl("getenv", "CODEX_CLI_PATH") != launcher_wrapper():
        return False
    for name in LAUNCH_VARIABLES:
        _launchctl("unsetenv", name)
    return True


def main():
    cli = os.environ.get("TAPPROVAL_CODEX_REAL_CLI")
    if not cli:
        _diagnostic("Set TAPPROVAL_CODEX_REAL_CLI to the installed Codex executable.")
        return 2
    try:
        if sys.argv[1:2] == ["--prepare-launcher"] and len(sys.argv) == 3:
            print(prepare_launcher(cli, sys.argv[2]))
            return 0
        if sys.argv[1:2] == ["--launch"] and len(sys.argv) == 3:
            return launch(sys.argv[2], cli)
        return run(cli, sys.argv[1:])
    except (OSError, ValueError) as error:
        _diagnostic("Tapproval Desktop adapter: %s" % error)
        return 1


if __name__ == "__main__":
    sys.exit(main())
