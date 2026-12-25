#!/usr/bin/env python3
"""The one-line installer, run for real on a computer that lacks what it
needs: GitHub's Linux and Windows machines, thrown away afterwards.

1. Git (and on Windows Python) are hidden. Linux must be told the one line
   to paste, with nothing changed. Windows must get both by itself.
2. The installer runs, downloading this very checkout instead of `main`.
   Tapproval must answer, and the output must say it is ready.
3. The computer must be found on the network: the question a watch asks,
   in multicast DNS, must be answered with this computer's address.
4. Run again, it must still end well. Then the uninstaller takes it out.

It uses Tapproval's real port and this user's real home, so it refuses to
run anywhere but GitHub Actions. Standard library only, Python 3.9.
"""
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

import tapproval_host as host
import relay_network as network
import watch_relay as relay
from e2e_host_roundtrip import FAILURES, check, say

ROOT = os.path.dirname(os.path.abspath(__file__))
WINDOWS = os.name == "nt"
HOME = os.path.expanduser("~")
HEALTH = "http://127.0.0.1:8977/health"
REPO = "https://github.com/marcobelini/tapproval-helper.git"


def script(name, folder):
    """The installer, downloading this checkout."""
    with open(os.path.join(ROOT, name), encoding="utf-8") as handle:
        text = handle.read()
    if text.count(REPO) != 1:
        raise SystemExit("%s no longer names its repository once" % name)
    path = os.path.join(folder, name)
    with open(path, "w", encoding="utf-8-sig" if WINDOWS else "utf-8") as handle:
        handle.write(text.replace(REPO, "file://" + ("/" if WINDOWS else "")
                                  + os.path.join(folder, "repo").replace("\\", "/")))
    return path


def run(path, env):
    if WINDOWS:
        argv, given = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
                       "Get-Content -Raw -Encoding UTF8 '%s' | iex" % path], None
    else:
        with open(path, "rb") as handle:     # as `curl ... | bash` hands it over
            argv, given = ["/bin/bash"], handle.read()
    done = subprocess.run(argv, input=given, env=env, cwd=HOME, timeout=900,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    text = done.stdout.decode("utf-8", "replace")
    say("\n".join("    | " + line for line in text.splitlines()[-40:]))
    return done.returncode, text


def without(names, env):
    """``env`` with no folder on PATH that holds one of these programs."""
    ends = ("", ".exe", ".cmd", ".bat") if WINDOWS else ("",)
    # Windows keeps its own installer, winget, beside the Store's placeholders.
    kept = [folder for folder in env["PATH"].split(os.pathsep)
            if folder and (folder.rstrip("\\").endswith("WindowsApps") or not any(os.path.isfile(os.path.join(folder, name + end))
                                  for name in names for end in ends))]
    return dict(env, PATH=os.pathsep.join(kept))


def with_store_placeholder(folder, env):
    """A fresh PC's "python": it only says where the Store is, and fails."""
    stub = os.path.join(folder, "store")
    os.mkdir(stub)
    for name in ("python.cmd", "python3.cmd"):
        with open(os.path.join(stub, name), "w", encoding="ascii", newline="") as handle:
            handle.write("@echo Python was not found; run without arguments to install"
                         " from the Microsoft Store 1>&2\r\n@exit /b 9009\r\n")
    return dict(env, PATH=stub + os.pathsep + env["PATH"])


def answers():
    try:
        with urllib.request.urlopen(HEALTH, timeout=2) as reply:
            return json.loads(reply.read().decode("utf-8"))
    except (OSError, ValueError):
        return None


def found_on_the_network(seconds=20):
    """The address a watch would read, asked for as a simple client does, on
    the network this computer is on: a Windows PC often has cards of its own
    for Docker or Linux, and Windows may pick one of those by itself."""
    card = (network.lan_ips() or ["0.0.0.0"])[0]
    name = ("_wristtriage", "_tcp", "local")
    ask = struct.pack(">6H", 7, 0, 1, 0, 0, 0) + host._dns_name(name) + struct.pack(">2H", 12, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as wire:
        wire.settimeout(2)
        wire.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        wire.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(card))
        end = time.time() + seconds
        while time.time() < end:
            wire.sendto(ask, (host.MDNS_GROUP, host.MDNS_PORT))
            try:
                packet, _ = wire.recvfrom(9000)
            except OSError:
                continue
            if b"ip=" in packet and b"port=8977" in packet:
                return packet
    return None


def why_not_found(installed):
    """Not found: what this computer and the relay say about it, and on
    Windows whether its firewall is the reason."""
    say("    this computer's address: %s" % network.lan_ips())
    say("    what Tapproval reports: %s" % json.dumps((answers() or {}).get("conditions")))
    for name in ("relay.log",):
        try:
            with open(os.path.join(installed, "logs", name), encoding="utf-8", errors="replace") as handle:
                say("\n".join("    | " + line.rstrip() for line in handle.readlines()[-25:]))
        except OSError as error:
            say("    no %s: %s" % (name, error))
    if WINDOWS:
        rule = ["netsh", "advfirewall", "firewall"]
        subprocess.run(rule + ["add", "rule", "name=tapproval-trial", "dir=in", "action=allow",
                               "protocol=UDP", "localport=5353"], stdout=subprocess.DEVNULL)
        say("    with the firewall opened for it: %s" % ("found" if found_on_the_network(10) else "still not found"))
        subprocess.run(rule + ["delete", "rule", "name=tapproval-trial"], stdout=subprocess.DEVNULL)


def runs_quietly(installed):
    """Windows: the relay runs under pythonw.exe, the program the login file
    starts, so the firewall asks once; and with no console it still writes
    its log, or a failure there would go unseen."""
    pid = relay._relay_pid()
    listed = subprocess.run(["tasklist", "/FI", "PID eq %s" % pid, "/FO", "CSV", "/NH"],
                            capture_output=True, text=True, errors="replace").stdout
    check(pid is not None and listed.lower().startswith('"pythonw.exe"'),
          "the relay runs under pythonw.exe (%s)" % (listed.strip() or pid))
    try:
        with open(os.path.join(installed, "logs", "relay.log"), encoding="utf-8",
                  errors="replace") as handle:
            log = handle.read()
    except OSError:
        log = ""
    check("relay: listening on" in log, "and still writes its log")


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or sys.platform == "darwin":
        raise SystemExit("only on GitHub's Linux and Windows machines: it installs for real")
    folder = tempfile.mkdtemp(prefix="tapproval-installer-")
    env = {k: v for k, v in os.environ.items() if not k.startswith("CLAUDE_RISK_")}
    subprocess.run(["git", "clone", "-q", ROOT, os.path.join(folder, "repo")], check=True)
    subprocess.run(["git", "-C", os.path.join(folder, "repo"), "checkout", "-q", "-B", "main"], check=True)
    installer = script("install.ps1" if WINDOWS else "install.sh", folder)
    installed = os.path.join(HOME, ".tapproval")
    left = sorted(os.listdir(installed)) if os.path.isdir(installed) else []
    check("watch_relay.py" not in left, "this computer never had Tapproval")
    if left:      # the suite before this ran here: its traces, named
        say("    left by the steps before: " + ", ".join(left))

    if not WINDOWS:
        say("no Git on this computer")
        # /usr/bin holds git and everything else: the rest is linked beside it.
        tools = os.path.join(folder, "tools")
        os.mkdir(tools)
        for name in ("uname", "apt-get", "bash", "python3"):
            os.symlink(shutil.which(name), os.path.join(tools, name))
        code, text = run(installer, dict(env, PATH=tools))
        check(code == 1 and "sudo apt install -y git python3" in text, "it says the one line to paste")
        check("READY" not in text and not os.path.exists(installed), "and changes nothing")

    say("the one line")
    start = env
    if WINDOWS:
        start = with_store_placeholder(folder, without(("git", "python", "python3", "py"), env))
    code, text = run(installer, start)
    check(code == 0 and "TAPPROVAL_BASE_READY" in text, "it ends with ready")
    check(answers() is not None, "and Tapproval answers")
    check("tap Allow" in text, "and the next step is on the screen")
    if WINDOWS:
        check("Getting it with Windows' own installer" in text, "it said what it was about to get")
        runs_quietly(installed)
    packet = found_on_the_network()
    check(packet is not None, "a watch on this network finds the computer by itself")
    if packet is None:
        why_not_found(installed)

    say("the one line again")
    code, text = run(installer, env)
    check(code == 0 and "TAPPROVAL_BASE_READY" in text and answers() is not None, "it still ends well")

    say("uninstall")
    run(os.path.join(ROOT, "uninstall.ps1" if WINDOWS else "uninstall.sh"), env)
    end = time.time() + 20
    while time.time() < end and answers() is not None:
        time.sleep(0.5)
    check(answers() is None, "Tapproval has stopped")
    check(not os.path.exists(os.path.join(installed, "watch_relay.py")), "and its folder is gone")
    if FAILURES:
        say("\n%d failed: %s" % (len(FAILURES), "; ".join(FAILURES)))
        return 1
    say("\nall passed on %s" % sys.platform)
    return 0


if __name__ == "__main__":
    sys.exit(main())
