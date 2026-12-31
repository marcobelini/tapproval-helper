# -*- coding: utf-8 -*-
"""
relay_tunnel — the travel address: how a watch away from home gets in.

In plain words: a small program (cloudflared) opens a public address that
leads to this computer. This file starts it, remembers it so a restart of
the relay keeps the same address, looks every minute that it still works,
and opens a new one when it does not. The address is only where to knock:
every request through it still needs a paired watch's key.

``TUNNEL_URL`` lives here and changes while the relay runs, so others read
it as ``relay_tunnel.TUNNEL_URL``, never by importing the name. A part of
the relay (ADR-1, #717): it imports ``relay_state`` and never
``watch_relay``.

Standard library only.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time

import tapproval_host as _host
import tapproval_wire as wire
from relay_state import (
    _HOME_PATHS,
    _home_path,
    _log,
    _write_private_atomic,
    clear_condition,
    note_condition,
)

TUNNEL_PORT = 8978


# The tunnel listener's handler class, so a rotation can change the secret
# path in place instead of restarting cloudflared (whose hostname is stable).
_TUNNEL_HANDLER = None


def _live_tunnel_secret(fallback):
    """The secret path the tunnel listener answers now. A rotation changes
    it in place, so a copy taken at start goes stale (2026-09-30 review)."""
    return getattr(_TUNNEL_HANDLER, "required_token", None) or fallback


# Held while the tunnel's secret and the address that carries it change
# together. The announce thread used to write the address with the secret
# it was started with: a rotation during its wait found no address yet to
# rewrite, and the address handed out afterwards carried a secret the
# listener no longer answered (2026-10-14 tech-debt audit).
_TUNNEL_URL_LOCK = threading.RLock()


def _publish_tunnel_url(base, fallback):
    """Set TUNNEL_URL to ``base`` plus the secret the listener answers now."""
    global TUNNEL_URL
    with _TUNNEL_URL_LOCK:
        TUNNEL_URL = "%s/t/%s" % (base, _live_tunnel_secret(fallback))


def _rotate_tunnel_prefix(secret):
    """Point the live tunnel listener at the new secret path."""
    global TUNNEL_URL
    with _TUNNEL_URL_LOCK:
        if _TUNNEL_HANDLER is not None:
            _TUNNEL_HANDLER.required_token = secret
        if TUNNEL_URL:
            base = TUNNEL_URL.split("/t/")[0]
            TUNNEL_URL = "%s/t/%s" % (base, secret)


# The tunnel's public watch URL, once cloudflared reports it. The LAN
# listener serves it at /tunnel so the watch can learn its away-address
# automatically while at home — no typing, ever.
TUNNEL_URL = None


# The running tunnel, remembered so the next relay can adopt it: with the
# iPhone off, a watch reaches its computer only over the internet (Apple,
# TN3135), so the travel address is the one route it has — and a new random
# address at every relay restart stranded it until it next met the Mac.
TUNNEL_STATE = _home_path("TUNNEL_STATE")
# cloudflared's own log: where the new address is read from, and the first
# place to look when the away address will not open.
TUNNEL_LOG = _home_path("TUNNEL_LOG")
TUNNEL_ANNOUNCE_WAIT = 60      # seconds for cloudflared to name its address


def _own_tunnel_files(port):
    """A relay on a travel port of its own (a test's) keeps the away
    address it opens in files of its own. On 2026-12-17 one wrote its
    address over the owner's, in the home folder they shared."""
    global TUNNEL_STATE, TUNNEL_LOG
    if port == TUNNEL_PORT:
        return
    own = "-%d" % port
    if not os.environ.get(_HOME_PATHS["TUNNEL_STATE"][1]):
        TUNNEL_STATE = own.join(os.path.splitext(TUNNEL_STATE))
    TUNNEL_LOG = own.join(os.path.splitext(TUNNEL_LOG))


def _tunnel_pids(port):
    """Every cloudflared process that forwards to our tunnel port."""
    if _host.is_windows():
        # pgrep's pattern is a regular expression; the process list is not.
        return [pid for pid in _host.pids_running("127.0.0.1:%d" % port)
                if "cloudflared" in _host.command_of(pid)]
    return _host.pids_running("cloudflared tunnel.*127.0.0.1:%d" % port)


def _reap_stale_tunnels(port, keep=None):
    """Kill cloudflared processes left over from earlier relay runs, except
    the one being adopted.

    cloudflared outlives the relay on purpose (so the next one can adopt
    it); every OTHER one forwarding to our port is an orphan holding a
    public URL, and goes. Anything targeting our tunnel port is ours by
    definition. Never raises.
    """
    for pid in _tunnel_pids(port):
        if pid == keep:
            continue
        _host.stop(pid)


def _pid_alive(pid):
    return _host.pid_alive(pid)


def _remember_tunnel(pid, url, port, path=None):
    """Write the running tunnel down (0600), for the next relay. Never raises."""
    path = path or TUNNEL_STATE
    try:
        # Whole or not at all: a write cut short left a broken record, and
        # the next relay opened a new tunnel with a new travel address
        # (2026-11-21 review).
        _write_private_atomic(path, json.dumps({"pid": int(pid), "url": url,
                                                "port": int(port)}))
        os.chmod(path, 0o600)
        _host.restrict_to_owner(path)
    except (OSError, ValueError, TypeError) as exc:
        # Said, not swallowed: a travel address lost at the next restart
        # had nothing in the log to explain it (#1371).
        _log("relay: the travel address could not be saved for the next start: %s" % exc)


def _adoptable_tunnel(port):
    """The remembered tunnel, if it is alive and still ours; else None.

    Ours means: the pid is alive and its command line is cloudflared
    forwarding to this port — a recycled pid belongs to something else.
    Whether it still reaches this relay is `_tunnel_answers`' question.
    """
    try:
        with open(TUNNEL_STATE, encoding="utf-8") as handle:
            saved = json.load(handle)
        pid, url, saved_port = int(saved["pid"]), str(saved["url"]), int(saved["port"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if saved_port != port or not url.startswith("https://") or not _pid_alive(pid):
        return None
    command = _host.command_of(pid)
    if "cloudflared" not in command or "127.0.0.1:%d" % port not in command:
        return None
    return {"pid": pid, "url": url, "port": port}


def _tunnel_answers(url, token):
    """True when a request through the public URL reaches THIS relay.

    Our tunnel listener answers any request under its secret path in JSON
    — 401 without a key is still an answer. Cloudflare answers a tunnel
    with nothing behind it (or no tunnel at all) in HTML: 502, 530. Never
    raises.
    """
    return wire.answers_as_relay("%s/t/%s/health" % (url, token), 10,
                                 "Tapproval-helper", why=_SILENCE)


# What the last unanswered look got instead, for the log.
_SILENCE = []


def _computer_online():
    """Is this computer on the internet at all?

    Asked of the one place a new away address can come from. When it is out
    of reach the silence is this computer's own connection, and throwing the
    running tunnel away would only cost the address: cloudflared connects
    again by itself, and could not open another now anyway. Never raises.
    """
    try:
        socket.create_connection(("api.trycloudflare.com", 443), timeout=5).close()
    except (OSError, ValueError):
        return False
    return True


def _say_offline():
    note_condition(
        "tunnel",
        "Your computer has no internet right now, so it cannot be reached "
        "from away. Answers still work on your own Wi-Fi.", tone="in_hand")


# The edge needs a moment after a relay handover: cloudflared has been
# pointing at a dead origin while one relay stopped and the next started, and
# its first reply can be a 502. One probe at that instant replaced a healthy
# tunnel on 2026-09-30 and stranded the watch. Give it a few tries.
TUNNEL_PROBE_GAP = 3            # seconds between tries
TUNNEL_ADOPT_TRIES = 5          # at relay start: about 15 s of grace
TUNNEL_WATCH_TRIES = 3          # the watchdog's five-minute check


def _tunnel_answers_soon(url, token, tries=1):
    """`_tunnel_answers`, allowing a few tries for the edge to catch up.
    True at the first real answer; False only when every try failed."""
    for attempt in range(max(1, tries)):
        if attempt:
            time.sleep(TUNNEL_PROBE_GAP)
        if _tunnel_answers(url, token):
            return True
    return False


class _AdoptedTunnel:
    """A cloudflared this relay did not start: known by its pid alone."""

    def __init__(self, pid):
        self.pid = pid


# launchd hands a process a bare PATH — no /opt/homebrew/bin, no
# /usr/local/bin. The relay is started by a login item after every reboot,
# so looking only on PATH found nothing, printed "cloudflared not
# installed" (which was false), and silently left the travel route off
# until someone restarted the relay from a shell. Look where Homebrew
# actually puts it as well.
_TUNNEL_PATHS = ("/opt/homebrew/bin/cloudflared",      # Apple silicon
                 "/usr/local/bin/cloudflared",         # Intel
                 "/opt/local/bin/cloudflared")         # MacPorts


def _cloudflared():
    """The cloudflared binary, or None when it genuinely is not installed."""
    found = shutil.which("cloudflared")
    if found:
        return found
    for candidate in _TUNNEL_PATHS:
        if os.access(candidate, os.X_OK):
            return candidate
    return None


def start_tunnel(port, token):
    """Expose the token-only listener through a Cloudflare quick tunnel.

    Prints the exact URL to enter on the watch once the tunnel is up.
    Returns the cloudflared process, or None when cloudflared is missing.
    The process is registered for cleanup at exit so a relay restart never
    leaves an orphan tunnel running.
    """
    binary = _cloudflared()
    if not binary:
        note_condition(
            "tunnel",
            "Answering from away is off: cloudflared is not installed on "
            "this computer. Install it with: %s" % _host.cloudflared_install())
        return None
    adopted = _adoptable_tunnel(port)
    answers = adopted and _tunnel_answers_soon(adopted["url"], token,
                                               tries=TUNNEL_ADOPT_TRIES)
    if adopted and (answers or not _computer_online()):
        _publish_tunnel_url(adopted["url"], token)
        if answers:
            clear_condition("tunnel")
        else:
            _say_offline()              # the watchdog looks again
        _reap_stale_tunnels(port, keep=adopted["pid"])
        print("relay: tunnel adopted %s — the travel address is unchanged"
              % adopted["url"], file=sys.stderr)
        return _AdoptedTunnel(adopted["pid"])
    reason = ("the last one no longer answered" if adopted
              else "none to adopt")
    # Stopped only once the new one has its address: Cloudflare can refuse
    # one (429, too many asked for), and a silent tunnel can answer again,
    # which the next look then finds and adopts.
    older = _tunnel_pids(port)
    # The files this tunnel uses, fixed now: the thread below outlives this
    # call, and reading the module's names later found whatever they were
    # by then. On 2026-10-01 that was a test's fake tunnel (pid 5151,
    # own-file.trycloudflare.com) written into the real record after the
    # test had put the names back — on every suite run on that Mac, CI's
    # included — so each relay restart found nothing to adopt.
    log_path, state_path = TUNNEL_LOG, TUNNEL_STATE
    # cloudflared writes to a file of its own, in a session of its own. Its
    # stderr used to be a pipe into this relay, so the moment the relay
    # exited — every update, every restart — cloudflared's next log line hit
    # a closed pipe and killed it (measured 2026-09-30: dead within a
    # second). No travel address had ever survived a relay restart.
    try:
        log_fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        _host.restrict_to_owner(log_path)       # it names the travel address
    except OSError:
        log_fd = subprocess.DEVNULL
    try:
        proc = _host.popen_detached(
            [binary, "tunnel", "--no-autoupdate",
             "--url", "http://127.0.0.1:%d" % port],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=log_fd)
    except OSError as error:
        # cloudflared replaced by an update at this very moment, or a
        # computer with no room for another process: raised through the
        # watchdog, which then never looked again (#1491).
        note_condition(
            "tunnel",
            "Answering from away is not working: cloudflared did not start. "
            "Trying again in a few minutes. Answers still work on your own Wi-Fi.",
            tone="in_hand")
        print("relay: cloudflared did not start: %s" % error, file=sys.stderr)
        return None
    finally:
        if log_fd is not subprocess.DEVNULL:
            os.close(log_fd)            # the child has its own copy

    def announce():
        deadline = time.monotonic() + TUNNEL_ANNOUNCE_WAIT
        while time.monotonic() < deadline:
            try:
                with open(log_path, encoding="utf-8", errors="replace") as handle:
                    text = handle.read()
            except OSError:
                text = ""
            # Never `api.`: a tunnel that fails names the service it asked
            # (#522), and that is nobody's address.
            match = re.search(r"https://(?!api\.)[a-z0-9-]+\.trycloudflare\.com", text)
            if match:
                # Remembered before announced: whoever reads the address
                # next (the next relay, a test) finds it already written.
                _remember_tunnel(proc.pid, match.group(0), port, state_path)
                if adopted:
                    # The address the watch knew is gone. Said until the
                    # watchdog's next healthy check: a watch away from home
                    # is out of reach until iCloud carries the new one.
                    note_condition(
                        "tunnel",
                        "The away address changed. Your watch learns the new "
                        "one through iCloud within a minute or two.",
                        tone="in_hand")
                else:
                    clear_condition("tunnel")
                _publish_tunnel_url(match.group(0), token)
                for pid in older:
                    _host.stop(pid)
                print("relay: tunnel new %s (%s)" % (match.group(0), reason),
                      file=sys.stderr)
                print("relay: off-Wi-Fi tunnel up — the watch learns this "
                      "address automatically while on the same Wi-Fi.\n"
                      "       (manual fallback: %s/t/…)" % match.group(0),
                      file=sys.stderr)
                return
            if proc.poll() is not None:
                break
            time.sleep(0.2)
        # cloudflared exited, or never named a URL: the tunnel died on the
        # way up. Nothing said so before: the away address never appeared.
        note_condition(
            "tunnel",
            "Answering from away is not working: the connection closed "
            "before it opened. Answers still work on your own Wi-Fi.",
            repair="Answering from away is not working. Answers still work "
                   "on your own Wi-Fi.")
        print("relay: tunnel did not open — see %s" % log_path, file=sys.stderr)

    threading.Thread(target=announce, daemon=True).start()
    return proc


# How often the relay looks at its own tunnel. start_tunnel() checked once,
# at start; on 2026-09-30 the adopted cloudflared exited some time later and
# the relay went on handing out a dead travel address — every row on the
# watch's Connection screen red, in a car, and nothing said why.
TUNNEL_CHECK_EVERY = 60                 # seconds: is the process alive?
TUNNEL_PROBE_EVERY = 5                  # every 5th check, ask through Cloudflare
TUNNEL_BACKOFF = (120, 300, 600)        # after failures, wait longer — no spin


def _tunnel_alive(handle):
    """Our own child by poll(); an adopted one only by its pid."""
    if handle is None:
        return False
    poll = getattr(handle, "poll", None)
    if poll is not None:
        return poll() is None
    return _pid_alive(handle.pid)


def _stop_tunnel(handle):
    """Stop a cloudflared that is running but useless. Never raises."""
    try:
        if hasattr(handle, "terminate"):
            handle.terminate()
        elif handle is not None and handle.pid:
            _host.stop(handle.pid)
    except (OSError, AttributeError):
        pass


# Repair on the watch, under the away address: look now, not in a minute.
_TUNNEL_ASKED = threading.Event()


def _tunnel_pause(seconds):
    """Wait for the next look at the away address; True when the wearer
    asked for it."""
    asked = _TUNNEL_ASKED.wait(seconds)
    _TUNNEL_ASKED.clear()
    return asked


def _keep_tunnel_record(handle, port):
    """Write the running tunnel down again when the record is gone or is
    another Tapproval's: on 2026-12-17 a test relay's address stood in it,
    so the next restart would have opened a new one and left a watch away
    from home on the old."""
    url = (TUNNEL_URL or "").split("/t/")[0]
    if url and _adoptable_tunnel(port) is None:
        _remember_tunnel(handle.pid, url, port)


def watch_tunnel(handle, port, token, sleep=_tunnel_pause, checks=None):
    """Keep the travel address alive for as long as the relay runs.

    Every minute: is cloudflared still running? Every fifth minute: does
    the public address still reach this relay? A silent one is asked again
    a minute later. When it is gone, stop handing the dead address out, say
    so on the Connection screen, and open a new tunnel — the bridge mirrors
    the new address through iCloud, which is how a watch away from home
    learns it. `checks` bounds the loop for tests; the relay passes None.
    """
    failures = 0
    done = 0
    silent = None                       # looks in a row with no answer
    unannounced = 0                     # seconds alive with no address yet
    while checks is None or done < checks:
        pause = (TUNNEL_CHECK_EVERY if not failures
                 else TUNNEL_BACKOFF[min(failures, len(TUNNEL_BACKOFF)) - 1])
        asked = sleep(pause) is True
        done += 1
        try:
            handle, failures, unannounced, silent = _look_at_tunnel(
                handle, port, token, failures, unannounced, pause, silent,
                probe=asked or silent is not None or not done % TUNNEL_PROBE_EVERY)
        except Exception as error:  # noqa: BLE001 — looked at again, a little later
            # One exception ended this thread for as long as the relay ran,
            # and an away address that died afterwards stayed dead (#1491).
            failures += 1
            print("relay: the look at the away address failed: %s: %s"
                  % (type(error).__name__, error), file=sys.stderr)


def _look_at_tunnel(handle, port, token, failures, unannounced, pause, silent,
                    probe):
    """One look at the away address, and a new tunnel when it is gone.
    ``probe``: ask through the internet too, not only whether cloudflared
    runs. ``silent``: how many looks in a row got no answer while this
    computer was online, or None when the last one was answered. Returns
    (handle, failures, unannounced, silent) for the next look.

    A new tunnel is a new address, which a watch away from home does not
    know until iCloud has carried it there. So a running tunnel is replaced
    only after two silent looks, and never while this computer is offline
    (2026-12-30 review)."""
    global TUNNEL_URL
    if handle is None:
        # It never opened (no cloudflared when the relay started), so
        # nothing "stopped": start_tunnel's own sentence stands, and
        # this only looks again. Before 2026-11-15 nobody did, and the
        # away route stayed off until the relay next restarted.
        handle = start_tunnel(port, _live_tunnel_secret(token))
        return handle, failures + 1 if handle is None else 0, unannounced, None
    url = TUNNEL_URL
    if _tunnel_alive(handle):
        if not url:
            # Still announcing itself — for a while. One that never
            # printed its address was waited on for as long as it ran,
            # and the travel route stayed off (2026-10-05 review).
            unannounced += pause
            if unannounced <= TUNNEL_ANNOUNCE_WAIT + TUNNEL_CHECK_EVERY:
                return handle, failures, unannounced, None
            why = "never announced its address"
            _stop_tunnel(handle)
        elif not probe:
            return handle, 0, 0, None
        elif _tunnel_answers_soon(url.split("/t/")[0], _live_tunnel_secret(token),
                                  tries=TUNNEL_WATCH_TRIES):
            clear_condition("tunnel")   # a changed-address notice ends here
            _keep_tunnel_record(handle, port)
            return handle, 0, 0, None
        elif not _computer_online():
            _say_offline()
            return handle, 0, 0, 0      # cloudflared gets its two looks later
        elif not silent:
            if silent == 0:
                clear_condition("tunnel")   # "no internet" is no longer true
            return handle, 0, 0, 1
        else:
            why = "no longer answers (%s)" % "".join(_SILENCE)
    else:
        why = "has exited"
        if not _computer_online():
            TUNNEL_URL = None
            _say_offline()
            return handle, 0, 0, None
    TUNNEL_URL = None
    note_condition(
        "tunnel",
        "Answering from away stopped. Reopening it — your watch learns "
        "the new address through iCloud.", tone="in_hand")
    print("relay: tunnel %s — reopening" % why, file=sys.stderr)
    return start_tunnel(port, _live_tunnel_secret(token)), failures + 1, 0, None
