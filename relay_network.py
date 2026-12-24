# -*- coding: utf-8 -*-
"""
relay_network — how the watch finds this computer at home.

In plain words: the relay calls out its address on the local network
(Bonjour) so the watch needs nothing typed in, calls again when the address
changes or the calling stops, and knows its Tailscale address if there is
one. An address is only where to knock: being on the same network opens
nothing, and every request still needs a paired watch's key.

``TLS_INFO`` lives here and is set once the relay runs, so others read it as
``relay_network.TLS_INFO``, never by importing the name. A part of the relay
(ADR-1, #717): it imports ``relay_state`` and never ``watch_relay``.

Standard library only.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import time

import relay_tunnel
import tapproval_host as _host
from relay_state import clear_condition, note_condition

# The Bonjour service type the watch app browses for.
BONJOUR_TYPE = "_wristtriage._tcp"


def lan_ips():
    """This machine's LAN addresses (never the tailnet). Never raises."""
    import socket
    # `ipconfig getifaddr` is the Mac's: Windows has an ipconfig too, which
    # prints its usage, and that text was published as the address.
    for iface in ("en0", "en1", "en2", "en3") if _host.is_mac() else ():
        try:
            out = subprocess.run(["ipconfig", "getifaddr", iface],
                                 capture_output=True, text=True, timeout=2)
            ip = (out.stdout or "").strip() if getattr(out, "returncode", 0) == 0 else ""
            if ip and not ip.startswith("100."):
                return [ip]
        except (OSError, subprocess.SubprocessError):
            pass
    # No named interface answered: the address the default route uses.
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("8.8.8.8", 80))
        ip = probe.getsockname()[0]
        probe.close()
        if ip and not ip.startswith("100."):
            return [ip]
    except OSError:
        pass
    return []


def advertise_txt(port):
    """The addresses to publish in the Bonjour TXT record.

    The watch reads these straight from the browse result, so it never has
    to resolve the service — resolution is exactly the step that fails on
    real hardware, and the tailnet address here also sidesteps local-network
    permission entirely.
    """
    txt = {}
    ips = lan_ips()
    if ips:
        txt["ip"] = ips[0]
    ts = tailscale_url(port)
    if ts:
        txt["ts"] = ts
    # The tunnel URL is deliberately NOT broadcast: its path carries the
    # travel secret, and a TXT record hands it to every device on the
    # network — hostile café Wi-Fi included. The watch learns it over an
    # authenticated LAN fetch (/tunnel) or through the owner's own
    # iCloud instead.
    txt["port"] = str(port)
    if TLS_INFO:
        # The port only. The fingerprint is never taken from a broadcast:
        # anyone on the network can answer Bonjour.
        txt["tls"] = str(TLS_INFO["port"])
    return txt


def _computer_name():
    """This computer's own short name, as the watch says it ("Office Mac
    mini"): the host name's first label, dashes as spaces. Empty when the
    host has none."""
    import socket
    return socket.gethostname().split(".")[0].replace("-", " ")


def _machine_name():
    host = _computer_name()
    return ("Tapproval on %s" % host) if host else "Tapproval"


def advertise(port, txt=None):
    """Advertise the relay over Bonjour so the watch app finds it by itself.

    macOS ships ``dns-sd`` and some Linux systems ``avahi-publish``: the
    system's own tool. Where there is neither (Windows, a fresh Ubuntu)
    the relay does it itself (tapproval_host.Announcer). Returns the child
    process or the announcer, which poll and terminate alike, or None when
    the network port cannot be had; the relay still works then via the
    tunnel or a manual address. Never raises.
    """
    name = _machine_name()
    # ``txt`` lets the caller reuse a record it already built; each build
    # probes the interfaces with a subprocess per candidate address.
    pairs = ["%s=%s" % (key, value)
             for key, value in (txt or advertise_txt(port)).items()]
    if shutil.which("dns-sd"):
        command = ["dns-sd", "-R", name, BONJOUR_TYPE, ".", str(port)] + pairs
    elif shutil.which("avahi-publish"):
        command = ["avahi-publish", "-s", name, BONJOUR_TYPE, str(port)] + pairs
    else:
        # Windows has neither tool, and Ubuntu's desktop only Avahi's
        # listening half: the relay announces itself (2026-12-17).
        try:
            return _host.Announcer(name, BONJOUR_TYPE, port, pairs,
                                   (lan_ips() or [""])[0], _computer_name())
        except OSError as error:
            # This once returned None in complete silence: "your watch
            # cannot find this computer by itself" was reported nowhere.
            note_condition(
                "bonjour",
                "This computer could not announce itself on the network (%s), "
                "so the watch cannot find it by itself. Enter its address by "
                "hand." % error)
            return None
    try:
        process = subprocess.Popen(
            command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as error:
        note_condition(
            "bonjour",
            "This computer could not announce itself on the network (%s), "
            "so the watch cannot find it by itself. Enter its address by "
            "hand." % error)
        return None
    # No clear_condition here: a process that exec'd is not an announcer
    # that works. Whoever started it decides when the condition is
    # withdrawn — at startup, immediately; on a restart, once the
    # replacement has lived a tick (see _Advertiser.check_once).
    return process


# Set once the encrypted listener is up: {"port", "sha256"}, served only
# inside answers the relay proves (/tunnel, a credentialed /health).
TLS_INFO = None


_TAILSCALE_CACHE = {}
# A miss expires: the relay runs for weeks, and Tailscale started an hour
# after it would otherwise never be discovered.
_TAILSCALE_MISS_TTL = 600


def tailscale_url(port):
    """This machine's Tailscale address, if Tailscale is up.

    Cached: the tailnet address is stable for the life of the process, and
    this used to spawn a subprocess on every request.

    A watch whose phone runs Tailscale reaches the Mac reliably here — often
    more reliably than the LAN, since the VPN can hide local addresses. The
    watch learns it automatically (served at /tunnel alongside the public
    URL). Never raises.
    """
    cached = _TAILSCALE_CACHE.get(port)
    if cached is not None:
        value, found_at = cached
        # A hit is stable for the life of the process; a miss expires, so
        # Tailscale brought up later is still found.
        if value or time.time() - found_at < _TAILSCALE_MISS_TTL:
            return value
    _TAILSCALE_CACHE[port] = (None, time.time())
    for candidate in ("tailscale", "/Applications/Tailscale.app/Contents/MacOS/Tailscale"):
        if shutil.which(candidate) or os.path.exists(candidate):
            try:
                out = subprocess.run([candidate, "ip", "-4"],
                                     capture_output=True, text=True, timeout=3)
                ip = out.stdout.strip().splitlines()[0].strip() if out.stdout else ""
                if ip.startswith("100."):
                    url = "http://%s:%d" % (ip, port)
                    _TAILSCALE_CACHE[port] = (url, time.time())
                    return url
            except (OSError, subprocess.SubprocessError, IndexError):
                pass
    return None


class _Advertiser:
    """The Bonjour advertisement, re-published once the tunnel URL exists
    so the TXT record carries every address the watch might need — and
    watched afterwards, because a process nobody looks at can die.

    advertise() starts dns-sd with both pipes to DEVNULL and nothing ever
    polled it. If it exited — an mDNSResponder restart, a stray killall,
    a crash — the relay carried on believing it was announced, and the
    watch simply stopped finding the computer with no screen and no log
    line saying why. #92 made "never started" visible; this is "started
    and then died". A name conflict is NOT the exit case: measured, two
    registrations of the same name from one host both stay up.

    The swap in _republish is deliberate and must not read as a death, so
    the process is only ever replaced under the same lock the watchdog
    takes: by the time the watchdog looks, it sees the new process.
    """

    WATCH_SECONDS = 5.0          # how often the watchdog looks
    ADDRESS_SECONDS = 60.0       # how often it asks whether the address moved
    WATCH_BACKOFF_MAX = 60.0     # when restarts keep failing, look less often
    MAX_RESTARTS = 3             # after this many in a row, stop and say so

    def __init__(self, port):
        self.port = port
        self._lock = threading.Lock()
        # Consecutive restarts whose replacement has not yet lived a tick.
        # Non-zero means "unproven": the condition noted at the death
        # stands until the next look finds the replacement alive.
        self._restarts = 0
        txt = advertise_txt(port)
        self.txt = txt
        self.process = advertise(port, txt)
        if self.process is not None:
            clear_condition("bonjour")
            print("relay: advertising as \"Tapproval\" (%s) with %s"
                  % (BONJOUR_TYPE, txt), file=sys.stderr)

    def republish_when_tunnel_is_up(self):
        threading.Thread(target=self._republish, daemon=True).start()

    def _republish(self):
        for _ in range(60):
            time.sleep(1)
            if relay_tunnel.TUNNEL_URL:
                break
        if not relay_tunnel.TUNNEL_URL:
            return
        txt = advertise_txt(self.port)
        with self._lock:
            if self.process is None:
                return
            if txt == self.txt:
                # The record does not carry the away address any more, so
                # this usually changed nothing — and re-registering an
                # identical record can make the watch lose the computer
                # for a moment (2026-10-05 review).
                return
            self.process.terminate()
            self.txt = txt
            self.process = advertise(self.port, txt)
            # A deliberate fresh start: whatever run of unproven restarts
            # came before does not carry into the give-up count. But if a
            # condition is standing from one, this new process still has
            # to live a tick before it is withdrawn — so one, not zero.
            self._restarts = min(self._restarts, 1)
            # If advertise() returned None it said why; the watchdog then
            # finds nothing to watch and ends. No further restarts: the
            # tool that was there a minute ago is gone, not flapping.
        print("relay: re-advertised with %s" % txt, file=sys.stderr)

    def watch(self):
        threading.Thread(target=self._watch, daemon=True).start()

    def _watch(self):
        pause = self.WATCH_SECONDS
        since_address = 0.0
        while True:
            time.sleep(pause)
            outcome = self.check_once()
            if outcome in ("none", "down"):
                return                  # nothing left to watch, and it has been said
            since_address += pause
            if outcome == "fine" and since_address >= self.ADDRESS_SECONDS:
                since_address = 0.0
                self.follow_address()
            # A relay that restarts a dying announcer every five seconds
            # forever is a fork bomb with good intentions; back off while
            # it keeps failing, and come straight back once it holds.
            pause = (min(pause * 2, self.WATCH_BACKOFF_MAX) if outcome == "restarted"
                     else self.WATCH_SECONDS)

    def check_once(self):
        """One look at the announcer. Returns what was found, for the
        watchdog's pacing and for the tests: "none" (nothing to watch —
        whoever stopped it said why), "fine", "restarted" (it had exited
        and a replacement is up) or "down" (it had exited and there will
        be no more restarts; the condition stands).

        A restart is not a recovery. The first cut withdrew the condition
        the moment advertise() returned a process — which says only that
        the exec succeeded. A dns-sd that dies fifty milliseconds later
        would have been noted, cleared and "restarted" every tick, and
        /health would almost never have caught the condition existing:
        the #94 failure reproduced one level up. Now the condition is
        withdrawn only once the replacement is still alive at the NEXT
        look, and after MAX_RESTARTS in a row the relay stops trying and
        leaves a sentence that says what is actually true.
        """
        with self._lock:
            if self.process is None:
                return "none"
            code = self.process.poll()
            if code is None:
                if self._restarts:
                    self._restarts = 0
                    clear_condition("bonjour")
                    print("relay: announcing again after the announcer exited",
                          file=sys.stderr)
                return "fine"
            self._restarts += 1
            if self._restarts > self.MAX_RESTARTS:
                note_condition(
                    "bonjour",
                    "The network announcement keeps stopping (dns-sd exited %d "
                    "times in a row, last with code %s), so the watch may not "
                    "find this computer by itself. Enter its address by hand."
                    % (self._restarts, code))
                self.process = None
                return "down"
            note_condition(
                "bonjour",
                "The network announcement stopped (dns-sd exited with code %s), "
                "so the watch may no longer find this computer by itself. "
                "Trying to announce again." % code, tone="in_hand")
            self.txt = advertise_txt(self.port)
            self.process = advertise(self.port, self.txt)
            if self.process is None:
                return "down"          # advertise() has said why, in its own words
        return "restarted"

    def follow_address(self):
        """Announce again when this computer's network address has moved.
        True when it did. Never raises.

        The record carries the address so the watch need not resolve the
        service, and the watch takes it as written. It was read when the
        announcer started and never again, so a laptop carried to another
        network, or given a new address by the same one, went on
        announcing the old address for as long as the relay ran: the
        nearest road quiet, and nothing said (2026-11-15 review). With no
        address at all (between networks) the record is left as it was."""
        try:
            ips = lan_ips()
            if not ips or ips[0] == self.txt.get("ip"):
                return False
            txt = advertise_txt(self.port)
            with self._lock:
                if self.process is None or txt == self.txt:
                    return False
                self.process.terminate()
                self.txt = txt
                self.process = advertise(self.port, txt)
                # A deliberate fresh start, as in _republish.
                self._restarts = min(self._restarts, 1)
            print("relay: this computer's address changed — re-advertised "
                  "with %s" % txt, file=sys.stderr)
            return True
        except Exception as error:      # noqa: BLE001 — a look, never a crash
            print("relay: could not check this computer's address (%s)"
                  % error, file=sys.stderr)
            return False

    def terminate(self):
        with self._lock:
            if self.process is not None:
                self.process.terminate()
