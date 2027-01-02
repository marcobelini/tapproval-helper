# -*- coding: utf-8 -*-
"""The relay: its routes, its cards and how the watch finds it.

Moved verbatim from test_claude_risk_classifier.py (2026-12-18); the
shared helpers and fixtures are in tests_common.py.
"""
# ruff: noqa: F403, F405
from tests_common import *
import test_codex_in_helper as _codex_tests  # its fixtures, not collected twice


def _thread_poll_clock(monkeypatch, arrive_on, write):
    """Advance only the relay's wait clock and write during a chosen poll.

    HTTP, transcript reads and the wait loops stay real. A Timer's late
    start on a busy host must not look like a slow reply; count the polls
    instead, including one whose transcript arrives after two seconds.
    Never patch the shared time module: urllib and the server keep real
    deadlines, and no writer thread can outlive the test.
    """
    class Clock:
        def __init__(self):
            self.now = time.monotonic()
            self.sleeps = []

        def __getattr__(self, name):
            return getattr(time, name)

        def monotonic(self):
            return self.now

        def sleep(self, seconds):
            assert seconds > 0, "the relay must pause between looks"
            self.sleeps.append(seconds)
            self.now += seconds
            if len(self.sleeps) == arrive_on:
                write()

    clock = Clock()
    monkeypatch.setattr(watch_relay, "time", clock)
    return clock


class TestRelayBonjour:
    def test_without_the_systems_tool_the_relay_announces_itself(self, monkeypatch):
        """Windows has neither dns-sd nor avahi-publish, and Ubuntu's desktop
        only Avahi's listening half: nothing told the watch where the
        computer was (2026-12-17). Same facts, said by the relay."""
        said = []
        monkeypatch.setattr(watch_relay.shutil, "which", lambda _: None)
        monkeypatch.setattr(relay_network, "lan_ips", lambda: ["192.168.1.9"])
        monkeypatch.setattr(relay_network, "_computer_name", lambda: "Test PC")
        monkeypatch.setattr(watch_relay._host, "Announcer",
                            lambda *a: said.append(a) or "an announcer")
        assert relay_network.advertise(8977, {"ip": "192.168.1.9", "port": "8977"}) == "an announcer"
        assert said == [("Tapproval on Test PC", relay_network.BONJOUR_TYPE, 8977,
                         ["ip=192.168.1.9", "port=8977"], "192.168.1.9", "Test PC")]

    def test_advertise_survives_spawn_failure(self, monkeypatch):
        monkeypatch.setattr(watch_relay.shutil, "which", lambda _: "/usr/bin/dns-sd")
        def boom(*a, **k):
            raise OSError("nope")
        monkeypatch.setattr(watch_relay.subprocess, "Popen", boom)
        assert relay_network.advertise(8977) is None


class TestTheRelaysOwnAnnouncement:
    """tapproval_host.Announcer, for a computer whose system has no tool to
    announce with. No test opens the network: the socket is a stand-in that
    only remembers. dns-sd itself was shown the real one on 2026-12-17."""

    SERVICE = ("_wristtriage", "_tcp", "local")
    NAME = "Tapproval on Test PC. No 2"
    GROUP = ("224.0.0.251", 5353)
    WATCH = ("192.168.1.20", 5353)

    class Wire:
        def __init__(self):
            self.sent, self.joined, self.down, self.closed = [], 0, False, False

        def setsockopt(self, _level, option, _value):
            import socket
            if option == socket.IP_ADD_MEMBERSHIP:
                if self.down:
                    raise OSError("no network")
                self.joined += 1

        def sendto(self, packet, to):
            if self.down:
                raise OSError("no network")
            self.sent.append((packet, to))

        def recvfrom(self, _size):
            import socket
            import time
            time.sleep(0.005)
            raise socket.timeout()

        def close(self):
            self.closed = True

    def test_a_giant_packet_from_a_stranger_does_not_end_it(self, made):
        """Windows raises "message too long" for a packet over the size asked
        for, where a Mac cuts it short: one from anybody on the Wi-Fi ended
        the announcement (2026-12-25 review)."""
        one, wire = made(quiet=False)
        giant = [65507]                       # the most UDP carries

        def recvfrom(size):
            if giant:
                if size < giant.pop():
                    raise OSError(10040, "message too long")
                return b"\0" * 65507, ("192.168.1.66", 5353)
            time.sleep(0.005)
            raise socket.timeout()
        wire.recvfrom = recvfrom
        time.sleep(0.2)
        assert not giant and one.poll() is None

    @pytest.fixture
    def made(self, monkeypatch):
        import tapproval_host as host
        wire, out = self.Wire(), []
        monkeypatch.setattr(host.Announcer, "_open", lambda _self: wire)

        def make(address="192.168.1.9", quiet=True, **k):
            one = host.Announcer(self.NAME, "_wristtriage._tcp", 8977,
                                 ["ip=" + address, "port=8977"], address, "Test PC", **k)
            out.append(one)
            if quiet:                    # what it says unasked is tested apart
                one.terminate()
                wire.sent.clear()
            return one, wire
        yield make
        for one in out:
            one.terminate()

    def test_the_watch_learns_everything_from_one_question(self, made):
        import socket
        import struct
        one, wire = made()
        one._heard(_dns_question((self.SERVICE, 12, 1)), self.WATCH)
        ((packet, to),) = wire.sent
        ident, flags, records = _dns_records(packet)
        assert (to, ident, flags) == (self.GROUP, 0, 0x8400)
        by = {r[1]: r for r in records}
        assert set(by) == {12, 33, 16, 1}
        instance = (self.NAME,) + self.SERVICE
        assert by[12][0] == self.SERVICE and by[33][0] == by[16][0] == instance
        assert struct.unpack(">3H", by[33][4][:6]) == (0, 0, 8977)
        assert by[16][4] == b"\x0eip=192.168.1.9\x09port=8977"
        assert by[1][0] == ("Test-PC-tapproval", "local")
        assert socket.inet_ntoa(by[1][4]) == "192.168.1.9"
        # Shared by every computer with Tapproval: one may not evict another.
        assert by[12][2] == 1 and by[33][2] == by[16][2] == by[1][2] == 0x8001

    def test_it_says_nothing_that_was_not_asked_of_it(self, made):
        one, wire = made()
        for packet in (_dns_question((("_airplay", "_tcp", "local"), 12, 1)),
                       _dns_question((self.SERVICE, 12, 1), flags=0x8400),      # an answer
                       _dns_question((self.SERVICE, 12, 1),
                                     known=[(self.SERVICE, (self.NAME,) + self.SERVICE, 100)]),
                       b"", b"\0" * 11, b"\xff" * 40,
                       b"\0" * 5 + b"\1" + b"\0" * 6 + b"\xc0\x0c" + b"\0\x0c\0\1"):   # points at itself
            one._heard(packet, self.WATCH)
        assert wire.sent == []

    def test_any_cut_or_bent_packet_is_survived(self, made):
        one, _ = made()
        whole = _dns_question((self.SERVICE, 12, 1), known=[(self.SERVICE, self.SERVICE, 100)])
        for cut in range(len(whole)):
            one._heard(whole[:cut], self.WATCH)
            one._heard(whole[:cut] + bytes((whole[cut] ^ 0xFF,)) + whole[cut + 1:], self.WATCH)

    def test_a_stranger_on_the_internet_gets_no_answer(self, made):
        """A service that answers anyone can be made to send traffic at
        somebody else."""
        one, wire = made()
        for caller in ("8.8.8.8", "not an address"):
            one._heard(_dns_question((self.SERVICE, 12, 1)), (caller, 40000))
        assert wire.sent == []

    def test_a_simple_asker_gets_its_own_question_back(self, made):
        one, wire = made()
        one._heard(_dns_question((self.SERVICE, 12, 1), ident=77), ("192.168.1.20", 40000))
        ((packet, to),) = wire.sent
        ident, _, records = _dns_records(packet)
        assert to == ("192.168.1.20", 40000) and ident == 77
        assert packet[4:6] == b"\0\1" and {r[3] for r in records} == {10}

    def test_a_watch_that_wants_a_direct_answer_gets_one(self, made):
        one, wire = made()
        one._heard(_dns_question((self.SERVICE, 12, 0x8001)), self.WATCH)
        assert [to for _, to in wire.sent] == [self.WATCH, self.GROUP]

    def test_a_flood_of_questions_is_answered_once_a_second(self, made):
        one, wire = made()
        for _ in range(50):
            one._heard(_dns_question((self.SERVICE, 12, 1)), self.WATCH)
        assert len(wire.sent) == 1

    def test_it_runs_like_a_process_and_takes_its_words_back(self, made):
        import time
        one, wire = made(quiet=False)
        end = time.monotonic() + 5
        while len(wire.sent) < 2 and time.monotonic() < end:
            time.sleep(0.01)
        assert one.poll() is None
        one.terminate()
        assert one.poll() is not None and wire.closed
        lives = [{r[3] for r in _dns_records(p)[2]} for p, _ in wire.sent]
        assert lives == [{120}, {120}, {0}]

    def test_no_network_yet_is_waited_for(self, made, monkeypatch):
        """A laptop starts before its Wi-Fi does."""
        import time
        import tapproval_host as host
        clock = [1000.0]
        monkeypatch.setattr(host.time, "monotonic", lambda: clock[0])
        wire_down = self.Wire()
        wire_down.down = True
        monkeypatch.setattr(host.Announcer, "_open", lambda _self: wire_down)
        one, _ = made(quiet=False)
        try:
            time.sleep(0.05)
            assert one.poll() is None and wire_down.sent == []
            wire_down.down = False
            for _ in range(300):
                clock[0] += 1
                time.sleep(0.01)
                if len(wire_down.sent) >= 2:
                    break
            assert len(wire_down.sent) >= 2
        finally:
            one.terminate()

    def test_a_long_or_odd_name_still_fits(self):
        import tapproval_host as host
        for name in ("é" * 80, "", "a" * 200):
            packed = host._dns_name((name, "local"))
            labels, end = host._dns_read_name(packed, 0)
            assert end == len(packed) and all(len(x.encode()) <= 63 for x in labels)


class TestWatchSeenAttribution:
    """Only a real watch's polls count as "watch seen" — the CloudKit
    bridge identifies itself and stays out of the diagnostics."""

    def test_bridge_polls_do_not_count_as_watch(self, fresh_auth):
        server, queue = watch_relay.serve(port=0, auth=fresh_auth)
        _serve(server)
        base = "http://127.0.0.1:%d" % server.server_address[1]
        key = fresh_auth.bootstrap
        try:        # this relay was never stopped: its thread and port outlived the run
            assert relay_call(base + "/pending?source=bridge", token=key)[0] == 200
            assert queue.watch_seen_seconds_ago() is None

            assert relay_call(base + "/pending", token=key)[0] == 200
            assert queue.watch_seen_seconds_ago() is not None
        finally:
            server.shutdown()
            server.server_close()

    def test_the_bridges_poll_writes_no_log_line(self, fresh_auth, capsys):
        # Every two seconds, all day: 40,000 lines that said nothing, and
        # they pushed the lines that do say something out of the log.
        server, _ = watch_relay.serve(port=0, auth=fresh_auth)
        _serve(server)
        base = "http://127.0.0.1:%d" % server.server_address[1]
        try:
            capsys.readouterr()
            assert relay_call(base + "/pending?source=bridge",
                              token=fresh_auth.bootstrap)[0] == 200
            assert relay_call(base + "/pending?source=bridge", token="wrong")[0] == 403
            assert relay_call(base + "/pending", token=fresh_auth.bootstrap)[0] == 200
        finally:
            server.shutdown()
            server.server_close()
        logged = [line for line in capsys.readouterr().err.splitlines() if "/pending" in line]
        assert len(logged) == 2, logged
        assert not any("source=bridge" in line and " 200 " in line for line in logged)

        server.shutdown()
        server.server_close()

    def test_this_computers_own_check_ins_are_logged_once_an_hour(self, fresh_auth, capsys):
        # 28,000 of the owner's 40,000 lines (2026-12-25): the log held under
        # four days, so what went wrong on the wrist was often gone.
        server, _ = watch_relay.serve(port=0, auth=fresh_auth)
        _serve(server)
        base = "http://127.0.0.1:%d" % server.server_address[1]
        watch_relay.LIMITS.reset()
        try:
            capsys.readouterr()
            for _ in range(3):
                assert relay_call(base + "/tunnel", token=fresh_auth.bootstrap)[0] == 200
                assert relay_call(base + "/health")[0] == 200
                assert relay_call(base + "/pending", token=fresh_auth.bootstrap)[0] == 200
            # A refusal says something every time.
            for _ in range(2):
                assert relay_call(base + "/tunnel", token="wrong")[0] == 403
        finally:
            server.shutdown()
            server.server_close()
            watch_relay.LIMITS.reset()
        lines = capsys.readouterr().err.splitlines()

        def logged(route, status):
            return sum('"GET %s ' % route in line and " %d " % status in line for line in lines)
        assert logged("/tunnel", 200) == 1, lines
        assert logged("/health", 200) == 1, lines
        assert logged("/pending", 200) == 3, lines
        assert logged("/tunnel", 403) == 2, lines

    def test_a_check_in_from_anywhere_else_is_always_logged(self, monkeypatch, capsys):
        handler = object.__new__(watch_relay.RelayHandler)
        handler.command, handler.path = "GET", "/health"
        handler.request_version, handler.client_address = "HTTP/1.1", ("192.0.2.7", 5)
        handler.requestline = "GET /health HTTP/1.1"
        monkeypatch.setattr(watch_relay.RelayHandler, "_is_local_process", lambda self: False)
        for _ in range(3):
            handler.log_request(200)
        assert capsys.readouterr().err.count("GET /health") == 3


class TestBonjourTXTAddresses:
    """The relay publishes every address it has in the Bonjour TXT record,
    so the watch never has to resolve the service — resolution is the step
    that silently fails on real hardware."""

    def test_txt_carries_port_always(self):
        txt = relay_network.advertise_txt(8977)
        assert txt["port"] == "8977"

    def test_txt_never_carries_the_tunnel(self, monkeypatch):
        """The tunnel URL embeds the travel secret; a TXT record would
        hand it to every device on the network. Never broadcast."""
        monkeypatch.setattr(relay_tunnel, "TUNNEL_URL",
                            "https://x.trycloudflare.com/t/tok")
        txt = relay_network.advertise_txt(8977)
        assert "tunnel" not in txt
        assert "tok" not in json.dumps(txt)

    def test_lan_ips_never_returns_tailnet_addresses(self, monkeypatch):
        class FakeRun:
            stdout = "100.64.0.1\n"
        monkeypatch.setattr(watch_relay.subprocess, "run",
                            lambda *a, **k: FakeRun())
        monkeypatch.setattr(watch_relay.shutil, "which", lambda _: "/usr/sbin/ipconfig")
        assert relay_network.lan_ips() == [] or all(
            not ip.startswith("100.") for ip in relay_network.lan_ips())


class TestEachRequestOnAConnectionStandsAlone:
    """HTTP/1.1 keeps a connection open, and the relay answers every request
    on it with the same handler object. The body and the key a request
    proved were cached on that object and never cleared, so the second
    request on a connection reused the first one's. Found 2026-09-27 in the
    relay log: a card's answer arriving after a poll read the poll's empty
    body (400), its own body was left unread and corrupted the next request
    — and a request with no key rode the key the previous one proved.
    Cloudflare pools connections to the relay across callers, so on the
    travel address that last part was a way in."""

    @pytest.fixture
    def relay(self, fresh_auth):
        watch_relay.LIMITS.reset()
        server, queue = watch_relay.serve(port=0, auth=_known_watch(fresh_auth))
        real = server.get_request

        def from_the_lan():
            # Not loopback: every request must prove a key of its own.
            sock, addr = real()
            return sock, ("192.168.1.77", addr[1])
        server.get_request = from_the_lan
        _serve(server)
        yield server.server_address[1], queue
        server.shutdown()
        server.server_close()

    def _connection(self, port):
        import http.client
        return http.client.HTTPConnection("127.0.0.1", port, timeout=5)

    def _ask(self, conn, method, path, token=None, body=None):
        """One request on `conn`, signed with `token` the way the watch
        signs every request (the key itself never travels)."""
        import time as _time
        import uuid as _uuid
        raw = json.dumps(body).encode() if body is not None else b""
        headers = {"Content-Type": "application/json"}
        if token:
            stamp, nonce = int(_time.time()), _uuid.uuid4().hex
            mac = watch_relay.sign_request(token, method, path.split("?")[0],
                                           stamp, nonce, raw)
            headers["X-Tapproval-Signature"] = "v1 %d %s %s" % (stamp, nonce, mac)
        conn.request(method, path, body=raw if body is not None else None,
                     headers=headers)
        reply = conn.getresponse()
        data = reply.read()
        try:
            return reply.status, json.loads(data or b"{}")
        except ValueError:
            return reply.status, {"raw": data[:80]}

    def test_an_answer_after_a_poll_reads_its_own_body(self, relay):
        port, _queue = relay
        conn = self._connection(port)
        assert self._ask(conn, "GET", "/pending", token="devicetoken")[0] == 200
        status, body = self._ask(conn, "POST", "/decision", token="devicetoken",
                                 body={"id": "gone", "decision": "deny"})
        assert status == 200 and body == {"ok": False}, \
            "the answer read the poll's empty body: %s %s" % (status, body)
        # ...and nothing was left behind to corrupt the next request.
        assert self._ask(conn, "GET", "/pending", token="devicetoken")[0] == 200
        conn.close()

    def test_an_answer_really_reaches_its_card_on_a_reused_connection(self, relay):
        port, queue = relay
        result = {}
        waiter = threading.Thread(target=lambda: result.update(
            decision=queue.submit({"tier": "MEDIUM", "headline": "x", "detail": "x"},
                                  wait=10)[1]), daemon=True)
        waiter.start()
        _wait_until(queue.pending, what="the card to be queued")
        card = queue.pending()[0]["id"]
        conn = self._connection(port)
        self._ask(conn, "GET", "/pending", token="devicetoken")
        status, body = self._ask(conn, "POST", "/decision", token="devicetoken",
                                 body={"id": card, "decision": "allow"})
        waiter.join(timeout=5)
        assert (status, body) == (200, {"ok": True})
        assert result["decision"] == "allow"
        conn.close()

    def test_a_request_without_a_key_does_not_ride_the_one_before(self, relay):
        port, _queue = relay
        conn = self._connection(port)
        assert self._ask(conn, "GET", "/pending", token="devicetoken")[0] == 200
        status, _ = self._ask(conn, "GET", "/pending")
        assert status in (401, 403), \
            "a keyless request was let in on the previous request's key (%s)" % status
        conn.close()


class TestWatchToggle:
    """Exporting env vars in one shell did nothing for the sessions that
    matter — real sessions read settings.json. --watch writes it there."""

    def test_watch_writes_env_for_every_session(self, settings, capsys):
        crc.run_install()
        capsys.readouterr()
        crc.run_watch(True)
        data = json.loads(settings.read_text())
        assert data["env"]["CLAUDE_RISK_MODE"] == "enforce"
        assert data["env"]["CLAUDE_RISK_RELAY"].startswith("http://")
        assert float(data["env"]["CLAUDE_RISK_RELAY_WAIT"]) >= 60

    def test_watch_outlives_its_own_wait(self, settings, capsys):
        """The hook's timeout must exceed the wrist wait, or Claude Code
        kills the hook mid-glance and the card vanishes."""
        crc.run_install()
        crc.run_watch(True)
        capsys.readouterr()
        data = json.loads(settings.read_text())
        timeouts = [h.get("timeout")
                    for entry in data["hooks"]["PermissionRequest"]
                    for h in entry["hooks"] if crc._is_our_hook(h)]
        wait = float(data["env"]["CLAUDE_RISK_RELAY_WAIT"])
        assert timeouts and all(t > wait for t in timeouts)

    def test_no_watch_reverts_cleanly(self, settings, capsys):
        crc.run_install()
        crc.run_watch(True)
        crc.run_watch(False)
        capsys.readouterr()
        data = json.loads(settings.read_text())
        assert "CLAUDE_RISK_MODE" not in data.get("env", {})
        assert data["hooks"]["PermissionRequest"]  # hook itself survives

    def test_watch_is_idempotent(self, settings, capsys):
        crc.run_install()
        crc.run_watch(True)
        capsys.readouterr()
        before = settings.read_text()
        crc.run_watch(True)
        assert settings.read_text() == before
        assert "already on" in capsys.readouterr().out

    def test_a_hook_added_back_under_watch_gets_the_long_timeout(self, settings, capsys):
        """Review 2026-11-21: with the wrist already on and our hook removed
        by hand, installing again added the hook back with 10 s, and --watch
        said "already on" and left it: Claude Code ended the hook after 10 s
        and a tap on the wrist after that went nowhere."""
        crc.run_install()
        crc.run_watch(True)
        data = json.loads(settings.read_text())
        for entry in data["hooks"]["PermissionRequest"]:
            entry["hooks"] = [h for h in entry["hooks"] if not crc._is_our_hook(h)]
        settings.write_text(json.dumps(data))
        crc.run_install()
        crc.run_watch(True)
        capsys.readouterr()
        data = json.loads(settings.read_text())
        timeouts = [h.get("timeout")
                    for entry in data["hooks"]["PermissionRequest"]
                    for h in entry["hooks"] if crc._is_our_hook(h)]
        wait = float(data["env"]["CLAUDE_RISK_RELAY_WAIT"])
        assert timeouts and all(t > wait for t in timeouts), timeouts

    def test_relay_wait_reads_the_environment(self, monkeypatch):
        monkeypatch.setenv("CLAUDE_RISK_RELAY_WAIT", "42")
        assert crc.load_policy()["relay_wait"] == 42.0

    def test_timeout_is_recorded_for_diagnosis(self, tmp_path, monkeypatch):
        """A card nobody answered must be visible in the audit, not silent."""
        import io
        monkeypatch.setenv("CLAUDE_RISK_MODE", "enforce")
        monkeypatch.setenv("CLAUDE_RISK_RELAY", "http://127.0.0.1:1")
        monkeypatch.setenv("CLAUDE_RISK_RELAY_WAIT", "0.2")
        log = tmp_path / "audit.jsonl"
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(log))
        monkeypatch.delenv("CLAUDE_RISK_CONFIG", raising=False)
        event = {"tool_name": "Bash", "tool_input": {"command": "rm -r build"}}
        crc.run_hook(stdin=io.StringIO(json.dumps(event)), stdout=io.StringIO())
        entry = json.loads(log.read_text().strip().splitlines()[-1])
        assert entry["watch"] == "none"


class TestWatchPresence:
    """Claude Code shows its own prompt concurrently with the hook's wait,
    so queueing costs the user nothing — and a wrist raised a minute after
    the prompt fired must still find the card. Presence is diagnostics,
    never a gate."""

    def test_a_card_queues_even_with_no_watch_yet(self):
        queue = watch_relay.CardQueue()          # nobody has ever polled
        result = {}

        def submit():
            _, result["decision"], _ = queue.submit(
                {"tier": "HIGH", "headline": "x", "detail": "x"}, wait=10)

        thread = threading.Thread(target=submit, daemon=True)
        thread.start()
        _wait_until(queue.pending, what="the card to be queued")
        cards = queue.pending(from_watch=True)   # the wrist rises late...
        assert cards, "the card must be waiting for a late wrist"
        queue.decide(cards[0]["id"], "allow")    # ...and can still answer
        thread.join(timeout=5)
        assert result["decision"] == "allow"

    def test_inject_worker_matches_submit_arity(self):
        """`_inject`'s worker unpacks submit()'s return; a 2/3-tuple
        mismatch killed the --demo/--card path silently (worker thread
        died after the wait, outcome never printed)."""
        queue = watch_relay.CardQueue()
        thread = watch_relay._inject(
            queue, {"tier": "HIGH", "headline": "x", "detail": "x"}, wait=10)
        _wait_until(queue.pending, what="the card to be queued")
        cards = queue.pending(from_watch=True)
        assert cards
        queue.decide(cards[0]["id"], "allow")
        thread.join(timeout=5)
        assert not thread.is_alive()      # would still be alive if it raised

    def test_a_recent_poll_counts_as_present(self):
        queue = watch_relay.CardQueue()
        assert not _watch_present(queue)
        queue.pending(from_watch=True)
        assert _watch_present(queue)

    def test_a_stale_poll_does_not(self, monkeypatch):
        import time as _time
        queue = watch_relay.CardQueue()
        queue.pending(from_watch=True)
        queue.last_poll = _time.monotonic() - (queue.WATCH_PRESENT_SECONDS + 5)
        assert not _watch_present(queue)


class TestLateDecisions:
    """A late answer must be refused, and refused visibly — a tap that
    silently does nothing is indistinguishable from a broken button."""

    def test_relay_refuses_an_answer_for_a_card_it_no_longer_holds(self):
        queue = watch_relay.CardQueue()
        queue.pending(from_watch=True)
        card_id, decision, _ = queue.submit(
            {"tier": "HIGH", "headline": "x", "detail": "x"}, wait=0.1)
        assert decision == "none"                    # nobody answered in time
        assert queue.decide(card_id, "allow") is False   # too late, refused
        assert queue.pending() == []

    def test_an_answer_in_time_is_accepted(self):
        queue = watch_relay.CardQueue()
        queue.pending(from_watch=True)
        result = {}

        def submit():
            result["id"], result["decision"], result["answer"] = queue.submit(
                {"tier": "HIGH", "headline": "x", "detail": "x"}, wait=5)

        thread = threading.Thread(target=submit)
        thread.start()
        pending = _wait_until(queue.pending, what="the card to be queued")
        assert queue.decide(pending[0]["id"], "deny") is True
        thread.join(timeout=6)
        assert result["decision"] == "deny"


class TestWaitsOnlyWhileWatched:
    """The card stays up while the watch is listening and is released the
    moment it isn't — that is what makes a long window safe."""

    def test_a_lowered_wrist_does_not_cost_the_question(self):
        """Once asked, the card stands until answered — a wrist that stops
        polling for a while must never retract it. (The owner's rule, twice.)"""
        queue = watch_relay.CardQueue()
        # This queue's own probe clock, twenty times faster: the wait below
        # then spans twelve probes in 0.6 s where six took 6 s.
        queue.PROBE_SECONDS = 0.05
        queue.pending(from_watch=True)
        done = threading.Event()

        def submit():
            queue.submit({"tier": "HIGH", "headline": "x", "detail": "x"},
                         wait=600)
            done.set()

        threading.Thread(target=submit, daemon=True).start()
        _wait_until(queue.pending, what="the card to be queued")
        assert queue.pending(), "card should be up while the watch is present"
        # The watch goes quiet: last poll ages far past the presence window.
        queue.last_poll = time.monotonic() - (queue.WATCH_PRESENT_SECONDS + 60)
        # Not a wait: time has to pass, past several of submit()'s probes,
        # with nothing happening. CardQueue reads time.monotonic itself, so
        # there is no clock to wind forward instead.
        time.sleep(0.6)
        assert not done.is_set(), "the card must still be waiting"
        assert queue.pending(), "and still visible for the returning wrist"

    def test_keeps_waiting_while_the_watch_keeps_polling(self):
        queue = watch_relay.CardQueue()
        queue.pending(from_watch=True)
        done = threading.Event()

        def submit():
            queue.submit({"tier": "HIGH", "headline": "x", "detail": "x"},
                         wait=600)
            done.set()

        threading.Thread(target=submit, daemon=True).start()
        for _ in range(6):          # keep the watch "present" for ~3s
            time.sleep(0.5)         # time passing, not a wait: see above
            queue.pending(from_watch=True)
        assert not done.is_set(), "must still be waiting for a listening watch"
        assert queue.pending()


class TestGhostCards:
    """A card whose hook has died is an already-answered question; it must
    leave the wrist immediately, not haunt it for the rest of the wait."""

    def test_dead_caller_retracts_the_card_promptly(self):
        queue = watch_relay.CardQueue()
        queue.pending(from_watch=True)
        alive = {"value": True}
        probes = []
        result = {}

        def probed():
            living = alive["value"]         # read first, then say so
            probes.append(living)
            return living

        def submit():
            started = time.monotonic()
            _, result["decision"], _ = queue.submit(
                {"tier": "HIGH", "headline": "x", "detail": "x"}, wait=600,
                caller_alive=probed)
            result["elapsed"] = time.monotonic() - started

        thread = threading.Thread(target=submit)
        thread.start()
        # The hook dies mid-wait: after the card is up and the first probe
        # has seen it alive, so the retraction is the probe clock's doing.
        _wait_until(lambda: probes and queue.pending(),
                    what="the card to be up and probed once")
        assert queue.pending(), "card should be up while the hook lives"
        alive["value"] = False                    # the hook was killed
        thread.join(timeout=10)
        assert result["decision"] == "none"
        # One probe clock (PROBE_SECONDS) plus slack: the old 5 s clock
        # fails this, which is the point of the bound.
        assert result["elapsed"] < 3
        assert queue.pending() == []              # retracted, not haunting

    @pytest.mark.parametrize("how, reason", [
        ("tap", "answered-here"),
        ("hook", "hook-gone"),
        ("phone", "answered-elsewhere"),
        ("clock", "expired"),
    ])
    def test_the_log_says_why_a_card_left(self, how, reason, capsys):
        """A slow "Handled elsewhere" is diagnosed from two log lines: when
        the card was queued, and when and why it left. Each of the four
        ways out names itself."""
        queue = watch_relay.CardQueue()
        result = {}

        def submit():
            result["value"] = queue.submit(
                {"tier": "HIGH", "headline": "x", "detail": "x"},
                wait=0.3 if how == "clock" else 30,
                caller_alive=lambda: how != "hook",
                resolved_elsewhere=lambda: how == "phone")

        thread = threading.Thread(target=submit, daemon=True)
        thread.start()
        if how == "tap":
            card = _wait_until(queue.pending, what="the card to be queued")[0]
            queue.decide(card["id"], "allow")
        thread.join(timeout=5)
        card_id = result["value"][0]
        err = capsys.readouterr().err
        assert re.search(r"relay: left %s %s after \d+ms" % (card_id, reason),
                         err), err

    def test_probes_keep_time_not_card_traffic(self):
        """The faster probe clock must stay a clock: a flood of unrelated
        cards wakes every waiter, and the transcript must not be read once
        per wakeup."""
        queue = watch_relay.CardQueue()
        queue.PROBE_SECONDS = 0.2
        probes = []
        stop = threading.Event()

        def probed():
            probes.append(time.monotonic())
            return stop.is_set()

        thread = threading.Thread(target=lambda: queue.submit(
            {"tier": "HIGH", "headline": "x", "detail": "x"}, wait=30,
            resolved_elsewhere=probed), daemon=True)
        thread.start()
        _wait_until(lambda: probes, what="the first probe")
        started = time.monotonic()
        # Not a wait: traffic has to flow for a while. Each unrelated card
        # notifies every waiter; each is decided at once so none lingers.
        while time.monotonic() - started < 1.0:
            other = threading.Thread(target=lambda: queue.submit(
                {"tier": "LOW", "headline": "y", "detail": "y"}, wait=0.05),
                daemon=True)
            other.start()
            other.join()
        elapsed = time.monotonic() - started
        stop.set()
        thread.join(timeout=5)
        # About elapsed / 0.2 probes, give or take; per-wakeup probing
        # would be in the dozens.
        assert len(probes) <= elapsed / queue.PROBE_SECONDS + 3, len(probes)

    def test_a_live_caller_keeps_waiting(self):
        queue = watch_relay.CardQueue()
        queue.pending(from_watch=True)
        done = threading.Event()

        def submit():
            queue.submit({"tier": "HIGH", "headline": "x", "detail": "x"},
                         wait=600, caller_alive=lambda: True)
            done.set()

        threading.Thread(target=submit, daemon=True).start()
        for _ in range(4):
            time.sleep(0.5)
            queue.pending(from_watch=True)
        assert not done.is_set()
        assert queue.pending()


class TestNoticesCarryATone:
    """A thread notice says which kind of thing it is, so the watch can
    draw it: "signin" (Claude Code's own sign-in has lapsed, and the fix
    is on the Mac), "error" (a line the CLI marks as a failure), and
    "output" (what a slash command printed — a /recap is not a fault).
    Until 2026-10-11 every notice was the same red, and a wrist /recap
    sent while the CLI was signed out came back as the CLI's raw
    "Failed to authenticate…" in red: the existing rewrite only looked
    at assistant prose, and this time the line was a local_command."""

    SIGNED_OUT = watch_dashboard.SIGNED_OUT_NOTICE

    def _notices(self, tmp_path, name, lines):
        _write_transcript(tmp_path, "-p", name + ".jsonl",
                          [{"cwd": "/x", "message": {"role": "user", "content": "hello"}}] + lines)
        turns = watch_dashboard.session_thread(name, projects_dir=str(tmp_path))
        return [(t["text"], t.get("tone")) for t in turns if t.get("kind") == "notice"]

    def test_a_signed_out_cli_answering_a_slash_command_is_a_signin_notice(self, tmp_path):
        # The line exactly as Claude Code wrote it on 2026-10-11.
        notices = self._notices(tmp_path, "tone1", [
            {"message": {"role": "user", "content": "<command-name>/recap</command-name>"}},
            {"type": "system", "subtype": "local_command", "level": "info",
             "content": "<local-command-stdout>Failed to authenticate: OAuth session "
                        "expired and could not be refreshed</local-command-stdout>"},
        ])
        assert notices == [(self.SIGNED_OUT, "signin")]

    def test_the_same_on_stderr_is_the_same_notice(self, tmp_path):
        notices = self._notices(tmp_path, "tone2", [
            {"type": "system", "subtype": "local_command", "level": "error",
             "content": "<local-command-stderr>Failed to authenticate: API Error: "
                        "401</local-command-stderr>"},
        ])
        assert notices == [(self.SIGNED_OUT, "signin")]

    def test_a_recaps_output_is_output_not_a_fault(self, tmp_path):
        notices = self._notices(tmp_path, "tone3", [
            {"message": {"role": "user", "content": "<command-name>/recap</command-name>"}},
            {"type": "system", "subtype": "local_command", "level": "info",
             "content": "<local-command-stdout>Goal: ship. Next: merge.</local-command-stdout>"},
        ])
        assert notices == [("Goal: ship. Next: merge.", "output")]

    def test_a_line_the_cli_marks_as_an_error_is_an_error(self, tmp_path):
        notices = self._notices(tmp_path, "tone4", [
            {"type": "system", "level": "error", "content": "API rate limit reached"},
        ])
        assert notices == [("API rate limit reached", "error")]

    def test_a_sign_in_failure_in_claudes_prose_is_a_signin_notice(self, tmp_path):
        notices = self._notices(tmp_path, "tone5", [
            {"message": {"role": "assistant", "content": [
                {"type": "text", "text": "Failed to authenticate: OAuth session "
                                         "expired and could not be refreshed"}]}},
        ])
        assert notices == [(self.SIGNED_OUT, "signin")]

    def test_every_notice_has_one_of_the_three_tones(self, tmp_path):
        _write_transcript(tmp_path, "-p", "tone6.jsonl", [
            {"cwd": "/x", "message": {"role": "user", "content": "hello"}},
            {"type": "system", "subtype": "local_command",
             "content": "<local-command-stderr>Unknown command: /verify</local-command-stderr>"},
            {"type": "system", "level": "error", "content": "Something broke"},
            {"type": "system", "subtype": "local_command",
             "content": "<local-command-stdout>Failed to authenticate</local-command-stdout>"},
        ])
        turns = watch_dashboard.session_thread("tone6", projects_dir=str(tmp_path))
        notices = [t for t in turns if t.get("kind") == "notice"]
        assert len(notices) == 3
        assert all(t.get("tone") in ("signin", "error", "output") for t in notices), notices


class TestPhoneSilenceMirror:
    """Parity may only skip what Claude Code ITSELF answers silently. Our
    recognition tables are broader (pytest, brew, xcodebuild -list are SAFE
    to us) — those DO prompt on the phone and must card the wrist."""

    @pytest.mark.parametrize("command,silent", [
        ("git status", True),
        ("gh pr view 12", True),
        ("docker ps -a", True),
        ("grep -n foo bar.py", True),
        ("pytest", False),
        ("brew list", False),
        ("xcodebuild -list", False),
        ("kubectl get pods", False),
        ("git status && pytest", False),   # every segment must qualify
    ])
    def test_lead_command_mirror(self, command, silent):
        assert crc.phone_would_auto_allow(
            "Bash", {"command": command}) is silent

    def test_non_bash_read_tools_are_silent(self):
        assert crc.phone_would_auto_allow("Read", {"file_path": "/x"}) is True

    def test_safe_but_phone_prompting_still_cards(self, live_relay,
                                                  tmp_path, monkeypatch):
        """pytest is SAFE in our tables but prompts on the phone — the
        wrist must card it, not skip it as parity."""
        import io
        port, queue = live_relay

        def press():
            cards = _wait_until(lambda: queue.pending(from_watch=True),
                                what="the pytest card")
            queue.decide(cards[0]["id"], "allow")

        threading.Thread(target=press, daemon=True).start()
        monkeypatch.setenv("CLAUDE_RISK_MODE", "enforce")
        monkeypatch.setenv("CLAUDE_RISK_RELAY", "http://127.0.0.1:%d" % port)
        monkeypatch.setenv("CLAUDE_RISK_RELAY_WAIT", "10")
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "a.jsonl"))
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH",
                           str(tmp_path / "settings.json"))
        monkeypatch.delenv("CLAUDE_RISK_CONFIG", raising=False)
        monkeypatch.delenv("CLAUDE_RISK_AUTO_ALLOW", raising=False)
        out = io.StringIO()
        crc.run_hook(stdin=io.StringIO(json.dumps(
            {"tool_name": "Bash", "tool_input": {"command": "pytest"}})),
            stdout=out)
        result = json.loads(out.getvalue())["hookSpecificOutput"]
        # An allow is the bare checked shape; the reason is audited,
        # not sent — anything extra risks failing validation again.
        assert result["decision"] == {"behavior": "allow"}


class TestSeveralLabelsFitTheRelay:
    def test_four_long_labels_are_kept_whole(self):
        """A multi-select answer is up to four labels, one per line; the
        relay kept 200 characters and the hook 600."""
        queue = watch_relay.CardQueue()
        queue.pending(from_watch=True)
        result = {}
        labels = "\n".join(("Option %d " % n) + "x" * 120 for n in range(4))

        def submit():
            _, result["decision"], result["answer"] = queue.submit(
                {"tier": "MEDIUM", "headline": "q", "detail": "q"}, wait=5)

        thread = threading.Thread(target=submit, daemon=True)
        thread.start()
        _wait_until(queue.pending, what="the card to be queued")
        assert queue.decide(queue.pending()[0]["id"], "answer", answer=labels)
        thread.join(5)
        assert result["answer"] == labels

    def test_four_very_long_labels_are_kept_whole(self):
        """At 600 characters the fourth of four long labels was cut, and a
        cut label is no longer one of the question's options."""
        queue = watch_relay.CardQueue()
        queue.pending(from_watch=True)
        result = {}
        labels = "\n".join(("Option %d " % n) + "x" * 400 for n in range(4))
        assert len(labels) > 1600

        def submit():
            _, result["decision"], result["answer"] = queue.submit(
                {"tier": "MEDIUM", "headline": "q", "detail": "q"}, wait=5)

        thread = threading.Thread(target=submit, daemon=True)
        thread.start()
        _wait_until(queue.pending, what="the card to be queued")
        assert queue.decide(queue.pending()[0]["id"], "answer", answer=labels)
        thread.join(5)
        assert result["answer"] == labels
        assert crc.ANSWER_CHARS >= len(labels)


class TestEmptyAnswerRefused:
    def test_answer_with_no_words_is_refused(self):
        queue = watch_relay.CardQueue()
        queue.pending(from_watch=True)
        result = {}

        def submit():
            _, result["decision"], _ = queue.submit(
                {"tier": "MEDIUM", "headline": "q", "detail": "q"}, wait=5)

        threading.Thread(target=submit, daemon=True).start()
        _wait_until(queue.pending, what="the card to be queued")
        live = queue.pending()[0]["id"]
        assert queue.decide(live, "answer") is False          # no words
        assert queue.decide(live, "answer", answer="Ja") is True


class TestAnsweredQuestionsCount:
    def test_watch_answer_counts_in_activity(self, tmp_path):
        log = tmp_path / "audit.jsonl"
        log.write_text(json.dumps({
            "ts": "2099-01-01T10:00:00+00:00", "tier": "MEDIUM",
            "decision": "escalate", "watch": "answer",
            "answer": "Ja, uret virker", "headline": "Virker uret?",
        }) + "\n")
        stats = watch_relay.activity_summary(
            audit_log=str(log),
            now=__import__("datetime").datetime(
                2099, 1, 1, 12, tzinfo=__import__("datetime").timezone.utc
            ).timestamp())
        assert stats["answered_on_watch"] == 1


class TestResolvedElsewhere:
    """A prompt answered on the phone or terminal must leave the wrist:
    Claude Code does not reliably kill the hook, so the relay watches the
    session transcript for the tool_result of the very call the card asks
    about."""

    def _card_and_transcript(self, tmp_path, command="rm -r build"):
        fingerprint = crc._card_fingerprint("Bash", {"command": command})
        lines = [
            {"cwd": "/x", "message": {"role": "user", "content": "go"}},
            {"message": {"role": "assistant", "content": [
                {"type": "tool_use", "id": "toolu_e2e_1", "name": "Bash",
                 "input": {"command": command}}]}},
        ]
        path = _write_transcript(tmp_path, "-p", "resolvedsess01.jsonl", lines)
        card = {"tier": "HIGH", "headline": "x", "detail": command,
                "tool": "Bash", "session_id": "resolvedsess01",
                "fingerprint": fingerprint}
        return card, path

    def test_a_phone_answer_retracts_the_card(self, tmp_path):
        import time as _time
        card, path = self._card_and_transcript(tmp_path)
        queue = watch_relay.CardQueue()
        queue.pending(from_watch=True)
        result = {}
        resolver = watch_relay._prompt_resolver(card, projects_dir=str(tmp_path))
        probes = []

        def probed():
            answered = resolver()           # read first, then say so
            probes.append(answered)
            return answered

        def submit():
            started = _time.monotonic()
            _, result["decision"], _ = queue.submit(
                card, wait=30, resolved_elsewhere=probed)
            result["elapsed"] = _time.monotonic() - started

        thread = threading.Thread(target=submit, daemon=True)
        thread.start()
        # The phone answers mid-wait: after the first probe has read the
        # transcript's tail, as it would for a card already standing.
        _wait_until(lambda: probes and queue.pending(),
                    what="the card to be up and probed once")
        assert queue.pending(), "card should be up before the phone answers"
        # The phone answers: the session writes the tool_result.
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_e2e_1",
                 "content": "ok"}]}}) + "\n")
        thread.join(timeout=15)
        assert result["decision"] == "none"
        # Retracted within a probe clock or two, not expired — and not on
        # the old 5 s clock, which left a phone answer on the wrist.
        assert result["elapsed"] < 3
        assert queue.pending() == []

    def test_unrelated_results_do_not_retract(self, tmp_path):
        import time as _time
        card, path = self._card_and_transcript(tmp_path)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"message": {"role": "assistant",
                "content": [{"type": "tool_use", "id": "toolu_other",
                             "name": "Bash",
                             "input": {"command": "ls"}}]}}) + "\n")
            handle.write(json.dumps({"message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_other",
                 "content": "ok"}]}}) + "\n")
        queue = watch_relay.CardQueue()
        queue.pending(from_watch=True)
        started = _time.monotonic()
        _, decision, _ = queue.submit(
            card, wait=1.5,
            resolved_elsewhere=watch_relay._prompt_resolver(
                card, projects_dir=str(tmp_path)))
        assert decision == "none"
        assert _time.monotonic() - started >= 1.4   # ran to expiry

    def test_an_earlier_run_of_the_same_command_is_history(self, tmp_path):
        """The same command, asked and answered earlier in the session,
        sits in the tail the first look reads. Its result is that call's
        answer, not this card's: the card retracted at once and the wrist
        never saw it (2026-11-21 review; six cards in the owner's relay log
        left about 2 s after they came, one refusing his Allow)."""
        card, path = self._card_and_transcript(tmp_path)
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
        earlier = [
            json.dumps({"message": {"role": "assistant", "content": [
                {"type": "tool_use", "id": "toolu_earlier", "name": "Bash",
                 "input": {"command": "rm -r build"}}]}}) + "\n",
            json.dumps({"message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_earlier",
                 "content": "rejected"}]}}) + "\n",
        ]
        with open(path, "w", encoding="utf-8") as handle:
            handle.writelines(lines[:1] + earlier + lines[1:])
        resolver = watch_relay._prompt_resolver(card, projects_dir=str(tmp_path))
        assert resolver() is False, "an earlier answer retracted the card"
        assert resolver() is False
        # This card's own call is answered: now it leaves.
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_e2e_1",
                 "content": "ok"}]}}) + "\n")
        assert resolver() is True

    def test_a_call_answered_before_the_first_look_still_retracts(self, tmp_path):
        """When every matching call in the tail already has its result, the
        prompt was answered before the relay looked: the card leaves, as
        it always did."""
        card, path = self._card_and_transcript(tmp_path)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_e2e_1",
                 "content": "ok"}]}}) + "\n")
        resolver = watch_relay._prompt_resolver(card, projects_dir=str(tmp_path))
        assert resolver() is True

    def test_a_line_with_an_odd_id_is_not_an_error(self, tmp_path):
        """An id that is a list cannot be a dict key: the resolver says
        "not answered" rather than raising out of the card's wait."""
        card, path = self._card_and_transcript(tmp_path)
        with open(path, "a") as handle:
            handle.write(json.dumps({"message": {"role": "assistant", "content": [
                {"type": "tool_use", "id": ["odd"], "name": "Bash",
                 "input": {"command": "ls"}}]}}) + "\n")
        resolver = watch_relay._prompt_resolver(card, projects_dir=str(tmp_path))
        assert resolver() is False

    def test_an_old_relay_stops_remembering_card_ids(self):
        # The ids are for not_here_yet(), which only a relay in its first
        # minute asks; kept for good, they grew with every card for weeks.
        queue = watch_relay.CardQueue()
        queue.started -= queue.START_GRACE_SECONDS + 1
        queue.submit({"tier": "HIGH", "headline": "x", "tool": "Bash"}, wait=0)
        assert not queue._seen

    def test_the_skill_list_cache_is_bounded(self, tmp_path, monkeypatch):
        monkeypatch.setattr(watch_relay, "_SKILLS_CACHE", {})
        for n in range(watch_relay.SKILLS_CACHE_MAX + 5):
            watch_relay.known_skills(cwd=str(tmp_path / str(n)), home=str(tmp_path))
        assert len(watch_relay._SKILLS_CACHE) == watch_relay.SKILLS_CACHE_MAX

    def test_a_probe_that_raises_leaves_no_card_behind(self):
        """Whatever ends the wait, the card leaves the wrist: one left behind
        took taps that went nowhere until the relay restarted."""
        queue = watch_relay.CardQueue()

        def broken():
            raise TypeError("a probe's bug")

        with pytest.raises(TypeError):
            queue.submit({"tier": "HIGH", "headline": "x", "tool": "Bash"}, wait=5,
                         resolved_elsewhere=broken)
        assert queue.pending() == []

    def test_a_rewritten_transcript_never_matches_history(self, tmp_path):
        """Compaction rewrites the file smaller. The resolver must go
        dormant past the rewrite — matching an EARLIER identical command's
        old result would retract a live card nobody answered."""
        card, path = self._card_and_transcript(tmp_path)
        resolver = watch_relay._prompt_resolver(
            card, projects_dir=str(tmp_path))
        assert resolver() is False                    # tracks the tail
        # The rewrite: smaller file whose HISTORY holds the same command,
        # already run and answered once before.
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"message": {
                "role": "assistant", "content": [
                    {"type": "tool_use", "id": "toolu_old", "name": "Bash",
                     "input": {"command": "rm -r build"}}]}}) + "\n")
            handle.write(json.dumps({"message": {
                "role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "toolu_old",
                     "content": "ok"}]}}) + "\n")
        assert resolver() is False                    # dormant, not fooled
        # A fresh result APPENDED after the rewrite must not match either:
        # its tool_use was consumed by the dormant skip.
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"message": {
                "role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "toolu_old",
                     "content": "ok"}]}}) + "\n")
        assert resolver() is False


class TestTaskVerdictsCanRecover:
    """Only an exit marker is forever: a task whose output file was
    momentarily unreadable or long-quiet must be able to count as running
    again — and an exit marker beats a stale mtime."""

    def test_exit_marker_wins_even_when_stale(self, tmp_path, monkeypatch):
        tasks = tmp_path / "claude-1" / "x" / "sess" / "tasks"
        tasks.mkdir(parents=True)
        out = tasks / "tid1.output"
        out.write_text("...\n[exited with code 0]\n")
        os.utime(out, (1, 1))                       # ancient mtime
        import glob as _glob
        monkeypatch.setattr(_glob, "glob",
                            lambda pattern: [str(out)])
        assert watch_dashboard._task_state("sess", "tid1") == "done"

    def test_stale_but_alive_is_unknown_not_done(self, tmp_path, monkeypatch):
        import glob as _glob
        out = tmp_path / "tid2.output"
        out.write_text("still working\n")
        os.utime(out, (1, 1))                       # quiet for years
        monkeypatch.setattr(_glob, "glob", lambda pattern: [str(out)])
        assert watch_dashboard._task_state("sess", "tid2") == "unknown"
        # The task wakes and writes again: the verdict must recover.
        out.write_text("still working\nmore output\n")
        assert watch_dashboard._task_state("sess", "tid2") == "running"


class TestAlwaysMirrorsThePhone:
    """The phone offers "don't ask again" exactly when Claude Code sends
    permission suggestions — the wrist must never offer (or honor) a
    third choice the phone doesn't have."""

    def test_suggestions_set_can_always(self, tmp_path):
        policy = dict(crc.DEFAULT_POLICY, audit_log=str(tmp_path / "a.jsonl"))
        _, _, card = crc.build_response(
            {"tool_name": "Bash", "tool_input": {"command": "rm -r build"},
             "permission_suggestions": [{"type": "rule"}]}, policy)
        assert card["can_always"] is True

    def test_no_suggestions_no_always(self, tmp_path):
        policy = dict(crc.DEFAULT_POLICY, audit_log=str(tmp_path / "a.jsonl"))
        _, _, card = crc.build_response(
            {"tool_name": "Bash", "tool_input": {"command": "rm -r build"}},
            policy)
        assert card["can_always"] is False

    def test_relay_never_records_a_grant_the_phone_would_not_offer(self):
        import time as _time
        queue = watch_relay.CardQueue()
        queue.pending(from_watch=True)
        card = {"tier": "HIGH", "headline": "x", "detail": "x",
                "tool": "Bash", "session_id": "s1",
                "fingerprint": "abc123", "can_always": False}

        refused = []

        def press_always():
            cards = _wait_until(queue.pending, what="the card to press always on")
            # Refused outright now (S5); the allow after it is this once.
            refused.append(queue.decide(cards[0]["id"], "always"))
            queue.decide(cards[0]["id"], "allow")

        threading.Thread(target=press_always, daemon=True).start()
        _, decision, _ = queue.submit(dict(card), wait=10)
        assert refused == [False]
        assert decision == "allow"        # this once — a human tapped
        # The identical ask again must NOT be answered from a grant.
        started = _time.monotonic()
        _, decision2, _ = queue.submit(dict(card), wait=1.2)
        assert decision2 == "none"
        assert _time.monotonic() - started >= 1.0


class TestFullTextReachesTheWrist:
    """A 2KB cap once cut a real reply mid-sentence on the watch (the
    message was 2549 chars; the cut landed exactly at byte 2048). The
    wrist shows the full text, like the phone."""

    def test_a_long_reply_survives_intact(self, tmp_path):
        tail = "Hæver jeg den til fem minutter, sparer jeg trafikken. SLUT"
        long_text = ("A" * 2500) + " " + tail
        _write_transcript(tmp_path, "-p", "longmsg01.jsonl", [
            {"cwd": "/x", "message": {"role": "user", "content": "go"}},
            {"message": {"role": "assistant", "content": [
                {"type": "text", "text": long_text}]}},
        ])
        path = watch_relay._find_transcript("longmsg01",
                                            projects_dir=str(tmp_path))
        turns, _, _ = watch_relay._parse_thread(path, 14)
        assert turns[-1]["text"].endswith("SLUT")

    def test_the_truly_enormous_is_cut_at_a_word_and_says_so(self, tmp_path):
        import watch_dashboard
        enormous = ("ord " * (watch_dashboard.TURN_CHARS // 4 + 2000)).strip()
        _write_transcript(tmp_path, "-p", "longmsg02.jsonl", [
            {"cwd": "/x", "message": {"role": "user", "content": "go"}},
            {"message": {"role": "assistant", "content": [
                {"type": "text", "text": enormous}]}},
        ])
        path = watch_relay._find_transcript("longmsg02",
                                            projects_dir=str(tmp_path))
        turns, _, _ = watch_relay._parse_thread(path, 14)
        text = turns[-1]["text"]
        assert len(text) <= watch_dashboard.TURN_CHARS + 2
        assert text.endswith(" …")
        assert not text[:-2].endswith("or")   # cut at the word boundary


class TestSubagentCardsRetract:
    """A card raised inside a subagent must leave the wrist when answered.

    Claude Code writes a subagent's tool calls to its own transcript —
    `<project>/<session-id>/subagents/agent-*.jsonl` — not to the session
    file. The resolver used to watch only the session file, so it never
    saw the originating tool_use, no result could ever match it, and the
    card sat on the wrist until the 24-hour wait expired. Found live with
    six such cards stacked up from one session.
    """

    TOOL, TOOL_INPUT = "Bash", {"command": "rm -rf /tmp/subagent-target"}

    def _setup(self, tmp_path, monkeypatch):
        monkeypatch.setattr(watch_relay, "RESOLVER_RESCAN_SECONDS", 0.0)
        sid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        project = tmp_path / "-Users-someone-Developer-Demo"
        project.mkdir()
        (project / (sid + ".jsonl")).write_text(
            json.dumps({"type": "user", "message": {"content": "hi"}}) + "\n",
            encoding="utf-8")
        card = {"session_id": sid, "tool": self.TOOL,
                "fingerprint": crc._card_fingerprint(self.TOOL, self.TOOL_INPUT)}
        check = watch_relay._prompt_resolver(card, projects_dir=str(tmp_path))
        return check, project / sid / "subagents"

    def _write(self, path, *blocks):
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            for block in blocks:
                handle.write(json.dumps(
                    {"type": "assistant", "isSidechain": True,
                     "message": {"content": [block]}}) + "\n")

    def test_a_subagent_card_is_retracted_when_answered_elsewhere(
            self, tmp_path, monkeypatch):
        check, subagents = self._setup(tmp_path, monkeypatch)
        assert check() is False
        agent = subagents / "agent-deadbeef.jsonl"
        self._write(agent, {"type": "tool_use", "id": "toolu_SUB",
                            "name": self.TOOL, "input": self.TOOL_INPUT})
        assert check() is False, "asked but unanswered must not retract"
        self._write(agent, {"type": "tool_result",
                            "tool_use_id": "toolu_SUB", "content": "ok"})
        assert check() is True

    def test_a_subagent_starting_after_the_card_is_still_watched(
            self, tmp_path, monkeypatch):
        """The subagent that raises the card does not exist when the card
        is posted, which is why the directory is rescanned."""
        check, subagents = self._setup(tmp_path, monkeypatch)
        assert not subagents.exists()
        check()
        agent = subagents / "agent-later.jsonl"
        self._write(agent, {"type": "tool_use", "id": "toolu_LATE",
                            "name": self.TOOL, "input": self.TOOL_INPUT},
                    {"type": "tool_result", "tool_use_id": "toolu_LATE",
                     "content": "done"})
        assert check() is True

    def test_another_subagents_answer_does_not_retract_this_card(
            self, tmp_path, monkeypatch):
        """Several subagents run at once; only a matching call counts."""
        check, subagents = self._setup(tmp_path, monkeypatch)
        other = subagents / "agent-other.jsonl"
        self._write(other, {"type": "tool_use", "id": "toolu_OTHER",
                            "name": self.TOOL,
                            "input": {"command": "echo something else"}},
                    {"type": "tool_result", "tool_use_id": "toolu_OTHER",
                     "content": "ok"})
        assert check() is False


class TestAnsweredElsewhereDespiteExtraFields:
    """Claude Code gives the hook fields it never writes to the transcript.

    Seen 2026-09-17: two DesignSync prompts answered on the phone at 08:24
    were still on the wrist at 12:40. The hook's copy of the input carried
    consent fields the transcript's tool_use does not, so the whole-input
    fingerprint could never match and nothing retracted the cards.
    """

    TOOL = "DesignSync"
    RECORDED = {"method": "create_project", "name": "HOV – Ugerytmen forslag"}
    HOOK_SAW = dict(RECORDED, consentBitShown="none", consentAskCanReachUser="no")

    def _check(self, tmp_path, hook_input=None, digests=True):
        sid = "028d9dce-1dd1-4a2a-a64b-36164180af42"
        project = tmp_path / "-Users-someone-Developer-Demo"
        project.mkdir()
        transcript = project / (sid + ".jsonl")
        transcript.write_text("", encoding="utf-8")
        seen = hook_input or self.HOOK_SAW
        card = {"session_id": sid, "tool": self.TOOL,
                "fingerprint": crc._card_fingerprint(self.TOOL, seen)}
        if digests:
            card["input_digests"] = crc._input_digests(self.TOOL, seen)
        return watch_relay._prompt_resolver(card, projects_dir=str(tmp_path)), transcript

    def _append(self, transcript, recorded, use_id="toolu_DS"):
        with open(transcript, "a", encoding="utf-8") as handle:
            for block in ({"type": "tool_use", "id": use_id, "name": self.TOOL,
                           "input": recorded},
                          {"type": "tool_result", "tool_use_id": use_id,
                           "content": "ok"}):
                handle.write(json.dumps({"type": "assistant",
                                         "message": {"content": [block]}}) + "\n")

    def test_the_fingerprints_really_differ(self):
        """The premise, so this class cannot pass for the wrong reason."""
        assert (crc._card_fingerprint(self.TOOL, self.HOOK_SAW)
                != crc._card_fingerprint(self.TOOL, self.RECORDED))

    def test_a_card_is_retracted_when_the_transcript_recorded_less(self, tmp_path):
        check, transcript = self._check(tmp_path)
        assert check() is False
        self._append(transcript, self.RECORDED)
        assert check() is True

    def test_a_card_from_an_older_hook_without_digests_still_matches_exactly(self, tmp_path):
        check, transcript = self._check(tmp_path, hook_input=self.RECORDED, digests=False)
        check()
        self._append(transcript, self.RECORDED)
        assert check() is True

    def test_a_different_value_is_a_different_call(self, tmp_path):
        check, transcript = self._check(tmp_path)
        check()
        self._append(transcript, dict(self.RECORDED, name="Another project"))
        assert check() is False

    def test_a_key_the_hook_never_saw_is_a_different_call(self, tmp_path):
        check, transcript = self._check(tmp_path)
        check()
        self._append(transcript, dict(self.RECORDED, extra="x"))
        assert check() is False

    def test_an_empty_recorded_input_matches_nothing(self, tmp_path):
        check, transcript = self._check(tmp_path)
        check()
        self._append(transcript, {})
        assert check() is False

    def test_the_hook_puts_digests_on_every_card(self):
        event = {"tool_name": self.TOOL, "tool_input": self.HOOK_SAW,
                 "session_id": "s", "cwd": "/tmp"}
        _, _, card = crc.build_response(event, dict(crc.DEFAULT_POLICY))
        assert card["input_digests"] == crc._input_digests(self.TOOL, self.HOOK_SAW)
        assert set(card["input_digests"]) == set(self.HOOK_SAW)


class TestTwoRelaysOnePort:
    """2026-09-23, 12:22: a SessionStart asked the relay's /health, got no
    answer inside two seconds — the relay was waiting on `claude auth
    status` — and started a second relay. The second died binding port
    8977, the crash reporter mailed the owner about a relay that was
    serving fine, and --ensure said "started in the background" because
    the first one then answered."""

    @staticmethod
    def _free_port():
        import socket
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        return port

    @pytest.fixture
    def relay(self, fresh_auth, monkeypatch):
        """A real relay holding a port, the way the first one held 8977."""
        monkeypatch.setattr(watch_relay, "signed_in", lambda *a, **k: True)
        server, _ = watch_relay.serve("127.0.0.1", 0, auth=fresh_auth)
        _serve(server)
        yield server
        server.shutdown()
        server.server_close()

    def test_a_slow_relay_does_not_get_a_second_one_beside_it(
            self, relay, monkeypatch, capsys):
        """The trigger, as it happened: /health slower than the probe."""
        monkeypatch.setattr(watch_relay, "signed_in",
                            lambda *a, **k: time.sleep(2.5) or True)
        monkeypatch.setattr(watch_relay, "DEFAULT_PORT", relay.server_address[1])
        monkeypatch.setattr(watch_relay, "_self_update", lambda: None)
        monkeypatch.setattr(watch_relay, "_rotate_log", lambda path: None)
        monkeypatch.setattr(watch_relay, "RELAY_START_WAIT", 0.5)
        spawned = []
        monkeypatch.setattr(watch_relay.subprocess, "Popen",
                            lambda cmd, **k: spawned.append(cmd) or object())
        code = watch_relay.ensure_running()
        assert spawned == [], "a held port gets no second relay, however slow"
        assert code == 0
        said = capsys.readouterr().err
        # Asked again with patience, the busy relay answers: it is running.
        assert "already running" in said
        assert "started in the background" not in said

    def test_a_slow_relay_running_older_code_is_still_replaced(
            self, relay, fresh_auth, monkeypatch):
        """2026-09-24: kickstart after an update left the old relay serving,
        because a slow /health skipped the replace decision entirely.
        Signed with the relay's key, as --ensure on a real Mac is: an
        unsigned answer hides the card count, and then nothing is replaced
        (#1371)."""
        monkeypatch.setattr(watch_relay, "_admin_signature",
                            lambda path, body, auth_file=None, method="POST": {
                                "X-Tapproval-Signature": watch_relay.wire.signed_header(
                                    fresh_auth.bootstrap, method, path, body)[0]})
        monkeypatch.setattr(watch_relay, "signed_in", lambda *a, **k: time.sleep(2.5) or True)
        monkeypatch.setattr(watch_relay, "DEFAULT_PORT", relay.server_address[1])
        monkeypatch.setattr(watch_relay, "_self_update", lambda: None)
        monkeypatch.setattr(watch_relay, "_serving_older_code", lambda running: True)
        stopped = []
        monkeypatch.setattr(watch_relay, "_stop_relay", lambda: stopped.append(True) or False)
        watch_relay.ensure_running()
        assert stopped == [True], "an older relay is replaced however slowly it answers"

    def test_the_relay_that_loses_the_race_leaves_quietly(
            self, relay, monkeypatch):
        port = relay.server_address[1]
        watch_relay.clear_condition("port")
        # Only the loser's own words. The holder's threads, and any an
        # earlier test left behind, share stderr, and on a loaded Mac one of
        # their lines once landed in this window (#1066).
        said, loser = [], threading.get_ident()

        def heard(*words, **how):
            if threading.get_ident() == loser:
                said.append(" ".join(str(word) for word in words))
            else:
                print(*words, **how)
        for module in (watch_relay, relay_state):       # a condition prints there
            monkeypatch.setattr(module, "print", heard, raising=False)
        assert watch_relay._port_taken(port) == 0
        assert len(said) == 1 and "another relay already serves" in said[0], said
        assert "port" not in [c["key"] for c in watch_relay.conditions()]

    def test_something_else_on_the_port_is_said_to_the_wrist(
            self, monkeypatch, capsys):
        import socket
        stranger = socket.socket()                  # listens, never answers
        stranger.bind(("127.0.0.1", 0))
        stranger.listen(1)
        monkeypatch.setattr(watch_relay, "PORT_TAKEN_WAIT", 0.5)
        watch_relay.clear_condition("port")
        try:
            assert watch_relay._port_taken(stranger.getsockname()[1]) == 1
            said = [c["detail"] for c in watch_relay.conditions()
                    if c["key"] == "port"]
            assert said and "Another program" in said[0], said
        finally:
            stranger.close()
            watch_relay.clear_condition("port")

    def test_a_port_race_never_reaches_the_crash_reporter_or_the_mail(
            self, relay, tmp_path, monkeypatch):
        """main() itself, with the crash hooks really installed: the bind
        fails, and nothing is recorded, reported or sent."""
        import threading
        monkeypatch.setattr(sys, "excepthook", sys.excepthook)
        monkeypatch.setattr(threading, "excepthook", threading.excepthook)
        reported, sent = [], []
        monkeypatch.setattr(crash_report, "report",
                            lambda *a, **k: reported.append(a) or ("x", {}))
        monkeypatch.setattr(crash_report, "send",
                            lambda *a, **k: sent.append(a) or "sent")
        monkeypatch.setattr(watch_relay, "Auth", lambda: _throwaway_auth(tmp_path))
        monkeypatch.setattr(watch_relay, "ensure_claude_on_path", lambda: None)
        monkeypatch.setattr(watch_relay, "helper_provenance", lambda: None)
        port = relay.server_address[1]
        try:
            code = watch_relay.main(["--host", "127.0.0.1", "--port", str(port),
                                     "--no-bonjour"])
        except OSError as error:                    # the bug: it escapes
            sys.excepthook(type(error), error, error.__traceback__)
            code = "raised"
        assert code == 0
        assert reported == [] and sent == []

    def test_the_relay_serves_while_its_tunnel_starts(self, tmp_path, monkeypatch):
        """The tunnel can take a minute to start (an adopted one that no
        longer answers is probed five times). The relay serves the hook,
        the bridge and the watch at home meanwhile (2026-10-21)."""
        served_while_starting = []
        release, tunnel_finished = threading.Event(), threading.Event()
        tunnel_started = threading.Event()

        def start_tunnel(*a, **k):
            tunnel_started.set()
            release.wait(3)
            tunnel_finished.set()

        def serve_while_tunnel_starts(self, *a, **k):
            assert tunnel_started.wait(3), "the isolated tunnel worker never started"
            served_while_starting.append(not tunnel_finished.is_set())

        monkeypatch.setattr(watch_relay, "_start_tunnel", start_tunnel)
        monkeypatch.setattr(watch_relay._RelayServer, "serve_forever",
                            serve_while_tunnel_starts)
        monkeypatch.setattr(watch_relay, "Auth", lambda: _throwaway_auth(tmp_path))
        monkeypatch.setattr(watch_relay, "ensure_claude_on_path", lambda: None)
        monkeypatch.setattr(watch_relay, "helper_provenance", lambda: None)
        monkeypatch.setattr(watch_relay, "install_crash_reporting", lambda: None)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        try:
            assert watch_relay.main(["--host", "127.0.0.1", "--port", str(port),
                                     "--no-bonjour", "--tunnel"]) == 0
        finally:
            release.set()
            assert tunnel_finished.wait(3), "the isolated tunnel worker did not finish"
        assert served_while_starting == [True], "the relay waited for its tunnel to start"

    def test_bonjour_is_not_kept_waiting_by_the_tunnel(self, monkeypatch):
        import argparse
        release, advertised, stopped = threading.Event(), threading.Event(), []
        tunnel_started, tunnel_finished = threading.Event(), threading.Event()

        def start_tunnel(*a, **k):
            tunnel_started.set()
            release.wait(5)
            tunnel_finished.set()

        class Advertiser:
            def __init__(self, port):
                advertised.set()

            def watch(self):
                pass

            def republish_when_tunnel_is_up(self):
                pass

            def terminate(self):
                stopped.append(True)

        monkeypatch.setattr(watch_relay, "_start_tunnel", start_tunnel)
        monkeypatch.setattr(watch_relay, "_Advertiser", Advertiser)
        args = argparse.Namespace(tunnel=True, no_bonjour=False, port=1,
                                  allow_simulator=False)
        try:
            stop = watch_relay._start_slow_parts(args, None, None)
            assert tunnel_started.wait(3), "the isolated tunnel worker never started"
            assert advertised.wait(2), "Bonjour waited for the tunnel"
            stop()
            assert stopped == [True], "stopping the relay ends the advertiser"
        finally:
            release.set()
            assert tunnel_finished.wait(3), "the isolated tunnel worker did not finish"

    def test_and_as_a_real_process_it_writes_no_crash_record(self, relay, tmp_path):
        """The same race end to end, in the process the crash reporter
        actually hooks: exit 0, one line, no ~/.tapproval-crashes.jsonl."""
        env = dict(os.environ, HOME=str(tmp_path),
                   TAPPROVAL_PID_FILE=str(tmp_path / "pid"))
        done = subprocess.run(
            [sys.executable, watch_relay.__file__, "--host", "127.0.0.1",
             "--port", str(relay.server_address[1]), "--no-bonjour"],
            capture_output=True, text=True, timeout=60, env=env)
        assert done.returncode == 0, done.stderr
        assert "Traceback" not in done.stderr
        assert "another relay already serves" in done.stderr
        assert not (tmp_path / ".tapproval-crashes.jsonl").exists()


class TestRelayRoutes:
    """Every route through the dispatcher, from loopback with the key file
    (loopback alone opens only /health since S2), so these hold what each
    route DOES rather than who may call it
    (TestLanSourceIsNotTrusted holds that). The rules that used to sit inline in
    two long handlers now live in one table; a route added without a rule
    is the failure this class is here to catch."""

    @pytest.fixture
    def relay(self, fresh_auth):
        watch_relay.LIMITS.reset()
        auth = _known_watch(fresh_auth)
        auth.devices = []
        server, queue = watch_relay.serve(port=0, auth=auth)
        _serve(server)
        yield "http://127.0.0.1:%d" % server.server_address[1], queue, auth
        server.shutdown()
        server.server_close()

    _call = staticmethod(relay_call)

    def test_every_route_in_the_table_has_a_handler(self):
        handler = watch_relay.RelayHandler
        for method, routes in handler.ROUTES.items():
            for path, (name, rules) in routes.items():
                assert callable(getattr(handler, name)), (method, path)
                assert set(rules) <= {"auth", "lan_only", "local", "admin", "token",
                                      "no_simulator", "key_file"}, path

    def test_the_two_pairing_routes_are_the_only_ones_without_auth(self):
        open_routes = {(m, p) for m, routes in watch_relay.RelayHandler.ROUTES.items()
                       for p, (_, rules) in routes.items() if not rules.get("auth", True)}
        assert open_routes == {("GET", "/pair"), ("POST", "/enroll")}

    def test_what_reaches_the_machine_is_local_only(self):
        post = watch_relay.RelayHandler.ROUTES["POST"]
        for path in ("/card", "/heartbeat", "/admin/pair-open", "/admin/rotate", "/admin/pair-reset"):
            assert post[path][1].get("local"), path

    @pytest.mark.parametrize("method,path", [("GET", "/nope"), ("POST", "/nope"),
                                             ("GET", "/say"), ("POST", "/pending")])
    def test_an_unknown_route_or_the_wrong_method_is_not_found(self, relay, method, path):
        base, _, _ = relay
        assert self._call(base + path, method=method)[0] == 404

    PRESENCE = ("pending", "watch_seen_seconds_ago", "alert_route", "conditions",
                "name", "paired_ever", "tls", "agents", "helper_commit")

    def test_health_says_more_to_a_credentialed_caller(self, relay):
        """Three callers, three answers. A raw loopback caller — another
        account on this Mac, a port-forward (S2) — learns the relay is
        alive and which code answers, so --ensure can replace an old
        relay, and nothing about the wrist: a pending count and "is a
        watch on the wrist right now" told whoever could reach loopback
        when nobody was looking (2026-10-25 review)."""
        base, _, auth = relay
        status, body = self._call(base + "/health")
        assert status == 200 and body["ok"] is True
        assert body["version"] == watch_relay.RELAY_VERSION and "helper" in body
        for field in self.PRESENCE:
            assert field not in body, field
        status, body = self._call(base + "/health", token=auth.bootstrap)
        assert status == 200 and "pending" in body and "paired_ever" in body

    def test_health_names_the_computer_to_a_credentialed_caller(self, relay, monkeypatch):
        """The watch says the computer's own name, not "Mac" (2026-10-15):
        Bonjour tells it the name on the home Wi-Fi only, so /health says
        it too, for a watch that reaches the computer from away. Paired
        callers only, like every other detail here."""
        import socket
        monkeypatch.setattr(socket, "gethostname", lambda: "Office-Mac-mini.local")
        base, _, auth = relay
        assert self._call(base + "/health", token=auth.bootstrap)[1]["name"] == "Office Mac mini"
        assert "name" not in self._call(base + "/health")[1]

    def test_health_names_the_alert_route_once_the_bridge_polls(self, relay):
        """The watch can only promise a buzz when something will deliver
        one: /health says so, and a bridge poll is what makes it true."""
        base, _, auth = relay
        assert self._call(base + "/health", token=auth.bootstrap)[1]["alert_route"] is None
        assert self._call(base + "/pending?source=bridge", token=auth.bootstrap)[0] == 200
        assert self._call(base + "/health", token=auth.bootstrap)[1]["alert_route"] == "bridge"

    def test_the_read_routes_answer_with_their_shapes(self, relay, monkeypatch):
        monkeypatch.setattr(watch_relay, "known_projects", lambda: [{"name": "x"}])
        monkeypatch.setattr(watch_relay, "recent_sessions", lambda **k: [])
        monkeypatch.setattr(watch_relay, "activity_summary", lambda **_kwargs: {"total": 0})
        monkeypatch.setattr(watch_relay, "usage_summary", lambda **_kwargs: {"input": 0})
        base, _, auth = relay
        key = auth.bootstrap
        assert self._call(base + "/projects", token=key)[1] == {"projects": [{"name": "x"}]}
        assert self._call(base + "/sessions", token=key)[1] == {"sessions": []}
        assert self._call(base + "/activity", token=key)[1] == {"total": 0}
        assert self._call(base + "/usage", token=key)[1] == {"input": 0}

    @staticmethod
    def _raw(url, headers, body=b"{}"):
        """A POST with exactly these headers — nothing added."""
        request = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=5) as reply:
                return reply.status
        except urllib.error.HTTPError as error:
            return error.code

    # What a web page open on this Mac can send to 127.0.0.1 with no CORS
    # preflight. Measured on 2026-09-17: each of these, before the check,
    # revoked every paired device and opened the pairing window.
    BROWSER_SHAPES = [
        ({"Origin": "https://evil.example", "Content-Type": "text/plain"}, 403),
        ({"Origin": "null", "Content-Type": "application/json"}, 403),
        ({"Sec-Fetch-Site": "cross-site", "Content-Type": "text/plain"}, 403),
        ({"Sec-Fetch-Site": "same-site", "Content-Type": "application/json"}, 403),
        ({"Content-Type": "text/plain"}, 415),
        ({"Content-Type": "application/x-www-form-urlencoded"}, 415),
        ({}, 415),
    ]

    @pytest.mark.parametrize("headers,status", BROWSER_SHAPES)
    def test_a_web_page_cannot_administer_the_relay(self, relay, monkeypatch, headers, status):
        base, _, auth = relay
        revoked = []
        monkeypatch.setattr(auth, "revoke_all", lambda: revoked.append(1))
        assert self._raw(base + "/admin/pair-reset", headers) == status
        assert revoked == [], "the action must not happen at all"

    @pytest.mark.parametrize("headers,status", BROWSER_SHAPES)
    def test_a_web_page_cannot_forge_a_card(self, relay, headers, status):
        base, queue, _ = relay
        body = json.dumps({"card": {"headline": "Approve Xcode update"}}).encode()
        assert self._raw(base + "/card", headers, body) == status
        assert queue.pending() == []

    def test_a_native_client_is_still_served(self, relay, monkeypatch):
        """Prove the guard can pass as well as fail: the headers the hook,
        the bridge and the watch actually send."""
        base, _, auth = relay
        revoked = []
        monkeypatch.setattr(auth, "revoke_all", lambda: revoked.append(1))
        assert self._raw(base + "/admin/pair-reset",
                         {"Content-Type": "application/json; charset=utf-8",
                          "X-Tapproval-Token": auth.bootstrap}) == 200
        assert revoked == [1]
        assert self._raw(base + "/admin/pair-reset",
                         {"Content-Type": "application/json",
                          "Sec-Fetch-Site": "none",
                          "X-Tapproval-Token": auth.bootstrap}) == 200

    def test_a_web_page_cannot_read_either(self, relay):
        base, _, _ = relay
        request = urllib.request.Request(base + "/pending",
                                         headers={"Sec-Fetch-Site": "cross-site"})
        with pytest.raises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request, timeout=5)
        assert caught.value.code == 403

    def test_an_unknown_thread_is_empty_not_an_error(self, relay):
        base, _, auth = relay
        status, body = self._call(base + "/thread?id=nope", token=auth.bootstrap)
        assert status == 200
        assert body == {"turns": [], "running_tasks": 0, "running_tool": None,
                        "modified_seconds_ago": None, "state": "idle",
                        "state_reason": "", "wake_at": None}

    def test_paged_session_route_preserves_legacy_and_returns_complete_catalog(self, relay, monkeypatch):
        import codex_sessions as cx
        base, _, auth = relay
        rows = [cx._catalog_row(_codex_tests.TestCodexCatalog.row("catalog-%04d" % n,
                                                  recencyAt=1000 - n)) for n in range(31)]
        monkeypatch.setattr(cx, "catalog_snapshot", lambda: {"sessions": rows, "status": "ready"})
        monkeypatch.setattr(watch_dashboard, "recent_sessions", lambda **_kwargs: [])
        _, old = self._call(base + "/sessions", token=auth.bootstrap)
        assert set(old) == {"sessions"} and len(old["sessions"]) == 12
        _, page = self._call(base + "/sessions?paged=1", token=auth.bootstrap)
        result = list(page["sessions"])
        while page["next_cursor"]:
            assert page["codex_status"] == "ready"
            _, page = self._call(base + "/sessions?cursor=" + page["next_cursor"], token=auth.bootstrap)
            result += page["sessions"]
        assert [row["session_id"] for row in result] == [row["session_id"] for row in rows]
        code, _ = self._call(base + "/sessions?cursor=invalid", token=auth.bootstrap)
        assert code == 409

    def test_unavailable_catalog_is_not_presented_as_a_successful_empty_list(self, relay, monkeypatch):
        import codex_sessions as cx
        base, _, auth = relay
        monkeypatch.setattr(cx, "catalog_snapshot", lambda: {"sessions": [], "status": "unavailable"})
        monkeypatch.setattr(watch_dashboard, "recent_sessions", lambda **_kwargs: [])
        code, page = self._call(base + "/sessions?paged=1", token=auth.bootstrap)
        assert code == 200 and page["codex_status"] == "unavailable"
        assert any(c["key"] == "codex_sessions" for c in watch_relay.conditions())
        # Only this source's warning clears. Approval reconnection is separate.
        watch_relay.note_condition("codex_sync", "Approval connection unavailable")
        monkeypatch.setattr(cx, "catalog_snapshot", lambda: {"sessions": [], "status": "ready"})
        self._call(base + "/sessions?paged=1", token=auth.bootstrap)
        assert [c["key"] for c in watch_relay.conditions()] == ["codex_sync"]

    def test_a_codex_session_opens_the_same_thread_route(self, relay, monkeypatch, tmp_path):
        import codex_sessions as cx
        base, _, auth = relay
        monkeypatch.setenv("CODEX_HOME", str(tmp_path))
        root = tmp_path / "sessions"
        root.mkdir()
        rollout = root / "rollout-cx-thread1.jsonl"
        rollout.write_text(_codex_tests.TestCodexThreads._line("session_meta", {
            "id": "cx-thread1", "cwd": "/work/Example", "originator": "Codex Desktop"})
            + _codex_tests.TestCodexThreads._message("user", "Fix it")
            + _codex_tests.TestCodexThreads._message("assistant", "Fixed")
            + _codex_tests.TestCodexThreads._line("event_msg", {"type": "task_complete"}))
        monkeypatch.setattr(watch_relay, "_find_transcript", lambda _sid: None)
        monkeypatch.setattr(watch_dashboard, "recent_sessions", lambda **_kw: [])
        monkeypatch.setattr(cx, "catalog_snapshot", lambda: {
            "sessions": cx.active_sessions(open_paths={str(rollout)}), "status": "ready"})
        status, listing = self._call(base + "/sessions", token=auth.bootstrap)
        assert status == 200
        [row] = listing["sessions"]
        assert row["agent"] == "codex" and row["state"] == "idle"
        status, first = self._call(base + "/thread?id=cx-thread1&after=0", token=auth.bootstrap)
        assert status == 200 and first["state"] == row["state"]
        assert [t["text"] for t in first["turns"]] == ["Fix it", "Fixed"]
        assert first["reset"] is True

        written_at = []

        def finish():
            with rollout.open("a") as handle:
                handle.write(_codex_tests.TestCodexThreads._line("event_msg", {"type": "task_started"}))
            written_at.append(time.monotonic())
        timer = threading.Timer(0.3, finish)
        timer.start()
        try:
            started = time.monotonic()
            _, news = self._call(base + "/thread?id=cx-thread1&after=%d&wait=3"
                                 % first["mark"], token=auth.bootstrap)
            received_at = time.monotonic()
            assert received_at - started < 2, {
                "request_seconds": received_at - started,
                "writer_seconds": written_at[0] - started if written_at else None,
                "after_write_seconds": received_at - written_at[0] if written_at else None,
            }
            assert news["turns"] == [] and news["state"] == "running"
            assert news["reset"] is False and news["mark"] > first["mark"]
        finally:
            timer.join()
        _, legacy = self._call(base + "/thread?id=cx-thread1", token=auth.bootstrap)
        assert "mark" not in legacy and "reset" not in legacy
        assert legacy["turns"] == first["turns"]

    def test_a_thread_says_its_state(self, relay, monkeypatch, tmp_path):
        """The thread's header shows the same state as the list's row."""
        base, queue, auth = relay
        transcript = tmp_path / "dddd4444.jsonl"
        transcript.write_text(json.dumps({"message": {"role": "user", "content": "Hi"}}) + "\n")
        past = time.time() - 120
        os.utime(transcript, (past, past))
        monkeypatch.setattr(watch_relay, "_find_transcript", lambda sid: str(transcript))
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "none.jsonl"))
        assert self._call(base + "/thread?id=dddd4444", token=auth.bootstrap)[1]["state"] == "idle"
        waiter = threading.Thread(target=lambda: queue.submit(
            {"tier": "HIGH", "headline": "x", "detail": "x",
             "session_id": "dddd4444-full-id"}, 3.0), daemon=True)
        waiter.start()
        _wait_until(queue.pending, what="the card to be queued")
        status, body = self._call(base + "/thread?id=dddd4444", token=auth.bootstrap)
        assert (body["state"], body["state_reason"]) == ("asking", "card")

    @pytest.mark.parametrize("arrive_on", [2, 12], ids=["early-line", "late-line"])
    def test_a_watch_that_catches_up_is_answered_the_moment_a_line_lands(
            self, relay, monkeypatch, tmp_path, arrive_on):
        """2026-10-22: the watch asked every 2.5 s, so an answer waited on
        the wrist for up to that long. A held question is answered when the
        line is written."""
        base, _, auth = relay
        transcript = tmp_path / "eeee5555.jsonl"
        transcript.write_text(json.dumps({"message": {"role": "user", "content": "Hi"},
                                          "timestamp": "1"}) + "\n")
        monkeypatch.setattr(watch_relay, "_find_transcript", lambda sid: str(transcript))
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "none.jsonl"))
        watch_dashboard._THREAD_STATE.pop(str(transcript), None)
        status, first = self._call(base + "/thread?id=eeee5555&after=0", token=auth.bootstrap)
        assert status == 200 and first["reset"] is True
        assert [t["text"] for t in first["turns"]] == ["Hi"]

        def answer():
            with open(transcript, "a") as handle:
                handle.write(json.dumps({"message": {"role": "assistant", "content": [
                    {"type": "text", "text": "Hello"}]}, "timestamp": "2"}) + "\n")
        clock = _thread_poll_clock(monkeypatch, arrive_on, answer)
        status, news = self._call(base + "/thread?id=eeee5555&after=%d&wait=10"
                                  % first["mark"], token=auth.bootstrap)
        assert status == 200 and [t["text"] for t in news["turns"]] == ["Hello"]
        assert news["reset"] is False and news["mark"] == os.path.getsize(transcript)
        assert clock.sleeps == [0.25] * arrive_on, "answer on the first look after the line"

    def test_a_chat_that_is_nowhere_is_held_for_its_wait(
            self, relay, monkeypatch, tmp_path):
        """2026-11-01, archive test 2b: an archived Codex chat has no
        transcript and no rollout, so `wait` was ignored and the watch,
        still showing the row, asked about it once a second."""
        base, _, auth = relay
        monkeypatch.setenv("CODEX_HOME", str(tmp_path))
        (tmp_path / "sessions").mkdir()
        monkeypatch.setattr(watch_relay, "_find_transcript", lambda _sid: None)
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "none.jsonl"))
        started = time.monotonic()
        status, body = self._call(base + "/thread?id=0a0a0a0a&after=0&wait=1",
                                  token=auth.bootstrap)
        took = time.monotonic() - started
        assert status == 200 and body["turns"] == [] and body["reset"] is True
        assert took >= 0.9, took
        # A watch before catching up never waits, nowhere or not.
        started = time.monotonic()
        self._call(base + "/thread?id=0a0a0a0a&wait=1", token=auth.bootstrap)
        assert time.monotonic() - started < 0.8

    @pytest.mark.parametrize("arrive_on", [2, 12], ids=["early-thread", "late-thread"])
    def test_a_thread_that_appears_during_the_wait_is_answered_at_once(
            self, relay, monkeypatch, tmp_path, arrive_on):
        """A session just started from the wrist has no transcript for a
        moment; the held question is answered as soon as it has one."""
        base, _, auth = relay
        monkeypatch.setenv("CODEX_HOME", str(tmp_path))
        (tmp_path / "sessions").mkdir()
        transcript = tmp_path / "0b0b0b0b.jsonl"
        monkeypatch.setattr(watch_relay, "_find_transcript",
                            lambda _sid: str(transcript) if transcript.exists() else None)
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "none.jsonl"))
        watch_dashboard._THREAD_STATE.pop(str(transcript), None)

        def appear():
            transcript.write_text(json.dumps({"message": {"role": "user", "content": "Hi"},
                                              "timestamp": "1"}) + "\n")
        clock = _thread_poll_clock(monkeypatch, arrive_on, appear)
        status, body = self._call(base + "/thread?id=0b0b0b0b&after=0&wait=10",
                                  token=auth.bootstrap)
        assert status == 200 and [t["text"] for t in body["turns"]] == ["Hi"]
        assert body["mark"] == os.path.getsize(transcript)
        assert body["reset"] is True
        assert clock.sleeps == [0.25] * arrive_on, "answer on the first look after it appears"

    def test_a_watch_before_catching_up_is_answered_as_it_always_was(
            self, relay, monkeypatch, tmp_path):
        """The App Store's watches ask without `after` and read the newest
        14; they get no mark and no wait."""
        base, _, auth = relay
        transcript = tmp_path / "ffff6666.jsonl"
        transcript.write_text("".join(json.dumps({"message": {"role": "assistant", "content": [
            {"type": "text", "text": "r%d" % n}]}, "timestamp": str(n)}) + "\n" for n in range(30)))
        monkeypatch.setattr(watch_relay, "_find_transcript", lambda sid: str(transcript))
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "none.jsonl"))
        started = time.monotonic()
        status, body = self._call(base + "/thread?id=ffff6666&wait=10", token=auth.bootstrap)
        assert time.monotonic() - started < 2.0
        assert "mark" not in body and "reset" not in body
        assert [t["text"] for t in body["turns"]] == ["r%d" % n for n in range(16, 30)]

    def test_the_tunnel_route_hands_over_the_away_addresses(self, relay, monkeypatch):
        monkeypatch.setattr(relay_tunnel, "TUNNEL_URL", "https://t.example")
        base, _, auth = relay
        status, body = self._call(base + "/tunnel", token=auth.bootstrap)
        assert status == 200 and body["url"] == "https://t.example"

    @pytest.mark.parametrize("path", ["/sessions", "/thread?id=x", "/tunnel",
                                      "/pending", "/projects", "/usage"])
    def test_loopback_without_the_key_file_reads_nothing(self, relay, path):
        """Another account on this Mac, or a port-forward into it, is
        loopback too (S2). It could read transcripts and the travel address
        with its secret; now it gets /health and nothing else."""
        base, _, auth = relay
        assert self._call(base + path)[0] == 403
        assert self._call(base + path, token=auth.bootstrap)[0] == 200
        status, *_ = signed_call(base + path, auth.bootstrap, method="GET")
        assert status == 200, "signed with the key file, as the bridge does"

    def test_the_status_command_reads_with_the_key_file(self, relay, monkeypatch, tmp_path):
        """--status reads the travel address from /tunnel; since S2 that
        takes the key file, so the command signs with it."""
        base, _, auth = relay
        monkeypatch.setattr(relay_tunnel, "TUNNEL_URL", "https://t.example")
        key_file = tmp_path / "auth.json"
        key_file.write_text(json.dumps({"bootstrap": auth.bootstrap}))
        monkeypatch.setattr(crc, "AUTH_FILE", str(key_file))
        monkeypatch.setattr(crc, "RELAY_URL", base)
        assert crc._relay_json("/tunnel", timeout=5)["url"] == "https://t.example"
        monkeypatch.setattr(crc, "AUTH_FILE", str(tmp_path / "missing.json"))
        assert crc._relay_json("/tunnel", timeout=5) is None, "no key file, nothing read"

    def test_a_forwarded_request_is_not_a_local_process(self, relay):
        """A proxy on this Mac (Tailscale serve, cloudflared, nginx) hands on
        a request from elsewhere: it arrives as loopback but is not one."""
        base, _, auth = relay
        forwarded = {"X-Forwarded-For": "203.0.113.9", "Content-Type": "application/json"}
        request = urllib.request.Request(base + "/heartbeat", data=b"{}",
                                         headers=forwarded, method="POST")
        try:
            urllib.request.urlopen(request, timeout=5)
            status = 200
        except urllib.error.HTTPError as error:
            status = error.code
        assert status == 403, "a local-only route refuses a forwarded caller"

    def test_a_malformed_card_is_refused_before_anything_waits(self, relay):
        base, _, auth = relay
        status, body = signed_call(base + "/card", auth.bootstrap, {"nope": 1})[:2]
        assert status == 400 and "card" in body["error"]

    def test_a_malformed_decision_is_refused(self, relay):
        base, _, auth = relay
        key = auth.bootstrap
        assert self._call(base + "/decision", token=key, method="POST", body={"id": 5})[0] == 400
        assert self._call(base + "/decision", token=key, method="POST",
                          body={"id": "x", "decision": "maybe"})[0] == 400

    def test_a_decision_for_a_card_nobody_asked_is_not_accepted(self, relay):
        base, _, auth = relay
        status, body = self._call(base + "/decision", token=auth.bootstrap, method="POST",
                                  body={"id": "ghost", "decision": "allow"})
        assert status == 200 and body == {"ok": False}

    def test_loopback_alone_cannot_answer_a_card(self, relay):
        # A command Claude runs is a local process too. Loopback alone reads
        # nothing (S2); answering and speaking need a key.
        base, _, auth = relay
        assert self._call(base + "/decision", method="POST",
                          body={"id": "ghost", "decision": "allow"})[0] == 403
        assert self._call(base + "/say", method="POST",
                          body={"session_id": "x", "text": "hi"})[0] == 403
        # /new opens a session on this machine: a local process with no key
        # must not (2026-09-25 review).
        assert self._call(base + "/new", method="POST",
                          body={"path": "/x", "text": "hi"})[0] == 403
        assert self._call(base + "/decision", token="not-a-key", method="POST",
                          body={"id": "ghost", "decision": "allow"})[0] == 403
        # The bootstrap secret (the 0600 file, which the Mac bridge reads)
        # and a device token both open the door.
        assert self._call(base + "/decision", token=auth.bootstrap, method="POST",
                          body={"id": "ghost", "decision": "allow"})[0] == 200
        device = auth.issue_device("watch-1")
        assert self._call(base + "/decision", token=device, method="POST",
                          body={"id": "ghost", "decision": "allow"})[0] == 200
        # Posting a card takes the key file too, signed (2026-10-16 review,
        # S1): loopback alone, the key merely sent, or a device's key is
        # refused; signed with the bootstrap gets past the door (400: bad
        # body).
        assert self._call(base + "/card", method="POST", body={"nope": 1})[0] == 403
        assert self._call(base + "/card", token=auth.bootstrap, method="POST",
                          body={"nope": 1})[0] == 403
        assert signed_call(base + "/card", device, {"nope": 1})[0] == 403
        assert signed_call(base + "/card", auth.bootstrap, {"nope": 1})[0] == 400

    def test_the_heartbeat_records_the_watchs_presence(self, relay):
        base, queue, auth = relay
        status, body = signed_call(base + "/heartbeat", auth.bootstrap,
                                   {"watch_seen_seconds_ago": 3})[:2]
        assert status == 200 and body == {"ok": True}
        assert queue.watch_seen_seconds_ago() is not None

    def test_a_heartbeat_takes_the_key_file(self, relay):
        """Loopback alone opens only /health: any account on this Mac, or a
        port-forward into it, could tell /health a watch was on the wrist
        (2026-11-21 review). The bridge signs with the key file."""
        base, queue, auth = relay
        assert self._call(base + "/heartbeat", method="POST",
                          body={"watch_seen_seconds_ago": 0})[0] == 403
        assert self._call(base + "/heartbeat", token=auth.bootstrap, method="POST",
                          body={"watch_seen_seconds_ago": 0})[0] == 403
        assert queue.watch_seen_seconds_ago() is None

    def test_a_new_session_with_no_words_is_refused_in_words(self, relay):
        base, _, _ = relay
        status, body = self._call(base + "/new", token=relay[2].bootstrap, method="POST",
                                  body={"path": "/x", "text": " "})
        assert status == 200 and body == {"ok": False, "status": "empty"}

    def test_the_second_send_in_the_same_moment_waits_its_turn(self, relay):
        base, _, _ = relay
        gate = watch_relay.LIMITS.gate("say", 1)
        assert gate.acquire(blocking=False)
        try:
            status, body = self._call(base + "/say", token=relay[2].bootstrap, method="POST",
                                      body={"session_id": "x", "text": "hi"})
        finally:
            gate.release()
        assert status == 429 and "already" in body["error"]

    def test_a_send_beside_is_still_sent_to_a_watch_that_predates_the_word(self, relay, monkeypatch):
        # "status" stays "sent": every watch before this one reads any
        # other word as a failure. The news rides in a key of its own.
        base, _, _ = relay
        monkeypatch.setattr(watch_relay, "say_to_session", lambda *a, **k: "sent beside")
        status, body = self._call(base + "/say", token=relay[2].bootstrap, method="POST",
                                  body={"session_id": "x", "text": "/recap"})
        assert status == 200 and body == {"ok": True, "status": "sent", "beside": True}
        monkeypatch.setattr(watch_relay, "say_to_session", lambda *a, **k: "sent")
        status, body = self._call(base + "/say", token=relay[2].bootstrap, method="POST",
                                  body={"session_id": "x", "text": "plain words"})
        assert status == 200 and body == {"ok": True, "status": "sent"}

    def test_administration_from_this_machine_opens_the_pairing_window(self, relay):
        base, _, auth = relay
        status, body = self._call(base + "/admin/pair-open", method="POST")
        assert status == 200 and body["ok"] is True and body["seconds"] > 0
        assert auth._window_until > 0

    def test_a_rotation_answers_in_one_word(self, relay, monkeypatch):
        monkeypatch.setattr(watch_relay, "_rotate_tunnel_prefix", lambda secret: None)
        base, _, auth = relay
        status, body = self._call(base + "/admin/rotate", token=auth.bootstrap, method="POST")
        assert status == 200 and body == {"ok": True, "rotated": True}


class TestTheFirstWatchGetsASetupCard:
    """After pairing, nothing came to the wrist until Claude next asked
    something, which could be minutes: nobody could tell whether setup had
    worked. Now the first watch to pair gets one harmless card, "Tapproval
    is set up", and tapping it proves the whole road, there and back
    (onboarding ADR, 2026-11-30). It belongs to no prompt, so its answer
    can approve nothing."""

    @pytest.fixture
    def first(self, fresh_auth):
        watch_relay.LIMITS.reset()
        auth = _known_watch(fresh_auth)
        auth.paired_ever = False      # a Mac no watch has reached yet
        server, queue = watch_relay.serve(port=0, auth=auth)
        auth.on_first_pair = lambda: watch_relay.send_setup_card(queue, wait=30)
        real = server.get_request

        def from_the_wifi():
            sock, addr = real()
            return sock, ("192.168.1.77", addr[1])

        server.get_request = from_the_wifi
        _serve(server)
        yield "http://127.0.0.1:%d" % server.server_address[1], queue, auth
        server.shutdown()
        server.server_close()

    def _setup_cards(self, queue):
        return [c for c in queue.pending() if c.get("headline") == watch_relay.SETUP_CARD["headline"]]

    def test_its_words_fit_one_screen(self):
        """Design review, proposal 11a (2026-12-13): 35 words did not fit
        one 40 mm screen, so the line about notifications fell below the
        answers. 18 words keep all three facts: tap Allow, it approves
        nothing, then allow notifications."""
        detail = watch_relay.SETUP_CARD["detail"]
        assert len(detail.split()) <= 20, detail
        assert detail.startswith("Tap Allow to finish")
        assert "approves nothing" in detail
        assert "notifications" in detail
        assert watch_relay.SETUP_CARD["tier"] == "LOW", "older watches and the buttons' order"

    def test_the_first_watch_to_show_a_key_gets_one(self, first):
        base, queue, auth = first
        assert relay_call(base + "/pending", token="devicetoken")[0] == 200
        cards = _wait_until(lambda: self._setup_cards(queue), what="the setup card")
        assert len(cards) == 1
        card = cards[0]
        assert card["tier"] == "LOW" and card["alert"] == "go"
        assert not card.get("can_always") and not card.get("session_id")
        assert "approves nothing" in card["detail"]

    def test_only_the_first_watch_ever(self, first):
        base, queue, auth = first
        relay_call(base + "/pending", token="devicetoken")
        card = _wait_until(lambda: self._setup_cards(queue), what="the setup card")[0]
        assert relay_call(base + "/decision", token="devicetoken", method="POST",
                          body={"id": card["id"], "decision": "allow"})[1] == {"ok": True}
        _wait_until(lambda: not self._setup_cards(queue), what="the answered card to leave")
        auth.issue_device("w2", source="lan")      # a second watch, later
        relay_call(base + "/pending", token="devicetoken")
        time.sleep(0.3)
        assert self._setup_cards(queue) == []

    def test_a_watch_that_enrols_gets_one_too(self, first):
        _, queue, auth = first
        auth.issue_device("watch-1", source="icloud")
        assert _wait_until(lambda: self._setup_cards(queue), what="the setup card")

    def test_its_answer_touches_no_real_card(self, first):
        """The 2026-09-27 lesson: a tap aimed at a test card must never land
        on a real one. Answers go by id, and this card's id is its own."""
        base, queue, auth = first
        relay_call(base + "/pending", token="devicetoken")
        setup = _wait_until(lambda: self._setup_cards(queue), what="the setup card")[0]
        real = {}

        def ask():
            real["result"] = queue.submit(
                {"tier": "HIGH", "headline": "rm -r build", "detail": "rm -r build"}, 5)
        threading.Thread(target=ask, daemon=True).start()
        _wait_until(lambda: len(queue.pending()) == 2, what="the real card")
        relay_call(base + "/decision", token="devicetoken", method="POST",
                   body={"id": setup["id"], "decision": "allow"})
        _wait_until(lambda: len(queue.pending()) == 1, what="the setup card to leave")
        assert queue.pending()[0]["headline"] == "rm -r build", "the real one is still asked"
        assert "result" not in real, "the real card is still waiting for its answer"

    def test_a_real_question_already_waiting_is_proof_enough(self, fresh_auth):
        queue = watch_relay.CardQueue()
        threading.Thread(target=queue.submit,
                         args=({"tier": "MEDIUM", "headline": "Edit a.py", "detail": "Edit a.py"}, 3),
                         daemon=True).start()
        _wait_until(lambda: queue.pending(), what="the real card")
        assert watch_relay.send_setup_card(queue, wait=3) is None
        assert len(queue.pending()) == 1

    def test_the_relay_wires_it(self):
        import inspect
        assert "auth.on_first_pair = " in inspect.getsource(watch_relay.main)

    def test_a_key_issued_outside_the_relay_sends_nothing(self, fresh_auth):
        """--pair, the e2e scripts and the installer issue keys with no
        relay to send a card through; nothing is set, nothing happens."""
        assert fresh_auth.on_first_pair is None
        fresh_auth.issue_device("sim", source="test")
        assert fresh_auth.paired_ever


class TestTheSetupCardIsNotLost:
    """2026-12-06, setup in the fewest steps: the setup card went after half
    an hour and never came back, so a person who reached the watch later
    had no sign that setup had worked. It is marked kind "setup" (so a
    watch can tell it from a real question), says the notification
    question comes next, and until answered it comes back when the watch
    is next here, at most SETUP_CARD_SENDS times. Only a computer that
    pairs from now on is remembered: one paired before never sees it again."""

    @staticmethod
    def _setup_cards(queue):
        return [c for c in queue.pending() if c.get("kind") == "setup"]

    def test_it_is_marked_and_names_the_next_question(self):
        card = watch_relay.SETUP_CARD
        assert card["kind"] == "setup" and card["tier"] == "LOW"
        assert "approves nothing" in card["detail"] and "notifications" in card["detail"]
        assert watch_relay.alert_bucket(dict(card)) == "go", "a closed watch offers Allow first"

    def test_an_answer_forgets_it(self, tmp_path):
        queue = watch_relay.CardQueue()
        pending = str(tmp_path / watch_relay.SETUP_PENDING)
        watch_relay.send_setup_card(queue, wait=5, pending=pending)
        card = _wait_until(lambda: self._setup_cards(queue), what="the setup card")[0]
        assert open(pending).read().strip() == "1"
        assert queue.decide(card["id"], "allow")
        _wait_until(lambda: not os.path.exists(pending), what="the marker to go")

    def test_expiry_keeps_it_and_the_watch_coming_back_brings_it_again(self, tmp_path):
        queue = watch_relay.CardQueue()
        pending = str(tmp_path / watch_relay.SETUP_PENDING)
        thread = watch_relay.send_setup_card(queue, wait=0.3, pending=pending)
        thread.join(5)
        assert not self._setup_cards(queue) and os.path.exists(pending)
        assert watch_relay.resend_setup_card_if_missed(queue, pending) is None, \
            "not while the watch is away"
        queue.note_watch_indirect(0)
        assert watch_relay.resend_setup_card_if_missed(queue, pending, wait=5) is not None
        assert len(_wait_until(lambda: self._setup_cards(queue), what="it again")) == 1
        assert open(pending).read().strip() == "2"
        assert watch_relay.resend_setup_card_if_missed(queue, pending) is None, \
            "never two at once"

    def test_never_over_a_real_question(self, tmp_path):
        queue = watch_relay.CardQueue()
        pending = tmp_path / watch_relay.SETUP_PENDING
        pending.write_text("1\n")
        threading.Thread(target=queue.submit, daemon=True,
                         args=({"tier": "HIGH", "headline": "rm -r build", "detail": "x"}, 3)).start()
        _wait_until(lambda: queue.pending(), what="the real card")
        queue.note_watch_indirect(0)
        assert watch_relay.resend_setup_card_if_missed(queue, str(pending)) is None
        assert not self._setup_cards(queue)

    def test_a_computer_paired_before_never_sees_it_again(self, tmp_path):
        queue = watch_relay.CardQueue()
        queue.note_watch_indirect(0)
        pending = str(tmp_path / watch_relay.SETUP_PENDING)
        assert watch_relay.resend_setup_card_if_missed(queue, pending) is None
        assert queue.pending() == []

    def test_three_times_at_most(self, tmp_path):
        queue = watch_relay.CardQueue()
        queue.note_watch_indirect(0)
        pending = tmp_path / watch_relay.SETUP_PENDING
        pending.write_text("%d\n" % watch_relay.SETUP_CARD_SENDS)
        assert watch_relay.resend_setup_card_if_missed(queue, str(pending)) is None

    def test_the_relay_remembers_it_beside_the_key(self, fresh_auth):
        import inspect
        assert watch_relay.setup_pending_path(fresh_auth) == os.path.join(
            os.path.dirname(fresh_auth.path), watch_relay.SETUP_PENDING)
        source = inspect.getsource(watch_relay.main)
        assert "pending=setup_pending" in source and "watch_for_missed_setup_card" in source


class TestTheRelayServerItself:
    """2026-09-25 review: the stock ThreadingHTTPServer swallowed every
    handler crash into stderr, and nothing bounded a silent socket."""

    @pytest.mark.parametrize("request_line,status", [
        (b"GET /health NOT-HTTP\r\n\r\n", 400),
        (b"GET /health HTTP/2.0\r\n\r\n", 505),
        (b"POST /health\r\n\r\n", 400),
        (b"\x16\x03\x01\x00\x08 bad tls\r\n", 400),
        (b"GET /health /t/parse-secret\r\n\r\n", 400),
    ])
    def test_invalid_request_lines_do_not_crash_the_error_logger(
            self, request_line, status, fresh_auth, monkeypatch, capsys):
        """The HTTP parser can reject a line before it sets handler.path."""
        crashes = []
        monkeypatch.setattr(watch_relay, "_ON_HANDLER_ERROR",
                            lambda *args: crashes.append(args))
        server, cards = watch_relay.serve("127.0.0.1", 0, auth=fresh_auth)
        _serve(server)
        try:
            with socket.create_connection(server.server_address, timeout=5) as peer:
                peer.sendall(request_line)
                peer.shutdown(socket.SHUT_WR)
                response = b""
                while True:
                    part = peer.recv(4096)
                    if not part:
                        break
                    response += part
            assert b"Error code: %d" % status in response
            assert crashes == []
            assert cards.pending() == []
            base = "http://127.0.0.1:%d" % server.server_address[1]
            assert relay_call(base + "/health")[0] == 200
        finally:
            server.shutdown()
            server.server_close()
        logged = capsys.readouterr().err
        assert "Traceback" not in logged
        assert "parse-secret" not in logged

    @pytest.mark.parametrize("method,address", [
        ("GET", "//["), ("POST", "//["), ("GET", "//[::1"), ("GET", "http://[x/health"),
    ])
    def test_an_address_that_cannot_be_read_is_a_400_and_no_crash(
            self, method, address, fresh_auth, monkeypatch, capsys):
        """Review 2026-11-16, M1: the address was parsed before any key was
        asked for, and the parser throws on a broken bracket. Anyone on the
        Wi-Fi could have the helper record a crash with one request: a
        "Helper problem" row on the wrist, a crash mail, and real crash
        records pushed out of the log."""
        crashes = []
        monkeypatch.setattr(watch_relay, "_ON_HANDLER_ERROR",
                            lambda *args: crashes.append(args))
        server, cards = watch_relay.serve("127.0.0.1", 0, auth=fresh_auth)
        _serve(server)
        try:
            with socket.create_connection(server.server_address, timeout=5) as peer:
                peer.sendall(("%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                              "Content-Type: application/json\r\nContent-Length: 0\r\n"
                              "Connection: close\r\n\r\n" % (method, address)).encode())
                response = b""
                while True:
                    part = peer.recv(4096)
                    if not part:
                        break
                    response += part
            # A newer Python folds a leading "//" to "/" before the relay
            # sees it, and that is then a plain "not found".
            assert response.split(b" ", 2)[1] in (b"400", b"404"), response[:80]
            if address.startswith("http"):
                assert response.split(b" ", 2)[1] == b"400"
            assert crashes == []
            assert cards.pending() == []
            base = "http://127.0.0.1:%d" % server.server_address[1]
            assert relay_call(base + "/health")[0] == 200
        finally:
            server.shutdown()
            server.server_close()
        assert "Traceback" not in capsys.readouterr().err

    @pytest.mark.parametrize("request_line,headers,body", [
        # A signature time no float can hold: the age check overflowed.
        ("GET /health", "X-Tapproval-Signature: v2 %s 0123456789abcdef01 ab\r\n"
         % ("9" * 400), b""),
        # #1399's address again, with the two headers that made its own
        # refusal read the address a second time.
        ("GET http://[x/health", "X-Tapproval-Signature: x\r\n"
         "X-Tapproval-Sealed: 1\r\n", b""),
        # JSON nested past the parser's depth, to the one route that reads
        # a body before it asks for a key.
        ("POST /enroll", "X-Forwarded-For: 192.168.1.50\r\n", b"[" * 200000),
    ], ids=["signature-time-overflow", "unreadable-address-sealed", "deep-json-enroll"])
    def test_a_request_with_no_key_cannot_record_a_crash(
            self, request_line, headers, body, fresh_auth, monkeypatch):
        """Review 2026-11-21: three more ways for a stranger with no key to
        put a "Helper problem" row on the wrist and send a crash mail, one
        of them through the travel address without its secret."""
        crashes = []
        monkeypatch.setattr(watch_relay, "_ON_HANDLER_ERROR",
                            lambda *args: crashes.append(args))
        server, cards = watch_relay.serve("127.0.0.1", 0, auth=fresh_auth)
        _serve(server)
        try:
            with socket.create_connection(server.server_address, timeout=10) as peer:
                peer.sendall(("%s HTTP/1.1\r\nHost: 127.0.0.1\r\n%s"
                              "Content-Type: application/json\r\n"
                              "Content-Length: %d\r\nConnection: close\r\n\r\n"
                              % (request_line, headers, len(body))).encode() + body)
                response = b""
                while True:
                    part = peer.recv(65536)
                    if not part:
                        break
                    response += part
            assert response.startswith(b"HTTP/1."), "no answer: the handler crashed"
            assert crashes == []
            assert cards.pending() == []
        finally:
            server.shutdown()
            server.server_close()

    def test_a_handler_crash_is_reported(self, monkeypatch):
        seen = []
        monkeypatch.setattr(watch_relay, "_ON_HANDLER_ERROR",
                            lambda kind, value, tb: seen.append(kind))
        server = watch_relay._RelayServer.__new__(watch_relay._RelayServer)
        import contextlib
        import io
        try:
            raise KeyError("boom")
        except KeyError:
            with contextlib.redirect_stderr(io.StringIO()):
                watch_relay._RelayServer.handle_error(server, None, ("127.0.0.1", 1))
        assert seen == [KeyError]

    @staticmethod
    def _handle(error):
        """What the relay's handle_error writes for `error`, raised as a
        request handler would raise it."""
        import contextlib
        import io
        server = watch_relay._RelayServer.__new__(watch_relay._RelayServer)
        written = io.StringIO()
        try:
            raise error
        except Exception:
            with contextlib.redirect_stderr(written):
                watch_relay._RelayServer.handle_error(server, None, ("127.0.0.1", 1))
        return written.getvalue()

    def test_a_caller_that_went_away_is_not_a_crash(self, monkeypatch):
        # 2026-10-13: ENOTCONN, a watch hanging up between accept and the
        # first read, is a plain OSError, not a ConnectionError. It reached
        # the owner's inbox three times in an hour, and a crash row on the
        # wrist, from helper 1.1.46.
        import errno
        seen = []
        monkeypatch.setattr(watch_relay, "_ON_HANDLER_ERROR",
                            lambda kind, value, tb: seen.append(kind))
        monkeypatch.setattr(watch_relay, "_HANG_UPS", {"count": 0, "last": None, "since": None})
        written = ""
        for error in (ConnectionResetError(), BrokenPipeError(), TimeoutError(),
                      OSError(errno.ENOTCONN, "Socket is not connected"),
                      OSError(errno.ECONNABORTED, "Software caused connection abort"),
                      OSError(errno.ETIMEDOUT, "Operation timed out")):
            written += self._handle(error)
        assert seen == []
        assert "Traceback" not in written, "a hang-up wrote a traceback into the relay log"

    def test_the_relays_own_os_errors_are_still_reported(self, monkeypatch):
        import errno
        seen = []
        monkeypatch.setattr(watch_relay, "_ON_HANDLER_ERROR",
                            lambda kind, value, tb: seen.append(value.errno))
        for code in (errno.EMFILE, errno.ENOSPC):
            assert "Traceback" in self._handle(OSError(code, os.strerror(code)))
        assert seen == [errno.EMFILE, errno.ENOSPC]

    def test_an_encrypted_hang_up_is_not_called_a_program_fault(self, monkeypatch, capsys):
        # An SSL error's number is SSL's own: 8, the other end gone, was
        # looked up among the system's and logged as ENOEXEC (2026-12-25).
        import ssl
        monkeypatch.setattr(watch_relay, "_HANG_UPS", {"count": 0, "last": "", "since": None})
        gone = ssl.SSLEOFError(ssl.SSL_ERROR_EOF, "EOF occurred in violation of protocol")
        watch_relay._note_hang_up(gone, now=1000.0)
        assert "(last: SSLEOFError)" in capsys.readouterr().err

    def test_hang_ups_are_counted_once_an_hour(self, monkeypatch):
        import contextlib
        import errno
        monkeypatch.setattr(watch_relay, "_HANG_UPS", {"count": 0, "last": None, "since": None})
        written = io.StringIO()
        with contextlib.redirect_stderr(written):
            watch_relay._note_hang_up(OSError(errno.ENOTCONN, "x"), now=1000.0)
            for minute in range(1, 60):
                watch_relay._note_hang_up(ConnectionResetError(), now=1000.0 + minute * 60)
            watch_relay._note_hang_up(OSError(errno.ENOTCONN, "x"), now=1000.0 + 3600)
        lines = written.getvalue().splitlines()
        assert len(lines) == 2, lines
        assert "1 caller" in lines[0] and "ENOTCONN" in lines[0]
        assert "60 callers" in lines[1] and "ENOTCONN" in lines[1]

    def test_a_silent_socket_is_closed(self):
        assert 0 < watch_relay.RelayHandler.timeout <= 60

    def test_an_empty_session_id_names_nobody(self, tmp_path):
        assert watch_relay.resolve_session("", projects_dir=str(tmp_path)) == (None, None)
        assert watch_relay.resolve_session("   ", projects_dir=str(tmp_path)) == (None, None)


class TestCardsAnsweredAtTheDeskLeave:
    """Seven plan cards answered at the desk stayed on the wrist
    (2026-10-11): Claude Code hands the hook a plan that is not the text
    the transcript records, so no fingerprint or digest ever matched. A
    question answered on 2026-10-05 stayed six days: its transcript was
    compacted and the resolver forgot the call it had matched, and the
    24 h limit ran on a clock that stops while the Mac sleeps."""

    SID = "deskanswered01"

    def _plan_card(self, hook_input):
        return {"tier": "MEDIUM", "headline": "Plan", "detail": "",
                "tool": "ExitPlanMode", "session_id": self.SID,
                "fingerprint": crc._card_fingerprint("ExitPlanMode", hook_input),
                "input_digests": crc._input_digests("ExitPlanMode", hook_input),
                "plan_card": True}

    def _transcript(self, tmp_path, calls):
        lines = [{"cwd": "/x", "message": {"role": "user", "content": "go"}}]
        for use_id, plan in calls:
            lines.append({"message": {"role": "assistant", "content": [
                {"type": "tool_use", "id": use_id, "name": "ExitPlanMode",
                 "input": {"plan": plan, "planFilePath": "/p/plan.md"}}]}})
        return _write_transcript(tmp_path, "-p", self.SID + ".jsonl", lines)

    @staticmethod
    def _answer(path, use_id):
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": use_id,
                 "content": "approved"}]}}) + "\n")

    def _resolver(self, tmp_path, hook_input):
        return watch_relay._prompt_resolver(self._plan_card(hook_input),
                                            projects_dir=str(tmp_path))

    def test_a_plan_whose_text_differs_leaves_when_answered(self, tmp_path):
        path = self._transcript(tmp_path, [("toolu_plan", "# Plan as written")])
        resolver = self._resolver(
            tmp_path, {"plan": "# Plan as the hook got it, longer",
                       "planFilePath": "/p/plan.md"})
        assert resolver() is False                     # still open
        self._answer(path, "toolu_plan")
        assert resolver() is True

    def test_a_plan_the_hook_got_empty_leaves_when_answered(self, tmp_path):
        path = self._transcript(tmp_path, [("toolu_plan", "# Plan")])
        resolver = self._resolver(tmp_path, {})
        assert resolver() is False
        self._answer(path, "toolu_plan")
        assert resolver() is True

    def test_an_answered_earlier_plan_does_not_count(self, tmp_path):
        path = self._transcript(tmp_path, [("toolu_old", "# First")])
        self._answer(path, "toolu_old")
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"message": {"role": "assistant", "content": [
                {"type": "tool_use", "id": "toolu_new", "name": "ExitPlanMode",
                 "input": {"plan": "# Second", "planFilePath": "/p/plan.md"}}]}}) + "\n")
        resolver = self._resolver(tmp_path, {"plan": "# Second, as the hook got it"})
        assert resolver() is False                     # the old answer is not this one
        self._answer(path, "toolu_new")
        assert resolver() is True

    def test_two_open_calls_adopt_neither(self, tmp_path):
        path = self._transcript(tmp_path, [("toolu_a", "# A"), ("toolu_b", "# B")])
        resolver = self._resolver(tmp_path, {"plan": "# neither, as the hook got it"})
        assert resolver() is False
        self._answer(path, "toolu_a")
        self._answer(path, "toolu_b")
        assert resolver() is False                     # cannot tell which: the card stays

    def test_a_call_that_opens_after_the_card_is_never_adopted(self, tmp_path):
        path = self._transcript(tmp_path, [])
        resolver = self._resolver(tmp_path, {"plan": "# as the hook got it"})
        assert resolver() is False                     # nothing open at the first look
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"message": {"role": "assistant", "content": [
                {"type": "tool_use", "id": "toolu_later", "name": "ExitPlanMode",
                 "input": {"plan": "# Later"}}]}}) + "\n")
        self._answer(path, "toolu_later")
        assert resolver() is False

    @staticmethod
    def _late_call(path, use_id, seconds):
        """A plan's line, written now and stamped `seconds` from now."""
        at = time.time() + seconds
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(at)) + ".%03dZ" % (at % 1 * 1000)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({
                "timestamp": stamp,
                "message": {"role": "assistant", "content": [
                    {"type": "tool_use", "id": use_id, "name": "ExitPlanMode",
                     "input": {"plan": "# As written"}}]}}) + "\n")

    def test_a_call_written_just_after_the_first_look_is_the_cards(self, tmp_path):
        """#553: the plan's own line reached the transcript a moment after
        the relay's first look, and the card stayed until the hook died."""
        path = self._transcript(tmp_path, [])
        resolver = self._resolver(tmp_path, {"plan": "# as the hook got it"})
        assert resolver() is False                     # not written yet
        self._late_call(path, "toolu_plan", -0.2)
        assert resolver() is False                     # found, still open
        self._answer(path, "toolu_plan")
        assert resolver() is True

    def test_a_late_line_stamped_after_the_card_is_another_call(self, tmp_path):
        path = self._transcript(tmp_path, [])
        resolver = self._resolver(tmp_path, {"plan": "# as the hook got it"})
        assert resolver() is False
        self._late_call(path, "toolu_next", 5)
        assert resolver() is False
        self._answer(path, "toolu_next")
        assert resolver() is False

    def test_two_late_calls_adopt_neither(self, tmp_path):
        path = self._transcript(tmp_path, [])
        resolver = self._resolver(tmp_path, {"plan": "# as the hook got it"})
        assert resolver() is False
        self._late_call(path, "toolu_a", -0.3)
        self._late_call(path, "toolu_b", -0.2)
        assert resolver() is False
        self._answer(path, "toolu_a")
        assert resolver() is False                     # one left, and it may not be ours
        self._answer(path, "toolu_b")
        assert resolver() is False

    def test_a_call_larger_than_the_tail_is_still_found(self, tmp_path):
        """#1930: the first look began inside the call's own line."""
        big = "x" * (watch_relay._PromptResolver.TAIL_BYTES + 5000)
        path = self._transcript(tmp_path, [("toolu_old", "# Old"), ("toolu_big", big)])
        self._answer(path, "toolu_old")
        resolver = self._resolver(tmp_path, {"plan": big})
        assert resolver() is False
        self._answer(path, "toolu_big")
        assert resolver() is True

    def test_where_a_line_begins(self, tmp_path):
        path = str(tmp_path / "t")
        with open(path, "wb") as handle:
            handle.write(b"ab\n" + b"c" * 200000 + b"\nd\n")
        for offset, start in ((0, 0), (1, 0), (3, 3), (4, 3), (200000, 3), (200004, 200004)):
            assert watch_relay._line_start(path, offset) == start, offset
        assert watch_relay._line_start(path, 200000, most=65536) == 200000

    def test_the_search_for_a_late_call_ends(self, tmp_path):
        path = self._transcript(tmp_path, [])
        resolver = self._resolver(tmp_path, {"plan": "# as the hook got it"})
        assert resolver() is False
        resolver.adopt_until = time.monotonic() - 1
        self._late_call(path, "toolu_plan", -0.2)
        assert resolver() is False
        self._answer(path, "toolu_plan")
        assert resolver() is False

    def test_compaction_keeps_the_call_it_matched(self, tmp_path):
        path = self._transcript(tmp_path, [("toolu_plan", "# Plan")])
        resolver = self._resolver(tmp_path, {"plan": "# hook copy"})
        assert resolver() is False                     # adopts toolu_plan
        # Compaction: the file is rewritten smaller, and the answer to the
        # very call this card is about is part of the rewritten history.
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_plan",
                 "content": "approved"}]}}) + "\n")
        assert resolver() is True

    def test_the_wait_ends_by_the_calendar_too(self, monkeypatch):
        import time as _time
        queue = watch_relay.CardQueue()
        start = _time.time()
        clock = {"now": start}
        monkeypatch.setattr(watch_relay.CardQueue, "wall_clock",
                            staticmethod(lambda: clock["now"]))
        result = {}

        def submit():
            started = _time.monotonic()
            _, result["decision"], _ = queue.submit(
                {"tier": "LOW", "headline": "x", "detail": ""}, wait=3600)
            result["elapsed"] = _time.monotonic() - started

        thread = threading.Thread(target=submit, daemon=True)
        thread.start()
        _wait_until(lambda: queue.pending(), what="the card to be up")
        clock["now"] = start + 3601                    # the Mac slept through it
        thread.join(timeout=15)
        assert result["decision"] == "none"
        assert result["elapsed"] < 12
        assert queue.pending() == []



class TestTheHookAndTheRelayShareOneAnswerEach:
    """Three facts the hook and the relay each spelled out for themselves,
    each with a comment asking the other to keep the same: the length of a
    wrist answer, the two folders of the wrist gate, and how a bridge's
    version is read. One home each now (tapproval_wire, bridge_install)."""

    def test_the_answer_limit_is_one_number(self):
        import tapproval_wire
        assert crc.ANSWER_CHARS == watch_relay.ANSWER_CHARS == tapproval_wire.ANSWER_CHARS == 2000

    def test_both_sides_find_the_gates_folders_in_the_same_place(self):
        assert (crc.WRIST_BRIEFED_DIR, crc.WRIST_SENT_DIR) == \
            (watch_relay.WRIST_BRIEFED_DIR, watch_relay.WRIST_SENT_DIR)

    def test_the_folders_follow_their_variables_and_default_to_the_data_folder(self, monkeypatch,
                                                                              tmp_path):
        import tapproval_wire
        monkeypatch.delenv("TAPPROVAL_WRIST_BRIEFED_DIR", raising=False)
        monkeypatch.delenv("TAPPROVAL_WRIST_SENT_DIR", raising=False)
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("USERPROFILE", str(tmp_path))
        data = os.path.join(str(tmp_path), ".tapproval", "data")
        # normpath: on Windows "~/.tapproval" keeps its "/", as it always
        # did on both sides; the folder is the same, the spelling is not.
        assert tuple(map(os.path.normpath, tapproval_wire.wrist_dirs())) == (
            os.path.join(data, "wrist-briefed"), os.path.join(data, "wrist-sent"))
        monkeypatch.setenv("TAPPROVAL_WRIST_BRIEFED_DIR", str(tmp_path / "b"))
        monkeypatch.setenv("TAPPROVAL_WRIST_SENT_DIR", str(tmp_path / "s"))
        assert tapproval_wire.wrist_dirs() == (str(tmp_path / "b"), str(tmp_path / "s"))

    @pytest.mark.parametrize("text, expected", [
        ("1.1.4", (1, 1, 4)), ("1.0.0", (1, 0, 0)), ("2", (2,)),
        ("", None), (None, None), ("1.1.4-beta", None), ("1..1", None), ("v1.1", None)])
    def test_a_bridge_version_is_read_one_way(self, text, expected):
        import bridge_install
        assert bridge_install.version_tuple(text) == expected

    @pytest.mark.parametrize("installed, registers", [
        ("1.1.0", True), ("1.1.4", True), ("1.0.9", False), (None, False), ("junk", False)])
    def test_whether_a_bridge_registers_itself_is_read_as_before(self, monkeypatch,
                                                                  installed, registers):
        import bridge_install
        monkeypatch.setattr(bridge_install, "installed_version", lambda app=None: installed)
        assert bridge_install.registers_itself("x.app") is registers
        assert watch_relay._bridge_version("x.app") == bridge_install.version_tuple(installed)
class TestTheHostsLocksAndPrivacyChecks:
    """tapproval_host's locks keep two writers off one card file, and
    owner_only decides whether the key file is private. The suite ran
    neither the waiting lock nor Windows' reading of grants (measured
    2026-12-17). Every test here runs on every host: the Windows reading
    is pure text, fed the grants a real file would give."""

    def test_a_held_lock_turns_a_second_holder_away_until_let_go(self, tmp_path):
        path = str(tmp_path / "card.lock")
        first = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        second = os.open(path, os.O_RDWR)
        try:
            tapproval_host.lock(first)
            assert tapproval_host.try_lock(second) is False
            tapproval_host.unlock(first)
            assert tapproval_host.try_lock(second) is True
            tapproval_host.unlock(second)
        finally:
            os.close(first)
            os.close(second)

    def test_letting_go_twice_or_of_a_closed_file_never_raises(self, tmp_path):
        descriptor = os.open(str(tmp_path / "x"), os.O_RDWR | os.O_CREAT, 0o600)
        tapproval_host.unlock(descriptor)
        os.close(descriptor)
        tapproval_host.unlock(descriptor)

    def test_a_failure_that_is_not_contention_is_not_read_as_taken(self, tmp_path):
        # A closed descriptor is EBADF, not "someone else holds it".
        descriptor = os.open(str(tmp_path / "x"), os.O_RDWR | os.O_CREAT, 0o600)
        os.close(descriptor)
        with pytest.raises(OSError):
            tapproval_host.try_lock(descriptor)

    SID = "S-1-5-21-1-2-3-1001"

    def _windows(self, monkeypatch, sddl, sid=SID, spellings=None):
        monkeypatch.setattr(tapproval_host, "native_windows", lambda: True)
        monkeypatch.setattr(tapproval_host, "_windows_user_sid", lambda: sid)
        monkeypatch.setattr(tapproval_host, "_windows_dacl", lambda path: sddl)
        monkeypatch.setattr(tapproval_host, "_windows_sid_spellings",
                            lambda s: spellings or {s})
        return tapproval_host.owner_only("C:\\Users\\x\\.tapproval\\keys.json")

    def test_on_windows_one_protected_grant_to_this_user_is_private(self, monkeypatch):
        assert self._windows(monkeypatch, "D:P(A;;FA;;;%s)" % self.SID) is True
        assert self._windows(monkeypatch, "D:PAI(A;OICI;FA;;;%s)" % self.SID) is True

    @pytest.mark.parametrize("sddl, why", [
        ("D:(A;;FA;;;%s)" % SID, "grants inherited from the folder above can return"),
        ("D:P(A;;FA;;;%s)(A;;FR;;;S-1-5-32-545)" % SID, "every user of the computer may read"),
        ("D:P(A;;FA;;;%s)(A;;FR;;;WD)" % SID, "everyone may read"),
        ("D:P(A;ID;FA;;;%s)" % SID, "the grant is inherited"),
        ("D:P", "no grant at all"),
        ("D:P(A;;FA;;;S-1-5-21-9-9-9-500)", "a grant to someone else only"),
    ])
    def test_on_windows_anything_else_is_not_private(self, monkeypatch, sddl, why):
        assert self._windows(monkeypatch, sddl) is False, why

    def test_on_windows_a_denial_does_not_count_as_a_grant(self, monkeypatch):
        sddl = "D:P(D;;FA;;;WD)(A;;FA;;;%s)" % self.SID
        assert self._windows(monkeypatch, sddl) is True

    def test_on_windows_this_user_may_be_spelled_by_name(self, monkeypatch):
        sddl = "D:P(A;;FA;;;OW)"
        assert self._windows(monkeypatch, sddl, spellings={self.SID, "OW"}) is True

    @pytest.mark.parametrize("sid, sddl", [
        ("", "D:P(A;;FA;;;%s)" % SID),          # this user unknown
        (SID, ""),                               # the grants unreadable
        (SID, "O:BAG:SY"),                       # no list of grants at all
    ])
    def test_on_windows_what_cannot_be_told_is_none_never_yes(self, monkeypatch, sid, sddl):
        assert self._windows(monkeypatch, sddl, sid=sid) is None

    def test_on_windows_a_failing_call_is_none(self, monkeypatch):
        def fails(path):
            raise OSError("access denied")
        monkeypatch.setattr(tapproval_host, "native_windows", lambda: True)
        monkeypatch.setattr(tapproval_host, "_windows_user_sid", lambda: self.SID)
        monkeypatch.setattr(tapproval_host, "_windows_dacl", fails)
        assert tapproval_host.owner_only("x") is None

    def test_on_windows_making_a_file_private_writes_one_grant(self, monkeypatch):
        written = []
        monkeypatch.setattr(tapproval_host, "native_windows", lambda: True)
        monkeypatch.setattr(tapproval_host, "_windows_user_sid", lambda: self.SID)
        monkeypatch.setattr(tapproval_host, "_windows_set_dacl",
                            lambda path, sddl: written.append((path, sddl)) or True)
        assert tapproval_host.restrict_to_owner("f") is True
        assert tapproval_host.restrict_to_owner("d", folder=True) is True
        assert written == [("f", "D:P(A;;FA;;;%s)" % self.SID),
                           ("d", "D:P(A;OICI;FA;;;%s)" % self.SID)]
        # What it writes, the check reads as private.
        for _path, sddl in written:
            assert self._windows(monkeypatch, sddl) is True

    def test_on_windows_making_private_without_knowing_the_user_says_no(self, monkeypatch):
        monkeypatch.setattr(tapproval_host, "native_windows", lambda: True)
        monkeypatch.setattr(tapproval_host, "_windows_user_sid", lambda: "")
        assert tapproval_host.restrict_to_owner("f") is False
class TestTheRelayLosesNothingWhenAWriteFails:
    """Failure paths in the relay that no test reached (measured
    2026-12-17): a private file written whole or not at all, the lock that
    keeps two relays from starting at once, Claude Code's own config when
    the relay trusts a folder for it, and Stop from the wrist when a reply
    will not end. Each keeps the old state and says what happened."""

    # A private file (keys, state): whole or not at all.

    @pytest.mark.parametrize("fault", [OSError("disk full"), KeyboardInterrupt()])
    def test_a_failed_private_write_keeps_the_old_file_and_leaves_no_temporary(
            self, tmp_path, monkeypatch, fault):
        own = tmp_path / "own"
        own.mkdir()
        path = own / "keys.json"
        path.write_text("old", encoding="utf-8")

        def replace(src, dst):
            raise fault
        monkeypatch.setattr(watch_relay.os, "replace", replace)
        with pytest.raises(type(fault)):
            relay_state._write_private_atomic(str(path), "new")
        assert path.read_text(encoding="utf-8") == "old"
        assert sorted(p.name for p in own.iterdir()) == ["keys.json"]

    # One relay starting at a time.

    def test_the_start_lock_turns_a_second_starter_away(self, tmp_path):
        path = str(tmp_path / "data" / "start.lock")
        with watch_relay._process_lock(path) as first:
            assert first is True
            with watch_relay._process_lock(path) as second:
                assert second is False
        with watch_relay._process_lock(path) as again:
            assert again is True, "a lock let go is free again"
        assert os.path.exists(path), "never unlinked: contenders lock one file"

    def test_a_starter_that_may_wait_waits_its_time_then_gives_up(self, tmp_path):
        path = str(tmp_path / "start.lock")
        with watch_relay._process_lock(path):
            began = time.monotonic()
            with watch_relay._process_lock(path, wait=0.3) as waited:
                assert waited is False
            assert time.monotonic() - began >= 0.3

    def test_a_starter_that_waits_gets_the_lock_once_it_is_let_go(self, tmp_path, monkeypatch):
        path = str(tmp_path / "start.lock")
        answers = iter([False, False, True])
        monkeypatch.setattr(watch_relay._host, "try_lock", lambda descriptor: next(answers))
        with watch_relay._process_lock(path, wait=5) as got:
            assert got is True

    def test_a_lock_that_cannot_be_asked_for_is_not_held(self, tmp_path, monkeypatch):
        def broken(descriptor):
            raise OSError("no locks on this disk")
        monkeypatch.setattr(watch_relay._host, "try_lock", broken)
        with watch_relay._process_lock(str(tmp_path / "start.lock"), wait=5) as got:
            assert got is False
        blocked = tmp_path / "a-file"
        blocked.write_text("", encoding="utf-8")
        with watch_relay._process_lock(str(blocked / "start.lock")) as got:
            assert got is False, "a folder that cannot be made is no lock"

    # Claude Code's config, when a folder started from the wrist is trusted.

    def _config(self, tmp_path, projects):
        tmp_path = tmp_path / "own"
        tmp_path.mkdir()
        config = tmp_path / "claude.json"
        config.write_text(json.dumps({"projects": projects, "other": 1}), encoding="utf-8")
        folder = tmp_path / "work"
        folder.mkdir()
        return config, str(folder)

    def test_an_entry_that_is_not_a_table_is_left_as_it_is(self, tmp_path):
        config, folder = self._config(tmp_path, {})
        before = json.dumps({"projects": {folder: "odd"}, "other": 1})
        config.write_text(before, encoding="utf-8")
        assert watch_relay.trust_folder(folder, str(config)) is False
        assert config.read_text(encoding="utf-8") == before

    def test_a_config_claude_code_keeps_rewriting_is_never_replaced(self, tmp_path, monkeypatch):
        config, folder = self._config(tmp_path, {})
        real = watch_relay.tempfile.mkstemp
        rewrites = []

        def meanwhile(*args, **kwargs):
            made = real(*args, **kwargs)
            text = json.dumps({"projects": {}, "other": len(rewrites) + 2})
            # A different length each time: Windows stamps a file's time in
            # coarse steps, so two writes a moment apart can share one, and
            # only the length then tells them apart.
            config.write_text(text + " " * (len(rewrites) + 1), encoding="utf-8")
            rewrites.append(text)
            return made
        monkeypatch.setattr(watch_relay.tempfile, "mkstemp", meanwhile)
        assert watch_relay.trust_folder(folder, str(config)) is False
        assert len(rewrites) == 2, "read again once, then left to the person at the Mac"
        assert '"hasTrustDialogAccepted"' not in config.read_text(encoding="utf-8")
        assert [p.name for p in config.parent.iterdir() if p.name.startswith(".claude.json.")] == []

    def test_a_write_that_fails_keeps_claude_codes_config_and_no_temporary(
            self, tmp_path, monkeypatch):
        config, folder = self._config(tmp_path, {})
        before = config.read_text(encoding="utf-8")

        def chmod(path, mode):
            raise OSError("read-only disk")
        monkeypatch.setattr(watch_relay.os, "chmod", chmod)
        assert watch_relay.trust_folder(folder, str(config)) is False
        assert config.read_text(encoding="utf-8") == before
        assert sorted(p.name for p in config.parent.iterdir()) == ["claude.json", "work"]

    def test_trusting_touches_that_one_key_and_nothing_else(self, tmp_path):
        config, folder = self._config(tmp_path, {"/elsewhere": {"x": 1}})
        assert watch_relay.trust_folder(folder, str(config)) is True
        after = json.loads(config.read_text(encoding="utf-8"))
        assert after == {"projects": {"/elsewhere": {"x": 1},
                                      folder: {"hasTrustDialogAccepted": True}},
                         "other": 1}

    def test_a_linked_config_is_written_where_it_lives(self, tmp_path):
        """2026-12-25 review: a ~/.claude.json linked from a dotfiles folder
        became a plain file, and the one it named never changed again. The
        installer had the same fault in settings.json."""
        config, folder = self._config(tmp_path, {})
        link = tmp_path / "home" / ".claude.json"
        link.parent.mkdir()
        try:
            os.symlink(str(config), str(link))
        except (OSError, NotImplementedError):
            pytest.skip("this host makes no links without rights")
        assert watch_relay.trust_folder(folder, str(link)) is True
        assert os.path.islink(str(link)), "the link stays a link"
        trusted = json.loads(config.read_text(encoding="utf-8"))["projects"]
        assert trusted == {folder: {"hasTrustDialogAccepted": True}}
        assert [p.name for p in link.parent.iterdir()] == [".claude.json"], "no temporary left"

    # Stop from the wrist, when the reply will not end or cannot be reached.

    SID = "e0e0e0e0-2222-4000-8000-00000000stop"

    def _stop(self, monkeypatch, kill, gone):
        monkeypatch.setattr(watch_relay, "session_registry", lambda: {})
        monkeypatch.setattr(watch_relay, "resolve_session",
                            lambda prefix, registry=None: (self.SID, "/tmp"))
        monkeypatch.setattr(watch_relay, "_wrist_runs", lambda sid: [4242])
        monkeypatch.setattr(watch_relay, "END_WAIT_SECONDS", 0.3)
        monkeypatch.setattr(watch_relay, "_gone", gone)
        monkeypatch.setattr(watch_relay.os, "kill", kill)
        return watch_relay.stop_session(self.SID[:8])

    def test_a_reply_that_will_not_end_is_said_so(self, monkeypatch):
        said = self._stop(monkeypatch, lambda pid, sig: None, lambda pid: False)
        assert said == "Still running; try again"

    def test_a_reply_already_gone_counts_as_stopped(self, monkeypatch):
        def kill(pid, sig):
            raise ProcessLookupError
        assert self._stop(monkeypatch, kill, lambda pid: True) == "stopped"

    def test_a_reply_this_user_may_not_signal_is_left_to_the_computer(self, monkeypatch):
        def kill(pid, sig):
            raise PermissionError
        said = self._stop(monkeypatch, kill, lambda pid: False)
        assert said == "Only the computer can stop this session"

    @pytest.mark.parametrize("found", [None, OSError("unreadable"), ValueError("not a rollout")])
    def test_a_codex_chat_that_cannot_be_found_is_named_unknown(self, monkeypatch, found):
        import codex_sessions

        def find(prefix):
            if isinstance(found, Exception):
                raise found
            return found
        monkeypatch.setattr(codex_sessions, "find_rollout", find)
        assert watch_relay.stop_session("thread", agent="codex") == "Unknown Codex chat"


class TestACardTheRelayCannotHoldFallsBackToTheTerminal:
    """POST /card is how every question reaches the wrist. When the relay
    cannot hold one (32 already waiting) it must answer "none", so the
    terminal asks as if no watch were there. That, a wait time that is
    not a number, and the clamp on it ran in no test (measured
    2026-12-17)."""

    CARD = {"tier": "HIGH", "headline": "rm -rf build", "detail": "rm -rf build"}

    @pytest.fixture
    def relay(self, fresh_auth):
        watch_relay.LIMITS.reset()
        auth = _known_watch(fresh_auth)
        auth.devices = []
        server, queue = watch_relay.serve(port=0, auth=auth)
        _serve(server)
        yield "http://127.0.0.1:%d" % server.server_address[1], queue, auth
        server.shutdown()
        server.server_close()
        watch_relay.LIMITS.reset()

    @pytest.fixture
    def waits(self, relay, monkeypatch):
        """Each wait the relay asks the queue for, answered at once."""
        _, queue, _ = relay
        seen = []

        def submit(card, wait, **_):
            seen.append(wait)
            return "c1", "none", None
        monkeypatch.setattr(queue, "submit", submit)
        return seen

    def _post(self, relay, **body):
        base, _, auth = relay
        return signed_call(base + "/card", auth.bootstrap, dict({"card": self.CARD}, **body))[:2]

    def test_a_full_relay_answers_none_and_holds_nothing(self, relay):
        _, queue, _ = relay
        gate = watch_relay.LIMITS.gate("card", 32)
        taken = 0
        while gate.acquire(blocking=False):
            taken += 1
        try:
            status, body = self._post(relay, wait=30)
        finally:
            for _ in range(taken):
                gate.release()
        assert taken == 32
        assert (status, body) == (200, {"id": "", "decision": "none"})
        assert queue.pending() == [], "no card the watch could answer for nobody"

    @pytest.mark.parametrize("wait, expected", [
        ("soon", watch_relay.DEFAULT_WAIT), (None, watch_relay.DEFAULT_WAIT),
        ([5], watch_relay.DEFAULT_WAIT), (-3, 0.0), (10 ** 9, watch_relay.MAX_WAIT),
        (2.5, 2.5)])
    def test_the_wait_is_a_number_inside_its_bounds(self, relay, waits, wait, expected):
        status, body = self._post(relay, wait=wait)
        assert (status, body["decision"]) == (200, "none")
        assert waits == [expected]

    def test_no_wait_given_is_the_default(self, relay, waits):
        assert self._post(relay)[0] == 200
        assert waits == [watch_relay.DEFAULT_WAIT]

    def test_a_codex_card_yields_without_a_second_question(self, relay, waits):
        base, queue, auth = relay
        card = dict(self.CARD, agent="codex")
        status, body = signed_call(base + "/card", auth.bootstrap, {"card": card, "wait": 30})[:2]
        assert (status, body) == (200, {"id": "", "decision": "none"})
        assert waits == [], "Codex asks on its own; a second card would be a second approval"

    def test_dont_ask_reaches_every_hook_as_an_allow(self, relay, monkeypatch):
        _, queue, _ = relay
        monkeypatch.setattr(queue, "submit", lambda card, wait, **_: ("c2", "dont_ask", None))
        assert self._post(relay, wait=1) == (
            200, {"id": "c2", "decision": "allow", "dont_ask": True})


class TestFindingTheRelaysOwnProcesses:
    """pids_running is how the relay finds a stray copy of itself or an old
    travel tunnel to stop. On a Mac and Linux it asks pgrep; that branch
    ran in no test (measured 2026-12-18). It must return only whole pids,
    and nothing when pgrep cannot answer: a wrong pid would be stopped."""

    @pytest.fixture
    def host(self, monkeypatch):
        import subprocess
        import tapproval_host
        asked = []
        reply = {"out": "", "raise": None}

        def run(command, **kwargs):
            asked.append(command)
            if reply["raise"]:
                raise reply["raise"]
            return subprocess.CompletedProcess(command, 0, stdout=reply["out"], stderr="")
        monkeypatch.setattr(tapproval_host, "native_windows", lambda: False)
        monkeypatch.setattr(subprocess, "run", run)
        return tapproval_host, asked, reply

    def test_it_asks_pgrep_for_the_whole_command_line(self, host):
        h, asked, reply = host
        reply["out"] = "4242\n17\n"
        assert h.pids_running("watch_relay.py --host") == [4242, 17]
        assert asked == [["pgrep", "-f", "watch_relay.py --host"]]

    def test_only_whole_numbers_are_pids(self, host):
        h, _asked, reply = host
        reply["out"] = "4242\npgrep: warning\n-1\n12a\n"
        assert h.pids_running("x") == [4242]

    def test_nothing_found_is_an_empty_list(self, host):
        h, _asked, _reply = host
        assert h.pids_running("x") == []

    @pytest.mark.parametrize("failure", ["missing", "slow"])
    def test_a_pgrep_that_cannot_answer_names_no_process(self, host, failure):
        import subprocess
        h, _asked, reply = host
        reply["raise"] = (FileNotFoundError("pgrep") if failure == "missing"
                          else subprocess.TimeoutExpired("pgrep", 5))
        assert h.pids_running("x") == []


class TestTheAnnouncerWatchdogBacksOff:
    """The watchdog looks at the network announcer every few seconds and
    restarts it when it died. Its pacing ran in no test (measured
    2026-12-18): a relay restarting a dying announcer every five seconds
    for ever is a fork bomb with good intentions. Each restart in a row
    must double the wait up to the cap, a good look must bring it back,
    the address must be asked after only on good looks, and "none" or
    "down" must end the loop."""

    def _run(self, monkeypatch, outcomes):
        advertiser = watch_relay._Advertiser.__new__(watch_relay._Advertiser)
        slept, followed = [], []
        script = iter(outcomes)
        here, real_sleep = threading.current_thread(), time.sleep
        # time is one module for every thread: count only this loop's sleeps.
        monkeypatch.setattr(watch_relay.time, "sleep", lambda seconds: slept.append(seconds)
                            if threading.current_thread() is here else real_sleep(seconds))
        advertiser.check_once = lambda: next(script)
        advertiser.follow_address = lambda: followed.append(sum(slept))
        advertiser._watch()
        return slept, followed

    def test_restarts_in_a_row_double_the_wait_up_to_the_cap(self, monkeypatch):
        slept, _ = self._run(monkeypatch, ["restarted"] * 6 + ["down"])
        assert slept == [5.0, 10.0, 20.0, 40.0, 60.0, 60.0, 60.0]

    def test_a_good_look_brings_the_wait_straight_back(self, monkeypatch):
        slept, _ = self._run(monkeypatch, ["restarted", "restarted", "fine", "none"])
        assert slept == [5.0, 10.0, 20.0, 5.0]

    def test_the_address_is_asked_after_once_a_minute_of_good_looks(self, monkeypatch):
        slept, followed = self._run(monkeypatch, ["fine"] * 25 + ["none"])
        assert followed == [60.0, 120.0]

    def test_the_address_is_not_asked_after_while_restarting(self, monkeypatch):
        _, followed = self._run(monkeypatch, ["restarted"] * 6 + ["none"])
        assert followed == []

    @pytest.mark.parametrize("end", ["none", "down"])
    def test_nothing_left_to_watch_ends_the_loop(self, monkeypatch, end):
        slept, followed = self._run(monkeypatch, [end])
        assert slept == [5.0] and followed == []


class TestTheCardQueueUnderLoad:
    """#476 item 6. Dozens of cards at once, answered, retracted and expiring
    while watches poll. Each card must end exactly once, and the hook must be
    told what the wrist was told: no answer lost, doubled or given to
    another card."""

    CARDS = 48

    @pytest.mark.parametrize("seed", [1, 2, 3, 4, 5])
    def test_no_card_is_lost_doubled_or_answered_twice(self, seed):
        import random
        rng = random.Random(seed)
        queue = watch_relay.CardQueue()
        ids = ["%012x" % (seed * 1000 + n) for n in range(self.CARDS)]
        plan = {card_id: rng.choice(["allow", "deny", "answer", "withdraw", "expire"])
                for card_id in ids}
        ended, accepted, problems = {}, {card_id: [] for card_id in ids}, []
        noted = threading.Lock()
        done = threading.Event()

        def hook(card_id):
            wait = 0.4 if plan[card_id] == "expire" else 30
            result = queue.submit({"session_id": card_id, "tool": "Bash", "tier": "HIGH",
                                   "title": "t", "post_id": card_id}, wait=wait)
            with noted:
                ended.setdefault(card_id, []).append(result)

        def poll():
            while not done.is_set():
                seen = [card["id"] for card in queue.pending(from_watch=True)]
                if len(seen) != len(set(seen)):
                    problems.append("a card listed twice")
                time.sleep(0.001)

        def tap(order, decisions):
            """One watch: taps each card once, as soon as it is up."""
            for card_id in order:
                _wait_until(lambda card_id=card_id: card_id in queue._seen, what="the card")
                if plan[card_id] == "withdraw":
                    queue.withdraw(card_id)
                elif plan[card_id] != "expire":
                    decision = decisions.get(card_id, plan[card_id])
                    words = "words for %s" % card_id if decision == "answer" else None
                    if queue.decide(card_id, decision, words):
                        with noted:
                            accepted[card_id].append((decision, words))

        # Two watches in different orders, the second one often disagreeing.
        orders = [rng.sample(ids, len(ids)) for _ in range(2)]
        other = {card_id: rng.choice(["allow", "deny"]) for card_id in ids}
        hooks = [threading.Thread(target=hook, args=(card_id,), daemon=True) for card_id in ids]
        pollers = [threading.Thread(target=poll, daemon=True) for _ in range(3)]
        taps = [threading.Thread(target=tap, args=(orders[0], {}), daemon=True),
                threading.Thread(target=tap, args=(orders[1], other), daemon=True)]
        for thread in pollers + hooks + taps:
            thread.start()
        for thread in hooks + taps:
            thread.join(30)
        done.set()
        assert not any(thread.is_alive() for thread in hooks + taps), "something never ended"
        assert not problems, problems[0]
        assert queue.pending() == [] and queue._decisions == {}
        for card_id in ids:
            assert len(ended.get(card_id, [])) == 1, card_id
            got_id, decision, words = ended[card_id][0]
            assert got_id == card_id
            if plan[card_id] in ("withdraw", "expire"):
                assert (decision, words) == ("none", None), plan[card_id]
                assert accepted[card_id] == []
                assert queue.left_because(card_id) == (
                    "expired" if plan[card_id] == "expire" else "answered-elsewhere")
            else:
                assert accepted[card_id] == [(decision, words)], "one answer, and the hook got it"
                assert queue.left_because(card_id) == "answered-here"
