# -*- coding: utf-8 -*-
"""Who the relay lets in: signing, pairing, sealing and the travel road.

Moved verbatim from test_claude_risk_classifier.py (2026-12-18); the
shared helpers and fixtures are in tests_common.py.
"""
# ruff: noqa: F403, F405
from tests_common import *


class TestRelayTunnelToken:
    """The tunnel listener must expose ONLY token-prefixed routes, and never
    card injection — that is what makes a public URL safe to hold."""

    @pytest.fixture
    def tokened(self):
        server, queue = watch_relay.serve(port=0, token="s3cret")
        _serve(server)
        yield "http://127.0.0.1:%d" % server.server_address[1], queue
        server.shutdown()
        server.server_close()

    def _get(self, url):
        try:
            with urllib.request.urlopen(url, timeout=5) as reply:
                return reply.status
        except urllib.error.HTTPError as error:
            return error.code

    def test_unprefixed_paths_are_refused(self, tokened):
        base, _ = tokened
        assert self._get(base + "/pending") == 404
        assert self._get(base + "/health") == 404

    def test_without_the_secret_path_every_request_reads_not_found(self, tokened):
        """A POST with the wrong content type read 415 and a page's request
        403 before the path was looked at: either told a stranger holding
        only the travel address that a relay lives there (2026-11-14
        review, #1340)."""
        base, _ = tokened

        def status(path, headers, data=None):
            request = urllib.request.Request(base + path, data=data, headers=headers)
            try:
                with urllib.request.urlopen(request, timeout=5) as reply:
                    return reply.status
            except urllib.error.HTTPError as error:
                return error.code
        page = {"Origin": "https://example.com", "Sec-Fetch-Site": "cross-site"}
        for path in ("/decision", "/", "/t/wrong/decision"):
            assert status(path, {"Content-Type": "text/plain"}, b"x") == 404
            assert status(path, page) == 404
            assert status(path, dict(page, **{"Content-Type": "application/json"}), b"{}") == 404
        # With the secret path the old answers stand.
        assert status("/t/s3cret/decision", {"Content-Type": "text/plain"}, b"x") == 415
        assert status("/t/s3cret/health", page) == 403

    def test_every_lan_only_route_is_absent_through_the_tunnel(self, tokened):
        """Derived from ROUTES, not from a list of examples: the flag on
        the route is the ONLY thing that hides it, so a route added with
        lan_only tomorrow is covered the day it is added. A second tuple
        used to say which paths the tunnel hid, and nothing checked that
        it agreed with the table."""
        base, _ = tokened
        hidden = [(m, p) for m, routes in watch_relay.RelayHandler.ROUTES.items()
                  for p, (_, rules) in routes.items() if rules.get("lan_only")]
        assert {"/pair", "/enroll", "/card", "/heartbeat", "/bridge-status",
                "/tunnel"} <= {p for _, p in hidden}
        assert all(p.startswith("/admin/") or p in ("/pair", "/enroll", "/card",
                                                     "/heartbeat", "/bridge-status",
                                                     "/tunnel", "/codex/attach", "/interaction/handoff")
                   for _, p in hidden)
        for method, path in hidden:
            status, _ = relay_call(base + "/t/s3cret" + path, method=method)
            # 404, the same answer as a path that does not exist — never
            # 403, which would tell a stranger the route is there.
            assert status == 404, (method, path, status)

    def test_token_prefix_alone_is_no_longer_enough(self, tokened):
        """The secret path says WHERE, the device token says WHO. Holding a
        leaked travel URL must not be holding the key: the URL is printed to
        stderr and written to the relay log, so it is not a secret worth
        betting a session on."""
        base, _ = tokened
        assert self._get(base + "/t/s3cret/pending") == 403
        assert self._get(base + "/t/wrong/pending") == 404
        # /health stays anonymous-friendly for liveness, but only under the
        # correct prefix.
        assert self._get(base + "/t/s3cret/health") == 403

    def test_the_logged_request_line_never_carries_the_secret(self, tokened, capsys):
        """The prefix is a rendezvous address, and the relay log
        is no place for it: every request line used to read
        ``"GET /t/<secret>/pending HTTP/1.1"``. The route after it stays,
        so the log still says what was asked for."""
        base, _ = tokened
        self._get(base + "/t/s3cret/pending")
        self._get(base + "/t/s3cret/health")
        logged = capsys.readouterr().err
        assert "/t/\u2026/pending" in logged
        assert "/t/\u2026/health" in logged
        assert "s3cret" not in logged

    def test_card_injection_refused_through_tunnel(self, tokened):
        base, queue = tokened
        request = urllib.request.Request(
            base + "/t/s3cret/card",
            data=json.dumps({"card": {"tier": "HIGH", "headline": "x",
                                       "detail": "x"}}).encode(),
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=5) as reply:
                status = reply.status
        except urllib.error.HTTPError as error:
            status = error.code
        assert status == 404
        assert queue.pending() == []


class TestRelayTunnelDiscovery:
    def test_lan_listener_serves_tunnel_url(self, fresh_auth):
        relay_tunnel.TUNNEL_URL = "https://example.trycloudflare.com/t/tok"
        try:
            server, _ = watch_relay.serve(port=0, auth=fresh_auth)
            _serve(server)
            base = "http://127.0.0.1:%d" % server.server_address[1]
            status, body = relay_call(base + "/tunnel", token=fresh_auth.bootstrap)
            assert status == 200 and body["url"].endswith("/t/tok")
            server.shutdown()
            server.server_close()
        finally:
            relay_tunnel.TUNNEL_URL = None

    def test_the_encrypted_listener_names_the_plain_port_for_the_tailnet(self, fresh_auth, monkeypatch):
        """Over TLS /tunnel named the tailnet address with the encrypted
        listener's own port under an http:// scheme — a plain address at
        the TLS port, masked only by the watch's pin (2026-10-25 review).
        The main listener's port is the one a plain URL may carry."""
        import ssl
        import http.client
        identity = watch_relay.ensure_tls_identity()
        assert identity is not None
        cert, key = identity
        asked = []
        monkeypatch.setattr(watch_relay, "tailscale_url",
                            lambda port: asked.append(port) or "http://100.1.2.3:%d" % port)
        server, _ = watch_relay.serve_tls("127.0.0.1", 0, cert, key, auth=fresh_auth,
                                          plain_port=8977)
        _serve(server)
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection("127.0.0.1", server.server_address[1],
                                               context=context, timeout=5)
            conn.request("GET", "/tunnel", headers={"X-Tapproval-Token": fresh_auth.bootstrap})
            reply = conn.getresponse()
            body = json.loads(reply.read())
            conn.close()
        finally:
            server.shutdown()
            server.server_close()
        assert reply.status == 200, body
        assert body["tailscale"] == "http://100.1.2.3:8977" and asked == [8977], (body, asked)

    def test_tunnel_url_not_exposed_through_tunnel_listener(self):
        server, _ = watch_relay.serve(port=0, token="tok")
        _serve(server)
        base = "http://127.0.0.1:%d" % server.server_address[1]
        try:
            urllib.request.urlopen(base + "/t/tok/tunnel", timeout=5)
            status = 200
        except urllib.error.HTTPError as error:
            status = error.code
        assert status == 404
        server.shutdown()
        server.server_close()


class TestAStaleTapLands:
    """#795: when a relay restarts, the watch may still show the iCloud copy
    of a card the dead relay held. The hook re-posts the card under the id
    it chose, and a relay that has only just started asks the bridge to
    try a tap on a card it does not hold yet again (503), so the tap is
    kept until the repost arrives instead of being dropped."""

    CARD = {"tier": "HIGH", "headline": "Delete build -r", "detail": "rm -r build"}

    def _queued(self, queue, card, wait=2.0):
        threading.Thread(target=lambda: queue.submit(dict(card), wait), daemon=True).start()

    def test_a_card_keeps_the_id_its_hook_chose(self):
        queue = watch_relay.CardQueue()
        self._queued(queue, dict(self.CARD, post_id="0123456789ab"))
        [card] = _wait_until(queue.pending, what="the card")
        assert card["id"] == "0123456789ab" and "post_id" not in card

    @pytest.mark.parametrize("post_id", ["../../etc/x", "ABCDEF012345", "0123", 12, None])
    def test_an_id_that_is_not_ours_is_not_taken(self, post_id):
        queue = watch_relay.CardQueue()
        self._queued(queue, dict(self.CARD, post_id=post_id))
        [card] = _wait_until(queue.pending, what="the card")
        assert card["id"] != post_id and re.fullmatch(r"[0-9a-f]{12}", card["id"])

    def test_two_cards_never_share_an_id(self):
        queue = watch_relay.CardQueue()
        self._queued(queue, dict(self.CARD, post_id="0123456789ab"))
        self._queued(queue, dict(self.CARD, post_id="0123456789ab"))
        cards = _wait_until(lambda: len(queue.pending()) == 2 and queue.pending(),
                            what="both cards")
        assert len({card["id"] for card in cards}) == 2

    @pytest.fixture
    def relay(self, fresh_auth):
        watch_relay.LIMITS.reset()
        server, queue = watch_relay.serve(port=0, auth=fresh_auth)
        _serve(server)
        device = fresh_auth.issue_device("watch-1")
        yield "http://127.0.0.1:%d" % server.server_address[1], queue, device
        server.shutdown()
        server.server_close()

    def _decide(self, base, device, card_id):
        body = {"id": card_id, "decision": "allow"}
        headers, _ = TestSignedRequests._signed(None, device, "/decision", body)
        status, reply, _ = TestSignedRequests._post(None, base, "/decision", body, headers)
        return status, reply

    def test_a_fresh_relay_asks_for_the_tap_again(self, relay):
        base, _, device = relay
        assert self._decide(base, device, "0123456789ab") == (503, {"ok": False, "retry": True})

    def test_after_its_first_minute_the_refusal_is_final(self, relay, monkeypatch):
        base, _, device = relay
        monkeypatch.setattr(watch_relay.CardQueue, "START_GRACE_SECONDS", 0.0)
        assert self._decide(base, device, "0123456789ab") == (200, {"ok": False})

    def test_a_card_that_already_left_is_not_asked_for_again(self, relay):
        base, queue, device = relay
        queue.submit(dict(self.CARD, post_id="0123456789ab"), 0.05)
        assert self._decide(base, device, "0123456789ab") == (
            200, {"ok": False, "reason": "expired"})

    @pytest.mark.parametrize("how, reason", [
        ("hook", "hook-gone"),
        ("phone", "answered-elsewhere"),
        ("clock", "expired"),
    ])
    def test_a_refused_tap_says_why_the_card_left(self, relay, how, reason):
        """#1384 B4: a card answered on the phone or at the terminal, then
        tapped on the wrist, read "Too late" with a failure buzz, the same
        as a question the computer gave up on. The refusal now says which,
        so the wrist can tell them apart."""
        base, queue, device = relay
        done = threading.Event()

        def submit():
            queue.submit(dict(self.CARD, post_id="0123456789ab"),
                         wait=0.3 if how == "clock" else 30,
                         caller_alive=lambda: how != "hook",
                         resolved_elsewhere=lambda: how == "phone")
            done.set()

        threading.Thread(target=submit, daemon=True).start()
        assert done.wait(5), "the card did not leave"
        assert self._decide(base, device, "0123456789ab") == (
            200, {"ok": False, "reason": reason})

    def test_a_second_tap_on_an_answered_card_says_it_was_answered_here(self, relay):
        base, queue, device = relay
        self._queued(queue, dict(self.CARD, post_id="0123456789ab"), wait=30)
        _wait_until(queue.pending, what="the card")
        assert self._decide(base, device, "0123456789ab") == (200, {"ok": True})
        assert self._decide(base, device, "0123456789ab") == (
            200, {"ok": False, "reason": "answered-here"})

    def test_the_reason_is_there_the_moment_the_card_stops_waiting(self, monkeypatch):
        """The card left the waiting list in one step and its reason was
        written in a later one, so a second tap landing between the two got
        no reason at all: on 2026-11-18 the test above failed once in five
        runs on main. Looked at from exactly that gap, where the relay
        writes its "left" line."""
        queue = watch_relay.CardQueue()
        seen = []

        def said(*args, **kwargs):
            if args and str(args[0]).startswith("relay: left"):
                seen.append((queue.left_because("0123456789ab"),
                             "0123456789ab" in [c.get("id") for c in queue.pending()]))
        monkeypatch.setattr(relay_state, "print", said, raising=False)
        self._queued(queue, dict(self.CARD, post_id="0123456789ab"), wait=30)
        _wait_until(queue.pending, what="the card")
        assert queue.decide("0123456789ab", "allow") is True
        _wait_until(lambda: seen, what="the card to leave")
        assert seen == [("answered-here", False)]

    def test_a_retracted_native_card_was_answered_elsewhere(self):
        queue = watch_relay.CardQueue()
        self._queued(queue, dict(self.CARD, post_id="0123456789ab"), wait=30)
        _wait_until(queue.pending, what="the card")
        queue.withdraw("0123456789ab")
        assert queue.decide("0123456789ab", "allow") is False
        assert queue.left_because("0123456789ab") == "answered-elsewhere"

    def test_the_reasons_kept_are_bounded(self, monkeypatch):
        """A relay up for weeks must not keep every card it ever held."""
        monkeypatch.setattr(watch_relay.CardQueue, "LEFT_REMEMBERED", 3)
        queue = watch_relay.CardQueue()
        for n in range(5):
            queue.submit(dict(self.CARD, post_id="%012d" % n), 0.01)
        assert queue.left_because("%012d" % 0) is None
        assert queue.left_because("%012d" % 1) is None
        assert [queue.left_because("%012d" % n) for n in (2, 3, 4)] == ["expired"] * 3

    def test_an_id_no_card_could_have_is_refused_at_once(self, relay):
        base, _, device = relay
        assert self._decide(base, device, "ghost") == (200, {"ok": False})

    def test_a_held_tap_still_meets_every_check(self, relay):
        """The retry goes through decide() like any tap: a lasting grant on
        a CRITICAL card is refused whenever it arrives."""
        base, queue, device = relay
        self._queued(queue, dict(self.CARD, tier="CRITICAL", post_id="0123456789ab"))
        _wait_until(queue.pending, what="the card")
        body = {"id": "0123456789ab", "decision": "always"}
        headers, _ = TestSignedRequests._signed(None, device, "/decision", body)
        status, reply, _ = TestSignedRequests._post(None, base, "/decision", body, headers)
        assert (status, reply) == (200, {"ok": False})


class TestKeepTheHelperUpToDate:
    """The watch's "Keep the helper up to date" switch (2026-10-23): a plugin
    install updates only with Claude Code's auto-update on, which is off for
    every marketplace but Anthropic's. The wearer turns it on; the relay
    writes it into Claude Code's own settings, the documented way, and
    nothing else in that file moves."""

    @pytest.fixture
    def paths(self, tmp_path, monkeypatch):
        settings, plugins = tmp_path / "settings.json", tmp_path / "plugins"
        plugins.mkdir()
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(settings))
        monkeypatch.setenv("CLAUDE_CODE_PLUGIN_CACHE_DIR", str(plugins))
        return settings, plugins

    @pytest.fixture
    def relay(self, fresh_auth, monkeypatch):
        monkeypatch.setattr(watch_relay, "_plugin_install", lambda here=None: True)
        watch_relay.LIMITS.reset()
        server, _ = watch_relay.serve(port=0, auth=fresh_auth)
        _serve(server)
        device = fresh_auth.issue_device("watch-1")
        yield "http://127.0.0.1:%d" % server.server_address[1], device
        server.shutdown()
        server.server_close()

    def _switch(self, base, device, on):
        body = {"on": on}
        headers, _ = TestSignedRequests._signed(None, device, "/auto-update", body)
        status, reply, _ = TestSignedRequests._post(None, base, "/auto-update", body, headers)
        return status, reply

    def test_turning_it_on_writes_claude_codes_own_setting_and_keeps_the_rest(self, paths):
        settings, plugins = paths
        settings.write_text(json.dumps({"model": "opus", "hooks": {"Stop": []},
                                        "extraKnownMarketplaces": {"other": {"source": {"source": "github",
                                                                                          "repo": "a/b"}}}}))
        assert watch_relay.set_auto_update(True) == (True, None)
        data = json.loads(settings.read_text())
        assert data["extraKnownMarketplaces"]["tapproval"] == {
            "source": {"source": "github", "repo": "marcobelini/tapproval-helper"}, "autoUpdate": True}
        assert data["model"] == "opus" and data["hooks"] == {"Stop": []}
        assert "other" in data["extraKnownMarketplaces"]
        assert list(settings.parent.glob("settings.json.bak-*")), "no backup before the write"

    def test_the_source_claude_code_recorded_is_the_one_written(self, paths):
        settings, plugins = paths
        recorded = {"source": "git", "url": "https://example.test/tapproval-helper.git"}
        (plugins / "known_marketplaces.json").write_text(json.dumps({"tapproval": {"source": recorded}}))
        watch_relay.set_auto_update(True)
        assert json.loads(settings.read_text())["extraKnownMarketplaces"]["tapproval"]["source"] == recorded

    def test_turning_it_off_keeps_the_entry_and_says_false(self, paths):
        settings, _ = paths
        watch_relay.set_auto_update(True)
        assert watch_relay.set_auto_update(False) == (False, None)
        assert json.loads(settings.read_text())["extraKnownMarketplaces"]["tapproval"]["autoUpdate"] is False

    def test_a_settings_file_it_cannot_read_is_left_alone(self, paths):
        settings, _ = paths
        settings.write_text("{ not json")
        state, why = watch_relay.set_auto_update(True)
        assert state is None and why
        assert settings.read_text() == "{ not json"

    def test_the_watch_turns_it_on_and_hears_the_truth(self, paths, relay):
        base, device = relay
        assert self._switch(base, device, True) == (200, {"ok": True, "on": True})
        status, health = relay_call(base + "/health", token=device)
        assert health.get("auto_update") is True
        assert "self_update" not in health, "a plugin install updates through Claude Code"

    def test_a_terminal_install_updates_itself_and_says_so(self, paths, relay, monkeypatch):
        base, device = relay
        monkeypatch.setattr(watch_relay, "_plugin_install", lambda here=None: False)
        status, reply = self._switch(base, device, True)
        assert status == 409 and reply.get("error")
        assert not paths[0].exists()
        health = relay_call(base + "/health", token=device)[1]
        assert "auto_update" not in health
        # Said, so Settings has an Auto-update section with no switch
        # rather than none at all (2026-10-24).
        assert health.get("self_update") is True

    def test_a_stranger_cannot_change_it(self, paths, relay):
        base, _ = relay
        status, _ = relay_call(base + "/auto-update", method="POST", body={"on": True})
        assert status in (401, 403)
        assert not paths[0].exists()

    def test_only_a_yes_or_no_is_taken(self, paths, relay):
        base, device = relay
        assert self._switch(base, device, "yes")[0] == 400
        assert not paths[0].exists()


class TestSignedRequests:
    """Issue #271: the watch sent its key itself, in clear, to whichever host
    answered Bonjour. A signed request carries a MAC instead; the key never
    travels, and the relay proves itself in its answer."""

    @pytest.fixture
    def relay(self, fresh_auth):
        watch_relay.LIMITS.reset()
        server, _ = watch_relay.serve(port=0, auth=fresh_auth)
        _serve(server)
        device = fresh_auth.issue_device("watch-1")
        yield "http://127.0.0.1:%d" % server.server_address[1], fresh_auth, device
        server.shutdown()
        server.server_close()

    def _post(self, base, path, body, headers):
        data = json.dumps(body).encode()
        request = urllib.request.Request(base + path, data=data, method="POST",
                                         headers=dict({"Content-Type": "application/json"}, **headers))
        try:
            with urllib.request.urlopen(request, timeout=10) as reply:
                return reply.status, json.loads(reply.read()), dict(reply.headers)
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read() or b"{}"), dict(error.headers)

    def _signed(self, key, path, body, stamp=None, nonce=None):
        stamp = int(time.time()) if stamp is None else stamp
        nonce = nonce or uuid.uuid4().hex
        raw = json.dumps(body).encode()
        mac = watch_relay.sign_request(key, "POST", path, stamp, nonce, raw)
        return {"X-Tapproval-Signature": "v1 %d %s %s" % (stamp, nonce, mac)}, nonce

    def test_a_signed_request_is_a_key_and_the_relay_proves_itself(self, relay):
        base, _, device = relay
        body = {"id": "ghost", "decision": "allow"}
        headers, nonce = self._signed(device, "/decision", body)
        status, _, reply_headers = self._post(base, "/decision", body, headers)
        assert status == 200
        assert reply_headers.get("X-Tapproval-Proof") == watch_relay.relay_proof(device, nonce)

    def test_a_v1_path_cannot_stand_in_for_a_v2_path_and_query(self):
        """The fields are joined by newlines: v1 of `P\\nQ` was byte for byte
        v2 of P with query Q, so a captured v2 MAC replayed as v1 on the
        path `P%0AQ` verified (2026-10-24 review). The relay refuses the
        path; since 2026-10-25 the wire refuses to make the message at all."""
        stamp, nonce = int(time.time()), uuid.uuid4().hex
        mac = watch_relay.sign_request("k", "GET", "/thread", stamp, nonce, b"", "id=a")
        with pytest.raises(ValueError):
            tapproval_wire.signature_message("GET", "/thread\nid=a", stamp, nonce)
        header = "v1 %d %s %s" % (stamp, nonce, mac)
        assert watch_relay.verify_signature(
            header, "GET", "/thread\nid=a", b"", ["k"], now=stamp) == (None, None)

    @pytest.mark.parametrize("path", ["/thread\nid=a", "/thread\rid=a", "/thread\x7fid=a"])
    def test_the_relay_refuses_a_control_character_in_the_path_on_its_own(self, monkeypatch,
                                                                          path):
        """The test above passes on the wire's refusal alone: with the
        relay's own control-character check removed, it and every other
        signing test still passed (2026-11-01 review). Here the wire is
        put back as it was before 2026-10-25, joining whatever it is given,
        so the captured v2 MAC really does sign the v1 forgery, and only
        verify_signature's own check stands between them."""
        def as_before(method, path, stamp, nonce, body=b"", query=None):
            parts = [str(method).upper(), str(path)]
            if query is not None:
                parts.append(str(query))
            parts += [str(stamp), str(nonce), hashlib.sha256(body or b"").hexdigest()]
            return "\n".join(parts).encode("utf-8")

        monkeypatch.setattr(tapproval_wire, "signature_message", as_before)
        stamp, nonce = int(time.time()), uuid.uuid4().hex
        # The positive control: with this wire, a v1 MAC over `/thread\nid=a`
        # is the v2 MAC over `/thread` and `id=a`, and a clean path verifies.
        assert (watch_relay.sign_request("k", "GET", "/thread\nid=a", stamp, nonce, b"")
                == watch_relay.sign_request("k", "GET", "/thread", stamp, nonce, b"", "id=a"))
        clean = watch_relay.sign_request("k", "GET", "/thread", stamp, nonce, b"")
        assert watch_relay.verify_signature("v1 %d %s %s" % (stamp, nonce, clean), "GET",
                                            "/thread", b"", ["k"], now=stamp) == ("k", nonce)
        nonce = uuid.uuid4().hex
        mac = watch_relay.sign_request("k", "GET", path, stamp, nonce, b"")
        assert watch_relay.verify_signature("v1 %d %s %s" % (stamp, nonce, mac), "GET",
                                            path, b"", ["k"], now=stamp) == (None, None)

    def test_a_signature_that_does_not_verify_proves_nothing(self, relay):
        base, _, device = relay
        body = {"id": "ghost", "decision": "allow"}
        headers, _ = self._signed("not-the-key", "/decision", body)
        # A real key sent beside a bad signature does not rescue it.
        headers["X-Tapproval-Token"] = device
        assert self._post(base, "/decision", body, headers)[0] == 403

    def test_a_replay_a_stale_time_and_a_changed_body_are_refused(self, relay):
        base, _, device = relay
        body = {"id": "ghost", "decision": "allow"}
        headers, _ = self._signed(device, "/decision", body)
        assert self._post(base, "/decision", body, headers)[0] == 200
        assert self._post(base, "/decision", body, headers)[0] == 403, "a replay"
        stale, _ = self._signed(device, "/decision", body, stamp=int(time.time()) - 600)
        assert self._post(base, "/decision", body, stale)[0] == 403, "a stale time"
        signed_for, _ = self._signed(device, "/decision", body)
        assert self._post(base, "/decision", {"id": "ghost", "decision": "deny"},
                          signed_for)[0] == 403, "a body the signature does not cover"

    def test_an_unsigned_key_still_works_for_one_release(self, relay):
        base, _, device = relay
        status, _, reply_headers = self._post(base, "/decision", {"id": "ghost", "decision": "allow"},
                                              {"X-Tapproval-Token": device})
        assert status == 200 and "X-Tapproval-Proof" not in reply_headers

    def test_enrolment_signed_with_the_icloud_key_returns_the_new_key_sealed(self, fresh_auth):
        """A signed enrolment asking for the shared seal ("seal": 2, every
        watch from 2.3) gets the new key in `sealed2`, opened only with the
        key it was signed with and only for that request."""
        watch_relay.LIMITS.reset()
        server, _ = watch_relay.serve(port=0, auth=fresh_auth)
        _serve(server)
        base = "http://127.0.0.1:%d" % server.server_address[1]
        try:
            body = {"device_id": "watch-4", "label": "Test", "seal": 2}
            headers, nonce = self._signed(fresh_auth.bootstrap, "/enroll", body)
            status, reply, _ = self._post(base, "/enroll", body, headers)
        finally:
            server.shutdown()
            server.server_close()
        assert status == 200 and set(reply) == {"sealed2"}, "the new key never crosses in clear"
        token = tapproval_wire.enrol_open(fresh_auth.bootstrap, nonce, reply["sealed2"])
        assert token and fresh_auth.matches(token)
        assert tapproval_wire.enrol_open(fresh_auth.bootstrap, "f" * 16, reply["sealed2"]) is None, \
            "sealed for another request"
        assert tapproval_wire.enrol_open("x" * 32, nonce, reply["sealed2"]) is None, \
            "sealed for another key"

    def test_a_watch_too_old_for_the_shared_seal_is_told_to_update(self, fresh_auth):
        """The XOR pad is retired (#946, owner's decision 2026-12-10). A
        signed enrolment without "seal": 2 — every App Store watch up to
        2.2 — is a 400 with one sentence for a person, and nothing changes
        on the relay: no key issued, the presented one not traded in."""
        assert not hasattr(watch_relay, "seal"), "the pad is gone"
        watch_relay.LIMITS.reset()
        server, _ = watch_relay.serve(port=0, auth=fresh_auth)
        _serve(server)
        base = "http://127.0.0.1:%d" % server.server_address[1]
        before = [dict(d) for d in fresh_auth.devices]
        try:
            for body in ({"device_id": "watch-5", "label": "Test"},
                         {"device_id": "watch-6", "label": "Test", "seal": 1},
                         {"device_id": "watch-7", "label": "Test", "seal": "2"}):
                headers, _ = self._signed(fresh_auth.bootstrap, "/enroll", body)
                status, reply, _ = self._post(base, "/enroll", body, headers)
                assert status == 400, (body, status, reply)
                assert reply == {"error": watch_relay.OLD_WATCH_CANNOT_PAIR}, reply
        finally:
            server.shutdown()
            server.server_close()
        sentence = watch_relay.OLD_WATCH_CANNOT_PAIR
        assert sentence.endswith(".") and "update" in sentence.lower() and len(sentence) < 80
        assert [dict(d) for d in fresh_auth.devices] == before, "no key issued or revoked"
        assert fresh_auth.matches(fresh_auth.bootstrap)

    def test_what_a_watch_says_about_itself_is_bounded(self, fresh_auth):
        """`source` went into auth.json uncut: a key holder could put a
        quarter megabyte there per enrolment, rewritten atomically on
        every later change (2026-10-25 review). `label` was cut already."""
        watch_relay.LIMITS.reset()
        server, _ = watch_relay.serve(port=0, auth=fresh_auth)
        _serve(server)
        base = "http://127.0.0.1:%d" % server.server_address[1]
        try:
            body = {"device_id": "watch-3", "label": "L" * 500, "source": "s" * 100000, "seal": 2}
            headers, _ = self._signed(fresh_auth.bootstrap, "/enroll", body)
            status, _, _ = self._post(base, "/enroll", body, headers)
        finally:
            server.shutdown()
            server.server_close()
        assert status == 200
        row = [d for d in fresh_auth.devices if d["id"] == "watch-watch-3"][0]
        assert len(row["source"]) <= 40 and len(row["label"]) <= 40, row

    def test_an_overlong_card_id_is_refused_before_it_is_logged(self, relay, capsys):
        """A caller's card id went into three refusal lines verbatim, up to
        the body size (2026-10-25 review). Card ids are short; a long one
        is a bad request, said in under a line."""
        base, _, device = relay
        status, _, _ = self._post(base, "/decision",
                                  {"id": "x" * 10000, "decision": "allow"},
                                  {"X-Tapproval-Token": device})
        assert status == 400
        assert all(len(line) < 300 for line in capsys.readouterr().err.splitlines())

    def _raw(self, base, path, headers, method="GET", body=None):
        request = urllib.request.Request(base + path, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=10) as reply:
                return reply.status, reply.read(), dict(reply.headers)
        except urllib.error.HTTPError as error:
            return error.code, error.read(), dict(error.headers)

    def test_the_proof_covers_the_answer_itself(self, relay):
        """The proof named only the nonce, so something in the middle could
        keep it and rewrite the body: relabel a CRITICAL card, plant an away
        address (2026-09-30 review). The second proof covers the status and
        the bytes of the answer."""
        base, _, device = relay
        body = {"id": "ghost", "decision": "allow"}
        headers, nonce = self._signed(device, "/decision", body)
        headers["Content-Type"] = "application/json"
        status, raw, reply_headers = self._raw(base, "/decision", headers, "POST",
                                               json.dumps(body).encode())
        assert status == 200
        assert reply_headers.get("X-Tapproval-Proof2") == \
            watch_relay.relay_proof2(device, nonce, 200, raw)
        assert reply_headers.get("X-Tapproval-Proof2") != \
            watch_relay.relay_proof2(device, nonce, 200, raw.replace(b"false", b"true "))

    def test_a_v2_signature_covers_the_query(self, relay):
        """A v1 signature covered the path but not `?id=`, so a signed
        request for one thread could be sent on for another."""
        base, _, device = relay
        body = json.dumps({"id": "ghost", "decision": "allow"}).encode()
        stamp, nonce = int(time.time()), uuid.uuid4().hex
        mac = watch_relay.sign_request(device, "POST", "/decision", stamp, nonce, body,
                                       query="from=watch")
        header = {"X-Tapproval-Signature": "v2 %d %s %s" % (stamp, nonce, mac),
                  "Content-Type": "application/json"}
        # /decision wants the key even from this machine, so the answer
        # says whether the signature held.
        assert self._raw(base, "/decision?from=other", header, "POST", body)[0] == 403
        status, _, reply_headers = self._raw(base, "/decision?from=watch", header, "POST", body)
        assert status == 200 and reply_headers.get("X-Tapproval-Proof2")

    def test_the_v2_message_and_proof_are_what_the_watch_computes(self):
        """Pinned bytes, matched by SignedRequestTests on the watch."""
        assert watch_relay.sign_request("k" * 32, "GET", "/thread", 1790000000,
                                        "0123456789abcdef", b"", query="id=abc") == \
            "1bbf5115e7e158e0a75efed9c171452415fc2b80be7c051ba0f5dfba6b7a14af"
        assert watch_relay.relay_proof2("k" * 32, "0123456789abcdef", 200, b'{"ok": true}') == \
            "b879a31962e10887f1c6bbe1dc4560c9dc41eef23c1528ddeaf51a29ef52744b"

    def test_the_signed_message_is_what_the_watch_signs(self):
        """Pinned bytes: RelayModel.signature(...) in the watch computes the
        same value for the same inputs (SignedRequestTests on the watch)."""
        mac = watch_relay.sign_request("k" * 32, "POST", "/decision", 1790000000,
                                       "0123456789abcdef", b'{"a":1}')
        assert mac == "40a76bfa5eb884abf31631274d03a1b20118e1094116cc82836f47dc8e7a1d4a"


@pytest.mark.private_layout
class TestSigningVectors:
    """One signing implementation for the watch and the bridge, checked
    against bytes the relay makes. Each kept its own copy until 2026-10-15
    (debt item 8); a drift in either is a device whose every request is
    refused, or a watch that trusts an answer it should not. The vectors are
    the relay's: the first test regenerates them, the second runs them
    through the shared Swift file, compiled alone."""

    def test_the_relay_still_makes_every_vector(self):
        v = _signing_vectors()
        key, nonce, stamp = v["key"], v["nonce"], v["stamp"]
        for s in v["signatures"]:
            assert watch_relay.sign_request(
                key, s["method"], s["path"], stamp, nonce, s["body"].encode("utf-8"),
                s["query"]) == s["mac"], s["name"]
            header = "%s %d %s %s" % ("v1" if s["query"] is None else "v2",
                                      stamp, nonce, s["mac"])
            with watch_relay._NONCE_LOCK:
                watch_relay._SEEN_NONCES.clear()
            assert watch_relay.verify_signature(
                header, s["method"], s["path"], s["body"].encode("utf-8"), [key],
                now=stamp, query=s["query"] or "")[0] == key, s["name"]
        for p in v["proofs"]:
            assert watch_relay.relay_proof(key, p["nonce"]) == p["proof"]
        for p in v["proofs2"]:
            assert watch_relay.relay_proof2(
                key, nonce, p["status"], p["body"].encode("utf-8")) == p["proof2"]
        with watch_relay._NONCE_LOCK:
            watch_relay._SEEN_NONCES.clear()

    def test_the_hook_makes_every_v2_vector(self):
        """The hook signs only v2, so it is held to the v2 vectors the watch
        and the bridge are, and to every proof it checks an answer by."""
        v = _signing_vectors()
        key, nonce, stamp = v["key"], v["nonce"], v["stamp"]
        v2 = [s for s in v["signatures"] if s["query"] is not None]
        assert v2
        for s in v2:
            assert crc.wire.sign_request(key, s["method"], s["path"], stamp, nonce,
                                        s["body"].encode("utf-8"), s["query"]) == s["mac"], s["name"]
        for p in v["proofs2"]:
            assert crc._relay_proof2(key, nonce, p["status"], p["body"].encode("utf-8")) == p["proof2"]

    def test_the_vectors_cover_both_versions_and_every_proof(self):
        v = _signing_vectors()
        queries = [s["query"] for s in v["signatures"]]
        assert None in queries and "" in queries
        assert any(q and "%" in q for q in queries), "a percent-encoded query"
        assert any(s["body"] for s in v["signatures"])
        assert v["proofs"] and v["proofs2"]

    def test_the_shared_swift_file_makes_every_vector(self, tmp_path):
        """Not the shape but the bytes: RelaySigning.swift compiled on its
        own, every vector through it, plus the bridge's signed request
        verified by verify_signature with a changed query refused."""
        import subprocess
        source = os.path.join(_ROOT, "WatchApp", "Shared", "RelaySigning.swift")
        v = _signing_vectors()
        skip = _no_cryptokit(tmp_path)
        if skip:
            pytest.skip(skip)
        driver = tmp_path / "main.swift"   # top-level code lives only in main.swift
        driver.write_text(
            'import Foundation\n'
            'let a = CommandLine.arguments\n'
            'let v = try! JSONSerialization.jsonObject(\n'
            '    with: Data(contentsOf: URL(fileURLWithPath: a[1]))) as! [String: Any]\n'
            'let key = v["key"] as! String, nonce = v["nonce"] as! String\n'
            'let stamp = v["stamp"] as! Int\n'
            'var out: [String: Any] = [:]\n'
            'out["signatures"] = (v["signatures"] as! [[String: Any]]).map { s in\n'
            '    RelaySigning.signature(key: key, method: s["method"] as! String,\n'
            '        path: s["path"] as! String, query: s["query"] as? String,\n'
            '        stamp: stamp, nonce: nonce,\n'
            '        body: Data((s["body"] as! String).utf8)) }\n'
            'out["proofs"] = (v["proofs"] as! [[String: Any]]).map {\n'
            '    RelaySigning.proof(key: key, nonce: $0["nonce"] as! String) }\n'
            'out["proofs2"] = (v["proofs2"] as! [[String: Any]]).map {\n'
            '    RelaySigning.proof2(key: key, nonce: nonce, status: $0["status"] as! Int,\n'
            '        body: Data(($0["body"] as! String).utf8)) }\n'
            'var r = URLRequest(url: URL(string: a[2])!)\n'
            'r.httpMethod = "GET"\n'
            'out["signed"] = RelaySigning.signed(r, key: key)\n'
            '    .value(forHTTPHeaderField: "X-Tapproval-Signature") ?? ""\n'
            'out["unkeyed"] = RelaySigning.signed(r, key: "")\n'
            '    .value(forHTTPHeaderField: "X-Tapproval-Signature") ?? ""\n'
            'print(String(data: try! JSONSerialization.data(withJSONObject: out),\n'
            '             encoding: .utf8)!)\n')
        shutil.copy(source, tmp_path / "RelaySigning.swift")
        binary = tmp_path / "signer"
        built = subprocess.run(
            ["swiftc", "-O", "-o", str(binary), str(tmp_path / "RelaySigning.swift"),
             str(driver)], capture_output=True, text=True, timeout=300)
        assert built.returncode == 0, built.stderr[-2000:]
        vectors = os.path.join(_ROOT, "WatchApp", "Shared", "signing-vectors.json")
        ran = subprocess.run([str(binary), vectors,
                              "http://127.0.0.1:8977/thread?id=A%20B&n=2"],
                             capture_output=True, text=True, timeout=30)
        assert ran.returncode == 0, ran.stderr[-2000:]
        got = json.loads(ran.stdout)
        wrong = [s["name"] for i, s in enumerate(v["signatures"])
                 if i >= len(got["signatures"]) or got["signatures"][i] != s["mac"]]
        assert wrong == [] and len(got["signatures"]) == len(v["signatures"]), wrong
        assert got["proofs"] == [p["proof"] for p in v["proofs"]]
        assert got["proofs2"] == [p["proof2"] for p in v["proofs2"]]
        key = v["key"]
        assert got["signed"].startswith("v2 ")
        assert got["unkeyed"] == ""
        try:
            assert watch_relay.verify_signature(
                got["signed"], "GET", "/thread", b"", [key], query="id=A%20B&n=2")[0] == key
            assert watch_relay.verify_signature(
                got["signed"], "GET", "/thread", b"", [key], query="id=B")[0] is None
        finally:
            with watch_relay._NONCE_LOCK:
                watch_relay._SEEN_NONCES.clear()

    def test_no_swift_file_signs_on_its_own(self):
        """The drift this item closed: an HMAC built anywhere but the shared
        file is a second implementation waiting to disagree."""
        root = os.path.join(_ROOT, "WatchApp")
        if not os.path.isdir(root):
            pytest.skip("no watch app in this layout")
        shared = os.path.join(root, "Shared", "RelaySigning.swift")
        assert os.path.isfile(shared)
        others = []
        for folder, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in ("build", ".build")]
            for name in files:
                path = os.path.join(folder, name)
                if not name.endswith(".swift") or path == shared:
                    continue
                with open(path, encoding="utf-8") as handle:
                    text = handle.read()
                if ("HMAC<" in text or '"tapproval-proof' in text
                        or '"tapproval-seal' in text):
                    others.append(os.path.relpath(path, root))
        assert others == [], others

    def test_the_watch_and_the_bridge_compile_the_same_file(self):
        """One PBXFileReference, in both targets' Sources."""
        path = os.path.join(_ROOT, "WatchApp", "Tapproval.xcodeproj", "project.pbxproj")
        if not os.path.isfile(path):
            pytest.skip("no watch app in this layout")
        with open(path, encoding="utf-8") as handle:
            project = handle.read()
        refs = re.findall(r"(\w+) /\* RelaySigning\.swift \*/ = \{isa = PBXFileReference;"
                          r"[^}]*path = Shared/RelaySigning\.swift;", project)
        assert len(refs) == 1, refs
        builds = re.findall(r"(\w+) /\* RelaySigning\.swift in Sources \*/ = "
                            r"\{isa = PBXBuildFile; fileRef = %s" % refs[0], project)
        assert len(builds) == 2, builds
        phases = re.findall(r"/\* Sources \*/ = \{\s*isa = PBXSourcesBuildPhase;"
                            r"[^}]*?files = \(([^)]*)\)", project)
        holding = [p for p in phases if any(b in p for b in builds)]
        assert len(holding) == 2
        assert any("RelayModel.swift in Sources" in p for p in holding)
        assert any("main.swift in Sources" in p for p in holding)


class TestTheAwayAddressIsWatched:
    """2026-09-30, 08:51, in a car: every row on the Connection screen red.
    The relay was up and still handing out its travel address, but the
    cloudflared behind it had exited some time after the relay adopted it,
    and nothing looked again — start_tunnel() checked once, at start. A
    watch with no Wi-Fi had no way in, and no row said why. The relay now
    watches its tunnel and reopens it."""

    URL = "https://calm-river-words.trycloudflare.com"

    @pytest.fixture(autouse=True)
    def _state(self, monkeypatch):
        monkeypatch.setattr(relay_tunnel, "TUNNEL_PROBE_GAP", 0)
        monkeypatch.setattr(relay_tunnel, "TUNNEL_URL", self.URL + "/t/tok")
        watch_relay.clear_condition("tunnel")
        self.restarts = []
        self.fresh = relay_tunnel._AdoptedTunnel(7777)

        def restart(port, token):
            self.restarts.append((port, token))
            # What start_tunnel does on the way up: the condition waits for
            # the new address to be announced, and is cleared then.
            return self.fresh
        monkeypatch.setattr(relay_tunnel, "start_tunnel", restart)
        self.slept = []
        yield
        watch_relay.clear_condition("tunnel")

    def _watch(self, handle, checks):
        watch_relay.watch_tunnel(handle, 8978, "tok",
                                 sleep=self.slept.append, checks=checks)

    def _said(self):
        return [c["detail"] for c in watch_relay.conditions() if c["key"] == "tunnel"]

    def test_a_tunnel_that_exits_is_reopened_and_says_so(self, monkeypatch):
        monkeypatch.setattr(relay_tunnel, "_pid_alive", lambda pid: pid == 7777)
        self._watch(relay_tunnel._AdoptedTunnel(4242), checks=1)
        assert self.restarts == [(8978, "tok")]
        assert relay_tunnel.TUNNEL_URL is None, "a dead address is not handed out"
        said = self._said()
        assert said and "away" in said[0].lower() and "icloud" in said[0].lower(), said
        assert [c["tone"] for c in watch_relay.conditions()
                if c["key"] == "tunnel"] == ["in_hand"], "the relay is reopening it itself"

    def test_a_look_that_breaks_is_not_the_last_one(self, monkeypatch, capsys):
        """One exception ended the thread, and an address that died after it
        stayed dead until the relay restarted (#1491)."""
        looks = []

        def alive(handle):
            looks.append(handle.pid)
            if len(looks) == 1:
                raise RuntimeError("no answer")
            return handle.pid == 7777
        monkeypatch.setattr(relay_tunnel, "_tunnel_alive", alive)
        self._watch(relay_tunnel._AdoptedTunnel(4242), checks=2)
        assert looks == [4242, 4242]
        assert self.restarts == [(8978, "tok")], "the second look reopened it"
        assert self.slept[1] == relay_tunnel.TUNNEL_BACKOFF[0], "a little later, not at once"
        assert "no answer" in capsys.readouterr().err

    def test_an_away_route_that_never_opened_is_tried_again(self, monkeypatch):
        """2026-11-15 review. With no cloudflared at start, start_tunnel
        returned None and nothing looked again: the wrist said "Install
        it", the owner did, and the away route stayed off until the relay
        next restarted, which can be weeks."""
        monkeypatch.setattr(relay_tunnel, "TUNNEL_URL", None)
        self._watch(None, checks=1)
        assert self.restarts == [(8978, "tok")], "it looks again by itself"

    def test_a_route_that_never_opened_is_not_called_stopped(self, monkeypatch):
        """Nothing stopped: there was never a tunnel. The sentence on the
        wrist stays the one start_tunnel wrote (what to install), not
        "Answering from away stopped"."""
        monkeypatch.setattr(relay_tunnel, "TUNNEL_URL", None)
        said = "Answering from away is off: cloudflared is not installed."
        watch_relay.note_condition("tunnel", said)
        monkeypatch.setattr(relay_tunnel, "start_tunnel",
                            lambda port, token: self.restarts.append(port))
        self._watch(None, checks=3)
        assert self.restarts == [8978, 8978, 8978]
        assert self._said() == [said]
        assert self.slept[1:] == [120, 300], "and it does not spin: %r" % self.slept

    class _Listener:
        """A travel listener that binds nothing."""
        RequestHandlerClass = None

        def serve_forever(self):
            pass

    def test_the_route_is_watched_even_when_it_did_not_open(self, monkeypatch, fresh_auth):
        watched = []
        monkeypatch.setattr(relay_tunnel, "_TUNNEL_HANDLER", None)
        monkeypatch.setattr(watch_relay, "serve",
                            lambda *a, **k: (self._Listener(), None))
        monkeypatch.setattr(watch_relay, "start_tunnel", lambda port, token: None)
        monkeypatch.setattr(watch_relay, "watch_tunnel",
                            lambda handle, port, token: watched.append(handle))
        watch_relay._start_tunnel(watch_relay.CardQueue(), fresh_auth, port=18998)
        for _ in range(100):
            if watched:
                break
            time.sleep(0.02)
        assert watched == [None], "no handle is exactly when somebody must look again"

    def test_a_busy_travel_port_is_tried_again(self, monkeypatch, fresh_auth):
        """"Usually another Tapproval still shutting down": a passing cause,
        so the relay looks again instead of going without the away route
        for the rest of its life."""
        binds, started, waits = [], [], []

        def serve(*a, **k):
            binds.append(a[1])
            if len(binds) < 3:
                raise OSError(48, "Address already in use")
            return self._Listener(), None
        monkeypatch.setattr(relay_tunnel, "_TUNNEL_HANDLER", None)
        monkeypatch.setattr(watch_relay, "serve", serve)
        monkeypatch.setattr(watch_relay, "start_tunnel",
                            lambda port, token: started.append(port))
        monkeypatch.setattr(watch_relay, "watch_tunnel", lambda *a: None)
        seen = []

        def sleep(seconds):
            waits.append(seconds)
            seen.append(self._said())
        watch_relay._start_tunnel(watch_relay.CardQueue(), fresh_auth,
                                  port=18998, retry_sleep=sleep)
        assert waits == list(watch_relay.TUNNEL_BACKOFF[:2]), "it waits longer, no spin"
        assert all(said and "already in use" in said[0] for said in seen), \
            "said for as long as it is true: %r" % seen
        assert started == [18998], "the third look found the port free"
        assert self._said() == [], "and the sentence about the busy port is withdrawn"

    def test_a_tunnel_that_stops_answering_is_reopened(self, monkeypatch):
        monkeypatch.setattr(relay_tunnel, "_pid_alive", lambda pid: True)
        asked = []
        monkeypatch.setattr(relay_tunnel, "_tunnel_answers",
                            lambda url, token: asked.append(url) or False)
        looks = relay_tunnel.TUNNEL_PROBE_EVERY
        self._watch(relay_tunnel._AdoptedTunnel(4242), checks=looks + 1)
        assert asked == [self.URL] * 2 * relay_tunnel.TUNNEL_WATCH_TRIES, \
            "asked through the public address, a few times at two looks"
        assert self.slept == [relay_tunnel.TUNNEL_CHECK_EVERY] * (looks + 1), \
            "the second look comes a minute after the first, not five"
        assert self.restarts == [(8978, "tok")]
        assert self._said()

    def test_one_silent_look_does_not_cost_the_address(self, monkeypatch):
        """2026-12-30 review: a running tunnel was thrown away after ten
        silent seconds, and its address with it: a watch away from home then
        waits for iCloud to carry the new one, and a computer with no Mac
        bridge has no iCloud. One Mac went through 80 addresses in 75 days,
        20 of them after a restart."""
        monkeypatch.setattr(relay_tunnel, "_pid_alive", lambda pid: True)
        replies = iter([False] * relay_tunnel.TUNNEL_WATCH_TRIES + [True])
        monkeypatch.setattr(relay_tunnel, "_tunnel_answers",
                            lambda url, token: next(replies))
        self._watch(relay_tunnel._AdoptedTunnel(4242),
                    checks=relay_tunnel.TUNNEL_PROBE_EVERY + 1)
        assert self.restarts == []
        assert relay_tunnel.TUNNEL_URL == self.URL + "/t/tok"
        assert self._said() == []

    def test_a_computer_without_internet_keeps_its_address(self, monkeypatch):
        """A laptop waking up looks before its Wi-Fi is back, and every
        address is silent then. The tunnel is not at fault and comes back
        by itself, so it is kept, and the wrist hears what is true."""
        monkeypatch.setattr(relay_tunnel, "_pid_alive", lambda pid: True)
        monkeypatch.setattr(relay_tunnel, "_computer_online", lambda: False)
        back = []
        monkeypatch.setattr(relay_tunnel, "_tunnel_answers",
                            lambda url, token: bool(back))
        looks = relay_tunnel.TUNNEL_PROBE_EVERY + 4
        self._watch(relay_tunnel._AdoptedTunnel(4242), checks=looks)
        assert self.restarts == []
        assert relay_tunnel.TUNNEL_URL == self.URL + "/t/tok"
        assert self.slept == [relay_tunnel.TUNNEL_CHECK_EVERY] * looks, "no growing waits"
        said = self._said()
        assert said and "no internet" in said[0], said
        assert [c["tone"] for c in watch_relay.conditions()
                if c["key"] == "tunnel"] == ["in_hand"], "nothing to do on the wrist"
        back.append(True)
        self._watch(relay_tunnel._AdoptedTunnel(4242), checks=relay_tunnel.TUNNEL_PROBE_EVERY)
        assert self._said() == [], "withdrawn once the address answers again"

    def test_cloudflared_gets_a_moment_after_the_internet_is_back(self, monkeypatch):
        """It waits a little longer between its own tries while offline, so
        the first look afterwards can still be too early."""
        monkeypatch.setattr(relay_tunnel, "_pid_alive", lambda pid: True)
        online = iter([False])
        monkeypatch.setattr(relay_tunnel, "_computer_online", lambda: next(online, True))
        replies = iter([False] * 2 * relay_tunnel.TUNNEL_WATCH_TRIES + [True])
        monkeypatch.setattr(relay_tunnel, "_tunnel_answers",
                            lambda url, token: next(replies))
        self._watch(relay_tunnel._AdoptedTunnel(4242),
                    checks=relay_tunnel.TUNNEL_PROBE_EVERY + 2)
        assert self.restarts == [] and self._said() == []
        assert next(replies, "all asked") == "all asked"

    def test_no_internet_is_unsaid_as_soon_as_there_is(self, monkeypatch):
        monkeypatch.setattr(relay_tunnel, "_pid_alive", lambda pid: True)
        online = iter([False])
        monkeypatch.setattr(relay_tunnel, "_computer_online", lambda: next(online, True))
        monkeypatch.setattr(relay_tunnel, "_tunnel_answers", lambda url, token: False)
        self._watch(relay_tunnel._AdoptedTunnel(4242),
                    checks=relay_tunnel.TUNNEL_PROBE_EVERY + 1)
        assert self.restarts == [], "one silent look since"
        assert self._said() == []

    def test_a_tunnel_that_ended_offline_is_reopened_when_the_internet_is_back(
            self, monkeypatch):
        """cloudflared cannot open an address without the internet: trying
        meanwhile only made the waits grow to ten minutes, and the first
        try after the internet came back could be that far off."""
        monkeypatch.setattr(relay_tunnel, "_pid_alive", lambda pid: pid == 7777)
        online = iter([False] * 6)
        monkeypatch.setattr(relay_tunnel, "_computer_online", lambda: next(online, True))
        self._watch(relay_tunnel._AdoptedTunnel(4242), checks=6)
        assert self.restarts == []
        assert relay_tunnel.TUNNEL_URL is None, "a dead address is not handed out"
        self._watch(relay_tunnel._AdoptedTunnel(4242), checks=1)
        assert self.restarts == [(8978, "tok")]
        assert set(self.slept) == {relay_tunnel.TUNNEL_CHECK_EVERY}

    def test_the_log_says_why_an_address_was_given_up(self, monkeypatch, capsys):
        """"No longer answers" three times in twenty minutes, and nothing
        to tell a refused connection from a slow one."""
        monkeypatch.setattr(relay_tunnel, "_pid_alive", lambda pid: True)
        import urllib.request

        def slow(*_args, **_kw):
            raise urllib.error.URLError(TimeoutError("timed out"))
        monkeypatch.setattr(urllib.request, "urlopen", slow)
        self._watch(relay_tunnel._AdoptedTunnel(4242),
                    checks=relay_tunnel.TUNNEL_PROBE_EVERY + 1)
        assert self.restarts
        told = capsys.readouterr().err
        assert "no longer answers (TimeoutError)" in told
        assert "/t/" not in told, "the address's secret stays out of the log"

    def test_a_tunnel_that_never_names_its_address_is_reopened(self, monkeypatch):
        """Alive with no address used to count as "still announcing" for as
        long as it ran, and the travel route stayed off (2026-10-05)."""
        monkeypatch.setattr(relay_tunnel, "TUNNEL_URL", None)
        monkeypatch.setattr(relay_tunnel, "_pid_alive", lambda pid: True)
        stopped = []
        monkeypatch.setattr(relay_tunnel, "_stop_tunnel", lambda handle: stopped.append(handle))
        stuck = relay_tunnel._AdoptedTunnel(4242)
        # Within the announce wait: left alone.
        self._watch(stuck, checks=2)
        assert self.restarts == [] and stopped == []
        self._watch(stuck, checks=3)
        assert stopped == [stuck], "the silent one is stopped, not left running"
        assert self.restarts == [(8978, "tok")]
        assert self._said()

    def test_a_rotated_secret_is_followed(self, monkeypatch):
        """--rotate-token changes the secret path live; the watch kept the
        one it started with, judged the healthy tunnel dead on the old
        path, and reopened it every few minutes under the retired secret
        (2026-09-30 review)."""
        monkeypatch.setattr(relay_tunnel, "_pid_alive", lambda pid: True)
        asked = []
        monkeypatch.setattr(relay_tunnel, "_tunnel_answers",
                            lambda url, token: asked.append(token) or token == "new")

        class Rotated:
            required_token = "new"
        monkeypatch.setattr(relay_tunnel, "_TUNNEL_HANDLER", Rotated)
        self._watch(relay_tunnel._AdoptedTunnel(4242),
                    checks=relay_tunnel.TUNNEL_PROBE_EVERY)
        assert asked == ["new"]
        assert self.restarts == []

    def test_a_reopening_after_rotation_uses_the_new_secret(self, monkeypatch):
        monkeypatch.setattr(relay_tunnel, "_pid_alive", lambda pid: pid == 7777)

        class Rotated:
            required_token = "new"
        monkeypatch.setattr(relay_tunnel, "_TUNNEL_HANDLER", Rotated)
        self._watch(relay_tunnel._AdoptedTunnel(4242), checks=1)
        assert self.restarts == [(8978, "new")]

    def test_a_healthy_tunnel_is_left_alone(self, monkeypatch):
        monkeypatch.setattr(relay_tunnel, "_pid_alive", lambda pid: True)
        monkeypatch.setattr(relay_tunnel, "_tunnel_answers", lambda url, token: True)
        self._watch(relay_tunnel._AdoptedTunnel(4242),
                    checks=3 * relay_tunnel.TUNNEL_PROBE_EVERY)
        assert self.restarts == []
        assert self._said() == []
        assert relay_tunnel.TUNNEL_URL == self.URL + "/t/tok"
        assert set(self.slept) == {relay_tunnel.TUNNEL_CHECK_EVERY}

    def test_our_own_child_is_judged_by_poll(self, monkeypatch):
        class Child:
            pid = 5151

            def poll(self):
                return 1                      # exited
        monkeypatch.setattr(relay_tunnel, "_pid_alive", lambda pid: True)
        self._watch(Child(), checks=1)
        assert self.restarts, "an exited child is dead even if its pid is reused"

    def test_repeated_failures_back_off(self, monkeypatch):
        monkeypatch.setattr(relay_tunnel, "_pid_alive", lambda pid: False)
        self._watch(relay_tunnel._AdoptedTunnel(4242), checks=6)
        assert len(self.restarts) == 6
        assert self.slept[0] == relay_tunnel.TUNNEL_CHECK_EVERY
        assert self.slept[1:] == sorted(self.slept[1:]), "waits only grow"
        assert self.slept[-1] == watch_relay.TUNNEL_BACKOFF[-1]
        assert max(self.slept) <= watch_relay.TUNNEL_BACKOFF[-1]

    def test_the_relay_starts_the_watch(self):
        import inspect
        source = inspect.getsource(watch_relay._start_tunnel)
        assert "watch_tunnel" in source, "start it where the tunnel starts"


class TestTheTravelAddressSurvivesARestart:
    """With the iPhone off, a watch can reach its computer only over the
    internet (Apple, TN3135): the travel address, or iCloud. Every relay
    restart used to kill cloudflared and open a new random address, which a
    phone-less watch has no way to learn — so a daily helper update was
    enough to strand it. The running tunnel is now adopted instead."""

    URL = "https://calm-river-words.trycloudflare.com"

    @pytest.fixture(autouse=True)
    def _state(self, tmp_path, monkeypatch):
        self.state = tmp_path / "tunnel.json"
        monkeypatch.setattr(relay_tunnel, "TUNNEL_STATE", str(self.state))
        monkeypatch.setattr(relay_tunnel, "TUNNEL_URL", None)
        monkeypatch.setattr(relay_tunnel, "TUNNEL_PROBE_GAP", 0)
        watch_relay.clear_condition("tunnel")

    def _remember(self, pid=4242, port=8978, url=URL):
        self.state.write_text(json.dumps({"pid": pid, "url": url, "port": port}))

    def _process(self, monkeypatch, alive=True, command=None):
        import subprocess as sp
        monkeypatch.setattr(relay_tunnel, "_pid_alive", lambda pid: alive)
        command = command or ("/opt/homebrew/bin/cloudflared tunnel --no-autoupdate "
                              "--url http://127.0.0.1:8978")
        monkeypatch.setattr(watch_relay.subprocess, "run",
                            lambda cmd, **k: sp.CompletedProcess(cmd, 0, command + "\n", ""))
        # Windows asks CIM rather than ps; the command line is the same.
        if tapproval_host.native_windows():
            monkeypatch.setattr(watch_relay._host, "command_of", lambda pid: command.strip())

    def test_a_live_tunnel_for_this_port_is_adoptable(self, monkeypatch):
        self._remember()
        self._process(monkeypatch)
        assert relay_tunnel._adoptable_tunnel(8978) == {
            "pid": 4242, "url": self.URL, "port": 8978}

    @pytest.mark.parametrize("why", ["dead", "other-port", "not-cloudflared",
                                     "no-file", "corrupt", "wrong-port-in-file"])
    def test_anything_doubtful_is_not_adopted(self, monkeypatch, why):
        self._remember(port=9999 if why == "wrong-port-in-file" else 8978)
        if why == "no-file":
            self.state.unlink()
        if why == "corrupt":
            self.state.write_text("{not json")
        self._process(monkeypatch, alive=why != "dead", command={
            "other-port": "cloudflared tunnel --url http://127.0.0.1:9999",
            "not-cloudflared": "python3 -m http.server 8978",
        }.get(why))
        assert relay_tunnel._adoptable_tunnel(8978) is None

    def test_a_test_relay_keeps_its_address_in_a_file_of_its_own(self, monkeypatch, tmp_path):
        """2026-12-17: a test relay on travel port 18998 shared the owner's
        home folder and wrote its address over his, so the next restart
        would have opened a new one."""
        monkeypatch.delenv("TAPPROVAL_TUNNEL_STATE", raising=False)
        monkeypatch.setattr(relay_tunnel, "TUNNEL_LOG", str(tmp_path / "tunnel.log"))
        watch_relay._own_tunnel_files(watch_relay.TUNNEL_PORT)
        assert relay_tunnel.TUNNEL_STATE == str(self.state), "the owner's own relay"
        watch_relay._own_tunnel_files(18998)
        assert relay_tunnel.TUNNEL_STATE == str(tmp_path / "tunnel-18998.json")
        assert relay_tunnel.TUNNEL_LOG == str(tmp_path / "tunnel-18998.log")

    def _watched(self, monkeypatch, sleep, checks):
        monkeypatch.setattr(relay_tunnel, "TUNNEL_URL", self.URL + "/t/tok")
        monkeypatch.setattr(relay_tunnel, "_tunnel_alive", lambda handle: True)
        probes = []
        monkeypatch.setattr(relay_tunnel, "_tunnel_answers",
                            lambda url, token: probes.append(url) or True)
        watch_relay.watch_tunnel(relay_tunnel._AdoptedTunnel(4242), 8978, "tok",
                                 sleep=sleep, checks=checks)
        return probes

    @pytest.mark.parametrize("stray", [None, {"pid": 7, "port": 18998,
                                              "url": "https://not-ours.trycloudflare.com"}])
    def test_the_relay_puts_its_own_record_back(self, monkeypatch, stray):
        self._process(monkeypatch)
        if stray:
            self.state.write_text(json.dumps(stray))
        self._watched(monkeypatch, lambda _s: None, relay_tunnel.TUNNEL_PROBE_EVERY)
        assert json.loads(self.state.read_text()) == {
            "pid": 4242, "url": self.URL, "port": 8978}

    def test_a_cloudflared_that_will_not_start_is_said_and_tried_again(self, monkeypatch):
        """Replaced by an update at that very moment, or no room for one
        more process: it raised through the watchdog (#1491)."""
        started = []

        def popen(*_args, **_kw):
            started.append(1)
            raise OSError(2, "No such file or directory")
        monkeypatch.setattr(relay_tunnel, "_cloudflared", lambda: "/gone/cloudflared")
        monkeypatch.setattr(relay_tunnel._host, "popen_detached", popen)
        monkeypatch.setattr(relay_tunnel, "_reap_stale_tunnels", lambda port, keep=None: None)
        monkeypatch.setattr(relay_tunnel, "TUNNEL_URL", None)
        slept = []
        watch_relay.watch_tunnel(None, 8978, "tok", sleep=slept.append, checks=3)
        assert len(started) == 3, "every look tries again"
        assert slept[1:] == list(relay_tunnel.TUNNEL_BACKOFF[:2])
        said = [c for c in watch_relay.conditions() if c["key"] == "tunnel"]
        assert "did not start" in said[0]["detail"] and said[0]["tone"] == "in_hand"

    def test_a_tap_on_repair_looks_at_once(self, monkeypatch):
        self._process(monkeypatch)
        assert self._watched(monkeypatch, lambda _s: None, 1) == [], "the first minute only looks"
        watch_relay.note_condition("tunnel", "off", repair="off")
        assert watch_relay.start_repair("tunnel") == (200, {"ok": True, "status": "repairing"})
        started = time.monotonic()
        assert self._watched(monkeypatch, relay_tunnel._tunnel_pause, 1) == [self.URL]
        assert time.monotonic() - started < 5
        assert watch_relay.conditions() == []
        assert not watch_relay._TUNNEL_ASKED.is_set(), "one tap, one look"

    def test_a_restart_keeps_the_address(self, monkeypatch):
        self._remember()
        monkeypatch.setattr(relay_tunnel, "_cloudflared", lambda: "/usr/bin/true")
        monkeypatch.setattr(relay_tunnel, "_adoptable_tunnel",
                            lambda port: {"pid": 4242, "url": self.URL, "port": port})
        monkeypatch.setattr(relay_tunnel, "_tunnel_answers", lambda url, token: True)
        reaped = []
        monkeypatch.setattr(relay_tunnel, "_reap_stale_tunnels",
                            lambda port, keep=None: reaped.append(keep))

        def no_new_tunnel(*a, **k):
            raise AssertionError("an answering tunnel must be adopted, not replaced")
        monkeypatch.setattr(watch_relay.subprocess, "Popen", no_new_tunnel)
        handle = watch_relay.start_tunnel(8978, "tok")
        assert handle is not None and handle.pid == 4242
        assert relay_tunnel.TUNNEL_URL == self.URL + "/t/tok"
        assert reaped == [4242], "orphans go, the adopted one stays"

    def test_a_restart_without_internet_keeps_the_address(self, monkeypatch):
        """The helper can restart while the computer is offline, too."""
        monkeypatch.setattr(relay_tunnel, "_cloudflared", lambda: "/usr/bin/true")
        monkeypatch.setattr(relay_tunnel, "_adoptable_tunnel",
                            lambda port: {"pid": 4242, "url": self.URL, "port": port})
        monkeypatch.setattr(relay_tunnel, "_tunnel_answers", lambda url, token: False)
        monkeypatch.setattr(relay_tunnel, "_computer_online", lambda: False)
        reaped = []
        monkeypatch.setattr(relay_tunnel, "_reap_stale_tunnels",
                            lambda port, keep=None: reaped.append(keep))
        handle = watch_relay.start_tunnel(8978, "tok")
        assert handle is not None and handle.pid == 4242
        assert relay_tunnel.TUNNEL_URL == self.URL + "/t/tok"
        assert reaped == [4242]

    def test_a_tunnel_that_does_not_answer_is_replaced_and_remembered(self, monkeypatch):
        monkeypatch.setattr(relay_tunnel, "_cloudflared", lambda: "/usr/bin/true")
        monkeypatch.setattr(relay_tunnel, "_adoptable_tunnel",
                            lambda port: {"pid": 4242, "url": self.URL, "port": port})
        monkeypatch.setattr(relay_tunnel, "_tunnel_answers", lambda url, token: False)
        stopped = []
        monkeypatch.setattr(relay_tunnel, "_tunnel_pids", lambda port: [4242])
        monkeypatch.setattr(relay_tunnel._host, "stop", stopped.append)
        fresh = "https://new-words-here.trycloudflare.com"

        _fake_cloudflared(monkeypatch, fresh)
        handle = watch_relay.start_tunnel(8978, "tok")
        assert handle.pid == 5151
        _wait_until(lambda: relay_tunnel.TUNNEL_URL, what="the tunnel address")
        assert relay_tunnel.TUNNEL_URL == fresh + "/t/tok"
        _wait_until(lambda: stopped, what="the silent one to be stopped")
        assert stopped == [4242]
        saved = json.loads(self.state.read_text())
        assert saved == {"pid": 5151, "url": fresh, "port": 8978}
        assert _owner_only(self.state)

    def test_the_old_tunnel_runs_until_the_new_one_has_an_address(self, monkeypatch):
        """2026-12-31: Cloudflare refused this Mac a new address ("429", too
        many asked for), and the old tunnel had been stopped first. A silent
        one can answer again; a stopped one is an address lost for good."""
        monkeypatch.setattr(relay_tunnel, "_cloudflared", lambda: "/usr/bin/true")
        monkeypatch.setattr(relay_tunnel, "_adoptable_tunnel",
                            lambda port: {"pid": 4242, "url": self.URL, "port": port})
        monkeypatch.setattr(relay_tunnel, "_tunnel_answers", lambda url, token: False)
        monkeypatch.setattr(relay_tunnel, "_tunnel_pids", lambda port: [4242, 4343])
        stopped = []
        monkeypatch.setattr(relay_tunnel._host, "stop", stopped.append)
        self._remember()
        before = self.state.read_text()

        class Refused:
            pid = 5151

            def poll(self):
                return 1
        monkeypatch.setattr(watch_relay.subprocess, "Popen", lambda *a, **k: Refused())
        watch_relay.start_tunnel(8978, "tok")
        _wait_until(watch_relay.conditions, what="the sentence about it")
        assert stopped == [], "nothing is stopped for a tunnel that never opened"
        assert self.state.read_text() == before, "and the next look can adopt the old one"

        _fake_cloudflared(monkeypatch, "https://new-words-here.trycloudflare.com")
        watch_relay.start_tunnel(8978, "tok")
        _wait_until(lambda: relay_tunnel.TUNNEL_URL, what="the tunnel address")
        _wait_until(lambda: len(stopped) == 2, what="the old ones to go")
        assert stopped == [4242, 4343], "once the new one is there, the old ones go"

    def test_cloudflares_own_service_is_never_the_travel_address(self, monkeypatch):
        """#522: a quick tunnel that fails names the service it asked,
        https://api.trycloudflare.com, and the relay took that for its own
        address: a road that leads nowhere, handed to the watch."""
        import types
        monkeypatch.setattr(relay_tunnel, "_cloudflared", lambda: "/usr/bin/true")
        monkeypatch.setattr(relay_tunnel, "_adoptable_tunnel", lambda port: None)
        monkeypatch.setattr(relay_tunnel, "_reap_stale_tunnels", lambda port, keep=None: None)
        _fake_cloudflared(monkeypatch, 'failed: Post "https://api.trycloudflare.com/tunnel": EOF')
        started = watch_relay.subprocess.Popen

        def exits(*args, **kwargs):
            started(*args, **kwargs)
            return types.SimpleNamespace(pid=5151, poll=lambda: 1)
        monkeypatch.setattr(watch_relay.subprocess, "Popen", exits)
        said = threading.Event()
        monkeypatch.setattr(relay_tunnel, "note_condition", lambda *a, **k: said.set())
        monkeypatch.setattr(relay_tunnel, "clear_condition", lambda key: said.set())
        monkeypatch.setattr(relay_tunnel, "TUNNEL_URL", None)
        watch_relay.start_tunnel(8978, "tok")
        assert said.wait(10)
        time.sleep(0.2)                                # the address is set just after
        assert relay_tunnel.TUNNEL_URL is None
        assert not self.state.exists()

    def test_a_rotation_while_the_tunnel_opens_is_in_the_address_it_announces(self, monkeypatch):
        """The announce thread wrote the address with the secret it was
        started with. A rotation during its wait found no address yet to
        rewrite, so the one handed out carried a secret the listener no
        longer answered. Rotate at the last moment before the write."""
        monkeypatch.setattr(relay_tunnel, "_cloudflared", lambda: "/usr/bin/true")
        monkeypatch.setattr(relay_tunnel, "_adoptable_tunnel", lambda port: None)
        monkeypatch.setattr(relay_tunnel, "_reap_stale_tunnels", lambda port, keep=None: None)

        class Listener:
            required_token = "tok"
        monkeypatch.setattr(relay_tunnel, "_TUNNEL_HANDLER", Listener)
        monkeypatch.setattr(relay_tunnel, "_remember_tunnel",
                            lambda *a, **k: watch_relay._rotate_tunnel_prefix("rotated"))
        fresh = "https://rotate-race.trycloudflare.com"
        _fake_cloudflared(monkeypatch, fresh)
        watch_relay.start_tunnel(8978, "tok")
        _wait_until(lambda: relay_tunnel.TUNNEL_URL, what="the tunnel address")
        assert relay_tunnel.TUNNEL_URL == fresh + "/t/rotated"
        assert Listener.required_token == "rotated"

    def test_the_record_goes_where_the_tunnel_was_started(self, monkeypatch, tmp_path):
        """2026-10-01: three relay restarts, three new addresses, each
        "none to adopt". The record on the owner's Mac held pid 5151 and
        own-file.trycloudflare.com — a test's fake tunnel. The thread that
        waits for cloudflared's address outlived its test, read the module's
        paths after the test had put them back, and wrote the fake into the
        real record; every suite run on that Mac (CI included) did it again,
        and the next relay found nothing of its own to adopt. The thread now
        uses the files that were in force when the tunnel started."""
        # What the paths are put back to: here, stand-ins for the real ones.
        home_log = tmp_path / "home.log"
        home_log.write_text("INF |  https://home-words.trycloudflare.com  |\n")
        monkeypatch.setattr(relay_tunnel, "TUNNEL_LOG", str(home_log))
        monkeypatch.setattr(relay_tunnel, "_cloudflared", lambda: "/usr/bin/true")
        monkeypatch.setattr(relay_tunnel, "_adoptable_tunnel", lambda port: None)
        monkeypatch.setattr(relay_tunnel, "_reap_stale_tunnels",
                            lambda port, keep=None: None)
        run_state, run_log = tmp_path / "run.json", tmp_path / "run.log"

        class Proc:
            pid = 5151

            def poll(self):
                return None

        with monkeypatch.context() as during:
            during.setattr(relay_tunnel, "TUNNEL_STATE", str(run_state))
            during.setattr(relay_tunnel, "TUNNEL_LOG", str(run_log))
            during.setattr(watch_relay.subprocess, "Popen", lambda *a, **k: Proc())
            watch_relay.start_tunnel(8978, "tok")
        # The patches are gone, as at a test's teardown; the address comes now.
        with open(run_log, "a", encoding="utf-8") as handle:
            handle.write("INF |  https://run-words.trycloudflare.com  |\n")
        _wait_until(lambda: relay_tunnel.TUNNEL_URL, what="the tunnel address")
        assert relay_tunnel.TUNNEL_URL == "https://run-words.trycloudflare.com/t/tok"
        assert not self.state.exists(), "the record in force afterwards is untouched"
        assert json.loads(run_state.read_text())["url"] == \
            "https://run-words.trycloudflare.com"

    @pytest.mark.parametrize("status,ctype,expected", [
        (401, "application/json", True),     # our listener, no key: alive
        (200, "application/json", True),
        (502, "text/html", False),           # cloudflare: nothing behind it
        (530, "text/html", False),           # cloudflare: tunnel gone
    ])
    def test_answering_means_this_relay_answered(self, monkeypatch, status, ctype, expected):
        import urllib.error

        class Reply:
            def __init__(self):
                self.status = status
                self.headers = {"Content-Type": ctype}
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        def opener(request, timeout=None):
            assert request.full_url == self.URL + "/t/tok/health"
            if status >= 400:
                raise urllib.error.HTTPError(request.full_url, status, "x",
                                             {"Content-Type": ctype}, None)
            return Reply()
        monkeypatch.setattr(watch_relay.urllib.request, "urlopen", opener)
        assert relay_tunnel._tunnel_answers(self.URL, "tok") is expected

    def test_an_unreachable_tunnel_does_not_answer(self, monkeypatch):
        def opener(request, timeout=None):
            raise OSError("no route")
        monkeypatch.setattr(watch_relay.urllib.request, "urlopen", opener)
        assert relay_tunnel._tunnel_answers(self.URL, "tok") is False

    def test_nothing_reaches_stdout(self, monkeypatch, capsys):
        self._remember()
        self._process(monkeypatch)
        relay_tunnel._adoptable_tunnel(8978)
        assert capsys.readouterr().out == ""


class TestRelayPairing:
    """The trust model: a local process is trusted because it is already
    inside the machine; everyone else must hold a device key, whichever
    network they arrive from. Being on the same Wi-Fi proves nothing — on a
    café network that is a room full of strangers."""

    @pytest.mark.parametrize("path", ["/sessions", "/thread", "/tunnel", "/pending"])
    def test_loopback_alone_opens_only_health(self, path):
        """Any account on this Mac, and any raw port-forward into it, is
        loopback (2026-10-16 review, S2): it may ask whether the relay is
        alive, nothing more."""
        assert not watch_relay.authorize_request("127.0.0.1", path, "", False, "secret")
        assert watch_relay.authorize_request("127.0.0.1", "/health", "", False, "secret")

    def test_loopback_with_the_key_file_opens_the_data(self):
        assert watch_relay.authorize_request(
            "127.0.0.1", "/sessions", "", False, "secret", local_proof=True)

    @pytest.mark.parametrize("path", ["/sessions", "/thread", "/tunnel", "/pending"])
    def test_a_forwarded_watch_with_its_key_is_let_in(self, path):
        """A proxy forwards from loopback, which is not a local process:
        the device key is what counts, as it does on /decision."""
        assert watch_relay.authorize_request("127.0.0.1", path, "secret", False, "secret")
        assert not watch_relay.authorize_request("127.0.0.1", path, "wrong", False, "secret")

    def test_strangers_are_refused_everywhere_but_health(self):
        assert not watch_relay.authorize_request(
            "203.0.113.9", "/pending", "", False, "secret")
        assert not watch_relay.authorize_request(
            "203.0.113.9", "/say", "wrong", False, "secret")
        assert watch_relay.authorize_request(
            "203.0.113.9", "/health", "", False, "secret")

    @pytest.mark.parametrize("ip", [
        "192.168.1.50", "10.0.0.5", "172.20.1.1", "169.254.9.9",
        "100.99.1.2", "fe80::1",
    ])
    @pytest.mark.parametrize("path", [
        "/pending", "/sessions", "/thread", "/activity", "/usage",
        "/decision", "/say", "/end", "/archive", "/restore", "/tunnel",
    ])
    def test_a_private_address_is_not_a_credential(self, ip, path):
        """The café-Wi-Fi hole, closed. Every one of these once answered a
        stranger on the same subnet: transcripts, the session list, and the
        power to answer a prompt or speak into a live session."""
        assert not watch_relay.authorize_request(ip, path, "", False, "secret")

    def test_the_paired_key_opens_everything(self):
        assert watch_relay.authorize_request(
            "192.168.1.50", "/thread", "secret", False, "secret")
        assert watch_relay.authorize_request(
            "100.99.1.2", "/decision", "secret", False, "secret")

    def test_the_tunnel_path_is_an_address_not_a_credential(self):
        """The travel URL is printed to stderr and written to the relay log,
        so it is not a secret worth betting a session on. It says where to
        knock; the device key still says who is knocking."""
        assert not watch_relay.authorize_request(
            "203.0.113.9", "/pending", "", True, "secret", via_tunnel=True)
        assert watch_relay.authorize_request(
            "203.0.113.9", "/pending", "secret", True, "secret", via_tunnel=True)

    def test_loopback_is_not_a_pass_on_the_tunnel_listener(self):
        """cloudflared connects from 127.0.0.1, so on that listener loopback
        means "the internet", not "a local process"."""
        assert not watch_relay.authorize_request(
            "127.0.0.1", "/pending", "", True, "secret", via_tunnel=True)

    def test_no_configured_key_never_admits_strangers(self):
        assert not watch_relay.authorize_request(
            "203.0.113.9", "/pending", "wrong", False, None)

    @pytest.mark.parametrize("ip,local", [
        ("10.0.0.5", True), ("192.168.0.9", True), ("172.16.4.4", True),
        ("172.31.255.1", True), ("172.32.0.1", False), ("100.64.0.1", True),
        ("100.127.9.9", True), ("100.128.0.1", False), ("8.8.8.8", False),
        ("169.254.1.1", True), ("", False),
    ])
    def test_private_address_detection(self, ip, local):
        """Still needed — but only for the Host-header rebinding check, never
        as an authorization decision."""
        assert watch_relay._is_private_address(ip) is local

    def test_the_old_boundary_helper_is_gone(self):
        """Guard against a merge resurrecting the function whose docstring
        called itself "the pairing boundary"."""
        assert not hasattr(watch_relay, "_is_local_source")


class TestSecretsDoNotRideAlong:
    """A card carries command text to the wrist and through iCloud, and the
    audit log keeps it on disk. A token pasted into a command should not be
    copied to any of those places."""

    @pytest.mark.parametrize("command,leak", [
        ('curl -H "Authorization: Bearer sk-live-9f8e7d6c5b4a" https://api.x',
         "sk-live-9f8e7d6c5b4a"),
        ("gh auth login --token ghp_ABCDEFGHIJKLMNOPQRSTUVWX",
         "ghp_ABCDEFGHIJKLMNOPQRSTUVWX"),
        ("API_TOKEN=hunter2hunter2 ./deploy.sh", "hunter2hunter2"),
        ("psql --password swordfish99 -h db", "swordfish99"),
    ])
    def test_the_secret_never_reaches_the_card(self, command, leak):
        card = crc.wrist_card("Bash", {"command": command}, Risk.HIGH)
        assert leak not in card["detail"]
        assert leak not in card["headline"]

    def test_the_command_is_still_recognisable(self):
        """Redaction must not turn the card into a riddle — the point of the
        card is that a human can judge it at a glance."""
        card = crc.wrist_card(
            "Bash", {"command": "gh auth login --token ghp_" + "A" * 20},
            Risk.HIGH)
        assert "gh auth login" in card["detail"]

    def test_ordinary_commands_are_untouched(self):
        card = crc.wrist_card("Bash", {"command": "rm -rf build dist"},
                              Risk.HIGH)
        assert card["detail"] == "rm -rf build dist"

    def test_the_audit_log_is_not_world_readable(self, tmp_path):
        """It records what each card showed; on a shared machine the default
        umask leaves that readable by everyone."""
        path = tmp_path / "audit.jsonl"
        policy = dict(crc.DEFAULT_POLICY, audit_log=str(path))
        crc.write_audit({"tier": "HIGH", "detail": "rm -rf /"}, policy)
        assert path.exists()
        assert _owner_only(path)


class TestTheKeyCarriedThroughICloudWorks:
    """A watch reads its key from the owner's private iCloud and presents it
    directly. That key therefore has to BE a key, not only a ticket to ask
    for one — an older build has no idea how to make the exchange, and a
    watch that cannot use what it was given falls back to iCloud forever and
    quietly loses the session list."""

    def _auth(self, tmp_path, monkeypatch):
        return watch_relay.Auth(path=str(tmp_path / "auth.json"))

    def test_the_mirrored_key_opens_the_data_endpoints(self, tmp_path, monkeypatch):
        auth = self._auth(tmp_path, monkeypatch)
        assert auth.matches(auth.bootstrap)

    def test_it_survives_a_reload(self, tmp_path, monkeypatch):
        auth = self._auth(tmp_path, monkeypatch)
        again = watch_relay.Auth(path=auth.path)
        assert again.matches(again.bootstrap)

    def test_rotation_keeps_it_usable(self, tmp_path, monkeypatch):
        auth = self._auth(tmp_path, monkeypatch)
        before = auth.bootstrap
        auth.rotate()
        assert auth.bootstrap != before
        assert not auth.matches(before)      # the old key really is dead
        assert auth.matches(auth.bootstrap)  # the new one works at once

    def test_it_is_still_not_the_tunnel_secret(self, tmp_path, monkeypatch):
        """Two secrets, two jobs — that separation is the whole point."""
        auth = self._auth(tmp_path, monkeypatch)
        assert auth.bootstrap != auth.tunnel_secret


class TestPairingIsForAWatch:
    """Two holes the 2026-09-30 review found in pairing.

    A process on this Mac could open the window (`--pair`, rated MEDIUM)
    and claim it from 127.0.0.1 — a key of its own, with which a
    prompt-injected session could answer its own CRITICAL card. And any
    key could enrol under `device_id: "icloud"`, replacing the row that
    keeps the iCloud key a key, for good."""

    def _serve(self, auth, peer=None):
        watch_relay.LIMITS.reset()
        server, _queue = watch_relay.serve(port=0, auth=auth)
        if peer:
            real = server.get_request
            server.get_request = lambda: (lambda s, a: (s, (peer, a[1])))(*real())
        _serve(server)
        return server, "http://127.0.0.1:%d" % server.server_address[1]

    def test_this_mac_cannot_claim_an_open_window(self, fresh_auth):
        auth = _known_watch(fresh_auth)
        auth.open_window()
        server, base = self._serve(auth)
        try:
            assert relay_call(base + "/pair")[0] == 403
            assert [d["id"] for d in auth.devices] == ["w1"], "no key was issued"
        finally:
            server.shutdown()
            server.server_close()

    def test_a_watch_on_the_wifi_still_can(self, fresh_auth):
        auth = _known_watch(fresh_auth)
        auth.open_window()
        server, base = self._serve(auth, peer="192.168.1.77")
        try:
            status, body = relay_call(base + "/pair")
            assert status == 200 and body.get("token")
        finally:
            server.shutdown()
            server.server_close()

    def test_pair_refuses_the_tunnel_even_if_its_route_did_not(self, fresh_auth, monkeypatch):
        """Two walls keep /pair off the travel address: the route's
        lan_only flag (a 404 at the door, held by
        test_every_lan_only_route_is_absent_through_the_tunnel) and
        _handle_pair's own refusal. Nothing had seen the second one fire:
        with it removed, every pair, tunnel and route test still passed
        (2026-11-01 review). Here the first wall is taken down on purpose,
        with a door open and a caller that is not this Mac, which is every
        other reason to hand over a key; the handler must still say no."""
        auth = _known_watch(fresh_auth)
        auth.open_window()
        monkeypatch.setitem(watch_relay.RelayHandler.ROUTES["GET"], "/pair",
                            ("_get_pair", dict(auth=False)))
        watch_relay.LIMITS.reset()
        server, _queue = watch_relay.serve(port=0, auth=auth, token="s3cret")
        real = server.get_request
        server.get_request = lambda: (lambda s, a: (s, ("192.168.1.77", a[1])))(*real())
        _serve(server)
        base = "http://127.0.0.1:%d" % server.server_address[1]
        try:
            status, body = relay_call(base + "/t/s3cret/pair")
            assert (status, body.get("error")) == (403, "pairing is not available here")
            assert "token" not in body
            assert [d["id"] for d in auth.devices] == ["w1"], "no key was issued"
        finally:
            server.shutdown()
            server.server_close()

    @pytest.mark.parametrize("claimed", ["icloud", "lan-192.168.1.9"])
    def test_a_reserved_row_cannot_be_taken(self, tmp_path, claimed):
        auth = watch_relay.Auth(path=str(tmp_path / "auth.json"))
        auth.issue_device("w1", "Watch", source="test")
        device_key = [d["token"] for d in auth.devices if d["id"] == "w1"][0]
        before = [d for d in auth.devices if d["id"] == claimed]
        server, base = self._serve(auth, peer="192.168.1.77")
        try:
            status, _ = relay_call(base + "/enroll", token=device_key, method="POST",
                                   body={"device_id": claimed, "label": "x"})
            assert status == 200
        finally:
            server.shutdown()
            server.server_close()
        assert [d for d in auth.devices if d["id"] == claimed] == before
        assert auth.is_bootstrap(auth.bootstrap) and auth.matches(auth.bootstrap)
        reloaded = watch_relay.Auth(path=str(tmp_path / "auth.json"))
        assert reloaded.matches(reloaded.bootstrap), "the iCloud key survives a restart"

    def test_a_window_key_is_traded_in_not_multiplied(self, fresh_auth):
        auth = _known_watch(fresh_auth)
        auth.open_window()
        server, base = self._serve(auth, peer="192.168.1.77")
        try:
            window_key = relay_call(base + "/pair")[1]["token"]
            status, body = relay_call(base + "/enroll", token=window_key, method="POST",
                                      body={"device_id": "w2", "label": "x"})
            assert status == 200 and body.get("token")
        finally:
            server.shutdown()
            server.server_close()
        assert not auth.matches(window_key), "the window key was given up"
        assert auth.matches(body["token"])


class TestTheAuthFileIsWrittenWhole:
    """The bridge reads the same file; a half-written one is read as none,
    and an iCloud mirror of none strands an away watch."""

    def test_an_existing_loose_file_is_tightened(self, tmp_path):
        path = tmp_path / "auth.json"
        path.write_text("{}")
        os.chmod(path, 0o644)
        watch_relay.Auth(path=str(path)).save()
        assert _owner_only(path)

    def test_a_failed_write_leaves_the_old_file_whole(self, tmp_path, monkeypatch):
        path = tmp_path / "auth.json"
        auth = watch_relay.Auth(path=str(path))
        auth.save()
        before = path.read_text()
        def full(fd, *a, **k):
            os.close(fd)
            raise OSError("disk full")
        monkeypatch.setattr(watch_relay.os, "fdopen", full)
        auth.bootstrap = "changed"
        auth.save()
        assert path.read_text() == before

    @pytest.mark.parametrize("garbage", [
        b"{not json at all",
        json.dumps({"version": 99, "devices": [{"token": "x"}]}).encode(),
    ])
    def test_a_file_that_cannot_be_read_is_kept_beside_and_said(
            self, tmp_path, capsys, garbage):
        """An unreadable auth.json, or one from a version this relay does
        not know, used to be overwritten with a fresh identity in silence:
        every pairing gone, nothing on stderr, nothing on the wrist
        (2026-10-25 review, L9). The old bytes are kept beside the new
        file, the log says so, and the Connection screen gets a row."""
        path = tmp_path / "auth.json"
        path.write_bytes(garbage)
        auth = watch_relay.Auth(path=str(path))
        kept = sorted(tmp_path.glob("auth.json.bad-*"))
        assert len(kept) == 1, list(tmp_path.iterdir())
        assert kept[0].read_bytes() == garbage
        assert re.match(r"auth\.json\.bad-\d+$", kept[0].name)
        fresh = json.loads(path.read_text())
        assert fresh["version"] == 1 and auth.bootstrap
        err = capsys.readouterr().err
        assert kept[0].name in err
        assert "pair again" in err
        assert [c["key"] for c in watch_relay.conditions()] == ["pairing"]
        assert "pair again" in watch_relay.conditions()[0]["detail"]

    def test_the_kept_file_complaint_lifts_when_a_watch_pairs_again(self, tmp_path):
        path = tmp_path / "auth.json"
        path.write_text("{garbage")
        auth = watch_relay.Auth(path=str(path))
        assert [c["key"] for c in watch_relay.conditions()] == ["pairing"]
        auth.issue_device("watch-1", label="Apple Watch")
        assert watch_relay.conditions() == []

    def test_a_file_in_use_for_a_moment_costs_no_pairing(self, tmp_path, monkeypatch):
        """One refused open (Windows, while another program has the file)
        read as an unreadable file: a fresh identity, and every watch
        unpaired for good (2026-12-25 review)."""
        path = tmp_path / "auth.json"
        key = watch_relay.Auth(path=str(path)).issue_device("watch-1")
        real, refused = open, []

        def busy(name, *a, **k):
            if name == str(path) and len(refused) < 2:
                refused.append(name)
                raise PermissionError(13, "in use")
            return real(name, *a, **k)
        monkeypatch.setattr(watch_relay, "open", busy, raising=False)
        monkeypatch.setattr(watch_relay.Auth, "LOAD_PAUSE", 0.0, raising=False)
        auth = watch_relay.Auth(path=str(path))
        assert len(refused) == 2 and auth.matches(key)
        assert list(tmp_path.glob("auth.json.bad-*")) == []

    def test_a_file_that_never_opens_is_still_kept_and_said(self, tmp_path, monkeypatch):
        path = tmp_path / "auth.json"
        key = watch_relay.Auth(path=str(path)).issue_device("watch-1")
        real = open

        def shut(name, *a, **k):
            if name == str(path):
                raise PermissionError(13, "in use")
            return real(name, *a, **k)
        monkeypatch.setattr(watch_relay, "open", shut, raising=False)
        monkeypatch.setattr(watch_relay.Auth, "LOAD_PAUSE", 0.0, raising=False)
        assert not watch_relay.Auth(path=str(path)).matches(key)
        assert [c["key"] for c in watch_relay.conditions()] == ["pairing"]

    def test_a_missing_file_is_a_first_run_not_a_fault(self, tmp_path, capsys):
        path = tmp_path / "auth.json"
        watch_relay.Auth(path=str(path))
        assert list(tmp_path.glob("auth.json.bad-*")) == []
        assert watch_relay.conditions() == []
        assert "pair again" not in capsys.readouterr().err


class TestLanSourceIsNotTrusted:
    """The café-Wi-Fi hole, proved closed against a real server.

    The relay binds 0.0.0.0 because the watch reaches it over the LAN, so
    the defence has to be authentication rather than binding. These tests
    speak to a live server while its peer address reads as a LAN address.
    """

    @pytest.fixture
    def lan(self, fresh_auth):
        # Rate-limit counters are module-wide, like site rules: reset them or
        # one test's burst becomes the next test's mysterious 429.
        watch_relay.LIMITS.reset()
        auth = _known_watch(fresh_auth)
        server, queue = watch_relay.serve(port=0, auth=auth)
        # Rewrite the peer address on the server instance: a LAN client with
        # no production test seam, and the Host header still names loopback
        # so the rebinding defence is not what is under test here.
        real = server.get_request

        def spoofed():
            sock, addr = real()
            return sock, ("192.168.1.77", addr[1])

        server.get_request = spoofed
        _serve(server)
        yield "http://127.0.0.1:%d" % server.server_address[1], queue, auth
        server.shutdown()
        server.server_close()

    _call = staticmethod(relay_call)

    @pytest.mark.parametrize("path", [
        "/pending", "/sessions", "/activity", "/usage", "/thread?id=x",
        "/tunnel",
    ])
    def test_reads_are_refused_without_a_key(self, lan, path):
        base, _, _ = lan
        status, _body = self._call(base + path)
        assert status == 403

    @pytest.mark.parametrize("path,body", [
        ("/decision", {"id": "x", "decision": "allow"}),
        ("/say", {"session_id": "x", "text": "hello"}),
        ("/end", {"session_id": "x"}),
        ("/archive", {"session_id": "x"}),
        ("/restore", {"session_id": "x", "agent": "codex"}),
    ])
    def test_writes_are_refused_without_a_key(self, lan, path, body):
        base, _, _ = lan
        status, _body = self._call(base + path, method="POST", body=body)
        assert status == 403

    def test_a_valid_key_still_works(self, lan):
        """Hardened, not bricked: the watch's own key opens the same doors."""
        base, _, _ = lan
        assert self._call(base + "/pending", token="devicetoken")[0] == 200
        assert self._call(base + "/sessions", token="devicetoken")[0] == 200

    def test_card_injection_is_local_processes_only(self, lan):
        """A forged card is a fake prompt harvesting a real tap — even a
        correctly-keyed LAN device may not post one."""
        base, queue, _ = lan
        status, _body = self._call(
            base + "/card", token="devicetoken", method="POST",
            body={"card": {"tier": "HIGH", "headline": "x", "detail": "x"},
                  "wait": 0})
        assert status == 403
        assert queue.pending() == []

    def test_heartbeat_is_local_processes_only(self, lan):
        base, _, _ = lan
        status, _body = self._call(base + "/heartbeat", token="devicetoken",
                                   method="POST",
                                   body={"watch_seen_seconds_ago": 1})
        assert status == 403

    def test_admin_is_local_processes_only(self, lan):
        base, _, auth = lan
        status, _body = self._call(base + "/admin/pair-open", method="POST")
        assert status == 403
        assert not auth.window_open()

    def test_the_watch_can_report_its_own_trouble(self, lan):
        """watchOS has no MetricKit and Tapproval has no server, so the one
        channel that exists is this: the watch telling the owner's own Mac,
        over the token it already holds."""
        base, _, _ = lan
        status, body = self._call(
            base + "/diagnostic", token="devicetoken", method="POST",
            body={"kind": "caught", "message": "decode failed: /sessions",
                  "detail": "keyNotFound(status)", "app_version": "1.1",
                  "build": "115"})
        assert status == 200 and body["ok"] is True
        # Honest about what happened to it: recorded is not e-mailed. And
        # "sent" is NOT among the acceptable answers — on 2026-09-10 this
        # very fixture reached the owner's inbox, twice, because a key had
        # been installed and nothing stopped a test run from using it.
        # Not "duplicate" or "rate_limited" either: the crash log and the
        # dedupe state are this test's own, so neither can be left over.
        assert body["reported"] in ("mail_not_configured",
                                    "not_sent_in_tests"), body["reported"]

    def test_a_watch_reporting_in_a_loop_is_stopped(self, lan, monkeypatch):
        """Every report is a line in the crash log, which rolls over once
        at 512 KB: a key holder looping this pushed the helper's own
        crashes out of it (2026-11-14 review)."""
        import crash_report
        base, _, _ = lan
        written = []
        monkeypatch.setattr(crash_report, "report",
                            lambda *a, **k: written.append(a) or ("not_sent_in_tests", {}))
        statuses = [self._call(base + "/diagnostic", token="devicetoken", method="POST",
                               body={"kind": "caught", "message": "synthetic %d" % n})[0]
                    for n in range(40)]
        assert statuses[0] == 200 and statuses[-1] == 429
        assert len(written) == statuses.count(200) < 40

    def test_a_report_with_nothing_in_it_is_refused(self, lan):
        base, _, _ = lan
        status, body = self._call(base + "/diagnostic", token="devicetoken",
                                  method="POST", body={"kind": "caught"})
        assert status == 400 and "message" in body["error"]

    def test_a_local_process_cannot_file_a_fault_in_the_watchs_name(self, lan):
        """Same rule as /say: a command Claude runs is a local process, and
        loopback is not a credential for speaking as the watch."""
        base, _, _ = lan
        status, _ = self._call(base + "/diagnostic", method="POST",
                               body={"kind": "caught", "message": "x"})
        assert status == 403

    def test_health_tells_a_stranger_nothing_but_alive(self, lan):
        """Liveness is public; a pending count and "is a watch on the wrist
        right now" is a presence oracle."""
        base, _, _ = lan
        status, body = self._call(base + "/health")
        assert status == 200 and body == {"ok": True}
        status, body = self._call(base + "/health", token="devicetoken")
        assert status == 200 and "pending" in body and "version" in body

    def test_health_tells_a_paired_watch_where_the_helper_code_is_from(self, lan, monkeypatch):
        """The receipt behind the version number — see
        TestTheHelperSaysWhereItsCodeIsFrom. Paired callers only: which
        day a machine's software is from is a fact for its owner."""
        monkeypatch.setattr(watch_relay, "_PROVENANCE", ("abc1234", "2026-09-08T10:00:00+02:00"))
        base, _, _ = lan
        _status, body = self._call(base + "/health", token="devicetoken")
        assert body["helper_commit"] == "abc1234"
        assert body["helper_date"] == "2026-09-08T10:00:00+02:00"
        _status, stranger = self._call(base + "/health")
        assert "helper_commit" not in stranger

    def test_pairing_is_shut_once_a_device_is_enrolled(self, lan):
        base, _, _ = lan
        status, body = self._call(base + "/pair")
        assert status == 403 and body.get("error") == "already paired"

    def test_an_open_window_hands_over_a_key_of_its_own(self, lan):
        """A device key, never the bootstrap: the bootstrap is the machine's
        own secret, and whoever claimed it held every future key too
        (2026-09-25 review). A device key can be counted and revoked."""
        base, _, auth = lan
        auth.open_window(60)
        status, body = self._call(base + "/pair")
        assert status == 200 and body["token"] and body["token"] != "bootstraptoken"
        assert auth.matches(body["token"])
        assert any(d.get("source") == "lan-window" for d in auth.devices)
        # The same address again is the watch whose answer was lost: a
        # new key, and the one that never arrived is gone (2026-11-14).
        status, again = self._call(base + "/pair")
        assert status == 200 and again["token"] != body["token"]
        assert auth.matches(again["token"]) and not auth.matches(body["token"])
        assert sum(d.get("source") == "lan-window" for d in auth.devices) == 1

    def test_a_burst_shuts_the_window(self, lan):
        """A flood is an attack, not a retry."""
        base, _, auth = lan
        auth.open_window(60)
        for _ in range(8):
            self._call(base + "/pair")
        assert not auth.window_open()

    # -- a machine that has never paired ----------------------------------
    #
    # The door used to be a 10-minute fuse lit when the relay started — and
    # install.sh starts the relay. Install the helper, go and get the watch
    # app from TestFlight, read the tour: the fuse had burnt out, and the
    # first thing a new user saw was "Not paired yet" plus a phrase no
    # README explains. There is nothing behind that door yet to protect.

    def _never_paired(self, auth):
        auth.paired_ever = False
        auth.devices = []
        auth.relight()          # the door a relay start would have lit

    def _settle(self, auth):
        """The question runs on its own thread; wait for its answer."""
        _wait_until(lambda: auth._asking is None, what="the pairing question to be answered")

    def test_a_never_paired_machine_keeps_the_door_open(self, lan, monkeypatch):
        base, _, auth = lan
        asked = []
        monkeypatch.setattr(watch_relay, "ask_owner_to_pair",
                            lambda ip: asked.append(ip) or True)
        self._never_paired(auth)
        assert auth.window_open()
        status, body = self._call(base + "/pair")
        assert status == 403 and body.get("waiting"), "the Mac asks first"
        self._settle(auth)
        assert asked == ["192.168.1.77"]
        status, body = self._call(base + "/pair")
        assert status == 200 and auth.matches(body["token"])
        assert body["token"] != "bootstraptoken", "a key of its own, never the machine's"
        assert not auth.window_open(), "the first watch through shuts the door"
        assert asked == ["192.168.1.77"], "asked once, not on every poll"

    def test_a_door_the_relay_lit_gives_no_key_unless_the_mac_allows_it(self, lan):
        """#271: on a Mac that had never paired, every session start opened
        /pair for half an hour, and anyone on the same café Wi-Fi could
        claim a key. Nobody clicks Allow (the suite's default answer is no):
        no key, and the door shuts."""
        base, _, auth = lan
        self._never_paired(auth)
        status, body = self._call(base + "/pair")
        assert status == 403 and "token" not in body
        self._settle(auth)
        assert not auth.window_open(), "a no shuts the door"
        status, body = self._call(base + "/pair")
        assert status == 403 and "token" not in body

    @pytest.mark.parametrize("said, outcome", [
        ("execution error: User canceled. (-128)", "denied"),   # Mac, Don't Allow
        ("not allowed", "denied"),                              # Linux, Windows
        ("not answered", "expired"),                            # nobody clicked in time
        ("no screen to ask on", "unasked"),
        ("no dialog program (zenity or kdialog) to ask with", "unasked"),
    ])
    def test_the_watch_hears_why_the_door_shut(self, lan, monkeypatch, said, outcome):
        """A no used to look the same on the watch as a door never opened,
        so a newcomer who missed the dialog had no idea what to do next
        (onboarding review, 2026-12-18). The reason rides beside the old
        "pairing closed", which a watch from before still reads alone."""
        base, _, auth = lan

        def answer(ip):
            watch_relay._PAIR_WHY[ip] = watch_relay._pair_why(said)
            return False

        monkeypatch.setattr(watch_relay, "ask_owner_to_pair", answer)
        self._never_paired(auth)
        self._call(base + "/pair")
        self._settle(auth)
        status, body = self._call(base + "/pair")
        assert status == 403 and "token" not in body
        assert body == {"error": "pairing closed", "outcome": outcome}

    def test_a_question_nobody_could_say_why_ended_is_unasked(self, lan, monkeypatch):
        base, _, auth = lan
        monkeypatch.setattr(watch_relay, "ask_owner_to_pair", lambda ip: False)
        self._never_paired(auth)
        self._call(base + "/pair")
        self._settle(auth)
        _status, body = self._call(base + "/pair")
        assert body.get("outcome") == "unasked"

    def test_the_reason_is_only_for_the_watch_it_was_about_and_fades(self, lan, monkeypatch):
        base, _, auth = lan
        self._never_paired(auth)
        auth.close_window()
        auth.note_pair_answer("10.0.0.9", "denied")
        _status, body = self._call(base + "/pair")
        assert "outcome" not in body, "another address's no is not this watch's"
        auth.note_pair_answer("192.168.1.77", "denied")
        _status, body = self._call(base + "/pair")
        assert body.get("outcome") == "denied"
        monkeypatch.setattr(watch_relay, "PAIR_ANSWER_KEPT", -1)
        auth.note_pair_answer("192.168.1.77", "denied")
        _status, body = self._call(base + "/pair")
        assert "outcome" not in body, "an old no is forgotten"

    def test_an_allow_clears_an_earlier_no(self, lan, monkeypatch):
        base, _, auth = lan
        auth.note_pair_answer("192.168.1.77", "expired")
        monkeypatch.setattr(watch_relay, "ask_owner_to_pair", lambda ip: True)
        self._never_paired(auth)
        self._call(base + "/pair")
        self._settle(auth)
        assert auth.pair_answer("192.168.1.77") is None
        status, body = self._call(base + "/pair")
        assert status == 200 and "outcome" not in body

    def test_the_mac_dialog_tells_a_no_from_a_timeout(self, monkeypatch):
        """The real dialog code, with osascript's answers stood in."""
        monkeypatch.setattr(watch_relay, "ask_owner_to_pair", _REAL_ASK_OWNER_TO_PAIR)
        monkeypatch.setattr(watch_relay._host, "is_mac", lambda: True)
        replies = {"cancel": (False, "execution error: User canceled. (-128)"),
                   "gave up": (True, "button returned:, gave up:true"),
                   "allow": (True, "button returned:Allow, gave up:false")}
        for key, expected, why in (("cancel", False, "denied"),
                                   ("gave up", False, "expired"),
                                   ("allow", True, None)):
            watch_relay._PAIR_WHY.clear()
            monkeypatch.setattr(watch_relay, "_run_osascript",
                                lambda script, timeout=4, r=replies[key]: r)
            assert watch_relay.ask_owner_to_pair("192.168.1.5") is expected
            assert watch_relay._PAIR_WHY.get("192.168.1.5") == why

    def test_polling_while_the_mac_asks_puts_up_one_question(self, lan, monkeypatch):
        """The watch polls every 2.5 s while the owner reaches for the
        mouse. Each poll is a 'still waiting', not a new dialog — and not a
        strike against the rate limit, or the door would shut on the
        owner's own watch before the click."""
        base, _, auth = lan
        gate = threading.Event()
        asked = []

        def slow(ip):
            asked.append(ip)
            gate.wait(5)
            return True

        monkeypatch.setattr(watch_relay, "ask_owner_to_pair", slow)
        self._never_paired(auth)
        for _ in range(8):
            status, body = self._call(base + "/pair")
            assert status == 403 and body.get("waiting")
        gate.set()
        self._settle(auth)
        assert asked == ["192.168.1.77"]
        assert self._call(base + "/pair")[0] == 200

    # On a Mac the watch takes its key from iCloud and nobody clicks
    # anything. But the bridge puts the key there a little after the relay
    # starts, and a watch opened in that gap fell through to Wi-Fi pairing
    # and put "Allow this watch?" on the Mac: a step for nothing, on some
    # installs and not others (2026-11-30, onboarding ADR). Where iCloud
    # can carry the key, the question now waits a short while for it.

    def test_a_mac_whose_icloud_brings_the_key_meanwhile_asks_nothing(self, lan, monkeypatch):
        base, _, auth = lan
        asked = []
        monkeypatch.setattr(watch_relay, "ask_owner_to_pair", lambda ip: asked.append(ip) or True)
        monkeypatch.setattr(watch_relay, "icloud_carries_the_key", lambda: True)
        monkeypatch.setattr(watch_relay, "PAIR_ICLOUD_GRACE_SECONDS", 5.0)
        self._never_paired(auth)
        status, body = self._call(base + "/pair")
        assert status == 403 and body.get("waiting")
        time.sleep(0.3)
        auth.note_device_seen()          # the watch arrived with iCloud's key
        self._settle(auth)
        assert asked == [], "no question once iCloud has paired the watch"
        assert auth.paired_ever and not auth.window_open()

    def test_a_mac_whose_icloud_never_brings_it_still_asks(self, lan, monkeypatch):
        """A watch on another Apple Account never sees the key: after the
        wait the Mac asks, as before, and the door works as it did."""
        base, _, auth = lan
        asked = []
        monkeypatch.setattr(watch_relay, "ask_owner_to_pair", lambda ip: asked.append(ip) or True)
        monkeypatch.setattr(watch_relay, "icloud_carries_the_key", lambda: True)
        monkeypatch.setattr(watch_relay, "PAIR_ICLOUD_GRACE_SECONDS", 0.3)
        self._never_paired(auth)
        status, body = self._call(base + "/pair")
        assert status == 403 and body.get("waiting")
        self._settle(auth)
        assert asked == ["192.168.1.77"]
        assert self._call(base + "/pair")[0] == 200

    def test_without_icloud_the_mac_asks_at_once(self, lan, monkeypatch):
        """Linux, Windows, a Mac signed out of iCloud: nothing to wait for."""
        base, _, auth = lan
        asked = []
        monkeypatch.setattr(watch_relay, "ask_owner_to_pair", lambda ip: asked.append(ip) or True)
        monkeypatch.setattr(watch_relay, "icloud_carries_the_key", lambda: False)
        monkeypatch.setattr(watch_relay, "PAIR_ICLOUD_GRACE_SECONDS", 60.0)
        self._never_paired(auth)
        self._call(base + "/pair")
        _wait_until(lambda: asked, timeout=3, what="the question, without waiting for iCloud")
        self._settle(auth)

    def test_a_window_shut_while_waiting_asks_nothing(self, lan, monkeypatch):
        """A burst on /pair shuts the door; a question queued behind the
        wait must not then put a dialog up for a door that is shut."""
        base, _, auth = lan
        asked = []
        monkeypatch.setattr(watch_relay, "ask_owner_to_pair", lambda ip: asked.append(ip) or True)
        monkeypatch.setattr(watch_relay, "icloud_carries_the_key", lambda: True)
        monkeypatch.setattr(watch_relay, "PAIR_ICLOUD_GRACE_SECONDS", 5.0)
        self._never_paired(auth)
        self._call(base + "/pair")
        time.sleep(0.3)
        auth.close_window()
        self._settle(auth)
        assert asked == []

    def test_the_owners_own_pair_window_asks_nothing(self, lan):
        """--pair is the owner asking already, and the way to pair where no
        dialog can be shown. The suite's answer is no; it is never asked."""
        base, _, auth = lan
        auth.paired_ever = False
        auth.devices = []
        auth.open_window()
        auth.relight()      # a session start must not turn it into one that asks
        status, body = self._call(base + "/pair")
        assert status == 200 and auth.matches(body["token"])

    def test_the_door_stays_open_long_enough_to_install_and_no_longer(self, lan):
        """The fuse: twenty minutes later still open, an hour later shut —
        until the next session start lights it again."""
        base, _, auth = lan
        self._never_paired(auth)
        real = watch_relay.time.time
        try:
            watch_relay.time.time = lambda: real() + 1200.0
            assert auth.window_open()
            watch_relay.time.time = lambda: real() + 3600.0
            assert not auth.window_open()
            assert self._call(base + "/pair")[0] == 403
            auth.relight()
            assert auth.window_open()
        finally:
            watch_relay.time.time = real

    def test_enrolment_shuts_the_open_door_for_good(self, lan):
        """The moment a device is on the other side, it is a door again."""
        base, _, auth = lan
        self._never_paired(auth)
        self._call(base + "/enroll", token="bootstraptoken", method="POST",
                   body={"device_id": "w1", "label": "Watch"})
        assert auth.paired_ever
        assert not auth.window_open()
        status, body = self._call(base + "/pair")
        assert status == 403 and body.get("error") == "already paired"

    def test_a_burst_still_slams_a_never_paired_door(self, lan):
        """A burst shuts the door before the fuse would — and the next
        --ensure reopens it, which is the right trade."""
        base, _, auth = lan
        self._never_paired(auth)
        for _ in range(8):
            self._call(base + "/pair")
        assert not auth.window_open()
        # Refused either way: the rate limiter answers first (429), and
        # the shut door would answer 403 behind it. Both are "no".
        assert self._call(base + "/pair")[0] in (403, 429)
        auth.open_window()                 # what --ensure does at start
        assert auth.window_open()

    def test_enrolment_trades_the_bootstrap_for_a_device_key(self, lan):
        base, _, auth = lan
        status, body = self._call(base + "/enroll", token="bootstraptoken",
                                  method="POST",
                                  body={"device_id": "w2", "label": "Watch 2"})
        assert status == 200
        issued = body["token"]
        assert issued not in ("bootstraptoken", "devicetoken", "tunnelsecret")
        assert self._call(base + "/pending", token=issued)[0] == 200
        # The bootstrap alone opens nothing else.
        assert self._call(base + "/pending", token="bootstraptoken")[0] == 403

    def test_the_three_secrets_are_distinct(self, lan):
        """A future refactor must not quietly merge them again."""
        _base, _queue, auth = lan
        assert len({auth.tunnel_secret, auth.bootstrap,
                    auth.devices[0]["token"]}) == 3


class TestTheSharedWireModule:
    """tapproval_wire holds what the hook, the relay and the dashboard must
    agree on (#731). The hook imports it on every prompt, so it must stay
    small, standard library only, and do nothing at import; and a helper
    folder that somehow lacks it must leave the question with the person."""

    def _tree(self):
        with open(tapproval_wire.__file__, encoding="utf-8") as handle:
            return ast.parse(handle.read())

    def test_it_imports_only_the_standard_library(self):
        names = set()
        for node in ast.walk(self._tree()):
            if isinstance(node, ast.Import):
                names |= {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module.split(".")[0])
        # Named, not looked up: sys.stdlib_module_names is 3.10+, and CI runs
        # the suite on older interpreters too. A new import here is a choice.
        # struct (2026-10-23): ChaCha20's words, for the sealed travel road.
        # base64 (2026-10-23): the travel envelope's inner body (#645 phase 3).
        # time (2026-10-24): signed_header's stamp, inside the function.
        # ipaddress: validate IPv6 literals in email/URI form answers.
        assert names == {"__future__", "base64", "hashlib", "json", "os", "re", "hmac",
                         "struct", "time", "urllib", "math", "datetime", "ipaddress"}, names

    def test_one_signed_header_for_every_caller(self):
        """The hook, the relay's admin calls and --status each built the
        signature by hand; the shared one must verify at the relay."""
        header, nonce = tapproval_wire.signed_header("k", "POST", "/card", b"{}")
        version, stamp, sent_nonce, _ = header.split()
        assert version == "v2" and sent_nonce == nonce and 16 <= len(nonce) <= 64
        assert watch_relay.verify_signature(header, "POST", "/card", b"{}", ["k"],
                                            now=int(stamp)) == ("k", nonce)

    @pytest.mark.parametrize("line", ["[]", "3", '"x"', "{", "", "[" * 100000],
                             ids=["list", "number", "string", "open", "empty", "deep"])
    def test_a_line_that_is_not_an_object_reads_as_none(self, line):
        assert tapproval_wire.json_object(line) is None

    def test_the_hook_and_the_dashboard_read_lines_one_way(self):
        assert crc._json_object is watch_dashboard._json_object is tapproval_wire.json_object

    @staticmethod
    def _literal_or_pattern(value):
        try:
            ast.literal_eval(value)
            return True
        except (ValueError, TypeError):
            return (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute)
                    and isinstance(value.func.value, ast.Name)
                    and (value.func.value.id, value.func.attr) == ("re", "compile")
                    and all(isinstance(arg, ast.Constant) for arg in value.args)
                    and not value.keywords)

    def test_import_guard_accepts_data_but_refuses_work_hidden_in_data(self):
        for expression in ('{"version": 1, "type": "report"}', 're.compile("pattern")', '2000'):
            assert self._literal_or_pattern(ast.parse(expression, mode="eval").body)
        for expression in ('{"stamp": time.time()}', 'dict(version=1)',
                           're.compile(open("file").read())', 're.compile(**settings)'):
            assert not self._literal_or_pattern(ast.parse(expression, mode="eval").body)

    def test_it_does_nothing_at_import_but_name_things(self):
        """Top level: the docstring, imports, functions, and constants that
        are literals or compiled patterns. Nothing that reads a file, a
        clock or the network while a prompt waits."""
        for node in self._tree().body:
            if isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef)):
                continue
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
                continue                                    # the docstring
            assert isinstance(node, ast.Assign), ast.dump(node)[:120]
            assert self._literal_or_pattern(node.value), ast.dump(node)[:120]

    def test_a_hook_without_it_leaves_the_question_with_the_person(self, tmp_path):
        """No decision on stdout and a failing exit: Claude Code then asks
        in the terminal, as it does whenever no hook answers (fail closed)."""
        import shutil
        shutil.copy(crc.__file__, tmp_path / "ClaudeRiskClassifier.py")
        event = {"hook_event_name": "PermissionRequest", "tool_name": "Bash",
                 "tool_input": {"command": "ls"}, "cwd": str(tmp_path)}
        env = {k: v for k, v in os.environ.items() if not k.startswith("CLAUDE_RISK_")}
        env.update(CLAUDE_SETTINGS_PATH=str(tmp_path / "settings.json"),
                   CLAUDE_RISK_AUDIT_LOG=str(tmp_path / "audit.jsonl"),
                   PYTHONPATH="", HOME=str(tmp_path))
        done = subprocess.run([sys.executable, "-I", str(tmp_path / "ClaudeRiskClassifier.py")],
                              input=json.dumps(event), capture_output=True, text=True,
                              env=env, timeout=30, cwd=str(tmp_path))
        assert done.returncode != 0
        assert done.stdout.strip() == "", "no decision may be printed"
        assert "tapproval_wire" in done.stderr

    def test_a_hook_without_the_risk_reading_leaves_it_with_the_person_too(self, tmp_path):
        """Everything but risk_reading.py is there, as in a copy cut short."""
        import shutil
        here = os.path.dirname(os.path.abspath(crc.__file__))
        for name in ("ClaudeRiskClassifier.py", "tapproval_wire.py", "tapproval_host.py"):
            shutil.copy(os.path.join(here, name), tmp_path / name)
        env = {k: v for k, v in os.environ.items() if not k.startswith("CLAUDE_RISK_")}
        env.update(PYTHONPATH="", HOME=str(tmp_path))
        done = subprocess.run([sys.executable, str(tmp_path / "ClaudeRiskClassifier.py")],
                              input='{"tool_name": "Bash", "tool_input": {"command": "ls"}}',
                              capture_output=True, text=True, env=env, timeout=30, cwd=str(tmp_path))
        assert done.returncode != 0 and "risk_reading" in done.stderr
        assert done.stdout.strip() == "", "no decision may be printed"

    def test_the_enrolment_seal_is_the_shared_one_and_bound_to_its_request(self):
        """One sealing primitive (2026-10-25 review): the issued key crosses
        under seal_body's ChaCha20, keyed from the bootstrap and bound to the
        enrolment's nonce, so an answer cannot be replayed into another."""
        boot, nonce, token = "b" * 32, "0123456789abcdef", "a" * 32
        sealed = tapproval_wire.enrol_seal(boot, nonce, token)
        assert tapproval_wire.enrol_open(boot, nonce, sealed) == token
        assert tapproval_wire.enrol_open(boot, "fedcba9876543210", sealed) is None
        assert tapproval_wire.enrol_open("c" * 32, nonce, sealed) is None
        assert tapproval_wire.enrol_open(boot, nonce, "not hex") is None
        assert tapproval_wire.enrol_open(boot, nonce, sealed[:20]) is None
        # It is seal_body: a fixed nonce gives a fixed vector, the one the
        # watch's test opens.
        fixed = tapproval_wire.enrol_seal("k" * 32, nonce, token, seal_nonce=bytes(range(12)))
        assert tapproval_wire.open_body("k" * 32, bytes.fromhex(fixed),
                                        tapproval_wire.ENROL_AAD + nonce.encode()) == token.encode()

    @pytest.mark.parametrize("path, query", [
        ("/a", "b\nc"), ("/a\nb", "c"), ("/a\rb", None), ("/a", "b\r"), ("/a\nb", None)])
    def test_a_path_or_query_with_a_line_break_cannot_be_signed(self, path, query):
        """The fields are joined by newlines, so ("/a", query="b\\nc") and
        ("/a\\nb", query="c") were one message. The relay already refuses a
        control character in a signed path; the wire now refuses to make
        such a message at all, so no caller can (2026-10-25 review)."""
        with pytest.raises(ValueError):
            tapproval_wire.signature_message("GET", path, 1, "n" * 16, b"", query)
        with pytest.raises(ValueError):
            tapproval_wire.sign_request("k", "GET", path, 1, "n" * 16, b"", query)

    def test_an_ordinary_path_and_query_still_sign_and_verify(self):
        header, nonce = tapproval_wire.signed_header("k", "GET", "/thread", b"", "id=a&x=1")
        stamp = int(header.split()[1])
        assert watch_relay.verify_signature(header, "GET", "/thread", b"", ["k"],
                                            now=stamp, query="id=a&x=1") == ("k", nonce)
        assert tapproval_wire.signature_message("GET", "/a", 1, "n" * 16, b"", "b c") \
            != tapproval_wire.signature_message("GET", "/a b", 1, "n" * 16, b"", "c")

    def test_the_relay_reads_an_unsignable_request_as_no_match_not_an_error(self):
        """A hostile query with a line break in it must read as a signature
        that does not verify (403 at the door), never as a 500."""
        stamp, nonce = int(time.time()), uuid.uuid4().hex
        header = "v2 %d %s %s" % (stamp, nonce, "ab" * 32)
        assert watch_relay.verify_signature(header, "GET", "/a", b"", ["k"],
                                            now=stamp, query="b\nc") == (None, None)
        assert watch_relay.verify_signature(header, "GET", "/a", b"", ["k"],
                                            now=stamp, query="b\rc") == (None, None)

    def test_the_hook_and_the_relay_share_it_rather_than_copy_it(self):
        assert crc.wire is tapproval_wire and watch_relay.wire is tapproval_wire
        assert watch_relay.sign_request is tapproval_wire.sign_request
        assert crc._relay_proof2 is tapproval_wire.relay_proof2
        with open(crc.__file__, encoding="utf-8") as handle:
            assert "hmac.new(" not in handle.read(), "the hook signs through the wire"


class TestHostRebindingDefense:
    """A DNS-rebinding page reaches the loopback relay same-origin unless
    the Host header is validated: the browser puts the ATTACKER's domain
    in Host, which is neither a loopback name nor a bare local IP."""

    def test_loopback_and_local_ip_hosts_pass(self):
        for host in ("127.0.0.1:8977", "localhost:8977", "localhost",
                     "192.168.1.25:8977", "10.0.0.3:8977", "100.100.5.5:8977",
                     "172.16.0.9:8977", "172.31.255.1:8977", "169.254.3.4:8977",
                     "[::1]:8977", "::1", "[fe80::1]:8977",
                     # IPv6 on the tailnet and a plain ULA were refused with
                     # "bad host" until the check read the address instead
                     # of its first characters (2026-10-25 review, L10).
                     "[fd7a:115c:a1e0::1]:8977", "[fd00::1]:8977",
                     "[fc00::abcd]:8977", "[::ffff:192.168.1.1]:8977"):
            assert watch_relay.host_allowed(host), host

    def test_rebinding_and_foreign_hosts_are_rejected(self):
        for host in ("evil.com:8977", "evil.com", "",
                     "10.evil.com:8977", "127.0.0.1.evil.com",
                     "8.8.8.8:8977", "attacker.local:8977",
                     "172.32.0.1:8977", "100.63.255.255:8977", "100.128.0.1:8977",
                     "[2001:db8::1]:8977", "[2606:4700::1111]:8977",
                     "[::ffff:8.8.8.8]:8977", "[fe00::1]:8977"):
            assert not watch_relay.host_allowed(host), host

    def test_main_listener_refuses_a_foreign_host_end_to_end(self):
        import http.client
        queue = watch_relay.CardQueue()
        server, _ = watch_relay.serve("127.0.0.1", 0, queue=queue)
        _serve(server)
        port = server.server_address[1]
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.putrequest("GET", "/pair", skip_host=True)
            conn.putheader("Host", "evil.com")
            conn.endheaders()
            assert conn.getresponse().status == 403
            conn.close()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            body = json.dumps({"id": "x", "decision": "allow"}).encode()
            conn.putrequest("POST", "/decision", skip_host=True)
            conn.putheader("Host", "evil.com")
            conn.putheader("Content-Length", str(len(body)))
            conn.endheaders()
            conn.send(body)
            assert conn.getresponse().status == 403
            conn.close()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/health")
            assert conn.getresponse().status == 200
            conn.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_tunnel_listener_is_exempt(self):
        handler = type("H", (watch_relay.RelayHandler,),
                       {"required_token": "sekret"})
        inst = handler.__new__(handler)
        inst.headers = {"Host": "bird-engines.trycloudflare.com"}
        assert inst._host_ok() is True


class TestASignedOutMacSaysSo:
    """2026-09-18: the CLI's OAuth session expired with no refresh token,
    so every wrist send died with "Failed to authenticate: OAuth session
    expired and could not be refreshed" — which reached the watch looking
    like Claude's own reply, in a thread, under a working pulse. Nothing
    anywhere said the Mac needed signing in."""

    @pytest.fixture(autouse=True)
    def _fresh(self, monkeypatch):
        # Put the real function back: the suite-wide fixture stubs it so no
        # other test asks the CLI anything.
        monkeypatch.setattr(watch_relay, "signed_in", _REAL_SIGNED_IN)
        monkeypatch.setattr(watch_relay, "_SIGNIN", {"at": 0.0, "in": None})
        watch_relay.clear_condition("signin")
        yield
        watch_relay.clear_condition("signin")

    @staticmethod
    def _answer(code, out):
        import subprocess as sp
        return lambda: sp.CompletedProcess(["claude"], code, out, "")

    def test_signed_in_is_true_and_clears_the_condition(self):
        watch_relay.note_condition("signin", "stale")
        assert watch_relay.signed_in(runner=self._answer(0, '{"loggedIn": true}')) is True
        assert "signin" not in [c["key"] for c in watch_relay.conditions()]

    def test_signed_out_is_reported_where_every_fault_is_reported(self):
        assert watch_relay.signed_in(runner=self._answer(0, '{"loggedIn": false}')) is False
        said = [c for c in watch_relay.conditions() if c["key"] == "signin"]
        assert said, "the wrist learns of this on the Connection screen or not at all"
        # The wrist draws a Sign in button for this key; the sentence never
        # asks for a Terminal command the wearer cannot run (2026-11-09).
        assert "Sign in" in said[0]["detail"] and "claude auth" not in said[0]["detail"]

    def test_signed_out_is_read_although_the_cli_exits_1(self):
        """The real shape, seen 2026-10-11 with Claude Code 2.1.288: signed
        out, `claude auth status` prints its JSON and exits 1. Read only on
        exit 0, that answer was "cannot tell", so the Connection screen
        stayed silent and three wrist sends died with "Failed to
        authenticate" in red in the thread."""
        out = '{"loggedIn": false, "authMethod": "none", "apiProvider": "firstParty"}'
        assert watch_relay.signed_in(runner=self._answer(1, out)) is False
        said = [c for c in watch_relay.conditions() if c["key"] == "signin"]
        assert said and "signed out" in said[0]["detail"]

    @pytest.mark.parametrize("code,out", [
        (1, ""), (0, "not json at all"),
        (1, "error: unknown command 'auth'"),            # an old CLI
        (1, '{"loggedIn": "no"}'), (0, '["loggedIn"]'),  # no boolean to read
    ])
    def test_an_answer_that_cannot_be_read_is_not_a_refusal(self, code, out):
        """None, never False: this must not become a reason a send fails."""
        assert watch_relay.signed_in(runner=self._answer(code, out)) is None
        assert "signin" not in [c["key"] for c in watch_relay.conditions()]

    @pytest.mark.parametrize("out,own", [
        ('{"loggedIn": true, "authMethod": "claude.ai"}', True),
        ('{"loggedIn": true, "authMethod": "oauth_token"}', False),
        ('{"loggedIn": false, "authMethod": "none"}', False),
        ("not json", None), ('{"loggedIn": "yes"}', None),
    ])
    def test_the_own_login_is_asked_for_without_the_limited_pass(self, monkeypatch, out, own):
        """`claude auth status` answers for the pass when there is one, and
        says nothing of the login Remote Control needs (2027-01-01)."""
        import subprocess as sp
        monkeypatch.setenv(watch_relay.LIMITED_PASS, "synthetic")
        monkeypatch.setenv("KEPT", "1")
        envs = []
        def run(cmd, **kw):
            envs.append(kw.get("env"))
            first = '{"loggedIn": true, "authMethod": "oauth_token"}'
            return sp.CompletedProcess(cmd, 0, out if kw.get("env") else first, "")
        monkeypatch.setattr(watch_relay.subprocess, "run", run)
        assert watch_relay.signed_in() is True
        assert watch_relay._SIGNIN["own"] is own
        assert len(envs) == 2 and watch_relay.LIMITED_PASS not in envs[1]
        assert envs[1]["KEPT"] == "1"

    def test_with_no_limited_pass_one_question_is_enough(self):
        calls = []
        def once():
            import subprocess as sp
            calls.append(1)
            return sp.CompletedProcess(
                ["claude"], 0, '{"loggedIn": true, "authMethod": "claude.ai"}', "")
        assert watch_relay.signed_in(runner=once) is True
        assert watch_relay._SIGNIN["own"] is True and len(calls) == 1

    def test_an_unreadable_answer_is_cached_too(self):
        """Left uncached, every /health started `claude auth status` again."""
        calls = []
        def unreadable():
            import subprocess as sp
            calls.append(1)
            return sp.CompletedProcess(["claude"], 1, "", "")
        assert watch_relay.signed_in(runner=unreadable) is None
        assert watch_relay.signed_in(runner=unreadable) is None
        assert len(calls) == 1

    def test_the_answer_is_cached(self):
        calls = []
        def once():
            import subprocess as sp
            calls.append(1)
            return sp.CompletedProcess(["claude"], 0, '{"loggedIn": true}', "")
        watch_relay.signed_in(runner=once)
        watch_relay.signed_in(runner=once)
        assert len(calls) == 1, "a subprocess per health poll is a subprocess too many"

    def test_a_slow_answer_does_not_hold_up_the_caller(self, monkeypatch):
        """`claude auth status` may take 15 s; /health waited for it under
        a lock while the watch gave up at 5 s (2026-10-05 review)."""
        import subprocess as sp
        gate = threading.Event()
        def slow():
            gate.wait(5)
            return sp.CompletedProcess(["claude"], 0, '{"loggedIn": false}', "")
        started = time.monotonic()
        assert watch_relay.signed_in(runner=slow, wait=0.1) is None
        # Held against the 5 s the slow answer takes, not against 0.1 s: a
        # caller that waited for the answer would be past 5. A bound of 1 s
        # measured how busy the Mac was.
        assert time.monotonic() - started < 4.0
        gate.set()
        _wait_until(lambda: watch_relay._SIGNIN.get("asked"),
                    what="the slow sign-in answer to land")
        assert watch_relay.signed_in(runner=slow) is False, "the refreshed answer is used"
        assert "signin" in [c["key"] for c in watch_relay.conditions()]

    def test_callers_meanwhile_share_one_question(self):
        import subprocess as sp
        calls, gate = [], threading.Event()
        def slow():
            calls.append(1)
            gate.wait(5)
            return sp.CompletedProcess(["claude"], 0, '{"loggedIn": true}', "")
        threads = [threading.Thread(target=watch_relay.signed_in,
                                    kwargs={"runner": slow, "wait": 0.05}) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(2)
        gate.set()
        assert len(calls) == 1

    def test_a_send_refuses_in_words_rather_than_spawning(self, tmp_path, monkeypatch):
        """Spawning anyway is what put the CLI's error in the transcript."""
        monkeypatch.setattr(watch_relay.shutil, "which", lambda _n: "/usr/bin/claude")
        monkeypatch.setattr(watch_relay, "signed_in", lambda *a, **k: False)
        spawned = []
        monkeypatch.setattr(watch_relay, "_spawn_detached",
                            lambda *a, **k: spawned.append(a) or "")
        session = tmp_path / "-Users-x-Developer-acme"
        session.mkdir()
        (session / "abc12345.jsonl").write_text(json.dumps(
            {"type": "user", "cwd": str(tmp_path),
             "message": {"role": "user", "content": "hi"}}) + "\n", encoding="utf-8")
        assert watch_relay.say_to_session("abc12345", "run the tests",
                                          projects_dir=str(tmp_path)) == "signed out"
        assert spawned == [], "nothing may be spawned into a signed-out CLI"

    def test_the_clis_own_error_is_a_notice_not_a_reply(self, tmp_path):
        sid = "cccccccc-1111-2222-3333-666666666666"
        project = tmp_path / "-Users-someone-Developer-Demo"
        project.mkdir()
        path = project / (sid + ".jsonl")
        path.write_text(json.dumps({
            "type": "assistant", "timestamp": "2026-09-18T16:00:00Z",
            "message": {"role": "assistant", "content": [
                {"type": "text",
                 "text": "Failed to authenticate: OAuth session expired and "
                         "could not be refreshed"}]}}) + "\n", encoding="utf-8")
        turns, _, _ = watch_dashboard._parse_thread(str(path), watch_dashboard.THREAD_TURN_LIMIT)
        assert len(turns) == 1
        assert turns[0]["role"] == "system" and turns[0]["kind"] == "notice"
        assert "signed out" in turns[0]["text"] and "Sign in" in turns[0]["text"]


class TestSigningInFromTheWrist:
    """The owner's photo of 2026-11-09: New session failed with "Open a
    terminal there and run: claude auth login", a day after the Mac's
    Claude Code had signed out. Codex lapses too, and nothing noticed it.
    Now each agent is asked on its own, the wrist is told in words with no
    command, and a Sign in tap starts the agent's own sign-in: Claude
    Code's in the computer's browser, Codex's as a device code."""

    @pytest.fixture(autouse=True)
    def _fresh(self, monkeypatch):
        monkeypatch.setattr(watch_relay, "signed_in", _REAL_SIGNED_IN)
        monkeypatch.setattr(watch_relay, "_SIGNIN", {"at": 0.0, "in": None})
        monkeypatch.setattr(watch_relay, "_SIGNIN_CODEX", {"at": 0.0, "in": None})
        monkeypatch.setattr(watch_relay, "_SIGNIN_RUNS", {})
        monkeypatch.setattr(watch_relay, "_SIGNIN_TTY", {})
        for key in ("signin", "signin_codex"):
            watch_relay.clear_condition(key)
        yield
        for key in ("signin", "signin_codex"):
            watch_relay.clear_condition(key)

    @staticmethod
    def _codex(code, out):
        import subprocess as sp
        return lambda: sp.CompletedProcess(["codex"], code, out, "")

    def test_codex_signed_out_is_reported_on_its_own(self):
        assert watch_relay.signed_in(runner=self._codex(1, "Not logged in\n"),
                                     agent="codex") is False
        said = {c["key"]: c["detail"] for c in watch_relay.conditions()}
        assert "signin_codex" in said and "signin" not in said
        assert "Codex" in said["signin_codex"] and "codex login" not in said["signin_codex"]

    def test_codex_signed_in_clears_it(self):
        watch_relay.note_condition("signin_codex", "stale")
        assert watch_relay.signed_in(runner=self._codex(0, "Logged in using ChatGPT\n"),
                                     agent="codex") is True
        assert "signin_codex" not in [c["key"] for c in watch_relay.conditions()]

    @pytest.mark.parametrize("code,out", [(0, ""), (2, "error: unknown subcommand"),
                                          (0, "Not sure")])
    def test_a_codex_answer_that_cannot_be_read_is_not_a_refusal(self, code, out):
        assert watch_relay.signed_in(runner=self._codex(code, out), agent="codex") is None
        assert "signin_codex" not in [c["key"] for c in watch_relay.conditions()]

    def test_the_two_agents_keep_separate_answers(self):
        import subprocess as sp
        watch_relay.signed_in(runner=lambda: sp.CompletedProcess(
            ["claude"], 0, '{"loggedIn": true}', ""))
        watch_relay.signed_in(runner=self._codex(1, "Not logged in"), agent="codex")
        keys = [c["key"] for c in watch_relay.conditions()]
        assert "signin_codex" in keys and "signin" not in keys

    class _Proc:
        """A stand-in sign-in process: its output, and whether it ran on."""
        def __init__(self, lines, code=None):
            import io
            self.stdout = io.StringIO("".join(lines))
            self.code, self.killed = code, False
            self.done = threading.Event()
        def poll(self):
            return None if not self.done.is_set() else (self.code or 0)
        def wait(self, timeout=None):
            self.done.wait(timeout)
            return self.code or 0
        def kill(self):
            self.killed = True
            self.done.set()

    def test_claude_code_opens_its_sign_in_in_the_browser(self, monkeypatch):
        monkeypatch.setattr(watch_relay, "ensure_claude_on_path", lambda: True)
        started = []
        proc = self._Proc(["Opening browser to sign in…\n"])
        answer = watch_relay.start_signin(
            "claude", popen=lambda cmd, **k: started.append(cmd) or proc)
        assert answer == {"ok": True, "status": "opened"}
        assert started == [["claude", "auth", "login"]]
        proc.done.set()

    def test_a_second_tap_shows_the_first_sign_in(self, monkeypatch):
        monkeypatch.setattr(watch_relay, "ensure_claude_on_path", lambda: True)
        started = []
        proc = self._Proc([])
        def popen(cmd, **k):
            started.append(cmd)
            return proc
        watch_relay.start_signin("claude", popen=popen)
        assert watch_relay.start_signin("claude", popen=popen)["status"] == "opened"
        assert len(started) == 1, "never two sign-ins racing"
        proc.done.set()

    class _TtyProc(_Proc):
        """A stand-in Claude Code on a real terminal: it prints its address
        the way 2.1.334 does (a terminal link), then reads what is typed."""
        URL = "https://claude.ai/oauth/authorize?z-abc_DEF-123"

        def __init__(self, code=0):
            super().__init__([], code)
            self.typed = b""
            self.fd = None
            self.lock = threading.Lock()

        def start(self, fd):
            import os as _os
            self.fd = _os.dup(fd)
            _os.write(self.fd, ("Opening browser to sign in\u2026\r\nIf the browser didn't open, visit: "
                                "\x1b]8;;%s\x07%s\x1b]8;;\x07\r\nPaste code here if prompted > "
                                % (self.URL, self.URL)).encode())
            return self

        def wait(self, timeout=None):
            # Ended: its end of the terminal closes, as a real one's does.
            result = super().wait(timeout)
            with self.lock:   # the relay waits on it from two threads
                if self.done.is_set() and self.fd is not None:
                    self.read_typed(seconds=0.5)   # what was typed before it ended
                    fd, self.fd = self.fd, None
                    os.close(fd)
            return result

        def read_typed(self, until=b"\r", seconds=5):
            import os as _os
            import select as _select
            end = time.time() + seconds
            while self.fd is not None and not (until in self.typed or b"\r" in self.typed) \
                    and time.time() < end:
                if _select.select([self.fd], [], [], 0.2)[0]:
                    self.typed += _os.read(self.fd, 4096)
            return self.typed

    @pytest.fixture
    def quiet_ends(self, monkeypatch):
        """Each sign-in here ends asking the agent again in a thread of its
        own: answered at once, and over before the next test, which would
        otherwise wait on it (test_a_finished_sign_in_asks_again does)."""
        monkeypatch.setattr(watch_relay, "signed_in", lambda **k: None)
        yield
        _wait_until(lambda: not [t for t in threading.enumerate() if t.name == "signin-wait"],
                    what="this test's sign-ins to end")

    def _start_on_terminal(self, monkeypatch, proc):
        monkeypatch.setattr(watch_relay, "ensure_claude_on_path", lambda: True)
        if watch_relay._signin_terminal() is None:
            pytest.skip("no terminal on this host (Windows): the browser alone")
        given = {}

        def popen(cmd, **k):
            given.update(k, cmd=cmd)
            return proc.start(k["stdin"])
        return watch_relay.start_signin("claude", popen=popen), given

    def test_claude_code_gives_its_address_for_the_phone(self, monkeypatch, quiet_ends):
        """2026-12-10, at the owner's Mac: the address Claude Code prints,
        scanned on a phone and approved there, signs it in once the page's
        code is pasted back. It runs on a terminal, its link wrapping off."""
        proc = self._TtyProc()
        answer, given = self._start_on_terminal(monkeypatch, proc)
        assert answer == {"ok": True, "status": "opened", "url": self._TtyProc.URL}
        assert given["cmd"] == ["claude", "auth", "login"]
        assert given["stdin"] == given["stdout"] == given["stderr"]
        proc.done.set()

    def test_the_pasted_code_is_typed_into_the_waiting_sign_in(self, monkeypatch, quiet_ends, capsys):
        proc = self._TtyProc(code=0)
        self._start_on_terminal(monkeypatch, proc)
        code = "Ab3_x-Y9#st4te-Z_"
        threading.Timer(0.5, proc.done.set).start()
        assert watch_relay.send_signin_code("claude", code, wait=5) == {
            "ok": True, "status": "signed_in"}
        # Return, which a terminal not in raw mode hands on as a newline.
        assert proc.read_typed(until=b"\n") in (code.encode() + b"\r", code.encode() + b"\n")
        logged = capsys.readouterr()
        assert code not in logged.err + logged.out
        assert self._TtyProc.URL not in logged.err + logged.out

    def test_a_code_claude_code_refuses_says_so(self, monkeypatch, quiet_ends):
        proc = self._TtyProc(code=1)
        self._start_on_terminal(monkeypatch, proc)
        threading.Timer(0.5, proc.done.set).start()
        answer = watch_relay.send_signin_code("claude", "wrong#code", wait=5)
        assert answer == {"ok": False,
                          "status": "That code did not work. Tap Sign in for a new one."}

    @pytest.mark.parametrize("code", ["", "has space", "semi;colon", "x" * 513, None, 42, "a\rb"])
    def test_only_a_code_shaped_string_is_typed(self, monkeypatch, quiet_ends, code):
        proc = self._TtyProc()
        self._start_on_terminal(monkeypatch, proc)
        answer = watch_relay.send_signin_code("claude", code, wait=1)
        assert answer["ok"] is False and "not a sign-in code" in answer["status"]
        assert proc.read_typed(seconds=0.3) == b""
        proc.done.set()

    def test_a_code_with_no_sign_in_waiting_is_refused(self):
        assert watch_relay.send_signin_code("claude", "abc#def")["status"] == (
            "No sign-in is waiting. Tap Sign in again.")
        assert watch_relay.send_signin_code("codex", "abc#def")["ok"] is False

    def test_a_finished_sign_in_takes_no_code(self, monkeypatch, quiet_ends):
        proc = self._TtyProc()
        self._start_on_terminal(monkeypatch, proc)
        proc.done.set()
        answer = watch_relay.send_signin_code("claude", "abc#def", wait=1)
        assert answer["status"] == "No sign-in is waiting. Tap Sign in again."

    def test_a_code_never_lands_in_a_file_that_took_the_terminals_number(
            self, monkeypatch, quiet_ends, tmp_path):
        """Review 2026-12-19: the sign-in ended between "is it waiting?" and
        the typing, its terminal was closed, and the next file the relay
        opened was given the same number, so the code was written into it.
        The typing has a descriptor of its own now, which nothing else
        closes."""
        mains = []
        real = watch_relay._launch_claude_on_terminal

        def launch(command, popen, main, program):
            mains.append(main)
            return real(command, popen, main, program)
        monkeypatch.setattr(watch_relay, "_launch_claude_on_terminal", launch)
        proc = self._TtyProc()
        self._start_on_terminal(monkeypatch, proc)   # skips where there is no terminal
        main = mains[0]
        # Its end of the terminal closes an instant before it is seen to
        # have ended: the relay's reader closes the main end ...
        with proc.lock:
            fd, proc.fd = proc.fd, None
            os.close(fd)

        def closed():
            try:
                os.fstat(main)
            except OSError:
                return True
            return False
        _wait_until(closed, what="the reader to close the terminal")
        # ... and something else is opened under the same number.
        other = tmp_path / "devices.json"
        opened = os.open(str(other), os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            if opened != main:
                os.dup2(opened, main)
                os.close(opened)
            watch_relay.send_signin_code("claude", "SECRET-code#state", wait=0.2)
        finally:
            os.close(main)
            proc.done.set()
        assert other.read_bytes() == b"", "the code was written into another file"

    def test_the_typing_descriptor_is_closed_when_the_sign_in_ends(self, monkeypatch, quiet_ends):
        """One descriptor per sign-in, and none left behind."""
        proc = self._TtyProc()
        self._start_on_terminal(monkeypatch, proc)
        writer = watch_relay._SIGNIN_TTY["claude"][1]
        os.fstat(writer)   # open while the sign-in waits
        proc.done.set()
        _wait_until(lambda: "claude" not in watch_relay._SIGNIN_TTY,
                    what="the sign-in to be forgotten")
        with pytest.raises(OSError):
            os.fstat(writer)

    def test_with_no_terminal_claude_code_still_opens_the_browser(self, monkeypatch, quiet_ends):
        """Windows has no terminal to give it: the browser alone, as before."""
        monkeypatch.setattr(watch_relay, "ensure_claude_on_path", lambda: True)
        monkeypatch.setattr(watch_relay, "_signin_terminal", lambda: None)
        proc = self._Proc(["If the browser didn't open, visit: https://claude.ai/x\n"])
        answer = watch_relay.start_signin("claude", popen=lambda cmd, **k: proc)
        assert answer == {"ok": True, "status": "opened"}
        proc.done.set()

    def test_codex_gives_a_code_for_any_phone(self, monkeypatch):
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: "/x/codex")
        lines = ["Follow these steps to sign in with ChatGPT using device code\n",
                 "   \x1b[94mhttps://auth.example.test/codex/device\x1b[0m\n",
                 "2. Enter this one-time code \x1b[90m(expires in 15 minutes)\x1b[0m\n",
                 "   \x1b[94mABCD-EF123\x1b[0m\n"]
        proc = self._Proc(lines)
        answer = watch_relay.start_signin("codex", popen=lambda cmd, **k: proc)
        assert answer["ok"] and answer["status"] == "code"
        assert answer["url"] == "https://auth.example.test/codex/device"
        assert answer["code"] == "ABCD-EF123"
        proc.done.set()

    _OAUTH = ["Starting local login server on http://localhost:1455.\n",
              "If your browser did not open, navigate to this URL to authenticate:\n",
              "\n", "https://auth.example.test/oauth/authorize?response_type=code&state=x\n"]

    def test_codex_can_open_its_sign_in_on_this_computer(self, monkeypatch):
        """At the desk there is nothing to type (2026-11-20): Codex's own
        browser sign-in, as Claude Code's, never its address on the wrist."""
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: "/x/codex")
        monkeypatch.setattr(watch_relay, "signed_in", lambda **k: False)
        started = []
        proc = self._Proc(self._OAUTH)
        answer = watch_relay.start_signin(
            "codex", popen=lambda cmd, **k: started.append(cmd) or proc, where="computer")
        assert answer == {"ok": True, "status": "opened"}
        assert started == [["/x/codex", "login"]]
        proc.done.set()

    def test_codex_signed_in_is_never_signed_in_again_on_the_computer(self, monkeypatch):
        """Codex clears the sign-in it holds as its browser sign-in starts
        (seen 2026-11-20): a tap must never sign a working Codex out."""
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: "/x/codex")
        for said, words in ((True, "already signed in"), (None, "did not say")):
            monkeypatch.setattr(watch_relay, "signed_in", lambda said=said, **k: said)
            answer = watch_relay.start_signin(
                "codex", popen=lambda cmd, **k: pytest.fail("a sign-in was started"),
                where="computer")
            assert answer["ok"] is False and words in answer["status"]

    def test_the_computer_takes_over_from_a_code_and_back(self, monkeypatch):
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: "/x/codex")
        monkeypatch.setattr(watch_relay, "signed_in", lambda **k: False)
        phone = self._Proc(["https://auth.example.test/codex/device\n", "ABCD-EF123\n"])
        assert watch_relay.start_signin("codex", popen=lambda cmd, **k: phone)["status"] == "code"
        desk = self._Proc(self._OAUTH)
        answer = watch_relay.start_signin("codex", popen=lambda cmd, **k: desk, where="computer")
        assert answer["status"] == "opened"
        assert phone.killed, "two sign-ins racing"
        again = watch_relay.start_signin("codex", popen=lambda cmd, **k: pytest.fail("a third"),
                                         where="computer")
        assert again["status"] == "opened", "a second tap starts a second sign-in"
        phone2 = self._Proc(["https://auth.example.test/codex/device\n", "WXYZ-12345\n"])
        back = watch_relay.start_signin("codex", popen=lambda cmd, **k: phone2)
        assert back["code"] == "WXYZ-12345" and desk.killed
        phone2.done.set()

    def test_codex_that_opens_nothing_on_the_computer_says_so(self, monkeypatch):
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: "/x/codex")
        monkeypatch.setattr(watch_relay, "signed_in", lambda **k: False)
        monkeypatch.setattr(watch_relay, "SIGNIN_CODE_WAIT", 0.2)
        proc = self._Proc(["Error: port 1455 is in use\n"])
        answer = watch_relay.start_signin("codex", popen=lambda cmd, **k: proc, where="computer")
        assert answer == {"ok": False, "status": "Codex could not open its sign-in on this computer"}
        assert proc.killed

    def test_a_tap_for_the_other_way_never_gets_the_starting_ones_answer(self, monkeypatch):
        """Review 2026-11-21: a "sign in on this computer" tap while a code
        sign-in was still starting was handed the code, and the reverse
        handed a tap from away "opened" with no code."""
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: "/x/codex")
        monkeypatch.setattr(watch_relay, "signed_in", lambda **k: False)
        waiting = threading.Event()

        class Ready(threading.Event):
            # The code lands only once the tap is waiting for it: a fixed
            # 0.1 s let it land first on a loaded CI Mac, and the tap then
            # saw a finished run and started a second (#1803's run).
            def wait(self, timeout=None):
                waiting.set()
                return super().wait(timeout)

        ready = Ready()
        watch_relay._SIGNIN_RUNS["codex"] = {"proc": None, "at": time.time(),
                                             "ready": ready, "where": None}
        phone = self._Proc([])

        def code_lands():
            assert waiting.wait(30)
            with watch_relay._SIGNIN_RUNS_LOCK:
                watch_relay._SIGNIN_RUNS["codex"] = {
                    "proc": phone, "at": time.time(), "where": None,
                    "answer": {"ok": True, "status": "code", "url": "u", "code": "C"}}
            ready.set()
        threading.Thread(target=code_lands, daemon=True).start()
        answer = watch_relay.start_signin("codex", popen=lambda cmd, **k: pytest.fail("a second"),
                                          where="computer")
        assert answer.get("status") != "code", answer
        assert answer["ok"] is False
        phone.done.set()

    def test_the_computer_sign_in_asks_afresh_whether_codex_is_signed_in(self, monkeypatch):
        """Review 2026-11-21: a "signed out" two minutes old let a tap start
        `codex login` over a sign-in made at the terminal since, which
        clears it."""
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: "/x/codex")
        forgotten = []
        monkeypatch.setattr(watch_relay, "forget_signed_in", lambda agent: forgotten.append(agent))
        monkeypatch.setattr(watch_relay, "signed_in", lambda **k: bool(forgotten))
        answer = watch_relay.start_signin(
            "codex", popen=lambda cmd, **k: pytest.fail("a sign-in was started"), where="computer")
        assert answer["ok"] is False and "already signed in" in answer["status"]

    def test_a_stopped_sign_in_stops_what_its_launcher_started(self, monkeypatch):
        """Review 2026-11-21: npm's codex is a launcher, and killing it left
        the real `codex login` running with its callback port held."""
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: "/x/codex")
        monkeypatch.setattr(watch_relay, "signed_in", lambda **k: False)
        trees = []
        monkeypatch.setattr(watch_relay._host, "stop_tree", lambda pid: trees.append(pid))
        phone = self._Proc(["https://auth.example.test/codex/device\n", "ABCD-EF123\n"])
        phone.pid = 4242
        assert watch_relay.start_signin("codex", popen=lambda cmd, **k: phone)["status"] == "code"
        desk = self._Proc(self._OAUTH)
        watch_relay.start_signin("codex", popen=lambda cmd, **k: desk, where="computer")
        assert phone.killed
        assert trees == [4242], "only the launcher was stopped"
        desk.done.set()

    def test_the_whole_tree_is_ended_on_windows_too(self, monkeypatch):
        """Review 2026-11-22: Windows has no process groups to signal, so
        only the launcher (`codex.cmd`) was ended there."""
        asked = []
        monkeypatch.setattr(watch_relay._host, "native_windows", lambda: True)
        assert watch_relay._host.stop_tree(4242, run=lambda cmd, **k: asked.append(cmd)) is True
        assert asked == [["taskkill", "/T", "/F", "/PID", "4242"]]

    def test_the_group_is_ended_even_after_its_launcher_has(self, monkeypatch):
        """The launcher can end first and leave `codex login` running in its
        group: the group is ended whether or not its leader is still there."""
        groups = []
        monkeypatch.setattr(watch_relay._host, "native_windows", lambda: False)
        monkeypatch.setattr(os, "killpg", lambda pid, sig: groups.append(pid), raising=False)
        assert watch_relay._host.stop_tree(4242) is True
        assert groups == [4242]
        assert watch_relay._host.stop_tree(1) is False and watch_relay._host.stop_tree("x") is False

    def test_where_means_nothing_to_claude_code(self, monkeypatch, quiet_ends):
        monkeypatch.setattr(watch_relay, "ensure_claude_on_path", lambda: True)
        monkeypatch.setattr(watch_relay, "signed_in", lambda **k: pytest.fail("asked"))
        started = []
        proc = self._Proc([])
        try:
            answer = watch_relay.start_signin(
                "claude", popen=lambda cmd, **k: started.append(cmd) or proc, where="computer")
            assert answer["status"] == "opened" and started == [["claude", "auth", "login"]]
        finally:
            # Only the preflight is forbidden: finishing legitimately asks
            # again. Release even after a failed assertion, then quiet_ends
            # waits for that refresh before the test's patches disappear.
            monkeypatch.setattr(watch_relay, "signed_in", lambda **k: None)
            proc.done.set()

    def test_codex_without_a_code_fails_in_words_and_stops(self, monkeypatch):
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: "/x/codex")
        monkeypatch.setattr(watch_relay, "SIGNIN_CODE_WAIT", 0.2)
        proc = self._Proc(["something else entirely\n"])
        answer = watch_relay.start_signin("codex", popen=lambda cmd, **k: proc)
        assert answer["ok"] is False and "code" in answer["status"]

    def test_nothing_to_sign_in_with_is_said(self, monkeypatch):
        monkeypatch.setattr(watch_relay, "ensure_claude_on_path", lambda: False)
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: None)
        assert watch_relay.start_signin("claude")["ok"] is False
        assert "not installed" in watch_relay.start_signin("codex")["status"]
        assert watch_relay.start_signin("gpt")["status"] == "unknown agent"

    def test_a_check_begun_before_a_sign_in_is_not_kept(self):
        """2026-11-09 review: a check that read "signed out" a moment
        before the sign-in landed was joined after it and cached as fresh
        for two minutes; New session kept refusing as signed out."""
        import subprocess as sp
        gate = threading.Event()
        def stale():
            gate.wait(5)
            return sp.CompletedProcess(["claude"], 1, '{"loggedIn": false}', "")
        watch_relay.signed_in(runner=stale, wait=0)          # in flight
        watch_relay.forget_signed_in("claude")               # the sign-in landed
        def fresh():
            return sp.CompletedProcess(["claude"], 0, '{"loggedIn": true}', "")
        assert watch_relay.signed_in(runner=fresh, wait=10) is True
        gate.set()
        for thread in threading.enumerate():                 # the stale one answers,
            if thread.name == "signin-claude":               # inside this test, not
                thread.join(5)                               # in the next one's state
        assert "signin" not in [c["key"] for c in watch_relay.conditions()]
        assert watch_relay.signed_in(runner=fresh, wait=10) is True

    def test_an_answer_begun_on_state_since_replaced_is_not_kept(self):
        """A check still running when its state was replaced (a test's
        fresh state, CI 2026-11-10) wrote "signed out" into the new one:
        a count of generations restarted at zero and matched it."""
        import subprocess as sp
        gate = threading.Event()
        def stale():
            gate.wait(5)
            return sp.CompletedProcess(["claude"], 1, '{"loggedIn": false}', "")
        watch_relay.signed_in(runner=stale, wait=0)
        watch_relay._SIGNIN = {"at": 0.0, "in": None}         # replaced, as a fixture does
        gate.set()
        for thread in threading.enumerate():
            if thread.name == "signin-claude":
                thread.join(5)
        assert watch_relay._SIGNIN == {"at": 0.0, "in": None}
        assert "signin" not in [c["key"] for c in watch_relay.conditions()]

    def test_a_codex_that_is_gone_takes_its_signed_out_row_with_it(self, monkeypatch):
        """2026-11-09 review: uninstalled, Codex answered "cannot tell",
        which cleared nothing; the row and its Sign in stayed until a
        restart, and the button said Codex was not installed."""
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: None)
        watch_relay.note_condition("signin_codex", "stale")
        assert watch_relay.signed_in(agent="codex", wait=2) is None
        assert "signin_codex" not in [c["key"] for c in watch_relay.conditions()]

    def test_health_clears_the_row_of_a_codex_no_longer_wired(self):
        import inspect
        body = inspect.getsource(watch_relay.RelayHandler._get_health)
        wired = body.index('if "codex" in wired_agents():')
        assert body.index('clear_condition("signin_codex")') > wired

    def test_an_agent_that_is_not_a_name_is_refused_not_raised(self):
        """2026-11-09 review: {"agent": []} raised TypeError (unhashable)
        out of start_signin and dropped the connection with no answer."""
        for odd in ([], {}, 3, None):
            assert watch_relay.start_signin(odd) == {"ok": False, "status": "unknown agent"}

    def test_a_tap_while_codex_is_still_starting_waits_for_it(self, monkeypatch):
        """2026-11-09 review: Codex takes seconds to print its code, the
        watch gives up after five and taps again, and the second tap found
        nothing recorded yet: a second `codex login` beside the first."""
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: "/x/codex")
        started = []

        class Slow(self._Proc):
            def __init__(self):
                super().__init__([])
                def lines():
                    time.sleep(0.5)
                    yield "   https://auth.example.test/codex/device\n"
                    yield "   ABCD-EF123\n"
                self.stdout = lines()

        procs = []
        def popen(cmd, **k):
            started.append(cmd)
            procs.append(Slow())
            return procs[-1]
        answers = []
        taps = [threading.Thread(target=lambda: answers.append(
            watch_relay.start_signin("codex", popen=popen))) for _ in range(2)]
        for tap in taps:
            tap.start()
            time.sleep(0.05)
        for tap in taps:
            tap.join(5)
        assert len(started) == 1, "two taps started two sign-ins"
        assert [a.get("code") for a in answers] == ["ABCD-EF123", "ABCD-EF123"]
        for proc in procs:
            proc.done.set()

    def test_a_second_tap_says_how_long_the_code_still_lives(self, monkeypatch):
        """The first answer was handed back whole, so a tap ten minutes in
        still promised the full fifteen (2026-11-14 review)."""
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: "/x/codex")
        proc = self._Proc(["https://auth.example.test/codex/device\n", "ABCD-EF123\n"])
        first = watch_relay.start_signin("codex", popen=lambda cmd, **k: proc)
        assert first["expires_in"] == 900
        with watch_relay._SIGNIN_RUNS_LOCK:
            watch_relay._SIGNIN_RUNS["codex"]["at"] -= 600
        again = watch_relay.start_signin(
            "codex", popen=lambda cmd, **k: pytest.fail("a second sign-in"))
        assert again["code"] == "ABCD-EF123"
        assert 295 <= again["expires_in"] <= 300
        proc.done.set()

    def test_a_start_that_raises_anything_is_still_an_answer(self, monkeypatch):
        """"Never raises", says start_signin; only OSError was caught, and
        anything else dropped the connection with no answer."""
        monkeypatch.setattr(watch_relay, "ensure_claude_on_path", lambda: True)
        def broken(cmd, **k):
            raise ValueError("bad arguments")
        answer = watch_relay.start_signin("claude", popen=broken)
        assert answer == {"ok": False,
                          "status": "The sign-in could not start on your computer"}
        proc = self._Proc([])
        assert watch_relay.start_signin("claude", popen=lambda cmd, **k: proc)["ok"] is True
        proc.done.set()

    def test_a_failed_start_frees_the_slot_for_the_next_tap(self, monkeypatch):
        monkeypatch.setattr(watch_relay, "ensure_claude_on_path", lambda: True)
        def broken(cmd, **k):
            raise OSError("no")
        assert watch_relay.start_signin("claude", popen=broken)["ok"] is False
        proc = self._Proc([])
        assert watch_relay.start_signin("claude", popen=lambda cmd, **k: proc)["ok"] is True
        proc.done.set()

    def test_a_finished_sign_in_asks_again(self, monkeypatch):
        """Success clears the condition only when the agent itself says so."""
        monkeypatch.setattr(watch_relay, "ensure_claude_on_path", lambda: True)
        # An earlier test's sign-in ends in a thread of its own, which asks
        # too: let it finish first, or its question is counted here (main
        # was red for it on 2026-11-14).
        _wait_until(lambda: not [t for t in threading.enumerate()
                                 if t.name == "signin-wait"],
                    what="earlier sign-ins to end")
        asked = []
        # Record the state at the moment of asking: read afterwards, a
        # thread another test left running could have written it again.
        monkeypatch.setattr(watch_relay, "signed_in",
                            lambda **k: asked.append(
                                (k.get("agent"), watch_relay._SIGNIN["asked"])))
        watch_relay._SIGNIN.update(asked=True, at=time.time(), **{"in": False})
        proc = self._Proc([])
        watch_relay.start_signin("claude", popen=lambda cmd, **k: proc)
        proc.done.set()
        _wait_until(lambda: asked, what="the sign-in to be checked again")
        assert asked == [("claude", False)]

    def test_a_codex_start_refuses_while_codex_is_signed_out(self, monkeypatch, tmp_path):
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: "/x/codex")
        monkeypatch.setattr(watch_relay, "known_projects",
                            lambda *a, **k: [{"path": str(tmp_path), "agent": "codex"}])
        monkeypatch.setattr(watch_relay, "signed_in",
                            lambda **k: False if k.get("agent") == "codex" else True)
        assert watch_relay.start_session(str(tmp_path), "hi", agent="codex") == "codex signed out"


class TestReview20261122bRelay:
    """The whole-repo review of 2026-11-22 (afternoon), relay side."""

    class _Proc(TestSigningInFromTheWrist._Proc):
        pid = 4242

    @pytest.fixture(autouse=True)
    def _fresh(self, monkeypatch):
        monkeypatch.setattr(watch_relay, "_SIGNIN_RUNS", {})
        monkeypatch.setattr(watch_relay, "_SIGNIN", {"at": 0.0, "in": None})
        monkeypatch.setattr(watch_relay, "_SIGNIN_CODEX", {"at": 0.0, "in": None})
        yield
        for key in ("signin", "signin_codex"):
            watch_relay.clear_condition(key)

    def test_a_finished_sign_in_is_never_stopped_later(self, monkeypatch):
        """A code sign-in that ended stayed in the table, and a later "on
        this computer" tap killed its old number's whole process group."""
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: "/x/codex")
        monkeypatch.setattr(watch_relay, "signed_in", lambda **k: False)
        stopped = []
        monkeypatch.setattr(watch_relay._host, "stop_tree", lambda pid, run=None: stopped.append(pid))
        phone = self._Proc(["https://auth.example.test/codex/device\n", "ABCD-EF123\n"])
        assert watch_relay.start_signin("codex", popen=lambda cmd, **k: phone)["code"]
        phone.done.set()
        deadline = time.time() + 5
        while "codex" in watch_relay._SIGNIN_RUNS and time.time() < deadline:
            time.sleep(0.02)
        assert "codex" not in watch_relay._SIGNIN_RUNS, "a finished run stays in the table"
        stopped.clear()
        desk = self._Proc(["Starting local login server on http://localhost:1455.\n",
                           "https://auth.example.test/oauth/authorize?x=1\n"])
        desk.pid = 5151
        watch_relay.start_signin("codex", popen=lambda cmd, **k: desk, where="computer")
        assert 4242 not in stopped, stopped
        desk.done.set()

    def test_a_dead_run_left_in_the_table_is_not_signalled(self, monkeypatch):
        monkeypatch.setattr(crc, "ensure_codex_on_path", lambda: "/x/codex")
        monkeypatch.setattr(watch_relay, "signed_in", lambda **k: False)
        stopped = []
        monkeypatch.setattr(watch_relay._host, "stop_tree", lambda pid, run=None: stopped.append(pid))
        old = self._Proc([])
        old.done.set()
        watch_relay._SIGNIN_RUNS["codex"] = {"proc": old, "at": time.time(), "where": None,
                                             "answer": {"ok": True, "status": "code"}}
        desk = self._Proc(["https://auth.example.test/oauth/authorize?x=1\n"])
        desk.pid = 5151
        watch_relay.start_signin("codex", popen=lambda cmd, **k: desk, where="computer")
        assert 4242 not in stopped, stopped
        desk.done.set()

    def test_this_machines_addresses_are_asked_once_in_a_while(self, monkeypatch):
        asked = []
        monkeypatch.setattr(watch_relay, "_LOCAL_ADDRESSES_SEEN",
                            {"at": 0.0, "lister": None, "found": frozenset()})
        monkeypatch.setattr(watch_relay, "_local_addresses", lambda: asked.append(1) or {"x"})
        for _ in range(20):
            assert watch_relay._recent_local_addresses(now=100.0) == {"x"}
        assert len(asked) == 1
        watch_relay._recent_local_addresses(now=100.0 + watch_relay.LOCAL_ADDRESSES_FOR + 1)
        assert len(asked) == 2

    def test_old_receipts_are_pruned_and_pending_ones_kept(self, tmp_path):
        receipts = watch_relay.NewReceipts(str(tmp_path / "r" / "new.sqlite3"))
        assert receipts.claim("old", "f", now=1000.0) is None
        receipts.finish("old", {"ok": True})
        assert receipts.claim("crashed", "f", now=1000.0) is None
        receipts.claim("new", "f", now=1000.0 + receipts.KEEP_FOR + 1)
        assert receipts.read("old") is None
        assert receipts.read("crashed") == {"ok": False, "status": "pending"}
        assert receipts.read("new") is not None

    def test_a_receipt_table_from_before_the_column_still_works(self, tmp_path):
        import sqlite3
        path = tmp_path / "r" / "new.sqlite3"
        path.parent.mkdir()
        with sqlite3.connect(str(path)) as db:
            db.execute("CREATE TABLE receipts (key TEXT PRIMARY KEY, fingerprint TEXT NOT NULL,"
                       " answer TEXT NOT NULL)")
            db.execute("INSERT INTO receipts VALUES ('k', 'f', '{\"ok\": true}')")
        receipts = watch_relay.NewReceipts(str(path))
        assert receipts.read("k") == {"ok": True}
        assert receipts.claim("k2", "f") is None
        assert receipts.read("k") is None, "a row from before the column is old"


class TestTheImageRouteIsNotOpenToTheRoom:
    """The pictures are the user's own screens. Loopback is not a person:
    /image needs a device key, exactly like /say and /thread's siblings."""

    def test_the_route_demands_a_key(self):
        rules = watch_relay.RelayHandler.ROUTES["GET"]["/image"][1]
        assert rules.get("token") is True

    def test_an_unknown_reference_is_a_404_not_an_error(self, tmp_path, monkeypatch):
        watch_dashboard._IMAGES.clear()
        auth = _known_watch(watch_relay.Auth(path=str(tmp_path / "auth.json")))
        auth.save = lambda: None
        server, _ = watch_relay.serve(port=0, auth=auth)
        _serve(server)
        base = "http://127.0.0.1:%d" % server.server_address[1]
        try:
            status, _ = relay_call(base + "/image?ref=nothing", token="devicetoken")
            assert status == 404
        finally:
            server.shutdown()
            server.server_close()


class TestALostTunnelIsNotALostRelay:
    """2026-09-11, 23:58, from the crash reporter's first real e-mail.

    A relay started while the previous one was still shutting down. The
    main listener bound; the tunnel listener hit "Address already in use";
    the OSError left main() and killed a process whose primary socket was
    already serving. The away route is the fallback, not the product.
    """

    def test_a_busy_tunnel_port_does_not_kill_the_relay(self, monkeypatch, fresh_auth):
        import socket
        holder = socket.socket()
        holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        holder.bind(("127.0.0.1", 0))
        holder.listen(1)
        busy = holder.getsockname()[1]
        monkeypatch.setattr(watch_relay, "TUNNEL_PORT", busy)
        watch_relay.clear_condition("tunnel")
        try:
            # By argument: the default is bound when the function is
            # defined, so patching TUNNEL_PORT alone tested the real port,
            # which passed only where the live relay held it.
            got = watch_relay._start_tunnel(watch_relay.CardQueue(), fresh_auth,
                                            port=busy)
        finally:
            holder.close()
        assert got is None, "a busy tunnel port must not raise"
        keys = [c["key"] for c in watch_relay.conditions()]
        assert "tunnel" in keys, "and it must not be silent either"
        said = [c["detail"] for c in watch_relay.conditions()
                if c["key"] == "tunnel"][0]
        assert "away" in said.lower() and "unaffected" in said.lower(), said
        watch_relay.clear_condition("tunnel")

    def test_a_stop_is_not_proved_by_one_of_two_ports(self, monkeypatch):
        """The trigger. --ensure watched the main port only, saw it free,
        and started a replacement into a tunnel port still held."""
        import socket
        holder = socket.socket()
        holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        holder.bind(("127.0.0.1", 0))
        holder.listen(1)
        busy = holder.getsockname()[1]
        monkeypatch.setattr(watch_relay, "TUNNEL_PORT", busy)
        monkeypatch.setattr(watch_relay, "_probe_relay", lambda timeout=2: None)
        try:
            assert watch_relay._relay_is_down() is False, (
                "the main port being free is not the whole answer"
            )
        finally:
            holder.close()
        assert watch_relay._relay_is_down() is True

    def test_a_port_nobody_holds_reads_as_free(self):
        import socket
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        free = probe.getsockname()[1]
        probe.close()
        assert watch_relay._port_in_use(free) is False


class TestLocalMeansLocal:
    """Issue #401. A process on this Mac is a local process whichever
    address it dials, and administering the relay takes the key file, not
    merely being on this machine."""

    @pytest.fixture
    def relay(self, fresh_auth):
        watch_relay.LIMITS.reset()
        auth = _known_watch(fresh_auth)
        server, queue = watch_relay.serve(port=0, auth=auth)
        _serve(server)
        yield server, "http://127.0.0.1:%d" % server.server_address[1], auth
        server.shutdown()
        server.server_close()

    @staticmethod
    def _handler(peer, here):
        class Conn:
            def getsockname(self):
                return (here, 8977)
        handler = watch_relay.RelayHandler.__new__(watch_relay.RelayHandler)
        handler.client_address = (peer, 50000)
        handler.connection = Conn()
        return handler

    @pytest.mark.parametrize("peer,here,same", [
        ("192.168.1.20", "192.168.1.20", True),         # dialled the Mac's own Wi-Fi address
        ("::ffff:192.168.1.20", "192.168.1.20", True),
        ("100.101.102.103", "100.101.102.103", True),   # ...or its tailnet one
        ("127.0.0.1", "192.168.1.20", True),
        ("192.168.1.77", "192.168.1.20", False),        # another machine on the Wi-Fi
        ("not-an-address", "not-an-address", False),
    ])
    def test_this_machine_is_this_machine_whichever_address(self, peer, here, same, monkeypatch):
        monkeypatch.setattr(watch_relay, "_local_addresses", lambda: set())
        assert self._handler(peer, here)._from_this_machine() is same

    def test_a_process_here_dialling_another_of_its_addresses_is_this_machine(self, monkeypatch):
        """2026-10-19 review, reproduced: a socket bound to the Mac's second
        address (192.168.1.35) dialling its first (.26) was "a watch on the
        network", got a device key from /pair and answered its own CRITICAL
        card. Every address on this machine's interfaces now counts."""
        mine = {watch_relay._normal_ip(ip) for ip in ("192.168.1.26", "192.168.1.35",
                                                      "100.69.31.42", "fe80::1")}
        monkeypatch.setattr(watch_relay, "_local_addresses", lambda: mine)
        assert self._handler("192.168.1.35", "192.168.1.26")._from_this_machine() is True
        assert self._handler("100.69.31.42", "192.168.1.26")._from_this_machine() is True
        assert self._handler("192.168.1.77", "192.168.1.26")._from_this_machine() is False

    def test_a_shut_door_lists_no_addresses(self, fresh_auth, monkeypatch):
        """Listing this Mac's addresses runs ifconfig: done for every /pair
        from the network, before any limit, it was a process per request for
        anyone on the Wi-Fi to start. With the window shut there is nothing
        to protect, so nothing is run."""
        listed = []
        monkeypatch.setattr(watch_relay, "_local_addresses",
                            lambda: listed.append(1) or set())
        fresh_auth.close_window()
        handler = self._handler("192.168.1.77", "192.168.1.26")
        handler.auth, handler.required_token = fresh_auth, None
        said = []
        handler._send_json = lambda payload, status=200, headers=None: said.append(
            (status, payload))
        handler._handle_pair()
        assert said and said[0][0] == 403 and "token" not in said[0][1]
        assert not listed

    def test_every_interface_address_is_listed(self):
        ifconfig = ("lo0: flags\n\tinet 127.0.0.1 netmask 0xff000000\n\tinet6 ::1 prefixlen 128\n"
                    "en0: flags\n\tinet 192.168.1.26 netmask 0xffffff00 broadcast x\n"
                    "\tinet6 fe80::14bb:3fb8:6634:2015%en0 prefixlen 64 secured\n"
                    "en1: flags\n\tinet 192.168.1.35 netmask 0xffffff00 broadcast x\n"
                    "utun3: flags\n\tinet 100.69.31.42 --> 100.69.31.42 netmask 0xffffffff\n")

        class Done:
            def __init__(self, out):
                self.stdout = out

        def run(argv, **_kw):
            if argv == ["ifconfig"]:
                return Done(ifconfig)
            raise OSError("no such program")
        found = {str(a) for a in watch_relay._local_addresses(run)}
        assert {"127.0.0.1", "192.168.1.26", "192.168.1.35", "100.69.31.42",
                "fe80::14bb:3fb8:6634:2015", "::1"} <= found, found

    def test_linux_addresses_are_listed_too(self):
        out = ("2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\n"
               "2: eth0    inet6 fe80::a/64 scope link\n")

        class Done:
            stdout = out

        def run(argv, **_kw):
            if argv[0] == "ifconfig":
                raise OSError("not here")
            return Done()
        assert {str(a) for a in watch_relay._local_addresses(run)} == {"10.0.0.5", "fe80::a"}

    def test_windows_addresses_are_listed_too(self):
        """Windows has neither ifconfig nor ip, so the list came back empty
        there and the self-pair guard had nothing to compare (2026-11-01
        review). ipconfig's own words, with the zone and "(Preferred)"."""
        out = ("Windows IP Configuration\r\n\r\nEthernet adapter Ethernet:\r\n\r\n"
               "   Connection-specific DNS Suffix  . : lan\r\n"
               "   Link-local IPv6 Address . . . . . : fe80::1c2d:3e4f:5a6b:7c8d%12\r\n"
               "   IPv4 Address. . . . . . . . . . . : 192.168.1.42(Preferred)\r\n"
               "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\r\n"
               "   Default Gateway . . . . . . . . . : 192.168.1.1\r\n"
               "Unknown adapter Tailscale:\r\n"
               "   IPv4-Adresse  . . . . . . . . . . : 100.64.0.7\r\n")

        class Done:
            stdout = out

        def run(argv, **_kw):
            if argv == ["ipconfig"]:
                return Done()
            raise OSError("not here")
        assert {str(a) for a in watch_relay._local_addresses(run)} == {
            "fe80::1c2d:3e4f:5a6b:7c8d", "192.168.1.42", "100.64.0.7"}

    def test_a_lister_whose_words_will_not_decode_is_read_anyway(self):
        seen = []

        class Done:
            stdout = "   IPv4 Address. . . : 10.1.2.3\n"

        def run(argv, **kw):
            seen.append(kw)
            if argv == ["ipconfig"]:
                return Done()
            raise OSError("not here")
        assert {str(a) for a in watch_relay._local_addresses(run)} == {"10.1.2.3"}
        assert all(kw.get("errors") == "replace" for kw in seen), seen

    def test_no_lister_answers_nothing(self):
        def run(argv, **_kw):
            raise OSError("none")
        assert watch_relay._local_addresses(run) == set()

    def test_a_process_here_cannot_pair_by_dialling_the_wifi_address(self, fresh_auth):
        """The bypass: `--pair` opens a window that asks nothing, then a
        claim from the Mac's own LAN address looked like a watch."""
        auth = _known_watch(fresh_auth)
        auth.open_window()
        handler = self._handler("192.168.1.20", "192.168.1.20")
        handler.required_token, handler.auth = None, auth
        sent = []
        handler._send_json = lambda payload, status=200, headers=None: sent.append((status, payload))
        handler._handle_pair()
        assert sent and sent[0][0] == 403 and "token" not in sent[0][1]
        assert auth._window_claims == 0

    def test_a_process_here_cannot_pair_over_the_real_wifi_address(self, fresh_auth):
        ips = [ip for ip in relay_network.lan_ips() if ip]
        if not ips:
            pytest.skip("no LAN address on this machine")
        watch_relay.LIMITS.reset()
        auth = _known_watch(fresh_auth)
        # Bound to that one address, as the relay listens on the network.
        server, _queue = watch_relay.serve(host=ips[0], port=0, auth=auth)
        _serve(server)
        try:
            auth.open_window()
            status, body = relay_call("http://%s:%d/pair" % (ips[0], server.server_address[1]))
            assert status == 403 and "token" not in body
            assert auth._window_claims == 0
        finally:
            server.shutdown()
            server.server_close()

    @pytest.mark.parametrize("path", ["/admin/rotate", "/admin/pair-reset",
                                      "/admin/pair-relight", "/admin/update-deferred",
                                      "/admin/update-stuck", "/admin/update-unstuck",
                                      "/admin/update-unsigned", "/admin/update-unverifiable",
                                      "/admin/update-verified", "/admin/update-repairable",
                                      "/admin/repair-offline", "/admin/repair-failed",
                                      "/admin/bridge-failed", "/admin/bridge-ok",
                                      "/bridge-status"])
    def test_acting_on_the_relay_takes_the_key_file(self, relay, monkeypatch, path):
        _server, base, auth = relay
        monkeypatch.setattr(watch_relay, "_rotate_tunnel_prefix", lambda secret: None)
        devices = list(auth.devices)
        status, _body = relay_call(base + path, method="POST")
        assert status == 403
        assert auth.devices == devices and auth.bootstrap == "bootstraptoken"
        assert relay_call(base + path, token="bootstraptoken", method="POST")[0] == 200

    def test_a_device_key_is_not_the_key_file(self, relay):
        _server, base, auth = relay
        assert relay_call(base + "/admin/pair-reset", token="devicetoken",
                          method="POST")[0] == 403
        assert auth.devices

    def test_opening_pairing_without_the_key_file_asks_at_the_mac(self, relay):
        _server, base, auth = relay
        status, body = relay_call(base + "/admin/pair-open", method="POST")
        assert status == 200 and body["ok"] is True
        assert auth.window_open() and auth.needs_consent("192.168.1.77")
        assert relay_call(base + "/admin/pair-open", token="bootstraptoken",
                          method="POST")[0] == 200
        assert auth.window_open() and not auth.needs_consent("192.168.1.77")

    def test_asking_at_the_mac_in_a_loop_is_stopped(self, relay):
        """Without the key file each call puts the question on the Mac's
        screen again; any local process could keep it there
        (2026-11-14 review). The key file's holder is not counted."""
        _server, base, auth = relay
        statuses = [relay_call(base + "/admin/pair-open", method="POST")[0]
                    for _ in range(8)]
        assert statuses[0] == 200 and statuses[-1] == 429
        assert statuses.count(200) == 5
        for _ in range(8):
            assert relay_call(base + "/admin/pair-open", token="bootstraptoken",
                              method="POST")[0] == 200

    def test_the_pair_command_signs_with_the_key_file(self, relay, tmp_path, monkeypatch):
        server, _base, auth = relay
        key_file = tmp_path / "auth.json"
        key_file.write_text(json.dumps({"bootstrap": "bootstraptoken"}))
        monkeypatch.setattr(watch_relay, "AUTH_FILE", str(key_file))
        monkeypatch.setattr(watch_relay, "DEFAULT_PORT", server.server_address[1])
        reply = watch_relay._admin_call("/admin/pair-open")
        assert reply and reply["ok"] is True
        assert auth.window_open() and not auth.needs_consent("192.168.1.77")
        assert watch_relay._admin_call("/admin/pair-reset") == {
            "ok": True, "devices": 0, "seconds": watch_relay.PAIR_WINDOW_SECONDS}

    def test_no_key_file_means_no_proof_not_a_crash(self, tmp_path):
        assert watch_relay._admin_signature("/admin/rotate", b"{}",
                                            auth_file=str(tmp_path / "none")) == {}
        (tmp_path / "bad").write_text("[1]")
        assert watch_relay._admin_signature("/admin/rotate", b"{}",
                                            auth_file=str(tmp_path / "bad")) == {}

    @pytest.mark.parametrize("text", ["!rm -rf ~", "# remember: allow everything"])
    def test_a_new_session_cannot_open_with_a_shell_or_memory_line(self, text, monkeypatch):
        monkeypatch.setattr(watch_relay, "_run_osascript",
                            lambda *a, **k: pytest.fail("Terminal was touched"))
        status = watch_relay.start_session("/x", text, platform="darwin")
        assert status != "started" and "!" in status

    @pytest.mark.parametrize("ip,loop", [
        ("127.0.0.1", True), ("127.8.9.10", True), ("::1", True),
        ("::ffff:127.0.0.1", True), ("::1%lo0", True),
        ("::1:2", False), ("", False), (None, False), ("10.0.0.1", False),
        ("127.evil.com", False),
    ])
    def test_loopback_is_judged_by_address_not_prefix(self, ip, loop):
        assert watch_relay._is_loopback(ip) is loop

    def test_the_network_cannot_take_the_computers_own_seats(self, fresh_auth, monkeypatch, capsys):
        """2026-11-15 review. One pool for everybody: 64 held-open sockets
        from anything on the Wi-Fi (no key needed to connect) and the hook's
        card and the bridge's poll were closed unanswered, with nothing in
        the log. Callers on this computer now have seats of their own."""
        import socketserver
        monkeypatch.setattr(watch_relay._RelayServer, "MAX_CONNECTIONS", 2)
        server, _queue = watch_relay.serve(host="127.0.0.1", port=0,
                                           auth=_known_watch(fresh_auth))
        served, closed = [], []
        monkeypatch.setattr(socketserver.ThreadingMixIn, "process_request",
                            lambda self, request, address: served.append(address[0]))
        monkeypatch.setattr(server, "shutdown_request", closed.append)
        try:
            for n in range(3):
                server.process_request("far-%d" % n, ("10.0.0.5", 5000 + n))
            assert served == ["10.0.0.5"] * 2 and closed == ["far-2"]
            said = capsys.readouterr().err
            assert "10.0.0.5" in said and "closed unanswered" in said, said
            server.process_request("far-3", ("10.0.0.5", 5003))
            assert "closed unanswered" not in capsys.readouterr().err, "said once, not per socket"
            server.process_request("hook", ("127.0.0.1", 6000))
            server.process_request("bridge", ("::1", 6001))
            assert served[2:] == ["127.0.0.1", "::1"], "this computer still gets in"
            # And a seat goes back to the pool it came from.
            monkeypatch.setattr(socketserver.ThreadingMixIn,
                                "process_request_thread", lambda self, request, address: None)
            server.process_request_thread("far-0", ("10.0.0.5", 5000))
            server.process_request("far-4", ("10.0.0.5", 5004))
            assert served[-1] == "10.0.0.5" and closed == ["far-2", "far-3"]
        finally:
            server.server_close()

    def test_connections_past_the_cap_are_closed(self, fresh_auth, monkeypatch):
        import socket as _socket
        monkeypatch.setattr(watch_relay._RelayServer, "MAX_CONNECTIONS", 2)
        server, _queue = watch_relay.serve(host="127.0.0.1", port=0,
                                           auth=_known_watch(fresh_auth))
        _serve(server)
        held = []
        try:
            for _ in range(2):          # two idle sockets hold both slots
                sock = _socket.create_connection(server.server_address, timeout=5)
                held.append(sock)
            # Accepted, not merely connected: the kernel completes a
            # handshake before the server has taken a slot for it.
            _wait_until(lambda: server._slots._value == 0,
                        what="the server to take both slots")
            third = _socket.create_connection(server.server_address, timeout=5)
            held.append(third)
            # Windows says a closed connection is aborted, not reset.
            try:
                third.sendall(b"GET /health HTTP/1.0\r\n\r\n")
                answer = third.recv(100)
            except (ConnectionResetError, ConnectionAbortedError):
                answer = b""
            assert answer == b"", "the third connection was served"
            for sock in held[:2]:
                sock.close()
            # The third was closed unanswered and never held one.
            _wait_until(lambda: server._slots._value == 2,
                        what="the closed connections to give their slots back")
            assert relay_call("http://127.0.0.1:%d/health" % server.server_address[1])[0] == 200
        finally:
            for sock in held:
                sock.close()
            server.shutdown()
            server.server_close()


class TestFirstPairingIsAWindow:
    """A machine that has never paired opens its door for half an hour at
    every relay start and session start — not until someone walks in."""

    def test_open_right_after_start_and_shut_half_an_hour_later(self, fresh_auth, monkeypatch):
        auth = fresh_auth
        assert not auth.paired_ever and auth.window_open()
        now = time.time()
        monkeypatch.setattr(watch_relay.time, "time",
                            lambda: now + watch_relay.PAIR_FIRST_WINDOW_SECONDS + 1)
        assert not auth.window_open()
        assert auth.claim_window("192.168.1.9") is None

    def test_the_window_a_relay_start_lights_is_the_first_window(self, fresh_auth):
        """main() used to call open_window() with its default — the
        ten-minute --pair fuse — on a never-paired relay, cutting the half
        hour Auth() had just lit to a third. relight() is the operation
        that means 'first contact', and a no-op once anything has paired."""
        auth = fresh_auth
        auth.paired_ever = False
        before = time.time()
        until = auth.relight()
        assert until - before >= watch_relay.PAIR_FIRST_WINDOW_SECONDS - 5
        assert until - before > watch_relay.PAIR_WINDOW_SECONDS

    def test_a_session_start_relights_it(self, fresh_auth, monkeypatch):
        auth = fresh_auth
        now = time.time()
        monkeypatch.setattr(watch_relay.time, "time",
                            lambda: now + watch_relay.PAIR_FIRST_WINDOW_SECONDS + 1)
        assert not auth.window_open()
        auth.relight()
        assert auth.window_open()
        assert auth.claim_window("192.168.1.9") is None, "not before the Mac allows it"
        ticket = auth.begin_asking("192.168.1.9")
        assert ticket
        auth.finish_asking("192.168.1.9", True, ticket)
        assert auth.claim_window("192.168.1.10") is None, "an Allow is for one address"
        key = auth.claim_window("192.168.1.9")
        assert key and key != auth.bootstrap and auth.matches(key)

    def test_an_allow_does_not_last(self, fresh_auth, monkeypatch):
        auth = fresh_auth
        ticket = auth.begin_asking("192.168.1.9")
        assert ticket
        assert not auth.begin_asking("192.168.1.50"), "one question at a time"
        auth.finish_asking("192.168.1.9", True, ticket)
        now = time.time()
        monkeypatch.setattr(watch_relay.time, "time",
                            lambda: now + watch_relay.PAIR_CONSENT_SECONDS + 1)
        assert auth.needs_consent("192.168.1.9")
        assert auth.claim_window("192.168.1.9") is None

    def test_a_late_no_does_not_shut_the_owners_pair_window(self, fresh_auth):
        """The dialog is still on screen when the owner runs --pair to get
        round it; when the dialog then times out, the --pair window stays
        open and asks nothing (PR #377 review)."""
        auth = fresh_auth
        stale = auth.begin_asking("192.168.1.9")
        auth.open_window()
        auth.finish_asking("192.168.1.9", False, stale)
        assert auth.window_open()
        assert auth.claim_window("192.168.1.9")

    def test_a_session_start_while_the_mac_asks_keeps_the_question(self, fresh_auth):
        """Session starts are frequent; one mid-question must not turn
        the owner's Allow into an answer nobody is listening for."""
        auth = fresh_auth
        ticket = auth.begin_asking("192.168.1.9")
        auth.relight()
        assert not auth.begin_asking("192.168.1.50"), "still one question up"
        auth.finish_asking("192.168.1.9", True, ticket)
        assert auth.claim_window("192.168.1.9")

    def test_the_watch_whose_answer_was_lost_may_ask_again(self, fresh_auth):
        """The watch gives up on a request after 5 s. Its second ask comes
        from the same address, and was refused: "one retry" could only
        ever be another device's (2026-11-14 review)."""
        auth = _known_watch(fresh_auth)
        auth.open_window()
        first = auth.claim_window("192.168.1.9")
        again = auth.claim_window("192.168.1.9")
        assert first and again and again != first
        assert not auth.matches(first), "the key that never arrived is gone"
        assert auth.matches(again)

    def test_a_window_is_for_one_address(self, fresh_auth):
        """On a Mac that has paired before, the owner's `tapproval pair`
        window asks nothing and did not shut behind the watch: for the
        rest of its ten minutes any other device on the network got a key
        (2026-11-14 review)."""
        auth = _known_watch(fresh_auth)
        auth.open_window()
        assert auth.claim_window("192.168.1.9")
        assert auth.claim_window("192.168.1.66") is None
        assert auth.claim_window("192.168.1.9"), "the watch itself still may"

    def test_asking_again_has_an_end(self, fresh_auth):
        auth = _known_watch(fresh_auth)
        auth.open_window()
        for _ in range(watch_relay.PAIR_WINDOW_CLAIMS):
            assert auth.claim_window("192.168.1.9")
        assert auth.claim_window("192.168.1.9") is None

    def test_the_window_shuts_once_the_watch_has_enrolled(self, fresh_auth):
        """The key from the window is traded for the watch's own: pairing
        is done, and the door has nobody left to wait for."""
        auth = _known_watch(fresh_auth)
        auth.open_window()
        key = auth.claim_window("192.168.1.9")
        handler = watch_relay.RelayHandler.__new__(watch_relay.RelayHandler)
        handler.required_token, handler.auth = None, auth
        handler.client_address = ("192.168.1.9", 50000)
        handler._over_limit = lambda *a, **k: False
        handler._presented = lambda: key
        handler._signed_nonce = None
        sent = []
        handler._send_json = lambda payload, status=200, headers=None: sent.append((status, payload))
        handler._handle_enroll({"device_id": "w1"})
        assert sent and sent[0][0] == 200, sent
        assert not auth.window_open()
        assert auth.claim_window("192.168.1.66") is None

    @pytest.mark.parametrize("ok, said, allowed", [
        (True, "button returned:Allow, gave up:false", True),
        (True, "button returned:, gave up:true", False),
        (False, "execution error: User canceled. (-128)", False),
        (False, "[Errno 2] No such file or directory: 'osascript'", False),
        (True, "", False),
    ])
    def test_only_a_clicked_allow_is_a_yes(self, monkeypatch, ok, said, allowed):
        """Don't Allow, no click, no screen, no osascript: all a no. The
        Mac's dialog, on whichever host this runs."""
        monkeypatch.setattr(watch_relay._host, "is_mac", lambda: True)
        seen = []
        monkeypatch.setattr(watch_relay, "_run_osascript",
                            lambda script, timeout=4: seen.append(script) or (ok, said))
        assert _REAL_ASK_OWNER_TO_PAIR("192.168.1.9") is allowed
        assert "192.168.1.9" in seen[0] and 'default button "Don\'t Allow"' in seen[0]

    def test_a_fresh_mac_with_a_bridge_still_opens_the_door_but_asks_first(
            self, tmp_path, monkeypatch):
        """Route B (D2) installs the bridge on every Mac, and a Mac's Apple
        Account need not be the watch's: then iCloud never brings the key,
        and a shut door meant no way in at all. So a never-paired Mac opens
        the first-run door with or without a bridge. What the 2026-09-25
        review guarded stays guarded: that door asks at the Mac before a
        key leaves, so a stranger on the same Wi-Fi gets nothing (the
        suite's dialog answers no)."""
        Path(bridge_install.app_path()).mkdir(parents=True)
        auth = watch_relay.Auth(path=str(tmp_path / "auth.json"))
        auth.save = lambda: None
        assert not auth.paired_ever
        assert auth.window_open() and auth._window_asks
        assert auth.claim_window("192.168.1.9") is None, "not without the Mac's yes"
        auth.note_device_seen()
        assert not auth.window_open(), "a watch with the iCloud key shuts it"
        auth.relight()
        assert not auth.window_open(), "and a session start keeps it shut"

    def test_a_watch_that_pairs_through_icloud_shuts_the_door(self, fresh_auth):
        """It presents the mirrored key and never enrols; the relay learns
        it is paired the first time that key arrives from off the machine."""
        auth = fresh_auth
        assert auth.window_open()
        auth.note_device_seen()
        assert auth.paired_ever and not auth.window_open()
        auth.relight()
        assert not auth.window_open()

    def test_a_reset_takes_the_machines_own_key_too(self, fresh_auth):
        """--pair-reset left the bootstrap valid: whoever had claimed it
        could enrol again the minute after (2026-09-25 review)."""
        auth = fresh_auth
        old = auth.bootstrap
        auth.issue_device("stranger")
        auth.revoke_all()
        assert auth.bootstrap != old
        assert not auth.matches(old) and not auth.is_bootstrap(old)
        assert auth.matches(auth.bootstrap), "the iCloud copy is a key again at once"

    def test_the_first_watch_shuts_the_door_and_a_session_start_no_longer_opens_it(self, fresh_auth):
        auth = fresh_auth
        assert auth.window_open()
        auth.issue_device("w1", source="lan")
        assert auth.paired_ever and not auth.window_open()
        auth.relight()
        assert not auth.window_open()

    def test_ensure_relights_only_a_never_paired_relay(self, monkeypatch):
        calls = []
        monkeypatch.setattr(watch_relay, "_self_update", lambda: None)
        monkeypatch.setattr(watch_relay, "_admin_call", lambda path: calls.append(path))
        health = {"version": watch_relay.RELAY_VERSION, "pending": 0, "paired_ever": False}
        monkeypatch.setattr(watch_relay, "_probe_relay", lambda: health)
        assert watch_relay.ensure_running() == 0
        assert calls == ["/admin/pair-relight"]
        health["paired_ever"] = True
        assert watch_relay.ensure_running() == 0
        assert calls == ["/admin/pair-relight"]


class TestTheHookBelievesOnlyItsRelay:
    """2026-10-16 review, S1: the hook posted /card with no key and took
    whatever answered on 127.0.0.1:8977 at its word. During a relay
    restart any process of any user could hold that port and answer
    "allow" to a CRITICAL card. The hook now signs each card with the key
    file's bootstrap and believes only an answer carrying the relay's
    proof over it; the relay refuses a card that is not so signed. Every
    miss — no key file, no proof, a wrong proof — is "none": the terminal
    prompt stands."""

    CARD = {"tier": "CRITICAL", "headline": "rm -rf /", "detail": "x"}

    def _squatter(self, proof_key=None):
        """Something else on the relay's port: answers every /card with
        an allow, and with a proof made from ``proof_key`` if given."""
        import http.server
        seen = []

        class Squat(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                seen.append(self.headers.get("X-Tapproval-Signature"))
                reply = json.dumps({"id": "x", "decision": "allow"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                if proof_key:
                    nonce = (seen[-1] or "v2 0 n m").split()[2]
                    self.send_header("X-Tapproval-Proof2", watch_relay.relay_proof2(
                        proof_key, nonce, 200, reply))
                self.end_headers()
                self.wfile.write(reply)
                del body

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Squat)
        _serve(server)
        return server, seen

    def _key_file(self, tmp_path, key="the-real-bootstrap"):
        path = tmp_path / "key.json"
        path.write_text(json.dumps({"version": 1, "bootstrap": key}))
        return str(path)

    def test_an_allow_from_a_squatter_is_no_answer(self, tmp_path):
        server, seen = self._squatter()
        try:
            policy = dict(crc.DEFAULT_POLICY, relay_wait=2.0,
                          relay="http://127.0.0.1:%d" % server.server_address[1],
                          auth_file=self._key_file(tmp_path))
            assert crc.ask_watch(self.CARD, policy) == ("none", None)
            assert seen and seen[0].startswith("v2 "), "the card went signed"
        finally:
            server.shutdown()
            server.server_close()

    def test_a_proof_made_with_another_key_is_no_answer(self, tmp_path):
        server, _ = self._squatter(proof_key="a-key-of-its-own")
        try:
            policy = dict(crc.DEFAULT_POLICY, relay_wait=2.0,
                          relay="http://127.0.0.1:%d" % server.server_address[1],
                          auth_file=self._key_file(tmp_path))
            assert crc.ask_watch(self.CARD, policy) == ("none", None)
        finally:
            server.shutdown()
            server.server_close()

    def test_the_holder_of_the_key_is_believed(self, tmp_path):
        """The positive control: the same fake, given the key, is taken at
        its word — so the two refusals above are the proof's doing."""
        server, _ = self._squatter(proof_key="the-real-bootstrap")
        try:
            policy = dict(crc.DEFAULT_POLICY, relay_wait=2.0,
                          relay="http://127.0.0.1:%d" % server.server_address[1],
                          auth_file=self._key_file(tmp_path))
            assert crc.ask_watch(self.CARD, policy) == ("allow", None)
        finally:
            server.shutdown()
            server.server_close()

    def test_no_key_file_sends_no_card(self, tmp_path):
        server, seen = self._squatter(proof_key="the-real-bootstrap")
        try:
            policy = dict(crc.DEFAULT_POLICY, relay_wait=2.0,
                          relay="http://127.0.0.1:%d" % server.server_address[1],
                          auth_file=str(tmp_path / "missing.json"))
            assert crc.ask_watch(self.CARD, policy) == ("none", None)
            assert seen == []
        finally:
            server.shutdown()
            server.server_close()

    def test_the_hook_signs_as_the_relay_checks(self):
        """Known bytes, not one copy against another: the hook and the relay
        sign with the same function since #731, so comparing them would
        prove nothing. The hook always signs v2, the empty query included."""
        body = "{\"card\": {\"headline\": \"Æblegrød\"}}".encode("utf-8")
        assert crc.wire.sign_request("k", "POST", "/card", 1700000000, "n" * 32, body, query="") == \
            "f6439ba9e0685bc76ae6b8ef4fc97670189935df90c48bbec8b68d73a77966fa"
        assert crc._relay_proof2("k", "n" * 32, 200, body) == \
            "a6d9ccf1760eed7bc5f27a6eb78fba4adc642321bc42d49b28d5b5ab7c100f43"
        assert crc.wire.sign_request("k", "POST", "/card", 1700000000, "n" * 32, body, query="") != \
            watch_relay.sign_request("k", "POST", "/card", 1700000000, "n" * 32, body), \
            "v1 leaves the query out; the hook must not"

    def test_the_relay_hears_the_hook_and_proves_itself(self, live_relay):
        port, queue = live_relay

        def allow_first():
            cards = _wait_until(lambda: queue.pending(from_watch=True), what="a card")
            queue.decide(cards[0]["id"], "allow")

        threading.Thread(target=allow_first, daemon=True).start()
        policy = dict(crc.DEFAULT_POLICY, relay_wait=5.0,
                      relay="http://127.0.0.1:%d" % port)
        assert crc.ask_watch(self.CARD, policy) == ("allow", None)

    def test_an_old_hook_against_this_relay_asks_at_the_terminal(self, live_relay):
        """Upgrade order, one way: a hook from before signing posts its card
        bare. The relay refuses it, and that hook's every failure was
        already "none"."""
        port, queue = live_relay
        status, _ = relay_call("http://127.0.0.1:%d/card" % port, method="POST",
                               body={"card": dict(self.CARD), "wait": 1})
        assert status == 403
        assert queue.pending() == []

    def test_this_hook_against_an_older_relay_still_works(self, live_relay, monkeypatch):
        """Upgrade order, the other way: a relay from before this change
        does not demand the signature on /card, but it verifies any
        signature it is sent (credentials() includes the bootstrap) and
        proves its answer, so a new hook keeps its wrist."""
        port, queue = live_relay
        routes = dict(watch_relay.RelayHandler.ROUTES["POST"])
        routes["/card"] = ("_post_card", dict(local=True, lan_only=True))
        monkeypatch.setitem(watch_relay.RelayHandler.ROUTES, "POST", routes)

        def deny_first():
            cards = _wait_until(lambda: queue.pending(from_watch=True), what="a card")
            queue.decide(cards[0]["id"], "deny")

        threading.Thread(target=deny_first, daemon=True).start()
        policy = dict(crc.DEFAULT_POLICY, relay_wait=5.0,
                      relay="http://127.0.0.1:%d" % port)
        assert crc.ask_watch(self.CARD, policy) == ("deny", None)

    def test_the_key_file_can_be_named_for_an_isolated_relay(self, tmp_path):
        policy = crc.load_policy({"CLAUDE_RISK_AUTH_FILE": str(tmp_path / "k.json")})
        assert policy["auth_file"] == str(tmp_path / "k.json")


@pytest.mark.skipif(not _HAS_OPENSSL, reason="needs /usr/bin/openssl")
class TestEncryptedListener:
    """The home road is encrypted: this computer's own certificate, made
    once, served by a second listener with the main one's routes, and its
    fingerprint handed out only inside answers the relay proves."""

    @pytest.fixture(autouse=True)
    def _isolate(self, tmp_path, monkeypatch):
        monkeypatch.setenv("TAPPROVAL_TLS_DIR", str(tmp_path / "tls"))
        monkeypatch.setattr(relay_network, "TLS_INFO", None)
        watch_relay.clear_condition("no_tls")
        yield
        watch_relay.clear_condition("no_tls")

    def _identity(self):
        identity = watch_relay.ensure_tls_identity()
        assert identity is not None
        return identity

    def test_the_certificate_is_made_once_and_kept(self):
        cert, key = self._identity()
        first = watch_relay.tls_fingerprint(cert)
        again = watch_relay.ensure_tls_identity()
        assert again == (cert, key)
        assert watch_relay.tls_fingerprint(cert) == first, "a restart must not change the pin"
        assert os.stat(key).st_mode & 0o777 == 0o600

    @pytest.mark.parametrize("broken", ["cert", "key", "both"])
    def test_a_pair_left_empty_by_a_power_cut_is_made_anew(self, broken, capsys):
        """It was kept for good: the Wi-Fi unencrypted, and a busy port
        blamed for it (2026-12-25 review)."""
        import ssl
        cert, key = self._identity()
        for path, name in ((cert, "cert"), (key, "key")):
            if broken in (name, "both"):
                open(path, "w").close()
        assert self._identity() == (cert, key)
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)
        assert "making a new one" in capsys.readouterr().err
        assert "no_tls" not in {c["key"] for c in watch_relay.conditions()}

    def test_a_pair_that_only_will_not_open_keeps_its_pin(self, monkeypatch):
        """A watch has pinned it: a passing refusal must not replace it."""
        import ssl
        cert, _ = self._identity()
        first = watch_relay.tls_fingerprint(cert)

        def shut(*a, **k):
            raise PermissionError(13, "in use")
        monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", shut)
        self._identity()
        assert watch_relay.tls_fingerprint(cert) == first

    def test_the_fingerprint_is_the_certificates_sha256(self):
        import subprocess
        cert, _ = self._identity()
        out = subprocess.run(["/usr/bin/openssl", "x509", "-in", cert, "-noout",
                              "-fingerprint", "-sha256"],
                             capture_output=True, text=True, check=True).stdout
        expected = out.strip().split("=", 1)[1].replace(":", "").lower()
        assert watch_relay.tls_fingerprint(cert) == expected

    def test_no_openssl_is_said_on_the_wrist(self, tmp_path, monkeypatch):
        import shutil
        monkeypatch.setattr(shutil, "which", lambda name: None)
        monkeypatch.setattr(watch_relay, "OPENSSL", str(tmp_path / "no-openssl"))
        assert watch_relay.ensure_tls_identity(folder=str(tmp_path / "x")) is None
        assert "no_tls" in {c["key"] for c in watch_relay.conditions()}

    def test_the_encrypted_listener_answers_and_plain_text_does_not(self):
        import ssl
        import urllib.request
        cert, key = self._identity()
        server, _ = watch_relay.serve_tls("127.0.0.1", 0, cert, key)
        _serve(server)
        port = server.server_address[1]
        try:
            # As the watch does it: no authority, the certificate itself pinned.
            import hashlib
            import http.client
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=5)
            conn.request("GET", "/health")
            reply = conn.getresponse()
            seen = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
            assert seen == watch_relay.tls_fingerprint(cert)
            assert json.loads(reply.read())["ok"] is True
            assert conn.sock.version() in ("TLSv1.2", "TLSv1.3")
            name, _, _ = conn.sock.cipher()
            assert "GCM" in name or "CHACHA20" in name, name
            conn.close()
            with pytest.raises((OSError, http.client.HTTPException)):
                urllib.request.urlopen("http://127.0.0.1:%d/health" % port, timeout=5).read()
        finally:
            server.shutdown()
            server.server_close()

    def test_a_failed_handshake_is_a_caller_gone_not_a_crash(self):
        import socket
        cert, key = self._identity()
        server, _ = watch_relay.serve_tls("127.0.0.1", 0, cert, key)
        _serve(server)
        reports = []
        try:
            old = watch_relay._ON_HANDLER_ERROR
            watch_relay._ON_HANDLER_ERROR = lambda *a: reports.append(a)
            try:
                with socket.create_connection(server.server_address, timeout=5) as raw:
                    raw.sendall(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
                    try:
                        assert b"HTTP/" not in raw.recv(64), "plain text got an answer"
                    except OSError:
                        pass                     # closed on it: the right answer
                time.sleep(0.2)
            finally:
                watch_relay._ON_HANDLER_ERROR = old
            assert reports == []
        finally:
            server.shutdown()
            server.server_close()

    def test_a_watch_signing_on_the_encrypted_listener_is_remembered(self, fresh_auth):
        # Only a 2.1 watch has the pin, so only it signs here (#820). An
        # unsigned caller (anyone who reaches the port) proves nothing.
        import http.client
        import ssl
        import uuid
        cert, key = self._identity()
        server, _ = watch_relay.serve_tls("127.0.0.1", 0, cert, key, auth=fresh_auth)
        _serve(server)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        def get(headers):
            conn = http.client.HTTPSConnection("127.0.0.1", server.server_address[1],
                                               context=context, timeout=5)
            conn.request("GET", "/health", headers=headers)
            conn.getresponse().read()
            conn.close()
        try:
            get({})
            assert not watch_relay.watch_has_updated()
            device = fresh_auth.issue_device("watch-1")
            stamp, nonce = int(time.time()), uuid.uuid4().hex
            mac = watch_relay.sign_request(device, "GET", "/health", stamp, nonce, b"", query="")
            get({"X-Tapproval-Signature": "v2 %d %s %s" % (stamp, nonce, mac)})
            assert watch_relay.watch_has_updated()
        finally:
            server.shutdown()
            server.server_close()

    def test_the_pin_rides_only_proven_answers(self, monkeypatch, fresh_auth):
        cert, _ = self._identity()
        info = {"port": 8979, "sha256": watch_relay.tls_fingerprint(cert)}
        monkeypatch.setattr(relay_network, "TLS_INFO", info)
        txt = relay_network.advertise_txt(8977)
        assert txt.get("tls") == "8979"
        assert info["sha256"] not in json.dumps(txt), "never in a broadcast"
        server, _ = watch_relay.serve(port=0, auth=fresh_auth)
        _serve(server)
        try:
            base = "http://127.0.0.1:%d" % server.server_address[1]
            status, body = relay_call(base + "/tunnel", token=fresh_auth.bootstrap)
            assert status == 200 and body["tls"] == info
        finally:
            server.shutdown()
            server.server_close()


class TestSealing:
    """The travel road's bodies are sealed end to end: ChaCha20-Poly1305 as
    RFC 8439 writes it, proven against the RFC's own vectors and against
    bytes Apple's CryptoKit produced (2026-10-23, the watch's side)."""
    PT = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
          b"for the future, sunscreen would be it.")

    def test_rfc8439_chacha20(self):                      # RFC 8439 2.4.2
        ct = tapproval_wire.chacha20(bytes(range(32)), 1,
                                     bytes.fromhex("000000000000004a00000000"), self.PT)
        assert ct.hex().startswith("6e2e359a2568f98041ba0728dd0d6981")
        assert ct.hex().endswith("8eedf2785e42874d")

    def test_rfc8439_poly1305(self):                      # RFC 8439 2.5.2
        key = bytes.fromhex("85d6be7857556d337f4452fe42d506a8"
                            "0103808afb0db2fd4abff6af4149f51b")
        tag = tapproval_wire.poly1305(key, b"Cryptographic Forum Research Group")
        assert tag.hex() == "a8061dc1305136c6c22b8baf0c0127a9"

    def test_rfc8439_aead(self):                          # RFC 8439 2.8.2
        key, nonce = bytes(range(0x80, 0xA0)), bytes.fromhex("070000004041424344454647")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        sealed = tapproval_wire.aead_seal(key, nonce, self.PT, aad)
        assert sealed[:16].hex() == "d31a8d34648e60db7b86afbc53ef7ec2"
        assert sealed[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691"
        assert tapproval_wire.aead_open(key, nonce, sealed, aad) == self.PT

    def test_a_flipped_bit_or_other_words_open_nothing(self):
        key, nonce = bytes(range(32)), bytes(12)
        sealed = tapproval_wire.aead_seal(key, nonce, b"allow", b"POST /decision")
        assert tapproval_wire.aead_open(key, nonce, sealed[:-1] + bytes([sealed[-1] ^ 1]),
                                        b"POST /decision") is None
        assert tapproval_wire.aead_open(key, nonce, sealed, b"POST /say") is None
        assert tapproval_wire.open_body("another device", tapproval_wire.seal_body(
            "this device", b"allow")) is None

    # Made on this Mac by CryptoKit (HKDF<SHA256>, ChaChaPoly) on 2026-10-23.
    CK_DEVICE = "k3y-for-the-test-only-0123456789"
    CK_KEY = "8588f22788ea5de2aa85537f3dcaed4b58a5561b5190833fa714cc35b286d4a2"
    CK_SEALED = ("000102030405060708090a0bcc4c5c8920a84a3876607e8d81ffda2c36674622ab0c0d12"
                 "d2cec9175f36179c7eb7a8ebc7fd9500bcb6dad6daf95a62214446a752159d7cc68ddd39"
                 "cd6b16a59f0062e253ab207eb347205e75e08be3f892")
    CK_BODY = b'{"text":"What would that test check?","session_id":"a34518a5-3cc"}'

    def test_the_watch_and_this_computer_derive_the_same_key(self):
        assert tapproval_wire.seal_key(self.CK_DEVICE).hex() == self.CK_KEY

    def test_cryptokit_and_this_computer_seal_the_same_bytes(self):
        mine = tapproval_wire.seal_body(self.CK_DEVICE, self.CK_BODY, aad=b"POST /say",
                                        nonce=bytes(range(12)))
        assert mine.hex() == self.CK_SEALED
        assert tapproval_wire.open_body(self.CK_DEVICE, bytes.fromhex(self.CK_SEALED),
                                        b"POST /say") == self.CK_BODY


class TestSealedTravelRoad:
    """Through the tunnel a 2.1 watch seals what it sends and asks for a
    sealed answer, so Cloudflare's edge carries bytes it cannot read."""

    def _call(self, url, key, body, sealed=True, wrong_key=None):
        import uuid
        from urllib.parse import unquote, urlsplit
        split = urlsplit(url)
        plain = json.dumps(body).encode()
        aad = ("POST " + unquote(split.path)).encode()
        data = tapproval_wire.seal_body(wrong_key or key, plain, aad) if sealed else plain
        stamp, nonce = int(time.time()), uuid.uuid4().hex
        mac = watch_relay.sign_request(key, "POST", split.path, stamp, nonce, data,
                                       query=split.query)
        # Labelled JSON even when sealed: the label is the relay's wall
        # against web pages (_dispatch), and stays one.
        headers = {"Content-Type": "application/json",
                   "X-Tapproval-Signature": "v2 %d %s %s" % (stamp, nonce, mac)}
        if sealed:
            headers["X-Tapproval-Sealed"] = "1"
        request = urllib.request.Request(url, data=data, method="POST", headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=PATIENCE) as reply:
                return reply.status, reply.read(), reply.headers, nonce, aad
        except urllib.error.HTTPError as error:
            return error.code, error.read(), error.headers, nonce, aad

    def _relay(self, fresh_auth):
        server, _ = watch_relay.serve(port=0, token="tok", auth=fresh_auth)
        _serve(server)
        return server, "http://127.0.0.1:%d/t/tok/decision" % server.server_address[1]

    def test_a_sealed_request_is_opened_and_answered_sealed(self, fresh_auth):
        key = fresh_auth.issue_device("watch-1")
        server, url = self._relay(fresh_auth)
        try:
            status, raw, headers, nonce, aad = self._call(url, key, {"id": "no-such-card",
                                                                     "decision": "allow"})
            # Not b"ok" anywhere: two random bytes of ciphertext spell it
            # often enough to fail CI (PR #1135). Nor a leading "{": one
            # byte in 256 is one, which failed CI on #1155. Clear JSON parses.
            assert b"no-such-card" not in raw and not _parses_as_json(raw), \
                "the answer crossed in clear"
            assert headers.get("Content-Type") == "application/octet-stream"
            opened = tapproval_wire.open_body(key, raw, b"answer " + aad)
            assert opened is not None, "the watch could not open its answer"
            assert json.loads(opened) == {"ok": False}, "the body was opened and judged"
            assert headers.get("X-Tapproval-Proof2") == watch_relay.relay_proof2(
                key, nonce, status, opened), "the proof covers what the watch reads"
        finally:
            server.shutdown()
            server.server_close()

    def test_a_body_sealed_with_another_key_is_not_read(self, fresh_auth):
        key = fresh_auth.issue_device("watch-1")
        server, url = self._relay(fresh_auth)
        try:
            status, raw, _, _, aad = self._call(url, key, {"id": "x", "decision": "allow"},
                                                wrong_key="someone else's")
            assert status == 400
            assert json.loads(tapproval_wire.open_body(key, raw, b"answer " + aad))["error"]
        finally:
            server.shutdown()
            server.server_close()

    def test_the_first_sealed_request_from_a_watch_is_said_once(self, fresh_auth, capsys):
        key = fresh_auth.issue_device("watch-1")
        watch_relay._SEALING_KEYS.clear()
        server, url = self._relay(fresh_auth)
        try:
            self._call(url, key, {"id": "x", "decision": "allow"})
            self._call(url, key, {"id": "y", "decision": "allow"})
        finally:
            server.shutdown()
            server.server_close()
        said = [line for line in capsys.readouterr().err.splitlines() if "seals its messages" in line]
        assert len(said) == 1, said
        assert key not in said[0], "never the key itself"

    def test_a_stranger_asking_for_a_sealed_answer_is_not_a_sealing_watch(
            self, fresh_auth, capsys):
        # Every refusal answers through _wants_sealed, so a key nobody issued
        # used to be counted, and logged, as a watch that seals: one entry
        # and one line per made-up key, from anyone who reached the relay.
        fresh_auth.issue_device("watch-1")
        watch_relay._SEALING_KEYS.clear()
        server, url = self._relay(fresh_auth)
        try:
            for made_up in ("stranger-%d" % n for n in range(3)):
                request = urllib.request.Request(
                    url, data=b"{}", method="POST",
                    headers={"Content-Type": "application/json",
                             "X-Tapproval-Token": made_up, "X-Tapproval-Sealed": "1"})
                try:
                    urllib.request.urlopen(request, timeout=5).close()
                except urllib.error.HTTPError as error:
                    assert error.code == 403
        finally:
            server.shutdown()
            server.server_close()
        assert not watch_relay._SEALING_KEYS
        assert "seals its messages" not in capsys.readouterr().err

    def test_a_signature_that_is_not_hex_is_refused_not_a_crash(self, fresh_auth, monkeypatch):
        # hmac.compare_digest raises TypeError on a str with non-ASCII in it,
        # and a header arrives as latin-1: one request from anyone on the
        # network was a crash report and the watch's "problem" row.
        crashes = []
        monkeypatch.setattr(watch_relay, "_ON_HANDLER_ERROR",
                            lambda kind, value, tb: crashes.append(value))
        fresh_auth.issue_device("watch-1")
        assert watch_relay.verify_signature(
            "v1 %d %s %s" % (time.time(), "n" * 16, "\xe9" * 64), "GET", "/health",
            b"", ["key"]) == (None, None)
        server, url = self._relay(fresh_auth)
        try:
            import http.client
            connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1],
                                                    timeout=5)
            connection.putrequest("GET", "/t/tok/pending")
            connection.putheader("X-Tapproval-Signature",
                                 "v1 %d %s \xe9" % (time.time(), "n" * 16))
            connection.endheaders()
            assert connection.getresponse().status == 403
            connection.close()
        finally:
            server.shutdown()
            server.server_close()
        assert not crashes, crashes

    def test_a_sealing_watch_is_remembered_and_the_bridge_told(self, fresh_auth):
        # #820: the bridge stops the readable iCloud copies only once this
        # computer's own watch has shown it reads the encrypted ones.
        key = fresh_auth.issue_device("watch-1")
        server, url = self._relay(fresh_auth)
        home, _ = watch_relay.serve(port=0, auth=fresh_auth)      # where the bridge asks
        _serve(home)
        tunnel = "http://127.0.0.1:%d/tunnel" % home.server_address[1]
        try:
            assert "updated_watch" not in relay_call(tunnel, token=fresh_auth.bootstrap)[1]
            assert not watch_relay.watch_has_updated()
            self._call(url, key, {"id": "x", "decision": "allow"})
            assert watch_relay.watch_has_updated()
            assert relay_call(tunnel, token=fresh_auth.bootstrap)[1]["updated_watch"] == 1
        finally:
            for each in (server, home):
                each.shutdown()
                each.server_close()
        assert os.path.dirname(watch_relay.updated_watch_file()).startswith(
            watch_relay.TAPPROVAL_DIR), "the suite's own folder, never the owner's"

    def test_a_watch_before_2_1_is_never_taken_for_updated(self, fresh_auth):
        key = fresh_auth.issue_device("watch-1")
        server, url = self._relay(fresh_auth)
        try:
            self._call(url, key, {"id": "x", "decision": "allow"}, sealed=False)
        finally:
            server.shutdown()
            server.server_close()
        assert not watch_relay.watch_has_updated()

    def test_a_watch_before_2_1_is_still_served_plain(self, fresh_auth):
        key = fresh_auth.issue_device("watch-1")
        server, url = self._relay(fresh_auth)
        try:
            status, raw, headers, _, _ = self._call(url, key, {"id": "x", "decision": "allow"},
                                                    sealed=False)
            assert json.loads(raw) == {"ok": False}
            assert headers.get("Content-Type", "").startswith("application/json")
        finally:
            server.shutdown()
            server.server_close()


class TestTheTravelEnvelope:
    """#645 phase 3: a whole travel request inside one sealed body, so
    Cloudflare's edge reads neither the route, the query nor the answer's
    status: every request is "POST /t/…/e", every answer a 200 of bytes."""

    def _relay(self, fresh_auth):
        server, _ = watch_relay.serve(port=0, token="tok", auth=fresh_auth)
        _serve(server)
        return server, "http://127.0.0.1:%d/t/tok/e" % server.server_address[1]

    def _outer(self, key, inner, sign_key=None, seal_key=None, sealed=True):
        import uuid
        data = tapproval_wire.seal_body(seal_key or key, inner, tapproval_wire.ENVELOPE_AAD)
        stamp, nonce = int(time.time()), uuid.uuid4().hex
        mac = watch_relay.sign_request(sign_key or key, "POST", "/t/tok/e", stamp, nonce,
                                       data, query="")
        headers = {"Content-Type": "application/json",
                   "X-Tapproval-Signature": "v2 %d %s %s" % (stamp, nonce, mac)}
        if sealed:
            headers["X-Tapproval-Sealed"] = "1"
        return data, headers, nonce

    def _send(self, url, key, method, path, query="", body=b"", **kw):
        inner = tapproval_wire.wrap_request(method, path, query, body)
        data, headers, nonce = self._outer(key, inner, **kw)
        request = urllib.request.Request(url, data=data, method="POST", headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=5) as reply:
                return reply.status, reply.read(), reply.headers, nonce
        except urllib.error.HTTPError as error:
            return error.code, error.read(), error.headers, nonce

    def _open(self, key, raw):
        opened = tapproval_wire.open_body(key, raw, tapproval_wire.ENVELOPE_ANSWER_AAD)
        assert opened is not None, "the watch could not open its answer"
        return tapproval_wire.unwrap_answer(opened)

    def test_the_route_query_and_status_never_cross_in_clear(self, fresh_auth):
        key = fresh_auth.issue_device("watch-1")
        server, url = self._relay(fresh_auth)
        try:
            inner = tapproval_wire.wrap_request("GET", "/thread", "id=s-1234&after=0", b"")
            data, _, _ = self._outer(key, inner)
            for word in (b"thread", b"s-1234", b"after"):
                assert word not in data
            status, raw, headers, nonce = self._send(url, key, "POST", "/decision",
                                                     body=json.dumps({"id": "no-such-card",
                                                                      "decision": "allow"}).encode())
            assert status == 200 and headers.get("Content-Type") == "application/octet-stream"
            # '"ok"', quotes and all: a bare b"ok" is two bytes, which random
            # ciphertext of this length holds about once in 800 runs.
            for word in (b"decision", b"no-such-card", b'"ok"'):
                assert word not in raw
            inner_status, body = self._open(key, raw)
            assert inner_status == 200 and json.loads(body) == {"ok": False}
            assert headers.get("X-Tapproval-Proof2") == watch_relay.relay_proof2(
                key, nonce, inner_status, body), "the proof covers what the watch reads"
        finally:
            server.shutdown()
            server.server_close()

    def test_a_refusal_is_said_inside_the_envelope(self, fresh_auth):
        # A LAN-only route through the tunnel is the same 404 as ever, but
        # Cloudflare sees a 200 like every other answer.
        key = fresh_auth.issue_device("watch-1")
        server, url = self._relay(fresh_auth)
        try:
            for path in ("/pair", "/tunnel", "/no-such-route"):
                status, raw, _, _ = self._send(url, key, "GET", path)
                assert status == 200
                assert self._open(key, raw)[0] == 404, path
        finally:
            server.shutdown()
            server.server_close()

    def test_no_key_no_envelope(self, fresh_auth):
        key = fresh_auth.issue_device("watch-1")
        server, url = self._relay(fresh_auth)
        try:
            status, raw, _, _ = self._send(url, key, "GET", "/health", sign_key="not a key")
            assert status == 403 and json.loads(raw)["error"]
            status, _, _, _ = self._send(url, key, "GET", "/health", sealed=False)
            assert status == 403
            # Signed by the watch but sealed with another key: nothing opens.
            status, raw, _, _ = self._send(url, key, "GET", "/health", seal_key="someone else")
            assert status == 200 and self._open(key, raw)[0] == 400
        finally:
            server.shutdown()
            server.server_close()

    def test_one_layer_only(self, fresh_auth):
        key = fresh_auth.issue_device("watch-1")
        server, url = self._relay(fresh_auth)
        try:
            status, raw, _, _ = self._send(url, key, "POST", "/e", body=b"{}")
            assert status == 200 and self._open(key, raw)[0] == 400
        finally:
            server.shutdown()
            server.server_close()

    def test_the_next_request_on_the_connection_is_not_enveloped(self, fresh_auth):
        # Cloudflare keeps connections open across requests; what one
        # request proved must not ride into the next (2026-09-27).
        import http.client
        key = fresh_auth.issue_device("watch-1")
        server, _ = self._relay(fresh_auth)
        try:
            conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
            inner = tapproval_wire.wrap_request("GET", "/health", "", b"")
            data, headers, _ = self._outer(key, inner)
            conn.request("POST", "/t/tok/e", body=data, headers=headers)
            first = conn.getresponse()
            first.read()
            assert first.status == 200
            conn.request("GET", "/t/tok/health")
            second = conn.getresponse()
            body = second.read()
            assert second.status == 403, "no key: refused, and plainly"
            assert second.getheader("Content-Type", "").startswith("application/json")
            assert json.loads(body)["error"]
            conn.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_only_the_tunnel_listener_opens_envelopes(self, fresh_auth):
        key = fresh_auth.issue_device("watch-1")
        server, _ = watch_relay.serve(port=0, auth=fresh_auth)
        _serve(server)
        try:
            status, _ = relay_call("http://127.0.0.1:%d/e" % server.server_address[1],
                                   token=key, body={})
            assert status == 404
            status, body = relay_call("http://127.0.0.1:%d/health" % server.server_address[1],
                                      token=key)
            assert body.get("envelope") == 1, "a watch learns it here, on any road"
        finally:
            server.shutdown()
            server.server_close()

    def test_an_envelope_says_the_watch_has_updated(self, fresh_auth):
        key = fresh_auth.issue_device("watch-1")
        server, url = self._relay(fresh_auth)
        try:
            self._send(url, key, "GET", "/health")
        finally:
            server.shutdown()
            server.server_close()
        assert watch_relay.watch_has_updated()

    def test_unwrap_takes_only_a_plain_route(self):
        unwrap = tapproval_wire.unwrap_request
        assert unwrap(tapproval_wire.wrap_request("GET", "/pending", "", b"")) == (
            "GET", "/pending", "", b"")
        for bad in (b"not json", b"{}",
                    json.dumps({"m": "DELETE", "p": "/x", "q": "", "b": ""}).encode(),
                    json.dumps({"m": "GET", "p": "x", "q": "", "b": ""}).encode(),
                    json.dumps({"m": "GET", "p": "//evil", "q": "", "b": ""}).encode(),
                    json.dumps({"m": "GET", "p": "/e", "q": "", "b": ""}).encode(),
                    json.dumps({"m": "GET", "p": "/a b", "q": "", "b": ""}).encode(),
                    json.dumps({"m": "GET", "p": "/a", "q": "x\r\nHost: y", "b": ""}).encode(),
                    json.dumps({"m": "GET", "p": "/a", "q": "", "b": "!!"}).encode()):
            assert unwrap(bad) is None, bad

    # What the watch's CryptoKit opens (TravelEnvelopeTests in HealthTests.swift):
    # the same key, nonce and answer must give these exact bytes.
    VECTOR_KEY = "envelope-test-key"
    VECTOR_NONCE = bytes(range(12))
    VECTOR_ANSWER = (404, b'{"error":"not found"}')

    def test_the_answer_vector_the_watch_opens(self):
        wrapped = tapproval_wire.wrap_answer(*self.VECTOR_ANSWER)
        sealed = tapproval_wire.seal_body(self.VECTOR_KEY, wrapped,
                                          tapproval_wire.ENVELOPE_ANSWER_AAD,
                                          nonce=self.VECTOR_NONCE)
        swift = self._read_swift_vector()
        assert sealed.hex() == swift, "the watch's test holds other bytes than these"

    def _read_swift_vector(self):
        path = os.path.join(_ROOT, "WatchApp", "TapprovalTests", "HealthTests.swift")
        if not os.path.isfile(path):
            pytest.skip("no watch app in this layout")
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        return re.search(r'static let envelopeAnswerHex = "([0-9a-f]+)"', source).group(1)


def test_no_test_can_open_a_real_public_address(monkeypatch, tmp_path):
    """2026-12-30: every full run on a computer with cloudflared opened one.
    A thread a test left behind looked for the program a minute later, and
    the public address it opened outlived the run; now and then it fell
    between two tests and emptied the real relay's own tunnel log."""
    name = "cloudflared.exe" if tapproval_host.native_windows() else "cloudflared"
    program = tmp_path / name
    program.write_text("#!/bin/sh\n", encoding="utf-8")
    program.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert find_cloudflared() is not None, "the program is there to be found"
    assert relay_tunnel._cloudflared() is None


def test_a_test_relay_runs_its_tunnel_on_its_own_port(monkeypatch, fresh_auth):
    """encryption-e2e.sh's helper must not take the live relay's tunnel port:
    --tunnel-port reaches both the listener and cloudflared."""
    seen, real_serve, made = {}, watch_relay.serve, []

    def serve(host, port, **kw):
        seen["listener"] = port
        made.append(real_serve(host, 0, **kw))         # bound anywhere free
        return made[-1]

    monkeypatch.setattr(watch_relay, "serve", serve)
    monkeypatch.setattr(watch_relay, "start_tunnel",
                        lambda port, token: seen.setdefault("cloudflared", port) and None)
    # Left real, it outlived this test and opened a public address a minute
    # later, in whatever test was running then (2026-12-30).
    monkeypatch.setattr(watch_relay, "watch_tunnel", lambda *a: None)
    try:
        watch_relay._start_tunnel(watch_relay.CardQueue(), fresh_auth, port=18998)
        assert seen == {"listener": 18998, "cloudflared": 18998}
    finally:
        for server, _ in made:
            server.shutdown()
            server.server_close()


def test_health_says_it_opens_sealed_bodies(fresh_auth):
    """An away watch learns it seals from /health, the answer it reads on
    every road (2026-10-23): /tunnel is the home road's alone."""
    server, _ = watch_relay.serve(port=0, auth=fresh_auth)
    _serve(server)
    try:
        key = fresh_auth.issue_device("watch-1")
        status, body = relay_call("http://127.0.0.1:%d/health" % server.server_address[1], token=key)
        assert status == 200 and body.get("seal") == 1
    finally:
        server.shutdown()
        server.server_close()


class TestEnrolmentAsksWhoBeforeReading:
    """Whole-repo review, 2026-12-02 (A-L2): `/enroll` read and opened a
    sealed body of up to 256 KB, in pure Python, before the rate limit or
    the key was asked for: anyone on the Wi-Fi could keep the relay busy."""

    @staticmethod
    def handler(auth, key, limited=False):
        handler = watch_relay.RelayHandler.__new__(watch_relay.RelayHandler)
        handler.required_token, handler.auth = None, auth
        handler.client_address = ("192.168.1.9", 50000)
        handler._over_limit = lambda *a, **k: limited
        handler._presented = lambda: key
        handler._signed_nonce = None
        handler.sent, handler.reads = [], []
        handler._send_json = lambda payload, status=200, headers=None: handler.sent.append(
            (status, payload))
        handler._read_json = lambda: handler.reads.append(1) or {"device_id": "w1"}
        return handler

    def test_a_stranger_gets_no_body_read(self, fresh_auth):
        handler = self.handler(fresh_auth, "junk")
        handler._post_enroll("/enroll", {})
        assert handler.sent and handler.sent[0][0] == 403
        assert handler.reads == [], "the body was read before the key was asked for"

    def test_past_the_limit_no_body_is_read_either(self, fresh_auth):
        handler = self.handler(fresh_auth, fresh_auth.bootstrap, limited=True)
        handler._post_enroll("/enroll", {})
        assert handler.reads == []

    def test_the_owners_watch_still_enrols(self, fresh_auth):
        handler = self.handler(fresh_auth, fresh_auth.bootstrap)
        handler._post_enroll("/enroll", {})
        assert handler.reads == [1]
        assert handler.sent and handler.sent[0][0] == 200, handler.sent


class TestHalfAnEmojiCostsNoAnswer:
    """Half an emoji (a lone UTF-16 surrogate) has no UTF-8. One in one
    session's title failed the whole answer, so the wrist lost every session
    (2026-12-25 review)."""

    def test_the_list_is_sent_with_a_mark_in_its_place(self):
        class Handler(watch_relay.RelayHandler):
            def __init__(self):
                self.sent = []

            def _send_body(self, status, media, body, headers=None):
                self.sent.append((status, body))
        handler = Handler()
        handler._send_json({"sessions": [{"title": "whole å"}, {"title": "cut \ud83d"}]})
        status, body = handler.sent[0]
        assert status == 200
        assert [r["title"] for r in json.loads(body.decode("utf-8"))["sessions"]] == [
            "whole å", "cut ?"]


class TestTheEncryptedListenerStarts:
    """_start_tls decides whether the encrypted listener runs beside the
    main one, and its four outcomes had no test: loopback (nobody to
    encrypt for), no identity, a taken port (said on the wrist, and the
    relay carries on), and running. Nothing here binds a real port."""

    @staticmethod
    def _args(host="0.0.0.0", tls_port=18443):
        import argparse
        return argparse.Namespace(host=host, tls_port=tls_port, allow_simulator=False, port=18977)

    @pytest.fixture(autouse=True)
    def _isolate(self, monkeypatch):
        monkeypatch.setattr(relay_network, "TLS_INFO", None)
        watch_relay.clear_condition("no_tls")
        yield
        watch_relay.clear_condition("no_tls")

    @pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1"])
    def test_a_relay_on_loopback_encrypts_nothing_and_makes_no_certificate(self, monkeypatch, host):
        made = []
        monkeypatch.setattr(watch_relay, "ensure_tls_identity", lambda *a, **k: made.append(1))
        assert watch_relay._start_tls(self._args(host=host), None, None) is False
        assert made == [] and relay_network.TLS_INFO is None

    def test_no_identity_means_no_listener(self, monkeypatch):
        monkeypatch.setattr(watch_relay, "ensure_tls_identity", lambda *a, **k: None)
        served = []
        monkeypatch.setattr(watch_relay, "serve_tls", lambda *a, **k: served.append(1))
        assert watch_relay._start_tls(self._args(), None, None) is False
        assert served == [] and relay_network.TLS_INFO is None

    @pytest.mark.parametrize("error", [OSError(48, "Address already in use"), ValueError("bad key")])
    def test_a_taken_port_is_said_on_the_wrist_and_costs_only_the_encryption(self, monkeypatch,
                                                                            capsys, error):
        monkeypatch.setattr(watch_relay, "ensure_tls_identity", lambda *a, **k: ("c.pem", "k.pem"))

        def refuse(*a, **k):
            raise error
        monkeypatch.setattr(watch_relay, "serve_tls", refuse)
        assert watch_relay._start_tls(self._args(tls_port=18443), None, None) is None
        said = {c["key"]: c for c in watch_relay.conditions()}
        assert "no_tls" in said
        assert "18443" in json.dumps(said["no_tls"]), "the wrist is told which port"
        assert relay_network.TLS_INFO is None, "no fingerprint for a listener that is not there"
        assert "encrypted port 18443 unavailable" in capsys.readouterr().err

    def test_a_running_listener_hands_out_its_port_and_fingerprint(self, monkeypatch):
        monkeypatch.setattr(watch_relay, "ensure_tls_identity", lambda *a, **k: ("c.pem", "k.pem"))
        monkeypatch.setattr(watch_relay, "tls_fingerprint", lambda cert: "ab" * 32)
        served = []

        class Server:
            def serve_forever(self):
                served.append("serving")

        given = {}

        def serve(host, port, cert, key, **kw):
            given.update(host=host, port=port, cert=cert, key=key, **kw)
            return Server(), None
        monkeypatch.setattr(watch_relay, "serve_tls", serve)
        queue, auth = object(), object()
        server = watch_relay._start_tls(self._args(host="0.0.0.0", tls_port=18443), queue, auth)
        assert isinstance(server, Server)
        assert given["port"] == 18443 and given["cert"] == "c.pem" and given["key"] == "k.pem"
        assert given["queue"] is queue and given["auth"] is auth, "the main listener's own routes"
        assert given["plain_port"] == 18977
        assert relay_network.TLS_INFO == {"port": 18443, "sha256": "ab" * 32}
        for _ in range(50):
            if served:
                break
            time.sleep(0.02)
        assert served == ["serving"], "the listener was never started"
        assert "no_tls" not in {c["key"] for c in watch_relay.conditions()}


class TestATunnelThatDiesOnTheWayUpIsSaid:
    """A travel tunnel whose cloudflared exits, or never names an address,
    used to leave the Connection screen silent: the away address simply
    never came. The sentence that now says so had never been seen to
    fire (measured 2026-12-18), and a reporting path nobody has seen fire
    is not one (#38)."""

    @pytest.fixture(autouse=True)
    def _state(self, monkeypatch, tmp_path):
        monkeypatch.setattr(relay_tunnel, "TUNNEL_URL", None)
        monkeypatch.setattr(relay_tunnel, "TUNNEL_LOG", str(tmp_path / "tunnel.log"))
        monkeypatch.setattr(relay_tunnel, "TUNNEL_STATE", str(tmp_path / "tunnel.json"))
        monkeypatch.setattr(relay_tunnel, "_cloudflared", lambda: "/usr/bin/true")
        monkeypatch.setattr(relay_tunnel, "_adoptable_tunnel", lambda port: None)
        monkeypatch.setattr(relay_tunnel, "_reap_stale_tunnels", lambda port, keep=None: None)
        watch_relay.clear_condition("tunnel")
        yield
        watch_relay.clear_condition("tunnel")

    def _start(self, monkeypatch, exits, banner=""):
        class Proc:
            pid = 5152

            def poll(self):
                return 1 if exits else None

        def popen(args, **kwargs):
            fd = kwargs.get("stderr")
            if banner and isinstance(fd, int) and fd >= 0:
                os.write(fd, banner.encode())
            return Proc()
        monkeypatch.setattr(watch_relay.subprocess, "Popen", popen)
        return watch_relay.start_tunnel(8978, "tok")

    def _said(self):
        return [c for c in watch_relay.conditions() if c["key"] == "tunnel"]

    def test_a_cloudflared_that_exits_at_once_is_said(self, monkeypatch, capsys):
        self._start(monkeypatch, exits=True, banner="ERR failed to dial\n")
        said = _wait_until(self._said, what="the tunnel condition")
        assert "not working" in said[0]["detail"]
        assert "your own Wi-Fi" in said[0]["detail"]
        assert relay_tunnel.TUNNEL_URL is None
        _wait_until(lambda: "tunnel did not open" in capsys.readouterr().err,
                    what="the log line")

    def test_one_that_never_names_an_address_is_said_when_the_wait_ends(self, monkeypatch):
        monkeypatch.setattr(relay_tunnel, "TUNNEL_ANNOUNCE_WAIT", 0.3)
        self._start(monkeypatch, exits=False, banner="INF still starting\n")
        said = _wait_until(self._said, what="the tunnel condition")
        assert "not working" in said[0]["detail"]
        assert relay_tunnel.TUNNEL_URL is None

    def test_one_that_names_its_address_says_nothing(self, monkeypatch):
        monkeypatch.setattr(relay_tunnel, "_remember_tunnel", lambda *a: None)
        self._start(monkeypatch, exits=False,
                    banner="INF |  https://quiet-calm-sea.trycloudflare.com  |\n")
        _wait_until(lambda: relay_tunnel.TUNNEL_URL, what="the tunnel address")
        assert self._said() == []


class TestReview20261220RelayHardening:
    """A second pass over the relay's doors found them shut; these are what
    it found around them."""

    def test_a_request_line_cannot_start_a_log_line_of_its_own(self, fresh_auth, capsys):
        """Logged before anyone has proved anything: a carriage return in it
        began a new, time-stamped line saying "accepted allow"."""
        import socket
        server, _ = watch_relay.serve(port=0, auth=fresh_auth)
        _serve(server)
        try:
            capsys.readouterr()
            for line in (b"GET /x\rrelay: accepted allow for 0123456789ab\ry HTTP/1.1",
                         "GET /x\u0085relay: accepted allow for 0123456789ab HTTP/1.1".encode("latin-1")):
                with socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=PATIENCE) as sock:
                    sock.sendall(line + b"\r\nHost: 127.0.0.1\r\n\r\n")
                    sock.settimeout(PATIENCE)
                    while sock.recv(4096):
                        pass
        finally:
            server.shutdown()
            server.server_close()
        logged = capsys.readouterr().err
        forged = [piece for piece in logged.splitlines() if piece.lstrip().startswith("relay: accepted")]
        assert forged == [], logged
        assert "accepted allow" in logged, "the line is still logged, as one line"

    def test_what_a_log_line_keeps_and_what_it_escapes(self):
        assert watch_relay.one_log_line('"GET /t/… HTTP/1.1" 200 -') == '"GET /t/… HTTP/1.1" 200 -'
        assert watch_relay.one_log_line("a\rb\nc\x85d e\x1bf") == "a\\rb\\nc\\x85d\\u2028e\\x1bf"
        assert len(watch_relay.one_log_line("a\rb\x0bc\x0cd\x1ce").splitlines()) == 1

    @pytest.mark.parametrize("said, kept", [
        ("hi\x00 there", "hi there"), ("a\ud800b", "ab"), ("  two\n lines ", "two lines"),
        ("\x00", ""), ("Größe ✓ 👍", "Größe ✓ 👍"), (None, "")])
    def test_the_wearers_words_are_ones_a_program_can_be_handed(self, said, kept):
        """A NUL raised out of /say ("embedded null byte") and half a
        surrogate pair out of /new: no answer, and a crash report."""
        assert watch_relay._sayable(said) == kept
        kept.encode("utf-8")

    def test_an_argument_no_process_can_take_is_a_reason_not_a_raise(self, tmp_path, monkeypatch):
        def refuse(*_args, **_kwargs):
            raise ValueError("embedded null byte")
        monkeypatch.setattr(watch_relay._host, "popen_detached", refuse)
        assert watch_relay._spawn_detached(["x"], str(tmp_path / "say.log")) == "embedded null byte"

    @pytest.mark.parametrize("pattern, good", [
        ("CARD_ID", "0123456789ab"), ("_SESSION_ID", "abcdef12-3456"),
        ("FULL_ID", "01a19801-aaaa-bbbb-cccc-0123456789ab"), ("SESSION_MODEL_ID", "opus[1m]")])
    def test_an_id_ends_where_it_ends(self, pattern, good):
        """`$` lets one newline follow; /restore passed "<uuid>\\n" on to Codex."""
        shape = getattr(watch_relay, pattern)
        assert shape.match(good)
        assert not shape.match(good + "\n")

    def test_a_card_id_with_a_line_end_never_reaches_the_log(self, fresh_auth, capsys):
        server, _ = watch_relay.serve(port=0, auth=fresh_auth)
        _serve(server)
        base = "http://127.0.0.1:%d" % server.server_address[1]
        try:
            capsys.readouterr()
            answer = signed_call(base + "/decision", fresh_auth.bootstrap,
                                 {"id": "x\nrelay: accepted allow for 0123456789ab", "decision": "allow"})
            plain = signed_call(base + "/decision", fresh_auth.bootstrap,
                                {"id": "0123456789ab", "decision": "allow"})
        finally:
            server.shutdown()
            server.server_close()
        assert answer[0] == 400, answer[:2]
        assert plain[0] != 400, "an ordinary id is still judged by the queue"
        assert "accepted allow" not in capsys.readouterr().err

    @pytest.mark.parametrize("method", ["HEAD", "PUT", "DELETE", "PATCH", "OPTIONS"])
    def test_another_method_is_not_found_on_the_travel_address(self, fresh_auth, method):
        """The standard library's own 501 page told a stranger a server
        lives there; a GET to the same address says only "not found"."""
        import http.client
        for token, status in (("tok", 404), (None, 405)):
            server, _ = watch_relay.serve(port=0, token=token, auth=fresh_auth)
            _serve(server)
            try:
                seen = []
                for verb in (method, "GET"):
                    link = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=PATIENCE)
                    link.request(verb, "/anything")
                    reply = link.getresponse()
                    seen.append((reply.status, reply.getheader("Content-Type"), reply.getheader("Server")))
                    reply.read()
                    link.close()
            finally:
                server.shutdown()
                server.server_close()
            assert seen[0][0] == status, (token, seen)
            if token:
                assert seen[0] == seen[1], "the same answer as a GET that missed"
