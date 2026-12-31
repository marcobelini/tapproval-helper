"""Detached native reports never wait for, accept or invent an approval."""
# ruff: noqa: F403, F405
from tests_common import *
import json
from types import SimpleNamespace


import tapproval_wire as wire
import watch_relay as relay


def notice(**changes):
    return dict({"version": 1, "event": "reported", "kind": "browser", "session_id": "session-one",
                 "server": "example-service", "request_id": "native-url-one", "project": "example-project"}, **changes)


def test_notice_returns_immediately_and_all_watch_actions_are_refused():
    queue = relay.CardQueue()
    card_id = queue.handoff_notice(notice())
    card = queue.pending()[0]
    assert card["id"] == card_id and card["kind"] == "handoff" and card["alert"] == "ask"
    assert "unverified" in card["detail"] and "Reported " in card["detail"]
    assert wire.valid_handoff_report(card["interaction"]) and not card["can_always"]
    assert not wire.valid_interaction(card["interaction"])
    for action in ("allow", "deny", "always", "dont_ask", "answer"):
        assert not queue.decide(card_id, action, "arbitrary text")
    assert queue.pending() == [card]


def test_dismissal_is_idempotent_and_never_completes_any_native_answer():
    queue = relay.CardQueue()
    first = queue.handoff_notice(notice())
    second = queue.handoff_notice(notice(request_id="another-request"))
    assert not queue.decide(first, "dismiss", answer="unexpected answer")
    assert queue.decide(first, "dismiss")
    assert queue.decide(first, "dismiss"), "retry after lost acknowledgement must be safe"
    assert queue.left_because(first) == "dismissed"
    assert [card["id"] for card in queue.pending()] == [second]
    assert not queue._decisions and not queue._session_allows
    assert queue.handoff_notice(notice()) == "", "a duplicate native report reopened a dismissed card"
    queue.handoff_notice(notice(event="native-response", action="accept"))
    assert [card["id"] for card in queue.pending()] == [second]


@pytest.mark.parametrize("card", [{"kind": "approval"}, {"kind": "handoff"},
                                 {"kind": "handoff", "interaction": dict(wire.HANDOFF_REPORT)},
                                 {"kind": "question", "options": ["One", "Two"]}])
def test_a_report_marker_never_grants_dismissal_of_an_ordinary_request(card):
    queue = relay.CardQueue()
    card_id = "ordinary"
    queue._pending[card_id] = dict(card, id=card_id)
    assert not queue.decide(card_id, "dismiss")
    assert queue.pending() == [dict(card, id=card_id)]
    assert not queue._decisions


def test_native_cancel_and_dismissal_races_do_not_change_the_native_outcome():
    for dismiss_first in (True, False):
        queue = relay.CardQueue()
        card_id = queue.handoff_notice(notice())
        if dismiss_first:
            assert queue.decide(card_id, "dismiss")
        queue.handoff_notice(notice(event="native-response", action="cancel"))
        assert queue.decide(card_id, "dismiss") is dismiss_first
        assert not queue.pending() and not queue._decisions


def test_http_dismissal_acknowledges_only_a_report_and_can_be_retried():
    queue = relay.CardQueue()
    card_id = queue.handoff_notice(notice())
    replies = []
    handler = SimpleNamespace(queue=queue, _read_json=lambda: {"id": card_id, "decision": "dismiss"},
                              _proves_bootstrap=lambda: False,
                              _send_json=lambda body, status=200: replies.append((body, status)))
    relay.RelayHandler._post_decision(handler, "/decision", {})
    relay.RelayHandler._post_decision(handler, "/decision", {})
    assert replies == [({"ok": True}, 200), ({"ok": True}, 200)]
    assert not queue.pending() and not queue._decisions


@pytest.mark.parametrize("marker", [dict(wire.HANDOFF_REPORT, version=True), dict(wire.HANDOFF_REPORT, version=2),
                                    dict(wire.HANDOFF_REPORT, status="complete"), dict(wire.HANDOFF_REPORT, fields=[]),
                                    None, [], "report"])
def test_unknown_report_metadata_cannot_become_a_form_or_dismissible_marker(marker):
    assert not wire.valid_handoff_report(marker)
    assert not wire.valid_interaction(marker)


def test_native_url_accept_is_not_completion_and_cancel_removes_only_its_request():
    queue = relay.CardQueue()
    first = queue.handoff_notice(notice())
    second = queue.handoff_notice(notice(request_id="native-url-two"))
    assert queue.handoff_notice(notice()) == first
    assert len(queue.pending()) == 2
    queue.handoff_notice(notice(event="native-response", action="accept"))
    assert {card["id"] for card in queue.pending()} == {first, second}
    assert "Completion has not been verified" in queue.pending()[0]["detail"]
    queue.handoff_notice(notice(event="native-response", action="cancel"))
    assert [card["id"] for card in queue.pending()] == [second]
    assert queue.left_because(first) == "answered-elsewhere"
    assert queue.handoff_notice(notice()) == "", "a delayed report reopened a cancelled request"


@pytest.mark.parametrize("changed", [{"session_id": "another-session"}, {"server": "another-server"},
                                      {"request_id": "another-request"}, {"kind": "form"}])
def test_completion_cannot_match_by_server_session_or_position_alone(changed):
    queue = relay.CardQueue()
    first = queue.handoff_notice(notice())
    queue.handoff_notice(notice(event="native-response", action="cancel", **changed))
    assert [card["id"] for card in queue.pending()] == [first]


def test_missing_identity_is_a_reminder_not_a_guessed_completion():
    queue = relay.CardQueue()
    report = notice(kind="form", request_id=None)
    first = queue.handoff_notice(report)
    second = queue.handoff_notice(report)
    with pytest.raises(ValueError):
        queue.handoff_notice(dict(report, event="native-response", action="accept"))
    assert {card["id"] for card in queue.pending()} == {first, second}


def test_completion_before_delayed_report_leaves_no_stale_card():
    queue = relay.CardQueue()
    assert queue.handoff_notice(notice(event="completed")) == ""
    assert queue.handoff_notice(notice()) == ""
    assert not queue.pending()


def test_reminders_are_bounded_and_expire_without_claiming_native_completion():
    queue = relay.CardQueue()
    at = [1000.0]
    queue.wall_clock = lambda: at[0]
    first = queue.handoff_notice(notice(request_id=None))
    for _ in range(queue.HANDOFF_NOTICE_MAX):
        queue.handoff_notice(notice(request_id=None))
    assert len(queue.pending()) == queue.HANDOFF_NOTICE_MAX
    assert queue.left_because(first) == "expired"
    ids = [card["id"] for card in queue.pending()]
    at[0] += queue.HANDOFF_NOTICE_SECONDS
    assert not queue.pending()
    assert all(queue.left_because(card_id) == "expired" for card_id in ids)
    queue.handoff_notice(notice(request_id=None))
    at[0] -= 1
    assert not queue.pending(), "clock rollback kept an unbounded reminder"


@pytest.mark.parametrize("changes", [{"url": "https://example.test/secret"}, {"content": {"token": "secret"}},
                                     {"message": "private prompt"}, {"version": True}, {"request_id": []},
                                     {"session_id": ""}, {"event": "native-response", "action": "accept", "request_id": None},
                                     {"event": "completed", "kind": "form"}, {"action": "allow"}])
def test_handoff_route_accepts_only_bounded_identity_metadata(changes):
    assert not wire.valid_handoff_notice(notice(**changes))


def test_handoff_http_handler_is_local_signed_nonblocking_and_does_not_accept_cards():
    handler_name, rules = relay.RelayHandler.ROUTES["POST"]["/interaction/handoff"]
    assert rules == {"local": True, "lan_only": True, "key_file": True}
    responses = []
    handler = SimpleNamespace(queue=relay.CardQueue(), _read_json=lambda: notice(),
                              _send_json=lambda body, status=200: responses.append((body, status)))
    getattr(relay.RelayHandler, handler_name)(handler, "/interaction/handoff", {})
    assert responses[0][1] == 200 and responses[0][0]["recorded"] is True
    handler._read_json = lambda: {"card": {"kind": "approval", "headline": "arbitrary grant"}}
    getattr(relay.RelayHandler, handler_name)(handler, "/interaction/handoff", {})
    assert responses[-1][1] == 400
    assert len(handler.queue.pending()) == 1
    assert "arbitrary" not in json.dumps(handler.queue.pending())


def native_event(**changes):
    return dict({"hook_event_name": "Elicitation", "session_id": "session-one", "mode": "url",
                 "mcp_server_name": "example-service", "elicitation_id": "native-url-one",
                 "url": "https://example.invalid/private-login", "message": "private instructions"}, **changes)


POLICY = {"mode": "enforce", "relay": "http://127.0.0.1:1", "relay_wait": 60}


def test_native_normalizer_drops_private_data_and_never_guesses_form_identity():
    event = native_event(content={"password": "synthetic private value"}, requested_schema={"private": "schema"})
    report = crc.native_handoff_notice(event)
    assert wire.valid_handoff_notice(report)
    assert set(report) == set(notice())
    assert "private" not in json.dumps(report)
    event.pop("url")
    event.pop("elicitation_id")
    event["mode"] = "form"
    report = crc.native_handoff_notice(event)
    assert report["request_id"] is None and report["kind"] == "form"
    assert crc.native_handoff_notice(dict(event, hook_event_name="ElicitationResult", action="accept")) is None
    assert crc.native_handoff_notice(dict(event, hook_event_name="Notification",
                                          notification_type="elicitation_complete", elicitation_id="guess")) is None


@pytest.mark.parametrize("changes", [{"session_id": ""}, {"session_id": "a" * 65}, {"mode": []},
                                     {"mode": "future"}, {"mode": "form"}, {"mcp_server_name": None},
                                     {"elicitation_id": []}, {"hook_event_name": "ElicitationResult", "action": "allow"}])
def test_malformed_native_identity_does_not_create_or_resolve_a_report(changes):
    assert crc.native_handoff_notice(native_event(**changes)) is None


@pytest.mark.parametrize("reply_kind", ["recorded", "wrong-proof", "too-large", "malformed", "refused", "unavailable"])
def test_report_is_one_short_signed_request_and_never_outputs_a_native_decision(monkeypatch, capsys, reply_kind):
    calls = []
    signed = crc._signed_post
    nonce = []
    def sign(*args):
        request, value = signed(*args)
        nonce.append(value)
        return request, value
    def send(request, timeout):
        calls.append((request, timeout))
        if reply_kind == "unavailable":
            raise OSError("private fake transport detail")
        raw = (b"{" if reply_kind == "malformed" else b"x" * 4097 if reply_kind == "too-large"
               else json.dumps({"recorded": reply_kind != "refused", "id": "example"}).encode())
        response = io.BytesIO(raw)
        response.status = 200
        response.headers = {"X-Tapproval-Proof2": "bad" if reply_kind == "wrong-proof"
                            else wire.relay_proof2("test-key", nonce[-1], 200, raw)}
        return response
    monkeypatch.setattr(crc, "_relay_key", lambda _policy: "test-key")
    monkeypatch.setattr(crc, "_signed_post", sign)
    monkeypatch.setattr(urllib.request, "urlopen", send)
    assert crc.report_native_handoff(native_event(), POLICY) is (reply_kind == "recorded")
    assert len(calls) == 1 and calls[0][1] == 1.0
    request = calls[0][0]
    assert request.full_url == POLICY["relay"] + "/interaction/handoff"
    assert wire.valid_handoff_notice(json.loads(request.data))
    assert "private" not in request.data.decode()
    captured = capsys.readouterr()
    assert not captured.out and not captured.err


@pytest.mark.parametrize("changes", [{"mode": "shadow"}, {"relay_wait": 0}, {"relay_wait": float("nan")},
                                     {"relay": ""}, {"relay": "http://example.invalid"},
                                     {"relay": "http://127.0.0.1:1?query=private"}])
def test_disabled_and_nonlocal_reporters_do_no_network_work(monkeypatch, changes):
    monkeypatch.setattr(urllib.request, "urlopen", mock.Mock(side_effect=AssertionError("must not connect")))
    assert crc.report_native_handoff(native_event(), dict(POLICY, **changes)) is False
    urllib.request.urlopen.assert_not_called()


def test_unsupported_url_does_not_wait_and_result_observation_cannot_answer_native_dialog(monkeypatch):
    seen = []
    monkeypatch.setattr(crc, "load_policy", lambda: POLICY)
    monkeypatch.setattr(crc, "report_native_handoff", lambda event, policy: seen.append(crc.native_handoff_notice(event)) or True)
    monkeypatch.setattr(crc, "ask_watch", mock.Mock(side_effect=AssertionError("URL cannot be answered on Watch")))
    monkeypatch.setattr(crc, "build_response", mock.Mock(side_effect=AssertionError("not a permission")))
    for event in (native_event(), native_event(hook_event_name="ElicitationResult", action="cancel", content={"private": "value"})):
        output = io.StringIO()
        assert crc.run_hook(io.StringIO(json.dumps(event)), output) == 0
        assert not output.getvalue()
    assert [report["event"] for report in seen] == ["reported", "native-response"]
    queue = relay.CardQueue()
    for report in seen:
        queue.handoff_notice(report)
    assert not queue.pending()
    crc.ask_watch.assert_not_called()
    crc.build_response.assert_not_called()


def test_unsupported_question_reports_only_a_generic_handoff(monkeypatch):
    seen = []
    monkeypatch.setattr(crc, "load_policy", lambda: dict(POLICY, auto_allow="none"))
    monkeypatch.setattr(crc, "ask_watch", mock.Mock(side_effect=AssertionError("unsupported fields")))
    monkeypatch.setattr(crc, "report_native_handoff", lambda event, policy: seen.append(crc.native_handoff_notice(event)) or True)
    event = {"hook_event_name": "PermissionRequest", "tool_name": "AskUserQuestion", "session_id": "session-one",
             "tool_input": {"questions": [{"question": "private prompt", "options": [], "preview": "private markup"}]}}
    output = io.StringIO()
    assert crc.run_hook(io.StringIO(json.dumps(event)), output) == 0
    assert len(seen) == 1 and seen[0]["kind"] == "question" and seen[0]["request_id"] is None
    assert "private" not in json.dumps(seen)
    assert "decision" not in json.loads(output.getvalue())["hookSpecificOutput"]
    crc.ask_watch.assert_not_called()


QUESTION = {"hook_event_name": "PermissionRequest", "tool_name": "AskUserQuestion", "session_id": "session-one",
            "tool_input": {"questions": [{"question": "Which colour?", "header": "Colour", "multiSelect": False,
                "options": [{"label": "Red", "description": ""}, {"label": "Blue", "description": ""}]}]}}


@pytest.mark.parametrize("answered_at_the_computer", [True, False])
def test_a_question_answered_at_the_computer_leaves_no_report_behind(
        monkeypatch, tmp_path, answered_at_the_computer):
    """Through the real relay (seen with the real Claude Code, 2026-12-31):
    the form left the wrist and "Reported question … unverified" took its
    place, about a question that was already answered. A form nobody has
    answered yet still leaves its report."""
    queue = relay.CardQueue()
    queue.PROBE_SECONDS = 0.02
    auth = relay.Auth(path=str(tmp_path / "auth.json"))
    server, _queue = relay.serve("127.0.0.1", 0, queue=queue, auth=auth)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True).start()
    monkeypatch.setattr(relay, "_prompt_resolver", lambda card: lambda: answered_at_the_computer)
    monkeypatch.setattr(crc, "load_policy", lambda: dict(
        crc.DEFAULT_POLICY, mode="enforce", auto_allow="NONE", auth_file=auth.path,
        relay="http://127.0.0.1:%d" % server.server_port, relay_wait=0.3,
        audit_log=str(tmp_path / "audit.jsonl")))
    monkeypatch.setattr(crc, "RELAY_WAIT_SECONDS", 1.0)
    output = io.StringIO()
    try:
        assert crc.run_hook(io.StringIO(json.dumps(dict(QUESTION, cwd=str(tmp_path)))), output) == 0
        left = [card["headline"] for card in queue.pending()]
    finally:
        server.shutdown()
        server.server_close()
    assert "decision" not in json.loads(output.getvalue())["hookSpecificOutput"]
    assert left == ([] if answered_at_the_computer else ["Reported question on your computer"])
    (entry,) = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert entry["watch"] == "none"
    assert entry.get("left") == ("answered-elsewhere" if answered_at_the_computer else None)


@pytest.mark.parametrize("reply", [
    {"decision": "none", "left": "expired"}, {"decision": "none", "left": "hook-gone"},
    {"decision": "none", "left": ["answered-elsewhere"]}, {"decision": "none"},
    {"decision": "allow", "left": "answered-elsewhere"}])
def test_only_the_relays_own_word_says_a_question_was_answered_elsewhere(monkeypatch, reply):
    """An older relay says nothing, and any other reason is not an answer."""
    monkeypatch.setattr(crc, "_relay_key", lambda _policy: "test-key")
    nonce, signed = [], crc._signed_post

    def sign(*args):
        request, value = signed(*args)
        nonce.append(value)
        return request, value

    def send(request, timeout):
        raw = json.dumps(dict(reply, id="example")).encode()
        response = io.BytesIO(raw)
        response.status = 200
        response.headers = {"X-Tapproval-Proof2": wire.relay_proof2("test-key", nonce[-1], 200, raw)}
        return response
    monkeypatch.setattr(crc, "_signed_post", sign)
    monkeypatch.setattr(urllib.request, "urlopen", send)
    assert crc.ask_watch({"headline": "x"}, POLICY) == (reply["decision"], None)


def installed_hooks():
    command = crc._hook_command()
    return {"env": dict(crc.WATCH_ENV), "hooks": {
        "PermissionRequest": [{"matcher": "*", "hooks": [{"type": "command", "command": command, "timeout": 86460}]}],
        "Elicitation": [{"matcher": "*", "hooks": [{"type": "command", "command": command, "timeout": 130}]}]}}


def test_result_hook_migration_is_passive_idempotent_and_preserves_every_other_setting(settings):
    original = installed_hooks()
    foreign = {"matcher": "another-server", "hooks": [{"type": "command", "command": "foreign-handler"}]}
    original["hooks"]["ElicitationResult"] = [foreign]
    settings.write_text(json.dumps(original))
    assert crc.ensure_elicitation_result_hook()
    after = json.loads(settings.read_text())
    assert after["hooks"]["ElicitationResult"].pop() == {
        "matcher": "*", "hooks": [{"type": "command", "command": crc._hook_command(), "timeout": 10}]}
    assert after == original
    assert not crc.ensure_elicitation_result_hook()
    assert len(list(settings.parent.glob(settings.name + ".bak-*"))) == 1


@pytest.mark.parametrize("change", ["scoped-form", "foreign-form", "absent-form", "async-form", "duplicate-form",
                                    "scoped-result", "malformed-result", "disabled", "foreign-permission"])
def test_result_migration_does_not_expand_custom_or_foreign_hooks(settings, change):
    data = installed_hooks()
    form = data["hooks"]["Elicitation"][0]
    if change == "scoped-form":
        form["matcher"] = "single-server"
    elif change == "foreign-form":
        form["hooks"][0]["command"] = "another-copy/ClaudeRiskClassifier.py"
    elif change == "absent-form":
        data["hooks"].pop("Elicitation")
    elif change == "async-form":
        form["hooks"][0]["async"] = True
    elif change == "duplicate-form":
        form["hooks"].append(dict(form["hooks"][0]))
    elif change == "scoped-result":
        data["hooks"]["ElicitationResult"] = [dict(form, matcher="single-server")]
    elif change == "malformed-result":
        data["hooks"]["ElicitationResult"] = "custom"
    elif change == "disabled":
        data["disableAllHooks"] = True
    else:
        data["hooks"]["PermissionRequest"][0]["hooks"][0]["command"] = "another-copy/ClaudeRiskClassifier.py"
    before = json.dumps(data)
    settings.write_text(before)
    assert not crc.ensure_elicitation_result_hook()
    assert settings.read_text() == before
    assert not list(settings.parent.glob(settings.name + ".bak-*"))


def test_install_and_plugin_register_passive_result_and_uninstall_only_our_hook(settings, capsys):
    foreign = {"matcher": "other-server", "hooks": [{"type": "command", "command": "other-handler"}]}
    settings.write_text(json.dumps({"hooks": {"ElicitationResult": [foreign]}}))
    assert crc.run_install() == 0
    data = json.loads(settings.read_text())
    handler, = crc._settings_handlers(data, "ElicitationResult")
    assert handler["timeout"] == 10
    assert crc.run_watch(True) == 0
    assert crc._settings_handlers(json.loads(settings.read_text()), "ElicitationResult")[0]["timeout"] == 10
    assert crc.run_uninstall() == 0
    assert json.loads(settings.read_text())["hooks"]["ElicitationResult"] == [foreign]
    plugin, = crc._settings_handlers(_helper_manifest("hooks", "hooks.json"), "ElicitationResult")
    assert plugin["timeout"] == 10
    capsys.readouterr()


def test_result_plugin_steps_aside_only_for_a_matching_installed_result_hook(settings, monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_ROOT", os.path.dirname(os.path.abspath(crc.__file__)))
    data = installed_hooks()
    settings.write_text(json.dumps(data))
    assert not crc._installed_copy_asks("ElicitationResult", match_subject="example-service")
    data["hooks"]["ElicitationResult"] = [{"matcher": "example-service", "hooks": [
        {"type": "command", "command": crc._hook_command()}]}]
    settings.write_text(json.dumps(data))
    assert crc._installed_copy_asks("ElicitationResult", match_subject="example-service")
    assert not crc._installed_copy_asks("ElicitationResult", match_subject="other-service")


@pytest.mark.private_layout
def test_compiled_watch_report_routes_and_receipts_preserve_non_answer_semantics(tmp_path):
    if not shutil.which("xcrun"):
        pytest.skip("Apple frameworks are unavailable on this host")
    root = Path(__file__).resolve().parent
    model = (root / "WatchApp/Tapproval/RelayModel.swift").read_text()
    cloud = (root / "WatchApp/Tapproval/CloudRelay.swift").read_text()
    def function(source, signature):
        start = source.index(signature)
        end = source.index("\n    }\n", start) + len("\n    }\n")
        return source[start:end]
    card = model[model.index("struct WristCard:"):model.index("/// Connection status,")]
    # Compile the real card decoder, encrypted-record reader and receipt/
    # notice functions. Branding/color stubs do not participate in this test.
    source = '''import Foundation
import CloudKit
import SwiftUI
enum AgentMark {
    static func heading(_ value: String) -> String { value }
    static func place(_ value: String, agent: String?) -> String { value }
}
enum TierPalette { static func color(_ tier: String) -> Color? { nil } }
extension Color { static var wtAccent: Color { .purple } }
struct Notice { let icon: String; let tint: Color; let title: String; let body: String; let footnote: String? }
'''
    source += card
    source += '''enum CloudRelay {
    enum InteractionReceipt: Equatable { case waiting; case accepted(verdict: String, answer: String?); case refused(String?) }
    static func sealed(_ record: CKRecord, _ name: String, plain: String) -> String? {
        record.encryptedValues[name] as? String ?? record[plain] as? String
    }
'''
    for signature in ("static func card(from", "nonisolated static func decisionRecordName(",
                      "nonisolated static func interactionReceipt(from"):
        source += function(cloud, signature)
    source += "}\nenum RelayModel {\n"
    source += "static func sentenceStart(_ value: String) -> String { value }\n"
    for signature in ("nonisolated static func dismissedReportNotice(", "nonisolated static func hiddenQuestionNotice(",
                      "nonisolated static func sentThroughICloud(",
                      "nonisolated static func answerNoticeBody(", "nonisolated static func readable(",
                      "nonisolated static func noLongerWaitingNotice(", "nonisolated static func alreadyAnsweredNotice(",
                      "nonisolated static func earlierTapNotice(", "nonisolated static func tapWord("):
        source += function(model, signature)
    source += r'''}
let marker = #"{"version":1,"type":"report","status":"unverified"}"#
let raw = Data((#"{"id":"report","kind":"handoff","interaction":"# + marker + "}").utf8)
let direct = try JSONDecoder().decode(WristCard.self, from: raw)
var results: [String: Bool] = [:]
results["directIsReadOnly"] = direct.isHandoff && !direct.isQuestion && direct.form == nil && direct.report != nil
results["reportNeedsReceipt"] = direct.needsInteractionReceipt && direct.badge == "REPORT"
let again = try JSONDecoder().decode(WristCard.self, from: JSONEncoder().encode(direct))
results["codableKeepsReport"] = again.report == direct.report && again.isHandoff
let record = CKRecord(recordType: "Card", recordID: .init(recordName: "report"))
record.encryptedValues["encInteraction"] = marker
let cloud = CloudRelay.card(from: record)
results["cloudKeepsReport"] = cloud.report == direct.report && cloud.isHandoff && cloud.form == nil
record.encryptedValues["encInteraction"] = nil; record["interaction"] = marker
results["noPlaintextReportFallback"] = CloudRelay.card(from: record).report == nil
let bad = ["[]", #"{"version":true,"type":"report","status":"unverified"}"#,
           #"{"version":2,"type":"report","status":"unverified"}"#,
           #"{"version":1,"type":"report","status":"completed"}"#,
           #"{"version":1,"type":"report","status":"unverified","fields":[]}"#]
results["unknownNeverAnswersOrDismisses"] = bad.allSatisfy {
    record.encryptedValues["encInteraction"] = $0
    let c = CloudRelay.card(from: record)
    return c.isHandoff && c.form == nil && c.report == nil
}
results["roundTripCannotRemoveUnknownConstraints"] = try bad.allSatisfy {
    let data = Data((#"{"id":"unknown","interaction":"# + $0 + "}").utf8)
    let c = try JSONDecoder().decode(WristCard.self, from: data)
    let after = try JSONDecoder().decode(WristCard.self, from: JSONEncoder().encode(c))
    return after.isHandoff && after.report == nil && after.form == nil
}
let futureForm = #"{"version":1,"fields":[{"id":"name","label":"Name","kind":"text","required":true}],"can_decline":true,"unknown_constraint":true}"#
let unsupportedForm = try JSONDecoder().decode(InteractionPayload.self, from: Data(futureForm.utf8))
let afterForm = try JSONDecoder().decode(InteractionPayload.self, from: JSONEncoder().encode(unsupportedForm))
results["futureFormStaysUnsupported"] = !unsupportedForm.isSupported && !afterForm.isSupported
let payload = try JSONDecoder().decode(InteractionPayload.self, from: Data(marker.utf8))
let reencodedPayload = try JSONDecoder().decode(InteractionPayload.self, from: JSONEncoder().encode(payload))
results["bridgePayloadRoundTrip"] = payload.isSupported && payload.form == nil
    && reencodedPayload.report == direct.report
let receipt = CKRecord(recordType: "Decision", recordID: .init(recordName: "decision-report"))
receipt["cardId"] = "report"; receipt["verdict"] = "dismiss"; receipt["marker"] = 1 as Int64; receipt["receiptV1"] = "pending"
results["saveIsNotDismissal"] = CloudRelay.interactionReceipt(from: receipt, cardID: "report") == .waiting
receipt["marker"] = 2 as Int64; receipt["receiptV1"] = "accepted"
results["acceptedDismissal"] = CloudRelay.interactionReceipt(from: receipt, cardID: "report") == .accepted(verdict: "dismiss", answer: nil)
receipt.encryptedValues["encAnswer"] = "must not be an answer"
results["dismissalHasNoAnswer"] = CloudRelay.interactionReceipt(from: receipt, cardID: "report") == .waiting
let confirmed = RelayModel.sentThroughICloud(direct, "dismiss", answer: nil)
results["confirmedWords"] = confirmed.title == "Report dismissed" && confirmed.footnote == "Your computer's request is unchanged."
let uncertain = [RelayModel.noLongerWaitingNotice(direct, reason: "answered-elsewhere", computer: "Computer"),
                 RelayModel.alreadyAnsweredNotice(direct, earlier: "dismiss"),
                 RelayModel.earlierTapNotice(direct, earlier: "dismiss", computer: "Computer")]
results["uncertainWords"] = uncertain.allSatisfy { n in
    !["answered", "allowed", "denied"].contains(where: { n.title.lowercased().contains($0) })
}
let file = URL(fileURLWithPath: CommandLine.arguments[1])
var cache = InteractionReceiptCache(storage: file, key: "isolated-report-key", now: 10)
let saved = cache.remember(id: "report", changeTag: "tag", verdict: "dismiss", answer: nil, outcome: .accepted, now: 10)
let loaded = InteractionReceiptCache(storage: file, key: "isolated-report-key", now: 11)
results["dismissalReceiptSurvivesBridgeRestart"] = saved && loaded.outcome(id: "report", changeTag: "tag", verdict: "dismiss", answer: nil, now: 11) == .accepted
results["dismissalReceiptNeverApproves"] = loaded.outcome(id: "report", changeTag: "tag", verdict: "allow", answer: nil, now: 11) == nil
print(String(decoding: try JSONSerialization.data(withJSONObject: results), as: UTF8.self))
'''
    main = tmp_path / "main.swift"
    main.write_text(source)
    binary = tmp_path / "reports"
    built = subprocess.run(["swiftc", "-o", str(binary), str(root / "WatchApp/Shared/Interaction.swift"), str(main)],
                           capture_output=True, text=True, timeout=300)
    assert built.returncode == 0, built.stderr[-4000:]
    ran = subprocess.run([str(binary), str(tmp_path / "receipts.sealed")], capture_output=True, text=True, timeout=30)
    assert ran.returncode == 0, ran.stderr[-2000:]
    results = json.loads(ran.stdout)
    assert len(results) == 16 and all(results.values()), results


@pytest.mark.private_layout
def test_compiled_report_groups_counts_and_priority_do_not_claim_waiting(tmp_path):
    if not shutil.which("xcrun"):
        pytest.skip("Apple frameworks are unavailable on this host")
    root = Path(__file__).resolve().parent
    def read(name):
        return (root / "WatchApp" / name).read_text()
    def function(source, signature):
        start = source.index(signature)
        end = source.index("\n    }\n", start) + len("\n    }\n")
        return source[start:end]
    model = read("Tapproval/RelayModel.swift")
    types = read("Tapproval/RelayModel+Types.swift")
    sessions = read("Tapproval/Sessions.swift")
    reading = read("Tapproval/SessionDetail+Reading.swift")
    widgets = read("TapprovalWidgets/GlanceViews.swift")
    source = '''import Foundation
import SwiftUI
import WidgetKit
enum AgentMark {
    static func heading(_ value: String) -> String { value }
    static func place(_ value: String, agent: String?) -> String { value }
    static func plain(_ value: String) -> String { value }
    static func name(_ agent: String?) -> String { "Agent" }
}
extension Color { static var wtAccent: Color { .purple } }
'''
    source += model[model.index("struct WristCard:"):model.index("/// Connection status,")]
    source += "enum RelayModel {\nstatic let cardRowPrefix = \"card:\"\nstatic let fallbackComputer = \"your computer\"\n"
    for signature in ("struct Notice:", "struct CodeSession:", "enum SessionActivity:"):
        source += function(types, signature)
    for signature in ("nonisolated static func staysOnTheList(", "nonisolated static func ordered(",
                      "nonisolated static func cardRows(", "nonisolated static func matches(",
                      "nonisolated static func cards(of", "nonisolated static func needsYou(",
                      "nonisolated static func asking(", "nonisolated static func hasReport(",
                      "nonisolated static func requestsFirst(", "nonisolated static func sameSession(",
                      "nonisolated static func arrivalNotice("):
        source += function(model, signature)
    source += function(read("Tapproval/RelayModel+Glance.swift"), "nonisolated static func glance(")
    source += "}\nenum SessionsView {\n"
    for signature in ("struct SessionGroup {", "nonisolated static func allClear(", "nonisolated static func groups("):
        source += function(sessions, signature)
    source += "}\nenum SessionRow {\nstatic let archivingWords = \"Archiving when it finishes\"\n"
    for signature in ("static func connectionLine(", "private static func lineText(",
                      "static func backAt(", "private static func workingDetail("):
        source += function(sessions, signature)
    source += "}\nenum SessionDetailView {\n"
    for signature in ("enum Foot:", "nonisolated static func foot(", "nonisolated static func threadCards("):
        source += function(reading, signature)
    source += "}\nenum ArchiveSessionView {\n"
    archive = read("Tapproval/ArchiveSessionView.swift")
    for signature in ("enum Phase:", "nonisolated static func opening("):
        source += function(archive, signature)
    source += "}\n"
    source += widgets[widgets.index("let glanceAccent"):widgets.index("struct GlanceProvider:")]
    source += widgets[widgets.index("enum GlanceWords {"):widgets.index("struct GlanceView:")]
    source += r'''
func session(_ id: String, state: String = "idle", reason: String = "") throws -> RelayModel.CodeSession {
    try JSONDecoder().decode(RelayModel.CodeSession.self, from: Data(
        #"{"project":"project","session_id":"\#(id)","minutes_ago":0,"live":true,"state":"\#(state)","state_reason":"\#(reason)"}"#.utf8))
}
func report(_ id: String, _ sid: String) -> WristCard {
    WristCard(id: id, tier: "MEDIUM", headline: "Reported browser step", detail: "Unconfirmed",
              project: "project", kind: "handoff", sessionID: sid, report: InteractionReport())
}
let r = report("r", "s1-full")
let a = WristCard(id: "a", tier: "HIGH", headline: "Approve command", detail: "command", sessionID: "s1-full")
let other = WristCard(id: "b", tier: "LOW", headline: "Read", detail: "read", sessionID: "s2-full")
var results: [String: Bool] = [:]
let rows = RelayModel.cardRows([r], sessions: [])
results["orphanReportStaysVisibleWithoutInventedLiveness"] = rows.count == 1 && !rows[0].isLive && rows[0].activity == .idle
results["archiveInFlightCannotHideReport"] = RelayModel.staysOnTheList(leaving: true, asking: RelayModel.hasReport(rows[0], cards: [r]))
for (i, cards) in [[r, a], [a, r]].enumerated() {
    let mixed = RelayModel.cardRows(cards, sessions: [])
    results["realRequestOwnsSyntheticRow\(i)"] = mixed.count == 1 && mixed[0].isLive && mixed[0].activity == .asking
    results["realRequestOwnsThreadFoot\(i)"] = SessionDetailView.foot(waiting: cards) == .answers(a)
        && SessionDetailView.threadCards(waiting: cards).last?.id == a.id
        && RelayModel.cards(of: mixed[0], in: cards).first?.id == a.id
}
results["archiveReportDoesNotAskForAnswer"] = ArchiveSessionView.opening(working: true, cardWaiting: false, reportWaiting: true) == .reportWaiting
results["archiveRealRequestWinsReport"] = ArchiveSessionView.opening(working: true, cardWaiting: true, reportWaiting: true) == .cardWaiting
results["stableOrderWithinKinds"] = RelayModel.requestsFirst([r, a, report("r2", "s3"), other]).map(\.id) == ["a", "b", "r", "r2"]
let now = Date()
let pure = RelayModel.glance(cards: [r, report("duplicate-session", "s1-full")], sessions: rows, listIsLive: true, now: now)
let entry = GlanceEntry(date: now, glance: pure)
results["reportIsNotWaiting"] = pure.needsYou == 0 && pure.reportCount == 1 && pure.waiting.map(\.badge) == ["REPORT"]
results["reportFaceIsUncertain"] = GlanceWords.count(entry) == "?" && GlanceWords.headline(entry) == "Report to check"
    && GlanceWords.dot(entry) == .gray && GlanceWords.cornerShows(entry) && entry.relevance?.score == 0
results["reportBadgeIsNeutral"] = GlanceWords.symbol("REPORT") == "doc" && GlanceWords.tint("REPORT") == .gray
let mixedGlance = RelayModel.glance(cards: [r, a, report("r2", "s3")], sessions: [], listIsLive: false, now: now)
let mixedEntry = GlanceEntry(date: now, glance: mixedGlance)
results["realCountWinsMixedFace"] = mixedGlance.needsYou == 1 && mixedGlance.reportCount == 2
    && mixedGlance.waiting.map(\.badge) == ["HIGH", "REPORT"] && GlanceWords.count(mixedEntry) == "1"
    && GlanceWords.headline(mixedEntry) == "1 needs you" && GlanceWords.dot(mixedEntry) == glanceAccent
let old = GlanceEntry(date: now.addingTimeInterval(Glance.believedFor + 1), glance: pure)
results["staleReportRemainsUntrusted"] = GlanceWords.count(old) == "—" && GlanceWords.headline(old) == "Tapproval"
let blank = Glance(needsYou: 0, working: 0, waiting: [], writtenAt: now)
var withReport = blank; withReport.reports = 1
results["newReportReloadsFace"] = !blank.sameFace(as: withReport)
let legacyData = Data(#"{"needsYou":0,"working":0,"waiting":[],"writtenAt":0}"#.utf8)
let legacy = try JSONDecoder().decode(Glance.self, from: legacyData)
results["legacySnapshotDecodes"] = legacy.reportCount == 0 && legacy.sameFace(as: blank)
let roundTrip = try JSONDecoder().decode(Glance.self, from: JSONEncoder().encode(pure))
results["reportSnapshotRoundTrip"] = roundTrip.reportCount == 1 && roundTrip.needsYou == 0
let noIDs = RelayModel.glance(cards: [report("empty1", ""), report("empty2", ""), other], sessions: [], listIsLive: true)
results["emptySessionDoesNotSwallowRequests"] = noIDs.needsYou == 1 && noIDs.reportCount == 2
let terminal = try session("s1", state: "asking", reason: "terminal")
results["liveNativeRequestWinsReport"] = RelayModel.needsYou(terminal, cards: [r], listIsLive: true)
    && RelayModel.glance(cards: [r], sessions: [terminal, terminal], listIsLive: true).needsYou == 1
results["staleNativeRequestDoesNotMakeReportLive"] = !RelayModel.needsYou(terminal, cards: [r], listIsLive: false)
    && RelayModel.glance(cards: [r], sessions: [terminal], listIsLive: false).needsYou == 0
var matrix = 0
var matrixOK = true
for state in ["idle", "running", "asking"] {
  for live in [false, true] {
    for cards in [[r], [r, a], [a, r], [r, other], [report("empty", "")]] {
      let listed = [try session("s1", state: state, reason: "terminal"), try session("s2", state: "running")]
      let all = listed + RelayModel.cardRows(cards, sessions: listed)
      let needs: (RelayModel.CodeSession) -> Bool = { RelayModel.needsYou($0, cards: cards, listIsLive: live) }
      let reports: (RelayModel.CodeSession) -> Bool = { RelayModel.hasReport($0, cards: cards) }
      let groups = SessionsView.groups(all, needsYou: needs, reports: reports)
      matrixOK = matrixOK && groups.flatMap(\.sessions).count == Set(all.map(\.id)).count
          && !SessionsView.allClear(groups, starting: false)
          && RelayModel.ordered(all, needsYou: needs, reports: reports) == groups.flatMap(\.sessions)
      for group in groups {
        for s in group.sessions {
          let line = SessionRow.connectionLine(session: s, pending: group.forYou, viaCloud: !live, reported: group.reported)
          matrixOK = matrixOK && group.forYou == needs(s)
              && group.reported == (!needs(s) && reports(s))
              && line.text.hasPrefix("Needs") == needs(s)
          if group.reported {
            matrixOK = matrixOK && group.title == "REPORTS" && line.text == "Status unconfirmed" && !line.direct && line.glyph == "doc"
          }
        }
      }
      matrix += 1
    }
  }
}
results["thirtyGroupingRouteCases"] = matrix == 30 && matrixOK
let rr = RelayModel.arrivalNotice([r], depth: 1, onCard: false, threads: [], showing: nil)!
results["reportArrivalIsNotAnAnswer"] = rr.title == "Report to check" && rr.reports == 1 && rr.tint == .secondary
let aa = RelayModel.arrivalNotice([a], depth: 1, onCard: false, threads: [], showing: nil)!
let ar = RelayModel.arrivalNotice([r], depth: 1, onCard: false, threads: [], showing: aa)!
let ra = RelayModel.arrivalNotice([a], depth: 1, onCard: false, threads: [], showing: rr)!
results["mixedArrivalsKeepExactCounts"] = ar.title == "1 waiting · 1 report" && ar.title == ra.title && ar.reports == 1
let both = RelayModel.arrivalNotice([r, report("r2", "s3")], depth: 1, onCard: false, threads: [], showing: nil)!
results["reportArrivalsStayReports"] = both.title == "2 reports to check" && both.arrivals == 2 && both.reports == 2
let approvals = RelayModel.arrivalNotice([a, other], depth: 1, onCard: false, threads: [], showing: nil)!
results["approvalArrivalUnchanged"] = approvals.title == "2 waiting" && approvals.reports == 0
print(String(decoding: try JSONSerialization.data(withJSONObject: results), as: UTF8.self))
'''
    main = tmp_path / "main.swift"
    main.write_text(source)
    binary = tmp_path / "report-groups"
    built = subprocess.run(["swiftc", "-o", str(binary), str(root / "WatchApp/Shared/Interaction.swift"),
                            str(root / "WatchApp/Shared/Glance.swift"), str(main)],
                           capture_output=True, text=True, timeout=300)
    assert built.returncode == 0, built.stderr[-6000:]
    ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
    assert ran.returncode == 0, ran.stderr[-2000:]
    results = json.loads(ran.stdout)
    assert len(results) == 25 and all(results.values()), results


def stored_queue(path):
    queue = relay.CardQueue()
    assert queue.load_handoff_reports(path)
    return queue


def test_reports_restore_same_ids_without_restarting_any_native_request(tmp_path):
    path = tmp_path / "data" / "reports.json"
    first = stored_queue(path)
    ids = [first.handoff_notice(notice()), first.handoff_notice(notice(kind="form", request_id=None))]
    first.handoff_notice(notice(event="native-response", action="accept"))
    restored = stored_queue(path)
    assert restored.pending() == first.pending()
    assert [card["id"] for card in restored.pending()] == ids
    assert "Completion has not been verified" in restored.pending()[0]["detail"]
    assert not restored._decisions and not restored._session_allows
    assert restored.handoff_notice(notice()) == ids[0]
    for card_id in ids:
        for action in ("allow", "always", "deny", "answer", "dont_ask"):
            assert not restored.decide(card_id, action, "arbitrary text")
    assert relay._host.owner_only(path) is True
    raw = json.loads(path.read_text())
    assert not {"cards", "decisions", "answers", "grants", "content", "url", "schema"}.intersection(raw)
    assert raw["reports"][0]["notice"] == notice()


def test_dismissal_and_its_lost_ack_survive_restart_without_reappearing(tmp_path):
    path = tmp_path / "reports.json"
    queue = stored_queue(path)
    card_id = queue.handoff_notice(notice())
    assert queue.decide(card_id, "dismiss")
    restarted = stored_queue(path)
    assert not restarted.pending()
    assert restarted.left_because(card_id) == "dismissed"
    assert restarted.decide(card_id, "dismiss")
    assert restarted.handoff_notice(notice()) == ""
    assert not restarted._decisions and not restarted._session_allows


@pytest.mark.parametrize("event, action", [("native-response", "cancel"), ("native-response", "decline"),
                                          ("completed", None)])
def test_exact_native_completion_survives_restart_and_refuses_late_report(tmp_path, event, action):
    path = tmp_path / "reports.json"
    queue = stored_queue(path)
    card_id = queue.handoff_notice(notice())
    other = queue.handoff_notice(notice(request_id="another-request"))
    result = notice(event=event)
    if action:
        result["action"] = action
    queue.handoff_notice(result)
    restarted = stored_queue(path)
    assert [c["id"] for c in restarted.pending()] == [other]
    assert restarted.handoff_notice(notice()) == ""
    assert restarted.left_because(card_id) == "answered-elsewhere"
    assert not restarted.decide(card_id, "dismiss")
    assert not restarted._decisions


def test_completion_before_report_survives_restart(tmp_path):
    path = tmp_path / "reports.json"
    stored_queue(path).handoff_notice(notice(event="completed"))
    restarted = stored_queue(path)
    assert restarted.handoff_notice(notice()) == ""
    assert not restarted.pending()


@pytest.mark.parametrize("rollback", [False, True])
def test_restart_does_not_renew_a_report_or_believe_a_rolled_back_clock(tmp_path, monkeypatch, rollback):
    path = tmp_path / "reports.json"
    at = [1000.0]
    monkeypatch.setattr(relay.CardQueue, "wall_clock", staticmethod(lambda: at[0]))
    queue = stored_queue(path)
    card_id = queue.handoff_notice(notice())
    at[0] += 100
    restarted = stored_queue(path)
    assert [card["id"] for card in restarted.pending()] == [card_id]
    at[0] = 900 if rollback else 1000 + queue.HANDOFF_NOTICE_SECONDS
    assert not restarted.pending()
    again = stored_queue(path)
    assert not again.pending()
    assert again.left_because(card_id) == "expired"
    assert not again._decisions


def test_failed_durable_dismissal_rolls_back_and_a_retry_succeeds(tmp_path, monkeypatch):
    path = tmp_path / "reports.json"
    queue = stored_queue(path)
    card_id = queue.handoff_notice(notice())
    before = path.read_bytes()
    with monkeypatch.context() as patch:
        patch.setattr(relay.os, "replace", lambda *a: (_ for _ in ()).throw(OSError("isolated disk failure")))
        assert not queue.decide(card_id, "dismiss")
        assert [card["id"] for card in queue.pending()] == [card_id]
        assert queue.left_because(card_id) is None
        assert path.read_bytes() == before
        assert any(c["key"] == "interaction_reports" for c in relay.conditions())
    assert queue.decide(card_id, "dismiss")
    assert not any(c["key"] == "interaction_reports" for c in relay.conditions())
    assert stored_queue(path).decide(card_id, "dismiss")
    assert not list(tmp_path.glob(".interaction-reports-*"))


def test_failed_report_write_returns_no_http_ack_and_preserves_native_prompt(tmp_path, monkeypatch):
    path = tmp_path / "reports.json"
    queue = stored_queue(path)
    monkeypatch.setattr(relay._host, "restrict_to_owner", lambda *a, **k: False)
    replies = []
    handler = SimpleNamespace(queue=queue, _read_json=notice,
                              _send_json=lambda body, status=200: replies.append((body, status)))
    relay.RelayHandler._post_handoff_notice(handler, "/interaction/handoff", {})
    assert replies == [({"recorded": False, "error": "report storage unavailable"}, 503)]
    assert not queue.pending() and not queue._decisions
    assert not path.exists()
    assert not list(tmp_path.glob(".interaction-reports-*"))


def test_failed_native_completion_keeps_an_uncertain_report_until_retry(tmp_path, monkeypatch):
    path = tmp_path / "reports.json"
    queue = stored_queue(path)
    card_id = queue.handoff_notice(notice())
    before = queue.pending()
    with monkeypatch.context() as patch:
        patch.setattr(relay.os, "replace", lambda *a: (_ for _ in ()).throw(OSError("isolated disk failure")))
        with pytest.raises(OSError, match="report storage unavailable"):
            queue.handoff_notice(notice(event="completed"))
        assert queue.pending() == before
        assert queue.left_because(card_id) is None
    queue.handoff_notice(notice(event="completed"))
    assert not stored_queue(path).pending()


@pytest.mark.parametrize("change", [
    lambda p: p.update(version=True), lambda p: p.update(version=2), lambda p: p.update(unknown=True),
    lambda p: p.update(written_at=float("nan")), lambda p: p.update(reports="bad"),
    lambda p: p["reports"][0].update(id="arbitrary-native-id"),
    lambda p: p["reports"][0].update(at=True), lambda p: p["reports"][0].update(at=float("inf")),
    lambda p: p["reports"][0].update(browser_accepted="true"),
    lambda p: p["reports"][0].update(permission="allow"),
    lambda p: p["reports"][0]["notice"].update(url="https://example.invalid/login"),
    lambda p: p["reports"][0]["notice"].update(event="completed"),
    lambda p: p["reports"].append(dict(p["reports"][0])),
    lambda p: p.update(closed=[{"scope": ["s", None, "form", "id"], "at": 100}]),
    lambda p: p.update(left=[{"id": "0123456789ab", "reason": "allowed", "at": 100}]),
])
def test_bad_report_storage_is_preserved_and_cannot_recreate_permissions(tmp_path, change):
    path = tmp_path / "reports.json"
    queue = stored_queue(path)
    queue.handoff_notice(notice())
    payload = json.loads(path.read_text())
    change(payload)
    path.write_text(json.dumps(payload))
    before = path.read_bytes()
    restarted = relay.CardQueue()
    assert not restarted.load_handoff_reports(path)
    assert not restarted.pending() and not restarted._decisions and not restarted._session_allows
    with pytest.raises(OSError):
        restarted.handoff_notice(notice())
    assert path.read_bytes() == before, "an unreadable journal was overwritten"
    # This report-only problem must not stop ordinary approvals.
    restarted._pending["ordinary"] = {"id": "ordinary", "tier": "HIGH", "headline": "Synthetic request"}
    assert restarted.decide("ordinary", "deny")
    assert restarted._decisions["ordinary"][0] == "deny"


def test_storage_refuses_links_and_oversized_files(tmp_path):
    path = tmp_path / "reports.json"
    queue = stored_queue(path)
    queue.handoff_notice(notice())
    before = path.read_bytes()
    link = tmp_path / "report-link.json"
    try:
        link.symlink_to(path)
    except (OSError, NotImplementedError):
        pass  # Some Windows test accounts cannot create links.
    else:
        assert not relay.CardQueue().load_handoff_reports(link)
        assert path.read_bytes() == before
    path.write_bytes(b" " * (1024 * 1024 + 1))
    assert not relay.CardQueue().load_handoff_reports(path)


def test_restored_reports_remain_bounded_and_do_not_save_native_grants(tmp_path):
    path = tmp_path / "reports.json"
    queue = stored_queue(path)
    queue._session_allows.add(("session", "tool", "synthetic-grant"))
    queue._decisions["native"] = ("allow", "synthetic-answer")
    first = queue.handoff_notice(notice(request_id=None))
    for _ in range(queue.HANDOFF_NOTICE_MAX):
        queue.handoff_notice(notice(request_id=None))
    restarted = stored_queue(path)
    assert len(restarted.pending()) == queue.HANDOFF_NOTICE_MAX
    assert restarted.left_because(first) == "expired"
    assert not restarted._session_allows and not restarted._decisions
    assert "synthetic-grant" not in path.read_text() and "synthetic-answer" not in path.read_text()


def test_missing_native_identity_is_not_invented_on_restart(tmp_path):
    path = tmp_path / "reports.json"
    queue = stored_queue(path)
    ids = [queue.handoff_notice(notice(kind="form", request_id=None)) for _ in range(2)]
    restarted = stored_queue(path)
    assert [c["id"] for c in restarted.pending()] == ids
    with pytest.raises(ValueError):
        restarted.handoff_notice(notice(kind="form", request_id=None, event="native-response", action="cancel"))
    assert restarted.decide(ids[0], "dismiss")
    assert [c["id"] for c in stored_queue(path).pending()] == [ids[1]]


def test_restored_dismissal_receipt_answers_http_without_startup_delay(tmp_path):
    path = tmp_path / "reports.json"
    queue = stored_queue(path)
    card_id = queue.handoff_notice(notice())
    assert queue.decide(card_id, "dismiss")
    restarted = stored_queue(path)
    replies = []
    handler = SimpleNamespace(queue=restarted, _read_json=lambda: {"id": card_id, "decision": "dismiss"},
                              _proves_bootstrap=lambda: False,
                              _send_json=lambda body, status=200: replies.append((body, status)))
    relay.RelayHandler._post_decision(handler, "/decision", {})
    assert replies == [({"ok": True}, 200)]


def test_reports_and_dismissal_survive_separate_process_restarts(tmp_path):
    path = tmp_path / "reports.json"
    script = r'''
import json, sys
import watch_relay as relay
q = relay.CardQueue()
assert q.load_handoff_reports(sys.argv[1])
if sys.argv[2] == "report":
    n = {"version": 1, "event": "reported", "kind": "browser", "session_id": "isolated-session",
         "server": "example-service", "request_id": "isolated-request", "project": "example"}
    print(json.dumps({"id": q.handoff_notice(n)}))
elif sys.argv[2] == "dismiss":
    [card] = q.pending()
    assert card["id"] == sys.argv[3] and card["kind"] == "handoff" and not card["can_always"]
    print(json.dumps({"dismissed": q.decide(card["id"], "dismiss")}))
else:
    assert not q.pending() and not q.not_here_yet(sys.argv[3])
    assert not q._decisions and not q._session_allows
    print(json.dumps({"receipt": q.decide(sys.argv[3], "dismiss")}))
'''
    def run(mode, card_id=""):
        done = subprocess.run([sys.executable, "-c", script, str(path), mode, card_id],
                              cwd=Path(relay.__file__).parent, capture_output=True, text=True, timeout=30)
        assert done.returncode == 0, done.stderr
        return json.loads(done.stdout)
    card_id = run("report")["id"]
    assert run("dismiss", card_id) == {"dismissed": True}
    assert run("receipt", card_id) == {"receipt": True}


def test_concurrent_native_cancel_and_dismissal_never_create_a_native_answer(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    path = tmp_path / "reports.json"
    queue = stored_queue(path)
    card_id = queue.handoff_notice(notice())
    with ThreadPoolExecutor(max_workers=2) as pool:
        dismiss = pool.submit(queue.decide, card_id, "dismiss")
        cancel = pool.submit(queue.handoff_notice, notice(event="native-response", action="cancel"))
        accepted = dismiss.result(timeout=5)
        cancel.result(timeout=5)
    restarted = stored_queue(path)
    assert not restarted.pending() and not restarted._decisions and not restarted._session_allows
    assert restarted.decide(card_id, "dismiss") == accepted
    assert restarted.handoff_notice(notice()) == ""


def test_monotonic_expiry_survives_restart_then_a_frozen_wall_clock(tmp_path, monkeypatch):
    path = tmp_path / "reports.json"
    at, mono = [1000.0], [100.0]
    monkeypatch.setattr(relay.CardQueue, "wall_clock", staticmethod(lambda: at[0]))
    monkeypatch.setattr(relay.time, "monotonic", lambda: mono[0])
    queue = stored_queue(path)
    card_id = queue.handoff_notice(notice())
    at[0] += queue.HANDOFF_NOTICE_SECONDS - 10
    mono[0] = 5.0  # A new boot's monotonic clock has a different origin.
    restarted = stored_queue(path)
    assert restarted.pending()[0]["id"] == card_id
    mono[0] += 11
    assert not restarted.pending()
    assert restarted.left_because(card_id) == "expired"
    assert not stored_queue(path).pending(), "monotonic expiry was lost on a second restart"


def test_storage_limit_and_injected_permission_failures_never_lose_the_previous_file(tmp_path, monkeypatch):
    path = tmp_path / "reports.json"
    queue = stored_queue(path)
    first = queue.handoff_notice(notice())
    before = path.read_bytes()
    with monkeypatch.context() as patch:
        patch.setattr(relay._host, "restrict_to_owner", lambda *a, **k: False)
        with pytest.raises(OSError):
            queue.handoff_notice(notice(request_id="second"))
    assert path.read_bytes() == before
    assert [card["id"] for card in queue.pending()] == [first]
    assert stored_queue(path).pending() == queue.pending()


def test_withdrawn_report_and_receipt_stay_withdrawn_after_restart(tmp_path):
    path = tmp_path / "reports.json"
    queue = stored_queue(path)
    card_id = queue.handoff_notice(notice())
    queue.withdraw(card_id)
    restored = stored_queue(path)
    assert not restored.pending() and not restored.not_here_yet(card_id)
    assert restored.left_because(card_id) == "answered-elsewhere"
    assert restored.handoff_notice(notice()) == ""
    assert not restored.decide(card_id, "dismiss")


def test_failed_dismissal_storage_is_a_retryable_http_result(tmp_path, monkeypatch):
    path = tmp_path / "reports.json"
    queue = stored_queue(path)
    card_id = queue.handoff_notice(notice())
    replies = []
    handler = SimpleNamespace(queue=queue, _read_json=lambda: {"id": card_id, "decision": "dismiss"},
                              _proves_bootstrap=lambda: False,
                              _send_json=lambda body, status=200: replies.append((body, status)))
    with monkeypatch.context() as patch:
        patch.setattr(relay.os, "replace", lambda *a: (_ for _ in ()).throw(OSError("isolated disk failure")))
        relay.RelayHandler._post_decision(handler, "/decision", {})
    assert replies == [({"ok": False, "retry": True}, 503)]
    assert queue.pending()[0]["id"] == card_id
    relay.RelayHandler._post_decision(handler, "/decision", {})
    assert replies[-1] == ({"ok": True}, 200)
    assert stored_queue(path).decide(card_id, "dismiss")


def test_expiry_write_failure_never_blocks_regular_cards_and_retries(tmp_path, monkeypatch):
    path = tmp_path / "reports.json"
    at = [1000.0]
    monkeypatch.setattr(relay.CardQueue, "wall_clock", staticmethod(lambda: at[0]))
    queue = stored_queue(path)
    card_id = queue.handoff_notice(notice())
    ordinary = {"id": "ordinary", "tier": "HIGH", "headline": "Synthetic request"}
    queue._pending["ordinary"] = ordinary
    at[0] += queue.HANDOFF_NOTICE_SECONDS
    with monkeypatch.context() as patch:
        patch.setattr(relay.os, "replace", lambda *a: (_ for _ in ()).throw(OSError("isolated disk failure")))
        assert queue.pending() == [ordinary]
        assert queue.left_because(card_id) == "expired"
        assert any(c["key"] == "interaction_reports" for c in relay.conditions())
    assert queue.pending() == [ordinary]
    assert not stored_queue(path).pending()
    assert not any(c["key"] == "interaction_reports" for c in relay.conditions())


def test_real_startup_loads_reports_only_after_owning_the_port_and_before_serving():
    import inspect
    source = inspect.getsource(relay.main)
    assert source.index("server, queue = serve(") < source.index("queue.load_handoff_reports(")
    assert source.index("queue.load_handoff_reports(") < source.index("_start_tls(")


@pytest.mark.parametrize("message", [
    'MCP server "example-service" confirmed elicitation native-url-one complete',
    'MCP server "example-service" confirmed elicitation native-url-two complete',
    'MCP server "example-service" confirmed elicitation unknown-request complete',
])
def test_text_only_native_completion_never_guesses_between_concurrent_browser_reports(monkeypatch, message):
    queue = relay.CardQueue()
    ids = {queue.handoff_notice(notice()), queue.handoff_notice(notice(request_id="native-url-two"))}
    event = {"hook_event_name": "Notification", "session_id": "session-one",
             "notification_type": "elicitation_complete", "message": message}
    # This is the installed client's observed shape. No structured native
    # request/server identity survives into the hook; its sentence is not an API.
    monkeypatch.setattr(crc, "load_policy", lambda: POLICY)
    monkeypatch.setattr(crc, "_signed_post", lambda *a, **k: pytest.fail("guessed completion was posted"))
    output = io.StringIO()
    assert crc.run_hook(io.StringIO(json.dumps(event)), output) == 0
    assert output.getvalue() == ""
    assert {card["id"] for card in queue.pending()} == ids
    assert all("unverified" in card["detail"] for card in queue.pending())
    assert not queue._decisions and not queue._session_allows
