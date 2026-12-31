"""A watch app from before the question forms (3.0.13 and older) loses nothing.

It draws a form as "answer on your computer", so until every watch in use has
said it shows forms (/pending?forms=1), the helper sends the cards that app
knows, and never holds a dialog at the computer for a form it cannot show.
"""
# ruff: noqa: F403, F405
from tests_common import *
import json
from types import SimpleNamespace

import codex_approvals
import tapproval_wire as wire
import watch_relay as relay

DAY = 86400
ONE = {"questions": [{"question": "Which colour?", "header": "Colour", "multiSelect": False,
                      "options": [{"label": "Red", "description": "warm"},
                                  {"label": "Blue", "description": "cool"}]}]}
THREE = {"questions": ONE["questions"] + [
    {"question": "Which tests?", "header": "Tests", "multiSelect": True,
     "options": [{"label": "Unit", "description": ""}, {"label": "Lint", "description": ""}]},
    {"question": "Ship it?", "header": "", "multiSelect": False,
     "options": [{"label": "Yes", "description": ""}, {"label": "No", "description": ""}]}]}
POLICY = {"mode": "enforce", "relay": "http://127.0.0.1:1", "relay_wait": 10.0}


@pytest.fixture
def older_watch(monkeypatch):
    """The suite's watch shows forms (tests_common); here it does not."""
    monkeypatch.setattr(crc, "_watches_show_forms", lambda policy: False)


class TestClaudesQuestions:
    def test_a_plain_question_keeps_its_answer_buttons(self, older_watch):
        sent = []

        def tap(card, policy, project=None):
            sent.append(card)
            return "answer", "Blue"
        assert crc.ask_questions({"tier": "MEDIUM"}, ONE, POLICY, ask=tap) == (
            "answer", {"Which colour?": "Blue"})
        (card,) = sent
        assert card["kind"] == "question" and card["options"] == ["Red", "Blue"]
        assert "interaction" not in card

    def test_several_questions_are_asked_in_turn_and_go_back_together(self, older_watch):
        replies = iter(["Red", "Unit\nLint", "No"])
        sent = []

        def tap(card, policy, project=None):
            sent.append(card["headline"])
            return "answer", next(replies)
        assert crc.ask_questions({}, THREE, POLICY, ask=tap) == ("answer", {
            "Which colour?": "Red", "Which tests?": ["Unit", "Lint"], "Ship it?": "No"})
        assert [line[:6] for line in sent] == ["1 of 3", "2 of 3", "3 of 3"]

    @pytest.mark.parametrize("second", [("none", None), ("allow", None), ("answer", "")])
    def test_half_an_answer_is_no_answer(self, older_watch, second):
        replies = iter([("answer", "Red"), second])
        assert crc.ask_questions({}, THREE, POLICY,
                                 ask=lambda *a, **k: next(replies)) == ("none", None)

    def test_a_deny_denies_the_call(self, older_watch):
        assert crc.ask_questions({}, THREE, POLICY,
                                 ask=lambda *a, **k: ("deny", None)) == ("deny", None)

    def test_the_questions_share_the_hooks_one_wait(self, older_watch, monkeypatch):
        clock = [100.0]
        monkeypatch.setattr("time.monotonic", lambda: clock[0])
        waits = []

        def slow(card, policy, project=None):
            waits.append(policy["relay_wait"])
            clock[0] += 6.0
            return "answer", card["options"][0]
        assert crc.ask_questions({}, THREE, POLICY, ask=slow) == ("none", None)
        assert waits == [10.0, 4.0]

    def test_a_question_to_type_stays_at_the_terminal(self, older_watch):
        typed = {"questions": [{"question": "Name?", "kind": "text"}]}
        assert crc.ask_questions({}, typed, POLICY,
                                 ask=lambda *a, **k: pytest.fail("no card")) == ("none", None)

    def test_a_watch_that_shows_forms_gets_the_form(self):
        sent = []

        def tap(card, policy, project=None):
            sent.append(card)
            return "answer", json.dumps({"version": 1, "values": {"q0": "Blue"}})
        assert crc.ask_questions({}, ONE, POLICY, ask=tap)[1] == {"Which colour?": "Blue"}
        assert sent[0]["interaction"]["fields"][0]["options"] == ["Red", "Blue"]


class TestAToolsForm:
    EVENT = {"hook_event_name": "Elicitation", "mode": "form", "session_id": "s-1",
             "mcp_server_name": "shop", "message": "Which colour?",
             "requested_schema": {"type": "object", "properties": {"colour": {"type": "string"}}}}

    def test_the_dialog_at_the_computer_is_not_held_back(self, older_watch, monkeypatch):
        """This hook runs before Claude Code's own dialog, for up to two
        minutes: a card nobody can answer would only hide the form."""
        monkeypatch.setattr(crc, "ask_watch", lambda *a, **k: pytest.fail("held the dialog"))
        assert crc.elicitation_response(self.EVENT, POLICY) is None

    def test_a_watch_that_shows_forms_is_asked(self, monkeypatch):
        asked = []
        monkeypatch.setattr(crc, "ask_watch", lambda card, *a, **k: asked.append(card) or ("deny", None))
        assert crc.elicitation_response(self.EVENT, POLICY)["hookSpecificOutput"]["action"] == "decline"
        assert len(asked) == 1


class TestReportsAnOlderWatchCannotClear:
    NOTICE = {"version": 1, "event": "reported", "kind": "browser", "session_id": "s-1",
              "server": "shop", "request_id": "r-1", "project": "p"}

    def _post(self, queue, notice):
        said = []
        relay.RelayHandler._post_handoff_notice(SimpleNamespace(
            queue=queue, _read_json=lambda: notice,
            _send_json=lambda body, status=200: said.append((body, status))), "", {})
        return said[0]

    def test_none_is_left_on_its_list(self):
        queue = relay.CardQueue()
        queue.shows_forms = lambda: False
        assert self._post(queue, self.NOTICE) == ({"recorded": False}, 200)
        assert queue.pending() == []

    def test_one_left_from_before_is_still_cleared(self):
        queue = relay.CardQueue()
        assert self._post(queue, self.NOTICE)[0]["recorded"] is True
        queue.shows_forms = lambda: False
        self._post(queue, dict(self.NOTICE, event="native-response", action="cancel"))
        assert queue.pending() == []


class TestCodexsToolChoices:
    def _message(self, field, required=("colour",), message="Which colour?"):
        return {"id": 1, "method": "mcpServer/elicitation/request", "params": {
            "threadId": "thread-1", "turnId": "turn-1", "serverName": "shop", "mode": "form",
            "message": message, "requestedSchema": {
                "type": "object", "properties": {"colour": field}, "required": list(required)}}}

    def _older(self, field, **kwargs):
        form = codex_approvals.mcp_input_form(self._message(field, **kwargs))
        assert form is not None
        return codex_approvals.older_watch_choice(form)

    @pytest.mark.parametrize("field,labels,values", [
        ({"type": "string", "enum": ["Red", "Blue"]}, ["Red", "Blue"], ["Red", "Blue"]),
        ({"type": "string", "enum": ["r", "b"], "enumNames": ["Red", "Blue"]}, ["Red", "Blue"], ["r", "b"]),
        ({"type": "string", "oneOf": [{"const": "r", "title": "Red"}, {"const": "b", "title": "Blue"}]},
         ["Red", "Blue"], ["r", "b"]),
        ({"type": "boolean"}, ["Yes", "No"], [True, False])])
    def test_one_choice_keeps_its_buttons_and_its_native_values(self, field, labels, values):
        card, answers = self._older(field)
        assert card["kind"] == "question" and "interaction" not in card
        assert card["options"] == labels + ["Decline request"]
        # The Mac bridge reads no list at all with a card missing one of these.
        assert all(isinstance(card[name], str) and card[name] for name in ("tier", "headline", "detail"))
        form = codex_approvals.mcp_input_form(self._message(field))["interaction"]
        assert [wire.interaction_values(form, answers[label])["colour"] for label in labels] == values
        assert answers["Decline request"] is None

    def test_the_fields_own_words_are_on_the_card(self):
        """An older question card shows its header and headline, nothing else."""
        card, _ = self._older({"type": "boolean", "title": "Paint", "description": "Costs 40 dollars"})
        for words in ("shop", "Which colour?", "Paint", "Costs 40 dollars"):
            assert words in card["question_header"] + "\n" + card["headline"]

    @pytest.mark.parametrize("field,message", [
        ({"type": "string"}, "Which colour?"),
        ({"type": "integer"}, "How many?"),
        ({"type": "string", "enum": ["Red", "Decline request"]}, "Which colour?"),
        ({"type": "string", "enum": ["Red", "two\nlines"]}, "Which colour?"),
        ({"type": "string", "enum": ["r", "b"], "enumNames": ["Same", "Same"]}, "Which colour?"),
        ({"type": "string", "enum": ["%d" % n for n in range(9)]}, "Which colour?"),
        ({"type": "boolean", "description": "x" * 400}, "y" * 1400)])
    def test_what_it_cannot_show_whole_stays_with_codex(self, field, message):
        assert self._older(field, message=message) is None

    @pytest.mark.parametrize("tap,action", [
        ("Blue", {"action": "accept", "content": {"colour": "Blue"}}),
        ("Decline request", {"action": "decline"}), ("Green", None)])
    def test_the_tap_reaches_codex_as_its_own_answer(self, tap, action, monkeypatch):
        monkeypatch.setattr(crc, "write_audit", lambda *a: None)
        sent, wires = [], SimpleNamespace(send=lambda message: sent.append(message))
        queue = SimpleNamespace(shows_forms=lambda: False)
        cards = []

        def submit(card, *a, **k):
            cards.append(card)
            return "id", "answer", tap
        queue.submit = submit
        sync = codex_approvals.ApprovalSync(queue, connect=lambda: wires)
        sync._socket, done = wires, threading.Event()
        key = ("thread-1", 1)
        sync._pending[key] = (done, "turn-1")
        form = codex_approvals.mcp_input_form(self._message({"type": "string", "enum": ["Red", "Blue"]}))
        reposted = []
        monkeypatch.setattr(sync, "_mirror", lambda key, card, *a, **k: reposted.append(card))
        sync._mirror_form(key, form, done, wires, True)
        assert cards[0]["kind"] == "question"
        assert [message["result"] for message in sent] == ([action] if action else [])
        assert bool(reposted) is (action is None), "an unknown word leaves the question with Codex"

    def test_codexs_background_questions_are_not_sent(self):
        """They stand until answered in Codex, and an older app has no way
        to hide one: 21 once waited in the owner's own chats."""
        read = []
        queue = SimpleNamespace(shows_forms=lambda: False, withdraw=lambda card_id: None)
        sync = codex_approvals.ApprovalSync(queue, connect=lambda: None)
        sync._socket, sync._attached = object(), {"thread-1"}
        sync._async_history = lambda thread: read.append(thread) or pytest.fail("read the history")
        old = {"key": ("thread-1", ("async-question", "i", "f")), "done": threading.Event()}
        sync._pending[old["key"]] = (old["done"], "turn-1")
        sync._async_cards[("thread-1", "i")] = old
        sync._refresh_async("thread-1")
        assert not sync._async_cards and old["done"].is_set(), "one from before is taken back"


class TestWhichWatchesShowForms:
    def _file(self, tmp_path, rows):
        path = tmp_path / wire.FORMS_FILE
        path.write_text(json.dumps(rows))
        return str(path)

    @pytest.mark.parametrize("rows,shown", [
        ({}, False),
        ({"a": {"forms": True, "seen": 0}}, True),
        ({"a": {"forms": False, "seen": 100 * DAY}}, False),
        ({"a": {"forms": True, "seen": 100 * DAY}, "b": {"forms": False, "seen": 99 * DAY}}, False),
        ({"a": {"forms": True, "seen": 100 * DAY}, "b": {"forms": False, "seen": 80 * DAY}}, True),
        ({"a": {"forms": True, "seen": 100 * DAY}, "b": {"forms": False, "seen": 500 * DAY}}, False),
        ({"a": {"forms": "yes", "seen": 100 * DAY}}, False),
        ({"a": True}, False), ([], False)])
    def test_every_watch_in_use_must_have_said_so(self, tmp_path, rows, shown):
        assert wire.watches_show_forms(self._file(tmp_path, rows), now=100 * DAY) is shown

    def test_no_file_or_a_broken_one_means_the_older_cards(self, tmp_path):
        assert wire.watches_show_forms(str(tmp_path / "none")) is False
        (tmp_path / "broken").write_text("{")
        assert wire.watches_show_forms(str(tmp_path / "broken")) is False

    def test_the_relay_notes_what_each_watch_says(self):
        assert relay._note_watch_forms("key-a", True, now=1000)
        assert relay.watches_show_forms()
        assert not relay._note_watch_forms("key-a", True, now=1060), "a poll a minute later writes nothing"
        assert relay._note_watch_forms("key-a", False, now=1120), "the same watch went back to an older app"
        assert not relay.watches_show_forms()
        rows = open(relay.forms_watch_file(), encoding="utf-8").read()
        assert "key-a" not in rows, "never the key itself"

    def test_the_file_stays_small(self):
        for n in range(40):
            relay._note_watch_forms("key-%d" % n, True, now=1000 + n)
        assert len(json.load(open(relay.forms_watch_file(), encoding="utf-8"))) == relay.FORMS_WATCHES_MAX

    @pytest.fixture
    def served(self, fresh_auth):
        server, _ = watch_relay.serve(port=0, auth=fresh_auth)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield "http://127.0.0.1:%d" % server.server_address[1], fresh_auth
        server.shutdown()
        server.server_close()

    def test_a_paired_watch_says_it_on_the_list_request(self, served):
        base, auth = served
        assert signed_call(base + "/pending", auth.bootstrap, method="GET")[0] == 200
        assert not relay.watches_show_forms()
        assert signed_call(base + "/pending?forms=1", auth.bootstrap, method="GET")[0] == 200
        assert relay.watches_show_forms()

    def test_neither_the_bridge_nor_a_stranger_says_it(self, served):
        base, auth = served
        assert signed_call(base + "/pending?source=bridge&forms=1", auth.bootstrap, method="GET")[0] == 200
        signed_call(base + "/pending?forms=1", "0" * 32, method="GET")
        assert not os.path.exists(relay.forms_watch_file())

    def test_the_hook_reads_the_relays_own_file(self, tmp_path):
        """The hook and the relay are two programs: the file must be one."""
        home = tmp_path / "one-home"
        script = ("import ClaudeRiskClassifier as c, watch_relay as r;"
                  "r._note_watch_forms('k', True);"
                  "print(c._watches_show_forms({}), c._watches_show_forms({'auth_file': r.AUTH_FILE}))")
        env = {k: v for k, v in os.environ.items() if not k.startswith("CLAUDE_RISK_")}
        env.update(HOME=str(home), USERPROFILE=str(home))
        done = subprocess.run([sys.executable, "-c", script], cwd=os.path.dirname(relay.__file__),
                              env=env, capture_output=True, text=True)
        assert done.stdout.split() == ["True", "True"], done.stderr

    def test_the_live_relay_asks_the_file(self):
        """A queue on its own has no watch to ask about; main() gives it one."""
        import inspect
        assert "queue.shows_forms = watches_show_forms" in inspect.getsource(relay)
        assert relay.CardQueue().shows_forms() is True

    @pytest.mark.private_layout
    def test_the_watch_app_says_the_word_the_relay_listens_for(self):
        root = os.path.dirname(relay.__file__)
        path = os.path.join(root, "WatchApp", "Tapproval", "RelayModel.swift")
        with open(path, encoding="utf-8") as source:
            assert 'URLQueryItem(name: "%s", value: "1")' % wire.FORMS_QUERY in source.read()
