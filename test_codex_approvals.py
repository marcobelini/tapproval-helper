"""Native approval synchronization: one server request, two answering clients."""
import io
import base64
import hashlib
import json
import queue
import threading
import time
from types import SimpleNamespace

import pytest

import ClaudeRiskClassifier as classifier
import codex_approvals as approvals
from codex_approvals import (ApprovalSync, LocalWebSocket, MAX_MESSAGE,
                             approval_card, mcp_input_form, native_consent, user_input_form)
from watch_relay import CardQueue


def request(request_id=10, command="rm -r build", thread="thread-1"):
    return {"id": request_id, "method": "item/commandExecution/requestApproval",
            "params": {"threadId": thread, "turnId": "turn-1", "itemId": "item-1",
                       "command": command, "cwd": "/repo"}}


def until(predicate, timeout=2):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            pytest.fail("synchronization did not settle")
        threading.Event().wait(.005)


class Wire:
    def __init__(self, loaded=None):
        self.incoming = queue.Queue()
        self.sent = []
        self.loaded = ["thread-1"] if loaded is None else loaded
        self.closed = False
        self.file_item = None
        self.complete_during_resume = False
        self.statuses = {}
        self.replay = []

    def send(self, message):
        self.sent.append(message)
        if message.get("method") == "initialize":
            result = {"userAgent": "test"}
        elif message.get("method") == "thread/loaded/list":
            result = {"data": self.loaded, "nextCursor": None}
        elif message.get("method") == "thread/resume":
            result = {"thread": {"id": message["params"]["threadId"]}}
            for event in self.replay:
                self.incoming.put(event)
            if self.complete_during_resume:
                self.incoming.put({"method": "turn/completed", "params": {
                    "threadId": message["params"]["threadId"], "turn": {"id": "turn-1"}}})
        elif message.get("method") == "thread/items/list":
            result = {"data": [{"item": self.file_item, "turnId": message["params"]["turnId"]}]
                      if self.file_item else [], "nextCursor": None}
        elif message.get("method") == "thread/read":
            sid = message["params"]["threadId"]
            result = {"thread": {"id": sid, "status": self.statuses.get(sid, {"type": "idle"})}}
        elif message.get("method") == "thread/unsubscribe":
            result = {}
        else:
            return
        self.incoming.put({"id": message["id"], "result": result})

    def receive(self):
        message = self.incoming.get(timeout=5)
        if message is None:
            raise EOFError()
        return message

    def close(self):
        self.closed = True
        self.incoming.put(None)


def async_item(identity="async-item"):
    return {"type": "agentMessage", "id": identity, "delivery": "async", "phase": "final_answer",
            "text": "Which colour?\n- Red\n- Blue\n\nWhich shape?\n- Circle\n- Square",
            "questions": [{"title": "Which colour?", "options": ["Red", "Blue"]},
                          {"title": "Which shape?", "options": ["Circle", "Square"]}],
            "memoryCitation": None, "moderation": None, "startedAtMs": 1, "completedAtMs": 2}


class AsyncWire(Wire):
    def __init__(self):
        super().__init__()
        self.history = []
        self.turn = {"id": "turn-1", "status": "inProgress"}
        self.reply_echo = True
        self.reply_ack = True
        self.pages = None

    def event(self, item, method="item/completed", sid="thread-1", turn="turn-1"):
        self.history = [entry for entry in self.history if entry["item"]["id"] != item["id"]]
        self.history.append({"item": item, "turnId": turn})
        self.incoming.put({"method": method, "params": {"threadId": sid, "turnId": turn, "item": item}})

    def send(self, message):
        method, params = message.get("method"), message.get("params", {})
        if method == "thread/items/list" and "turnId" not in params:
            result = (self.pages.get(params.get("cursor")) if self.pages is not None else
                      {"data": list(reversed(self.history)), "nextCursor": None})
        elif method == "thread/turns/list":
            result = {"data": [self.turn], "nextCursor": None}
        elif method in ("turn/start", "turn/steer"):
            if self.reply_echo:
                item = {"type": "userMessage", "id": "reply-" + str(len(self.history)),
                        "clientId": params["clientUserMessageId"],
                        "content": [dict(params["input"][0], text_elements=[])]}
                self.event(item)
            result = {"turnId": self.turn["id"]} if method == "turn/steer" else {"turn": {"id": "new-turn"}}
            if not self.reply_ack:
                self.sent.append(message)
                return
        else:
            return super().send(message)
        self.sent.append(message)
        self.incoming.put({"id": message["id"], "result": result})


@pytest.fixture
def async_sync(tmp_path, monkeypatch):
    receipts = []
    monkeypatch.setattr(classifier, "write_audit", lambda receipt, *_args: receipts.append(receipt))
    native, cards = AsyncWire(), CardQueue()
    cards.PROBE_SECONDS = .005
    adapter = ApprovalSync(cards, connect=lambda: native, keep_open=True,
                           async_attempt_path=tmp_path / "attempts.sqlite")
    adapter.ANSWER_SECONDS = .1
    assert adapter.attach("thread-1")
    yield adapter, native, cards, receipts
    adapter.stop()
    until(lambda: not cards.pending() and not adapter._async_refreshing)


def async_answer(cards):
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card.get("interaction")
    values = {field["id"]: {"question_0": "Blue", "question_1": "Square"}[field["id"]]
              for field in card["interaction"]["fields"]}
    assert cards.decide(card["id"], "answer", json.dumps({"version": 1, "values": values}))
    return card


class TestAsyncQuestionForms:
    @pytest.mark.parametrize("remaining", [None, {1}])
    def test_native_null_file_environment_preserves_complete_question(self, remaining):
        item = async_item()
        expected = approvals.async_question_form("thread-1", item, remaining)
        item["fileEnvironment"] = None  # Native CLI 0.180's absent file location.
        assert approvals.async_question_form("thread-1", item, remaining) == expected

    @pytest.mark.parametrize("environment", [{}, {"cwd": "/synthetic"}, "local", False, []])
    def test_unverified_file_environment_keeps_question_native(self, environment):
        item = dict(async_item(), fileEnvironment=environment)
        assert approvals.async_question_form("thread-1", item) is None

    def test_null_file_environment_does_not_allow_unknown_metadata(self):
        item = dict(async_item(), fileEnvironment=None, unknown=None)
        assert approvals.async_question_form("thread-1", item) is None

    def test_exact_native_envelope_round_trip_and_free_text(self):
        item = async_item()
        form = approvals.async_question_form("thread-1", item)
        assert all(field["allow_other"] for field in form["interaction"]["fields"])
        answer = json.dumps({"version": 1, "values": {"question_0": "Purple 🟣", "question_1": "Square"}})
        text = approvals.async_question_reply(item, form, answer)
        assert approvals.async_question_replies({"type": "userMessage", "content": [{"type": "text", "text": text}]}) == [
            ("async-item", 0, "Which colour?", "Purple 🟣"), ("async-item", 1, "Which shape?", "Square")]
        assert "tapproval-watch-message" not in text

    def test_partial_form_retains_original_indices_and_extra_context(self):
        item = async_item()
        item["text"] = "Read these terms before answering."
        form = approvals.async_question_form("thread-1", item, {1})
        assert form["interaction"]["context"] == item["text"]
        assert [f["id"] for f in form["interaction"]["fields"]] == ["question_1"]
        text = approvals.async_question_reply(item, form, json.dumps({"version": 1, "values": {"question_1": "Square"}}))
        assert approvals.async_question_replies({"type": "userMessage", "content": [{"type": "text", "text": text}]}) == [
            ("async-item", 1, "Which shape?", "Square")]

    @pytest.mark.parametrize("options", [None, []])
    def test_native_free_text_has_no_default(self, options):
        item = async_item()
        item["questions"] = [{"title": "Name this", "options": options}]
        item["text"] = "Name this"
        field = approvals.async_question_form("thread-1", item)["interaction"]["fields"][0]
        assert field["kind"] == "text" and field["required"] and "default" not in field

    @pytest.mark.parametrize("change", [
        {"questions": []}, {"questions": [{"title": "", "options": ["a"]}]},
        {"questions": [{"title": "x", "options": ["a", "a"]}]},
        {"questions": [{"title": "x", "options": "abc"}]},
        {"questions": [{"title": "x", "options": [1]}]},
        {"questions": [{"title": "x", "isSecret": True}]},
        {"questions": [{"title": "x", "options": ["a"], "constraint": "unknown"}]},
        {"questions": [{"title": "x"}] * 33}, {"text": "x" * 4001},
        {"memoryCitation": {"secret": "internal"}}, {"moderation": {"status": "blocked"}},
        {"phase": "analysis"}, {"startedAtMs": True}, {"completedAtMs": -1},
        {"unknown": True}, {"delivery": "sync"}, {"id": ""}, {"type": "userMessage"},
    ])
    def test_unknown_or_incomplete_shape_is_not_an_answerable_subset(self, change):
        assert approvals.async_question_form("thread-1", dict(async_item(), **change), {1}) is None

    @pytest.mark.parametrize("mutation", ["assistant", "prefix", "attachment", "duplicate", "wrong-id", "boolean-index", "unknown"])
    def test_invalid_reply_cannot_resolve_any_field(self, mutation):
        item = async_item()
        text = approvals.async_question_reply(item, approvals.async_question_form("thread-1", item),
               json.dumps({"version": 1, "values": {"question_0": "Blue", "question_1": "Square"}}))
        native = {"type": "userMessage", "content": [{"type": "text", "text": text}]}
        if mutation == "assistant":
            native["type"] = "agentMessage"
        elif mutation == "prefix":
            native["content"][0]["text"] = "Quoted: " + text
        elif mutation == "attachment":
            native["content"].append({"type": "image", "url": "fake"})
        else:
            if mutation == "duplicate":
                text = text.replace('"answer":"Blue"', '"answer":"Blue","answer":"Red"')
            elif mutation == "wrong-id":
                text = text.replace("request_user_input_async", "request_user_input")
            elif mutation == "boolean-index":
                text = text.replace(',0]"', ',true]"')
            else:
                text = text.replace('"answer":"Blue"', '"answer":"Blue","extra":true')
            native["content"][0]["text"] = text
        assert approvals.async_question_replies(native) == []


class TestAsyncHistoryPaging:
    @staticmethod
    def reader(rpc):
        # Exercise only the native history reader: no socket, queue or answer writer.
        adapter = ApprovalSync.__new__(ApprovalSync)
        adapter._lock = threading.RLock()
        adapter._async_recent = {}
        adapter._async_echoes = {}
        adapter._async_poll_cache = {}
        adapter._async_revision = {}
        adapter._socket = object()
        adapter._stop = threading.Event()
        adapter._rpc = rpc
        return adapter

    @staticmethod
    def entry(item, turn="turn-1"):
        return {"item": item, "turnId": turn}

    def test_large_chat_keeps_complete_questions_and_answers_with_small_wire_pages(self):
        current, previous = async_item("current"), async_item("previous")
        text = approvals.async_question_reply(previous, approvals.async_question_form("thread-1", previous),
            json.dumps({"version": 1, "values": {"question_0": "Blue", "question_1": "Square"}}))
        entries = [self.entry({"type": "commandExecution", "id": "tool-%d" % index,
                              "aggregatedOutput": "x" * 200000 if index < 30 else ""})
                   for index in range(18000)]
        entries[0] = self.entry(current)
        entries[80] = self.entry({"type": "userMessage", "id": "reply",
                                  "content": [{"type": "text", "text": text}]})
        entries[-1] = self.entry(previous, "older-turn")
        calls = []

        def native_page(method, params, timeout):
            assert method == "thread/items/list" and timeout <= 3
            offset = int(params["cursor"] or 0)
            end = min(offset + params["limit"], len(entries))
            page = {"data": entries[offset:end], "nextCursor": str(end) if end < len(entries) else None}
            # Reproduce the native failure, including a 25-item page's unfortunate alignment.
            if len(json.dumps(page).encode()) > MAX_MESSAGE:
                raise ValueError("oversized WebSocket message")
            calls.append(params)
            return page

        questions, replies = self.reader(native_page)._async_history("thread-1")
        assert questions == {"current": ("turn-1", current), "previous": ("older-turn", previous)}
        assert replies == {("previous", 0, "Which colour?"), ("previous", 1, "Which shape?")}
        assert len(calls) > 64 and calls[-1]["cursor"] == "17990"
        assert all(call["deferImages"] is True for call in calls)

    def test_deferred_image_history_keeps_question_and_exact_reply(self):
        item = async_item()
        text = approvals.async_question_reply(item, approvals.async_question_form("thread-1", item),
            json.dumps({"version": 1, "values": {"question_0": "Blue", "question_1": "Square"}}))

        def native_page(_method, params, timeout):
            if not params.get("deferImages"):
                raise ValueError("oversized WebSocket message")
            return {"data": [self.entry({"type": "userMessage", "id": "picture",
                                "content": [{"type": "image", "imageRef": "deferred"}]}),
                             self.entry({"type": "userMessage", "id": "reply",
                                "content": [{"type": "text", "text": text}]}), self.entry(item)],
                    "nextCursor": None}

        questions, replies = self.reader(native_page)._async_history("thread-1")
        assert questions["async-item"][1] == item
        assert len(replies) == 2

    @pytest.mark.parametrize("kind", ["question", "reply"])
    def test_retained_question_or_reply_budget_refuses_instead_of_returning_a_subset(self, kind):
        item = async_item()
        if kind == "reply":
            text = approvals.async_question_reply(item, approvals.async_question_form("thread-1", item),
                json.dumps({"version": 1, "values": {"question_0": "Blue", "question_1": "Square"}}))
            item = {"type": "userMessage", "id": "reply", "content": [{"type": "text", "text": text}]}
        adapter = self.reader(lambda *_args, **_kwargs: {"data": [self.entry(item)], "nextCursor": None})
        adapter.HISTORY_RETAINED_BYTES = 10
        with pytest.raises(ValueError, match="too large"):
            adapter._async_history("thread-1")

    @pytest.mark.parametrize("invalid", ["oversized-page", "long-id", "long-turn", "long-cursor"])
    def test_history_metadata_is_bounded(self, invalid):
        page = {"data": [self.entry(async_item())], "nextCursor": None}
        if invalid == "oversized-page":
            page["data"] = [self.entry(async_item(str(index))) for index in range(11)]
        elif invalid == "long-id":
            page["data"][0]["item"]["id"] = "x" * 257
        elif invalid == "long-turn":
            page["data"][0]["turnId"] = "x" * 257
        else:
            page["nextCursor"] = "x" * 4097
        with pytest.raises(ValueError):
            self.reader(lambda *_args, **_kwargs: page)._async_history("thread-1")

    def test_exhausted_page_budget_does_not_return_recent_unanswered_question(self):
        calls = []

        def endless(_method, params, timeout):
            calls.append(params)
            return {"data": [self.entry(async_item(str(len(calls))))], "nextCursor": str(len(calls))}

        adapter = self.reader(endless)
        adapter.HISTORY_MAX_PAGES = 2
        with pytest.raises(ValueError, match="too long"):
            adapter._async_history("thread-1")
        assert len(calls) == 2


class TestAsyncHistoryPolling:
    @staticmethod
    def pages(native, count=2000, question=None):
        entries = [{"turnId": "old-turn", "item": {"type": "agentMessage", "id": "ordinary-%d" % index,
                                                    "text": "Ordinary text"}}
                   for index in range(count)]
        if question is not None:
            entries[-1] = {"turnId": "old-turn", "item": question}
        native.pages = {}
        for offset in range(0, count, 10):
            end = offset + 10
            native.pages[str(offset) if offset else None] = {
                "data": entries[offset:end], "nextCursor": str(end) if end < count else None}
        return entries

    @staticmethod
    def reads(native):
        return sum(message.get("method") == "thread/items/list" for message in native.sent)

    @staticmethod
    def poll(adapter):
        adapter._async_next.clear()
        adapter._refresh_async("thread-1", due=True)

    def test_idle_long_chat_poll_reads_one_page_but_explicit_refresh_reads_every_page(self, async_sync):
        adapter, native, _cards, _receipts = async_sync
        adapter.ANSWER_SECONDS = 3  # production budget for this 200-page fixture
        self.pages(native)
        adapter._refresh_async("thread-1")
        assert self.reads(native) == 200
        for _ in range(5):
            self.poll(adapter)
        assert self.reads(native) == 205
        adapter._refresh_async("thread-1")
        assert self.reads(native) == 405

    def test_unchanged_polls_do_not_extend_full_audit_deadline(self, async_sync):
        adapter, native, _cards, _receipts = async_sync
        self.pages(native, count=20)
        adapter._refresh_async("thread-1")
        before = adapter._async_poll_cache["thread-1"]
        self.poll(adapter)
        assert adapter._async_poll_cache["thread-1"] is before
        adapter._async_poll_cache["thread-1"] = (before[0], before[1], time.monotonic() - 1)
        self.poll(adapter)
        assert self.reads(native) == 5  # two full walks and one head check

    @pytest.mark.parametrize("change", ["text", "cursor", "invalid"])
    def test_changed_head_never_reuses_old_snapshot(self, async_sync, change):
        adapter, native, cards, _receipts = async_sync
        entries = self.pages(native, count=20, question=async_item())
        adapter._refresh_async("thread-1")
        until(lambda: bool(cards.pending()))
        if change == "text":
            entries[0]["item"]["text"] = "Changed under the same ID"
        elif change == "cursor":
            native.pages[None]["nextCursor"] = "changed-cursor"
            native.pages["changed-cursor"] = native.pages.pop("10")
        else:
            native.pages[None]["data"] = None
        self.poll(adapter)
        assert self.reads(native) >= 4  # a head check cannot replace the full validation
        if change == "invalid":
            assert "thread-1" not in adapter._async_poll_cache
            until(lambda: not cards.pending())
            assert "thread-1" in adapter._async_errors
        else:
            assert self.reads(native) == 5
            assert "thread-1" in adapter._async_poll_cache

    def test_old_question_change_is_caught_by_periodic_full_audit(self, async_sync):
        adapter, native, cards, _receipts = async_sync
        entries = self.pages(native, count=20, question=async_item())
        adapter._refresh_async("thread-1")
        until(lambda: bool(cards.pending()))
        old = cards.pending()[0]["id"]
        # Older pages may change without a notification; IDs alone are not proof.
        changed = async_item()
        changed["questions"][0]["title"] = "Changed older question?"
        entries[-1]["item"] = changed
        saved = adapter._async_poll_cache["thread-1"]
        adapter._async_poll_cache["thread-1"] = (saved[0], saved[1], time.monotonic() - 1)
        self.poll(adapter)
        until(lambda: len(cards.pending()) == 1 and cards.pending()[0]["id"] != old)
        assert cards.pending()[0]["interaction"]["fields"][0]["label"] == "Changed older question?"
        # Withdrawing the old card can also schedule its final reconciliation.
        assert self.reads(native) >= 4

    def test_answer_always_checks_older_pages_even_when_poll_cache_is_fresh(self, async_sync):
        adapter, native, cards, receipts = async_sync
        item = async_item()
        entries = self.pages(native, count=20, question=item)
        adapter._refresh_async("thread-1")
        until(lambda: bool(cards.pending()))
        text = approvals.async_question_reply(item, approvals.async_question_form("thread-1", item),
            json.dumps({"version": 1, "values": {"question_0": "Red", "question_1": "Circle"}}))
        entries[-2]["item"] = {"type": "userMessage", "id": "external-reply",
                                "content": [{"type": "text", "text": text}]}
        self.poll(adapter)  # unchanged newest page; the old reply is outside it
        assert self.reads(native) == 3
        async_answer(cards)
        until(lambda: not adapter._async_cards and not cards.pending())
        assert not receipts
        assert not any(m.get("method") in ("turn/start", "turn/steer") for m in native.sent)
        assert self.reads(native) >= 5

    def test_live_revision_during_head_check_forces_full_scan(self, async_sync, monkeypatch):
        adapter, native, _cards, _receipts = async_sync
        self.pages(native, count=20)
        adapter._refresh_async("thread-1")
        rpc = adapter._rpc
        changed = []

        def intervene(method, params, **kwargs):
            result = rpc(method, params, **kwargs)
            if not changed and method == "thread/items/list":
                with adapter._lock:
                    adapter._async_revision["thread-1"] = 1
                changed.append(True)
            return result

        monkeypatch.setattr(adapter, "_rpc", intervene)
        self.poll(adapter)
        assert self.reads(native) == 5
        assert adapter._async_poll_cache["thread-1"][1] == 1

    def test_failed_head_check_discards_cache_and_recovers_with_full_scan(self, async_sync, monkeypatch):
        adapter, native, _cards, _receipts = async_sync
        self.pages(native, count=20)
        adapter._refresh_async("thread-1")
        rpc = adapter._rpc

        def unavailable(*_args, **_kwargs):
            raise OSError("private fixture connection failure")

        monkeypatch.setattr(adapter, "_rpc", unavailable)
        self.poll(adapter)
        assert "thread-1" not in adapter._async_poll_cache
        monkeypatch.setattr(adapter, "_rpc", rpc)
        self.poll(adapter)
        assert self.reads(native) == 4
        assert "thread-1" not in adapter._async_errors

    @pytest.mark.parametrize("invalidate", ["close", "unload", "ownership", "old-watch"])
    def test_connection_or_capability_loss_discards_cache(self, async_sync, monkeypatch, invalidate):
        adapter, native, cards, _receipts = async_sync
        self.pages(native, count=20)
        adapter._refresh_async("thread-1")
        assert adapter._async_poll_cache
        if invalidate == "close":
            adapter.close()
        elif invalidate == "unload":
            native.loaded = []
            adapter.reconcile()
        elif invalidate == "ownership":
            adapter._suspend_thread("thread-1")
        else:
            monkeypatch.setattr(cards, "shows_forms", lambda: False)
            self.poll(adapter)
        assert not adapter._async_poll_cache


class TestAsyncAnswerAttempts:
    def test_explicit_hide_survives_restart_without_claiming_an_answer(self, tmp_path):
        path = tmp_path / "attempts.sqlite"
        journal = approvals.AsyncAnswerAttempts(path)
        item = async_item()
        hidden = approvals.async_question_hide_keys("private-thread", item, {0, 1})
        answers = journal.keys("private-thread", item["id"], {0, 1})
        assert journal.hidden(hidden) == set()
        assert not path.exists()
        assert journal.hide(hidden, answers)
        again = approvals.AsyncAnswerAttempts(path)
        assert again.hidden(hidden) == set(hidden)
        assert not again.claimed(answers)
        assert not again.claim(answers, hidden_keys=hidden)
        assert not again.claimed(answers)
        assert again.hide(hidden, answers)  # Lost acknowledgement is safe to retry.
        assert b"private-thread" not in path.read_bytes()
        assert b"Which colour" not in path.read_bytes()

    def test_hide_is_bound_to_full_question_context_not_completion_time(self):
        item = async_item()
        keys = approvals.async_question_hide_keys("thread", item, {0, 1})
        assert approvals.async_question_hide_keys("thread", dict(item, completedAtMs=999), {0, 1}) == keys
        assert approvals.async_question_hide_keys("thread", item, {1}) == keys[1:]
        assert approvals.async_question_hide_keys("other-thread", item, {0, 1}) != keys
        changed = json.loads(json.dumps(item))
        changed["questions"][0]["options"].append("Green")
        assert approvals.async_question_hide_keys("thread", changed, {0, 1})[0] != keys[0]
        assert approvals.async_question_hide_keys("thread", dict(item, text="Additional context"), {0, 1}) != keys

    def test_an_existing_send_attempt_cannot_be_hidden(self, tmp_path):
        journal = approvals.AsyncAnswerAttempts(tmp_path / "attempts.sqlite")
        item = async_item()
        hidden = approvals.async_question_hide_keys("thread", item, {0, 1})
        answers = journal.keys("thread", item["id"], {0, 1})
        assert journal.claim(answers[:1])
        assert not journal.hide(hidden, answers)
        assert journal.hidden(hidden) == set()

    def test_competing_hide_and_send_have_one_winner(self, tmp_path):
        path = tmp_path / "attempts.sqlite"
        item = async_item()
        hidden = approvals.async_question_hide_keys("thread", item, {0, 1})
        answers = approvals.AsyncAnswerAttempts.keys("thread", item["id"], {0, 1})
        barrier, results, errors = threading.Barrier(2), {}, []

        def compete(action):
            try:
                journal = approvals.AsyncAnswerAttempts(path)
                barrier.wait(timeout=5)
                results[action] = (journal.hide(hidden, answers) if action == "hide" else
                                   journal.claim(answers, hidden_keys=hidden))
            except Exception as error:
                errors.append(error)

        workers = [threading.Thread(target=compete, args=(action,)) for action in ("hide", "send")]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(3)
        assert not errors and not any(worker.is_alive() for worker in workers)
        assert sum(results.values()) == 1
        journal = approvals.AsyncAnswerAttempts(path)
        assert bool(journal.hidden(hidden)) != journal.claimed(answers)

    def test_separate_helpers_cannot_both_hide_and_send(self, tmp_path):
        import pathlib
        import subprocess
        import sys

        # Separate interpreters bypass the class's in-process lock. Both
        # start from an absent journal, as two helpers restarting can do.
        script = """
import json, pathlib, sys
from codex_approvals import AsyncAnswerAttempts
path, ready, action = sys.argv[1:]
journal = AsyncAnswerAttempts(path)
pathlib.Path(ready).write_text('ready')
assert sys.stdin.readline() == 'start\\n'
won = (journal.hide(['hide-0', 'hide-1'], ['answer-0', 'answer-1'])
       if action == 'hide' else
       journal.claim(['answer-0', 'answer-1'], hidden_keys=['hide-0', 'hide-1']))
print(json.dumps(won))
"""
        path = tmp_path / "attempts.sqlite"
        workers = []
        try:
            for action in ("hide", "send"):
                ready = tmp_path / (action + ".ready")
                worker = subprocess.Popen(
                    [sys.executable, "-c", script, str(path), str(ready), action],
                    cwd=pathlib.Path(approvals.__file__).parent,
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, text=True)
                workers.append((worker, ready))
            until(lambda: all(ready.exists() for _, ready in workers), timeout=10)
            for worker, _ in workers:
                worker.stdin.write("start\n")
                worker.stdin.flush()
            results = []
            for worker, _ in workers:
                output, error = worker.communicate(timeout=10)
                assert worker.returncode == 0, error
                results.append(json.loads(output))
            assert sorted(results) == [False, True]
            journal = approvals.AsyncAnswerAttempts(path)
            assert journal.hidden(["hide-0", "hide-1"]) == (
                {"hide-0", "hide-1"} if results[0] else set())
            assert journal.claimed(["answer-0"]) is results[1]
            assert journal.claimed(["answer-1"]) is results[1]
        finally:
            for worker, _ in workers:
                if worker.poll() is None:
                    worker.kill()
                worker.communicate(timeout=5)

    def test_group_claim_is_atomic_and_survives_restart_without_plain_text(self, tmp_path):
        path = tmp_path / "attempts.sqlite"
        journal = approvals.AsyncAnswerAttempts(path)
        keys = journal.keys("private-thread", "private-question", {0, 1})
        assert journal.claim(keys[:1])
        assert not journal.claim(list(reversed(keys)))
        assert not journal.claimed(keys[1:])  # New second key rolled back too.
        assert approvals.AsyncAnswerAttempts(path).claimed(keys)
        assert b"private-thread" not in path.read_bytes() and b"private-question" not in path.read_bytes()

    @pytest.mark.parametrize("separate_instances", [False, True])
    def test_concurrent_claim_has_exactly_one_winner(self, tmp_path, separate_instances):
        path, winners = tmp_path / "attempts.sqlite", []
        journal = approvals.AsyncAnswerAttempts(path)
        keys = journal.keys("thread", "item", {0, 1})
        barrier = threading.Barrier(8)
        errors = []

        def compete():
            contender = approvals.AsyncAnswerAttempts(path) if separate_instances else journal
            try:
                barrier.wait(timeout=5)
                winners.append(contender.claim(keys))
            except Exception as error:
                errors.append(error)

        threads = [threading.Thread(target=compete) for _ in range(8)]
        for worker in threads:
            worker.start()
        for worker in threads:
            worker.join(2)
        assert not errors and not any(worker.is_alive() for worker in threads)
        assert winners.count(True) == 1 and winners.count(False) == 7


class TestAsyncQuestionDelivery:
    def test_explicit_hide_survives_reconnect_without_native_answer(self, async_sync):
        adapter, native, cards, receipts = async_sync
        item = async_item()
        native.event(item)
        until(lambda: len(cards.pending()) == 1)
        card = cards.pending()[0]
        assert card["interaction"]["can_hide"] is True
        assert cards.decide(card["id"], "dismiss")
        until(lambda: not cards.pending() and not adapter._async_cards)
        assert cards.left_because(card["id"]) == "dismissed"
        assert cards.decide(card["id"], "dismiss")  # Lost acknowledgement retry.
        assert not receipts
        assert not adapter._async_attempts.claimed(adapter._async_attempts.keys("thread-1", item["id"], {0, 1}))
        adapter.close()
        new = AsyncWire()
        new.history = [{"turnId": "turn-1", "item": item}]
        adapter.connect = lambda: new
        adapter.reconcile()
        assert not cards.pending()
        assert not [m for wire in (native, new) for m in wire.sent
                    if m.get("method") in ("turn/start", "turn/steer") or "result" in m]

    def test_changed_question_reappears_but_hidden_original_does_not(self, async_sync):
        adapter, native, cards, receipts = async_sync
        item = async_item()
        native.event(item)
        until(lambda: len(cards.pending()) == 1)
        old = cards.pending()[0]
        assert cards.decide(old["id"], "dismiss")
        until(lambda: not cards.pending() and not adapter._async_cards)
        changed = dict(item, questions=[dict(item["questions"][0], title="Choose a new colour?"), item["questions"][1]])
        native.event(changed)
        until(lambda: len(cards.pending()) == 1)
        current = cards.pending()[0]
        assert current["id"] != old["id"]
        assert [f["id"] for f in current["interaction"]["fields"]] == ["question_0"]
        assert not cards.decide(old["id"], "answer", "Blue")
        assert not receipts

    def test_hide_failure_keeps_question_answerable(self, async_sync, monkeypatch):
        import sqlite3
        import watch_relay
        adapter, native, cards, receipts = async_sync
        native.event(async_item())
        until(lambda: len(cards.pending()) == 1)
        card = cards.pending()[0]
        def failed(*_args):
            raise sqlite3.OperationalError("storage unavailable")
        monkeypatch.setattr(adapter._async_attempts, "hide", failed)
        replies = []
        handler = SimpleNamespace(queue=cards, _read_json=lambda: {"id": card["id"], "decision": "dismiss"},
                                  _proves_bootstrap=lambda: False,
                                  _send_json=lambda body, status=200: replies.append((body, status)))
        watch_relay.RelayHandler._post_decision(handler, "/decision", {})
        assert replies == [({"ok": False, "retry": True}, 503)]
        assert cards.pending() == [card]
        async_answer(cards)
        until(lambda: len(receipts) == 1)

    def test_local_hide_flag_alone_cannot_dismiss_an_unregistered_question(self):
        cards, result = CardQueue(), []
        card = approvals.async_question_form("thread-1", async_item())
        worker = threading.Thread(target=lambda: result.append(cards.submit(card, 2)))
        worker.start()
        try:
            until(lambda: len(cards.pending()) == 1)
            card_id = cards.pending()[0]["id"]
            assert not cards.decide(card_id, "dismiss")
            assert cards.pending()
        finally:
            for entry in cards.pending():
                cards.withdraw(entry["id"])
            worker.join(3)
        assert result[0][1:] == ("none", None)

    def test_committed_hide_is_idempotent_when_native_withdraws_before_waiter_wakes(self):
        cards, result, persisted = CardQueue(), [], []
        card = approvals.async_question_form("thread-1", async_item())
        def persist():
            persisted.append(True)
            return True
        worker = threading.Thread(target=lambda: result.append(cards.submit(card, 2, on_hide=persist)))
        worker.start()
        try:
            until(lambda: len(cards.pending()) == 1)
            card_id = cards.pending()[0]["id"]
            with cards._lock:  # Hold the waiter until both competing events have arrived.
                assert cards.decide(card_id, "dismiss")
                assert cards.decide(card_id, "dismiss")
                assert not cards.decide(card_id, "answer", "Blue")
                cards.withdraw(card_id)
                assert cards.left_because(card_id) == "dismissed"
        finally:
            worker.join(3)
        assert result[0][1:] == ("dismiss", None)
        assert persisted == [True]
        assert cards.decide(card_id, "dismiss")
        assert not cards._question_hiders

    def test_hide_callback_cannot_be_registered_for_a_managed_permission(self):
        cards, result, persisted = CardQueue(), [], []
        card = dict(approvals.async_question_form("thread-1", async_item()), human_approval=True)
        worker = threading.Thread(target=lambda: result.append(cards.submit(card, 2, on_hide=lambda: persisted.append(True))))
        worker.start()
        try:
            until(lambda: len(cards.pending()) == 1)
            card_id = cards.pending()[0]["id"]
            assert not cards.decide(card_id, "dismiss")
            assert not cards._question_hiders and not persisted
        finally:
            for entry in cards.pending():
                cards.withdraw(entry["id"])
            worker.join(3)
        assert result[0][1:] == ("none", None)

    def test_queued_send_wins_before_a_hide_can_be_persisted(self):
        cards, result, persisted = CardQueue(), [], []
        card = approvals.async_question_form("thread-1", async_item())
        worker = threading.Thread(target=lambda: result.append(cards.submit(card, 2, on_hide=lambda: persisted.append(True))))
        worker.start()
        answer = json.dumps({"version": 1, "values": {"question_0": "Blue", "question_1": "Square"}})
        try:
            until(lambda: len(cards.pending()) == 1)
            card_id = cards.pending()[0]["id"]
            with cards._lock:
                assert cards.decide(card_id, "answer", answer)
                assert not cards.decide(card_id, "dismiss")
                assert not persisted
        finally:
            worker.join(3)
        assert result[0][1:] == ("answer", answer)
        assert not cards._question_hiders

    @pytest.mark.parametrize("status,route", [("inProgress", "turn/steer"), ("completed", "turn/start")])
    def test_native_null_file_environment_question_can_be_answered(self, async_sync, status, route):
        adapter, native, cards, receipts = async_sync
        native.turn["status"] = status
        native.event(dict(async_item(), fileEnvironment=None))
        card = async_answer(cards)
        until(lambda: len(receipts) == 1)
        until(lambda: not cards.pending())
        writes = [m for m in native.sent if m.get("method") in ("turn/start", "turn/steer")]
        assert len(writes) == 1 and writes[0]["method"] == route
        text = writes[0]["params"]["input"][0]["text"]
        assert approvals.async_question_replies({"type": "userMessage", "content": [{"type": "text", "text": text}]}) == [
            ("async-item", 0, "Which colour?", "Blue"), ("async-item", 1, "Which shape?", "Square")]
        assert not [m for m in native.sent if "result" in m]
        assert not cards.decide(card["id"], "answer", "Blue")
        assert adapter._async_attempts.claimed(adapter._async_attempts.keys("thread-1", "async-item", {0, 1}))

    @pytest.mark.parametrize("status,route", [("inProgress", "turn/steer"), ("completed", "turn/start")])
    def test_native_answer_active_and_idle_without_settings_changes(self, async_sync, status, route):
        adapter, native, cards, receipts = async_sync
        native.turn["status"] = status
        native.event(async_item())
        card = async_answer(cards)
        until(lambda: len(receipts) == 1)
        until(lambda: not cards.pending())
        writes = [m for m in native.sent if m.get("method") in ("turn/steer", "turn/start")]
        assert len(writes) == 1 and writes[0]["method"] == route
        assert set(writes[0]["params"]) == {"threadId", "clientUserMessageId", "input"} | (
            {"expectedTurnId"} if route == "turn/steer" else set())
        assert not [m for m in native.sent if "result" in m]
        assert not cards.decide(card["id"], "answer", "Blue")
        assert "Blue" not in json.dumps(receipts)
        assert adapter._async_attempts.claimed(adapter._async_attempts.keys("thread-1", "async-item", {0, 1}))

    def test_item_and_source_turn_completion_do_not_answer_the_question(self, async_sync):
        adapter, native, cards, _ = async_sync
        native.event(async_item())
        until(lambda: len(cards.pending()) == 1)
        card = cards.pending()[0]
        native.incoming.put({"method": "turn/completed", "params": {"threadId": "thread-1", "turn": {"id": "turn-1"}}})
        until(lambda: native.incoming.empty())
        assert cards.pending() == [card] and adapter._pending

    def test_partial_answer_elsewhere_replaces_card_and_keeps_original_index(self, async_sync):
        _adapter, native, cards, receipts = async_sync
        item = async_item()
        native.event(item)
        until(lambda: len(cards.pending()) == 1)
        old = cards.pending()[0]
        reply = approvals.async_question_reply(item, approvals.async_question_form("thread-1", item, {0}),
                                               json.dumps({"version": 1, "values": {"question_0": "Red"}}))
        native.event({"type": "userMessage", "id": "external", "content": [{"type": "text", "text": reply}]})
        until(lambda: len(cards.pending()) == 1 and cards.pending()[0]["id"] != old["id"])
        assert [f["id"] for f in cards.pending()[0]["interaction"]["fields"]] == ["question_1"]
        assert not cards.decide(old["id"], "answer", json.dumps({"version": 1, "values": {"question_0": "Blue", "question_1": "Square"}}))
        async_answer(cards)
        until(lambda: len(receipts) == 1)
        sent = next(m for m in native.sent if m.get("method") == "turn/steer")
        assert '"answer":"Blue"' not in sent["params"]["input"][0]["text"]

    @pytest.mark.parametrize("ack,echo", [(False, False), (True, False), (False, True)])
    def test_uncertain_delivery_never_resends_and_only_native_echo_is_a_receipt(self, async_sync, ack, echo):
        adapter, native, cards, receipts = async_sync
        native.reply_ack, native.reply_echo = ack, echo
        native.event(async_item())
        async_answer(cards)
        until(lambda: not adapter._async_echoes, timeout=2)
        until(lambda: len([m for m in native.sent if m.get("method") == "turn/steer"]) == 1)
        if echo:
            until(lambda: len(receipts) == 1 and not cards.pending())
        else:
            until(lambda: len(cards.pending()) == 1 and cards.pending()[0].get("interaction") is None)
            assert "may already have been sent" in cards.pending()[0]["detail"]
            assert not receipts
        adapter._refresh_async("thread-1")
        assert len([m for m in native.sent if m.get("method") == "turn/steer"]) == 1

    def test_no_waiting_flag_needed_for_late_discovery(self, async_sync):
        adapter, native, cards, _ = async_sync
        adapter.close()
        new = AsyncWire()
        new.history = [{"turnId": "turn-1", "item": async_item()}]
        adapter.connect = lambda: new
        adapter.reconcile()
        until(lambda: len(cards.pending()) == 1)
        assert cards.pending()[0]["interaction"]
        assert any(m.get("method") == "thread/resume" for m in new.sent)

    def test_malformed_or_truncated_history_withdraws_instead_of_guessing(self, async_sync):
        adapter, native, cards, _ = async_sync
        native.event(async_item())
        until(lambda: len(cards.pending()) == 1)
        native.pages = {None: {"data": native.history, "nextCursor": "again"},
                        "again": {"data": [], "nextCursor": "again"}}
        adapter._refresh_async("thread-1")
        assert not cards.pending() and adapter.last_error and adapter._async_errors

    def test_pagination_checks_later_page_for_an_external_answer(self, async_sync):
        adapter, native, cards, _ = async_sync
        item = async_item()
        reply = approvals.async_question_reply(item, approvals.async_question_form("thread-1", item),
                  json.dumps({"version": 1, "values": {"question_0": "Blue", "question_1": "Square"}}))
        answer = {"id": "external", "type": "userMessage", "content": [{"type": "text", "text": reply}]}
        native.pages = {None: {"data": [{"turnId": "turn-2", "item": answer}], "nextCursor": "older"},
                        "older": {"data": [{"turnId": "turn-1", "item": item}], "nextCursor": None}}
        adapter._refresh_async("thread-1")
        assert not cards.pending() and not adapter._async_cards

    def test_ordinary_permission_words_do_not_grant_anything(self, async_sync):
        _adapter, native, cards, _ = async_sync
        native.event(async_item())
        until(lambda: len(cards.pending()) == 1)
        for decision in ("allow", "deny", "always", "dont_ask"):
            assert not cards.decide(cards.pending()[0]["id"], decision)
        assert not [m for m in native.sent if m.get("method") in ("turn/start", "turn/steer") or "result" in m]

    def test_external_answer_during_preflight_prevents_the_native_write(self, async_sync, monkeypatch):
        adapter, native, cards, receipts = async_sync
        item = async_item()
        native.event(item)
        send = native.send
        text = approvals.async_question_reply(item, approvals.async_question_form("thread-1", item),
                  json.dumps({"version": 1, "values": {"question_0": "Red", "question_1": "Circle"}}))

        def intervene(message):
            if message.get("method") == "thread/turns/list":
                native.event({"type": "userMessage", "id": "external", "content": [{"type": "text", "text": text}]})
            send(message)

        monkeypatch.setattr(native, "send", intervene)
        async_answer(cards)
        until(lambda: not cards.pending() and not adapter._async_cards)
        assert not receipts
        assert not [m for m in native.sent if m.get("method") in ("turn/start", "turn/steer")]
        assert not adapter._async_attempts.claimed(adapter._async_attempts.keys("thread-1", "async-item", {0, 1}))

    def test_restart_after_uncertain_write_keeps_a_non_answerable_report(self, async_sync):
        adapter, native, cards, _ = async_sync
        native.reply_echo = native.reply_ack = False
        native.event(async_item())
        async_answer(cards)
        until(lambda: len(cards.pending()) == 1 and cards.pending()[0].get("interaction") is None)
        adapter.stop()
        new = AsyncWire()
        new.history = list(native.history)
        restored = ApprovalSync(cards, connect=lambda: new, keep_open=True,
                                 async_attempt_path=adapter._async_attempts.path)
        try:
            restored.reconcile()
            until(lambda: len(cards.pending()) == 1)
            report = cards.pending()[0]
            assert report.get("interaction") is None and "may already" in report["detail"]
            assert not cards.decide(report["id"], "answer", json.dumps({"version": 1, "values": {"question_0": "Blue", "question_1": "Square"}}))
            assert not [m for m in new.sent if m.get("method") in ("turn/start", "turn/steer")]
        finally:
            restored.stop()

    def test_storage_failure_does_not_send(self, async_sync, monkeypatch):
        adapter, native, cards, receipts = async_sync
        native.event(async_item())
        until(lambda: len(cards.pending()) == 1)
        failures = []

        def unavailable(_keys, hidden_keys=()):
            assert hidden_keys == approvals.async_question_hide_keys("thread-1", async_item(), {0, 1})
            failures.append(True)
            raise OSError("fixture disk failure")

        monkeypatch.setattr(adapter._async_attempts, "claim", unavailable)
        old = async_answer(cards)
        until(lambda: len(cards.pending()) == 1 and cards.pending()[0]["id"] != old["id"])
        assert failures == [True], "exercise the storage failure, not a mismatched fixture signature"
        assert not receipts
        assert not [m for m in native.sent if m.get("method") in ("turn/start", "turn/steer")]

    def test_thread_closure_withdraws_without_reloading_from_old_history(self, async_sync):
        adapter, native, cards, _ = async_sync
        native.event(async_item())
        until(lambda: len(cards.pending()) == 1)
        native.loaded = []
        native.incoming.put({"method": "thread/closed", "params": {"threadId": "thread-1"}})
        until(lambda: not cards.pending() and "thread-1" not in adapter._attached)
        adapter._refresh_async("thread-1")
        assert not cards.pending() and "thread-1" not in adapter._attached

    def test_question_moved_or_changed_invalidates_the_old_draft(self, async_sync):
        _adapter, native, cards, _ = async_sync
        item = async_item()
        native.event(item)
        until(lambda: len(cards.pending()) == 1)
        old = cards.pending()[0]
        changed = async_item()
        changed["questions"][0]["title"] = "A different question?"
        native.event(changed)
        until(lambda: len(cards.pending()) == 1 and cards.pending()[0]["id"] != old["id"])
        assert cards.pending()[0]["interaction"]["fields"][0]["label"] == "A different question?"
        assert not cards.decide(old["id"], "answer", json.dumps({"version": 1, "values": {"question_0": "Blue", "question_1": "Square"}}))

    def test_two_question_items_and_numeric_request_id_remain_independent(self, async_sync):
        adapter, native, cards, _ = async_sync
        native.event(async_item("first"))
        until(lambda: len(cards.pending()) == 1)
        native.event(async_item("second"))
        until(lambda: len(cards.pending()) == 2)
        adapter.handle(request(10), native)
        until(lambda: len(cards.pending()) == 3)
        resolved(native, 10)
        until(lambda: len(cards.pending()) == 2)
        assert {candidate["item"]["id"] for candidate in adapter._async_cards.values()} == {"first", "second"}

    def test_repeated_history_cursor_or_rpc_failure_does_not_clear_other_approvals(self, async_sync):
        adapter, native, cards, _ = async_sync
        adapter.handle(request(), native)
        until(lambda: len(cards.pending()) == 1)
        permission = cards.pending()[0]
        native.pages = {None: {"data": [], "nextCursor": "again"}, "again": {"data": [], "nextCursor": "again"}}
        adapter._refresh_async("thread-1")
        assert cards.pending() == [permission]

    def test_history_budget_bounds_all_pages_together(self, async_sync, monkeypatch):
        adapter, native, _cards, _ = async_sync
        native.pages = {None: {"data": [], "nextCursor": "next"}, "next": {"data": [], "nextCursor": None}}
        rpc, calls = adapter._rpc, []

        def slow(method, params, **kwargs):
            calls.append(method)
            time.sleep(.02)
            return rpc(method, params, **kwargs)

        adapter.ANSWER_SECONDS = .01
        monkeypatch.setattr(adapter, "_rpc", slow)
        with pytest.raises(ValueError, match="too long"):
            adapter._async_history("thread-1")
        assert calls == ["thread/items/list"]

    @pytest.mark.parametrize("conflict", ["different-title", "unknown-reply-field"])
    def test_conflicting_native_reply_never_reopens_an_answerable_form(self, async_sync, conflict):
        adapter, native, cards, _ = async_sync
        item = async_item()
        native.event(item)
        until(lambda: len(cards.pending()) == 1)
        text = approvals.async_question_reply(item, approvals.async_question_form("thread-1", item, {0}),
                                               json.dumps({"version": 1, "values": {"question_0": "Red"}}))
        text = (text.replace('Which colour?', 'An earlier question?') if conflict == "different-title" else
                text.replace('"answer":"Red"', '"answer":"Red","future":true'))
        native.event({"type": "userMessage", "id": "external", "content": [{"type": "text", "text": text}]})
        adapter._refresh_async("thread-1")
        until(lambda: not cards.pending() or all(card.get("interaction") is None for card in cards.pending()))
        assert not [m for m in native.sent if m.get("method") in ("turn/start", "turn/steer")]

    def test_stop_during_history_read_cannot_reattach_the_observer(self, async_sync, monkeypatch):
        adapter, native, cards, _ = async_sync
        native.history = [{"turnId": "turn-1", "item": async_item()}]
        history = adapter._async_history
        attachments = []

        def stop_after_read(sid):
            snapshot = history(sid)
            adapter.stop()
            return snapshot

        monkeypatch.setattr(adapter, "_async_history", stop_after_read)
        monkeypatch.setattr(adapter, "attach", lambda sid: attachments.append(sid) or False)
        adapter._refresh_async("thread-1")
        assert attachments == []
        assert cards.pending() == []
        assert adapter._socket is None

    def test_stopped_observer_cannot_reconnect_on_a_late_attach(self, async_sync, monkeypatch):
        adapter, _native, cards, _ = async_sync
        adapter.stop()
        connections = []
        def connect():
            connections.append(True)
            raise OSError("Unexpected connection after stop")

        monkeypatch.setattr(adapter, "connect", connect)
        assert adapter.attach("thread-1") is False
        assert connections == [] and cards.pending() == []

    @pytest.mark.parametrize("title_first", [True, False])
    @pytest.mark.parametrize("error_code", [-32601, -32602])
    def test_background_thread_history_failure_is_isolated(self, async_sync, monkeypatch, title_first, error_code):
        adapter, native, cards, _ = async_sync
        native.history = [{"turnId": "turn-1", "item": async_item()}]
        send = native.send

        def title_history_unavailable(message):
            if (message.get("method") == "thread/items/list"
                    and message["params"]["threadId"] == "thread-title"):
                native.sent.append(message)
                native.incoming.put({"id": message["id"], "error": {
                    "code": error_code, "message": "thread/items/list is not supported yet"}})
            else:
                send(message)

        monkeypatch.setattr(native, "send", title_history_unavailable)
        for sid in (["thread-title", "thread-1"] if title_first else ["thread-1", "thread-title"]):
            adapter._refresh_async(sid)
        until(lambda: len(cards.pending()) == 1)
        assert cards.pending()[0]["interaction"]["fields"][0]["label"] == "Which colour?"
        assert "thread-title" not in adapter._async_errors
        # A known unsupported background thread must not be polled repeatedly.
        before = len(native.sent)
        adapter._refresh_async("thread-title")
        assert len(native.sent) == before

    def test_explicit_old_server_does_not_break_ordinary_approval_recovery(self, async_sync, monkeypatch):
        adapter, native, cards, _ = async_sync
        send = native.send

        def old_server(message):
            if message.get("method") == "thread/items/list":
                native.sent.append(message)
                native.incoming.put({"id": message["id"], "error": {"code": -32601, "message": "Method not found"}})
            else:
                send(message)

        monkeypatch.setattr(native, "send", old_server)
        adapter.reconcile()
        assert adapter.last_error is None
        history_reads = len([m for m in native.sent if m.get("method") == "thread/items/list"])
        adapter.reconcile()
        assert len([m for m in native.sent if m.get("method") == "thread/items/list"]) == history_reads
        adapter.handle(request(), native)
        until(lambda: len(cards.pending()) == 1)
        permission = cards.pending()[0]
        native.event(async_item())
        until(lambda: bool(adapter._async_errors))
        assert cards.pending() == [permission]  # A reported unknown form cannot hide permission.


@pytest.fixture
def sync(monkeypatch):
    # Native watch receipts are durable in production, never in the owner's log here.
    monkeypatch.setattr(classifier, "write_audit", lambda *_args: None)
    wire, cards = Wire(), CardQueue()
    cards.PROBE_SECONDS = .01
    adapter = ApprovalSync(cards, connect=lambda: wire)
    assert adapter.attach("thread-1")
    yield adapter, wire, cards
    adapter.close()
    until(lambda: not cards.pending())


def resolved(wire, request_id=10, thread="thread-1"):
    wire.incoming.put({"method": "serverRequest/resolved", "params": {
        "threadId": thread, "requestId": request_id}})


def human_request(request_id=10):
    message = request(request_id, command="printf 'fixture only\\n'")
    message["params"].update(kind="humanCommand", startedAtMs=1,
                             reason="Review this checkpoint before continuing.")
    return message


def test_human_checkpoint_capability_is_explicit(sync):
    _adapter, wire, _cards = sync
    assert wire.sent[0]["params"]["capabilities"].get("requiredHumanApproval") is True


@pytest.mark.parametrize("answer,native", [("allow", "accept"), ("deny", "decline")])
def test_human_checkpoint_needs_one_fresh_answer_without_execution_item(sync, answer, native):
    _adapter, wire, cards = sync
    message = human_request()
    wire.incoming.put(message)
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card.get("human_approval") is True
    assert card.get("kind") != "handoff"
    assert card["can_always"] is False
    assert card["allow_label"] == "Allow once"
    assert card["alert"] == "stop"
    assert message["params"]["command"] in card["detail"]
    assert message["params"]["reason"] in card["detail"]
    assert message["params"]["cwd"] in card["detail"]
    assert "does not run" in card["detail"]
    assert not [entry for entry in wire.sent if "result" in entry]
    for decision, text in [("always", None), ("dont_ask", None), ("answer", "accept"),
                           ("dismiss", None), ("allow", "unrelated answer"), ("deny", "edit this")]:
        assert not cards.decide(card["id"], decision, text)
        assert cards.pending() == [card]
    assert cards.decide(card["id"], answer)
    until(lambda: any("result" in entry for entry in wire.sent))
    assert [entry for entry in wire.sent if "result" in entry] == [
        {"id": 10, "result": {"decision": native}}]
    resolved(wire)
    until(lambda: not cards.pending())
    assert not cards.decide(card["id"], answer)


@pytest.mark.parametrize("change", [
    {"command": None}, {"command": " "}, {"cwd": None}, {"cwd": " "},
    {"reason": []}, {"startedAtMs": True}, {"startedAtMs": -1},
    {"additionalPermissions": {"network": {"enabled": True}}},
    {"networkApprovalContext": {"host": "example.invalid", "protocol": "https"}},
    {"proposedExecpolicyAmendment": ["printf"]},
    {"proposedNetworkPolicyAmendments": [{"host": "example.invalid", "action": "allow"}]},
    {"availableDecisions": ["acceptForSession", "cancel"]},
    {"availableDecisions": ["accept", "acceptForSession", "decline"]},
    {"availableDecisions": "accept"}, {"availableDecisions": ["accept"]},
    {"environmentId": "unknown-remote"}, {"environmentId": False}, {"approvalId": []},
    {"newPermissionScope": "all files"}, {"networkApprovalContext": {}},
    {"reason": "x" * 2001}, {"command": "x" * 2001},
])
def test_human_checkpoint_never_guesses_or_truncates_scope(change):
    message = human_request()
    message["params"].update(change)
    assert native_consent(message) is None
    assert approval_card(message) is None


def test_human_checkpoint_cancel_only_refusal_keeps_turn_semantics(sync):
    _adapter, wire, cards = sync
    message = human_request()
    message["params"]["availableDecisions"] = ["accept", "cancel"]
    wire.incoming.put(message)
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card["deny_label"] == "No, stop this turn"
    assert cards.decide(card["id"], "deny")
    until(lambda: any("result" in entry for entry in wire.sent))
    assert [entry for entry in wire.sent if "result" in entry] == [
        {"id": 10, "result": {"decision": "cancel"}}]
    resolved(wire)


def test_human_checkpoint_native_resolution_withdraws_without_a_reply(sync):
    _adapter, wire, cards = sync
    wire.incoming.put(human_request())
    until(lambda: len(cards.pending()) == 1)
    card_id = cards.pending()[0]["id"]
    resolved(wire)
    until(lambda: not cards.pending())
    assert not cards.decide(card_id, "allow")
    assert not any("result" in entry for entry in wire.sent)


def test_human_checkpoint_preserves_critical_risk():
    message = human_request()
    message["params"]["command"] = "rm -rf /"
    card, _answers = native_consent(message)
    assert card["tier"] == "CRITICAL"


def test_human_checkpoints_sharing_an_item_still_need_separate_answers(sync):
    _adapter, wire, cards = sync
    wire.incoming.put(human_request(10))
    until(lambda: len(cards.pending()) == 1)
    first = cards.pending()[0]
    wire.incoming.put(human_request(11))
    until(lambda: len(cards.pending()) == 2)
    second = next(card for card in cards.pending() if card["id"] != first["id"])
    assert cards.decide(first["id"], "allow")
    until(lambda: any("result" in entry for entry in wire.sent))
    resolved(wire, 10)
    until(lambda: cards.pending() == [second])
    assert [entry for entry in wire.sent if "result" in entry] == [
        {"id": 10, "result": {"decision": "accept"}}]
    assert cards.decide(second["id"], "deny")
    until(lambda: len([entry for entry in wire.sent if "result" in entry]) == 2)
    assert [entry for entry in wire.sent if "result" in entry][-1] == {
        "id": 11, "result": {"decision": "decline"}}
    resolved(wire, 11)


def test_human_checkpoint_cannot_replay_a_cached_grant(sync):
    _adapter, wire, cards = sync
    raw = native_consent(human_request())
    assert raw is not None
    card = dict(raw[0], session_id="thread-1", tool="fixture", fingerprint="same", can_always=True)
    cards._session_allows.add(("thread-1", "fixture", "same"))
    done, replies = threading.Event(), []
    worker = threading.Thread(target=lambda: replies.append(cards.submit(
        card, float("inf"), resolved_elsewhere=done.is_set)), daemon=True)
    worker.start()
    try:
        until(lambda: len(cards.pending()) == 1)
        pending_card = cards.pending()[0]
        assert not cards.decide(pending_card["id"], "always")
        assert not cards.decide(pending_card["id"], "dont_ask")
        assert cards.decide(pending_card["id"], "deny")
    finally:
        done.set()
        worker.join(timeout=2)
    assert not worker.is_alive()
    assert replies[0][1] == "deny"


def test_attaches_to_existing_session_without_starting_or_changing_it(sync):
    adapter, wire, _cards = sync
    assert [m.get("method") for m in wire.sent] == [
        "initialize", "initialized", "thread/loaded/list", "thread/resume"]
    assert wire.sent[-1]["params"] == {"threadId": "thread-1", "excludeTurns": True}
    assert wire.sent[0]["params"]["capabilities"] == {
        "experimentalApi": True, "mcpServerOpenaiFormElicitation": True,
        "requiredHumanApproval": True}, "native forms and human checkpoints need explicit capabilities"
    assert adapter.attach("thread-1")
    assert len(wire.sent) == 4


def test_wrong_server_never_resumes_a_stored_conversation():
    wire = Wire(loaded=[])
    adapter = ApprovalSync(CardQueue(), connect=lambda: wire)
    try:
        assert adapter.attach("thread-1") is False
        assert not any(m.get("method") == "thread/resume" for m in wire.sent)
    finally:
        adapter.close()


def test_resolution_replayed_during_attach_does_not_leave_idle_subscription():
    wire = Wire()
    wire.complete_during_resume = True
    adapter = ApprovalSync(CardQueue(), connect=lambda: wire)
    try:
        adapter.attach("thread-1")
        until(lambda: wire.closed)
        assert not adapter._attached
    finally:
        adapter.close()


@pytest.mark.parametrize("answer,decision", [("allow", "accept"), ("deny", "decline")])
def test_watch_answers_same_native_request_once(sync, answer, decision):
    _adapter, wire, cards = sync
    wire.incoming.put(request())
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card["agent"] == "codex"
    assert cards.decide(card["id"], answer)
    until(lambda: any("result" in m for m in wire.sent))
    assert [m for m in wire.sent if "result" in m] == [
        {"id": 10, "result": {"decision": decision}}]
    resolved(wire)
    until(lambda: not cards.pending())
    assert not cards.decide(card["id"], "allow")


def test_phone_answer_retracts_watch_and_late_watch_tap_does_nothing(sync):
    _adapter, wire, cards = sync
    wire.incoming.put(request())
    until(lambda: len(cards.pending()) == 1)
    card_id = cards.pending()[0]["id"]
    resolved(wire)
    until(lambda: not cards.pending())
    assert cards.decide(card_id, "allow") is False
    assert not any("result" in m for m in wire.sent)


def test_cancel_only_native_prompt_has_truthful_label_and_stops_turn(sync):
    _adapter, wire, cards = sync
    message = request()
    message["params"]["availableDecisions"] = ["accept", "cancel"]
    wire.incoming.put(message)
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card["deny_label"] == "No, stop this turn"
    assert cards.decide(card["id"], "deny")
    until(lambda: any("result" in m for m in wire.sent))
    assert [m for m in wire.sent if "result" in m] == [{"id": 10, "result": {"decision": "cancel"}}]
    resolved(wire)


def test_decline_is_preferred_when_codex_also_offers_cancel():
    message = request()
    message["params"]["availableDecisions"] = ["accept", "decline", "cancel"]
    assert approval_card(message)["deny_label"] == "No, continue without running it"


def test_replayed_request_does_not_duplicate_watch_card(sync):
    _adapter, wire, cards = sync
    wire.incoming.put(request())
    wire.incoming.put(request())
    until(lambda: len(cards.pending()) == 1)
    assert len(cards.pending()) == 1


def test_resolution_is_scoped_to_thread_and_request(sync):
    _adapter, wire, cards = sync
    wire.incoming.put(request())
    wire.incoming.put(request(11, command="git push --force"))
    until(lambda: len(cards.pending()) == 2)
    resolved(wire, thread="another-thread")
    resolved(wire, 11)
    until(lambda: len(cards.pending()) == 1)
    assert cards.pending()[0]["detail"] == "rm -r build"


def test_disconnect_removes_cards_and_never_sends_an_answer(sync):
    adapter, wire, cards = sync
    wire.incoming.put(request())
    until(lambda: len(cards.pending()) == 1)
    wire.incoming.put(None)
    until(lambda: not cards.pending())
    assert not adapter._attached
    assert not any("result" in m for m in wire.sent)


def test_finished_turn_releases_subscription_without_keeping_session_alive(sync):
    adapter, wire, _cards = sync
    wire.incoming.put({"method": "turn/completed", "params": {"threadId": "thread-1"}})
    until(lambda: wire.closed)
    assert not adapter._attached


def test_new_hook_lease_cannot_be_removed_by_old_turn_cleanup(sync):
    adapter, wire, _cards = sync
    generation = adapter._generations["thread-1"]
    assert adapter.attach("thread-1")
    adapter._release("thread-1", generation)
    assert "thread-1" in adapter._attached
    assert not wire.closed


def test_interrupted_turn_retracts_its_card_even_without_resolution_event(sync):
    _adapter, wire, cards = sync
    wire.incoming.put(request())
    until(lambda: len(cards.pending()) == 1)
    wire.incoming.put({"method": "turn/completed", "params": {
        "threadId": "thread-1", "turn": {"id": "turn-1", "status": "interrupted"}}})
    until(lambda: not cards.pending())
    assert not any("result" in m for m in wire.sent)


def test_missing_socket_falls_back_to_hook():
    def unavailable():
        raise OSError("socket unavailable")
    assert not ApprovalSync(CardQueue(), connect=unavailable).attach("thread-1")


def test_unknown_decision_options_stay_with_codex():
    message = request()
    message["params"]["availableDecisions"] = ["acceptForSession", "cancel"]
    assert approval_card(message) is None


@pytest.mark.parametrize("tool", ["Bash", "apply_patch", "write_stdin", "mcp__custom__write"])
@pytest.mark.parametrize("attached", [True, False])
@pytest.mark.parametrize("policy_change", [dict(auto_allow_at_or_below="CRITICAL"),
                                          dict(critical_action="deny")])
def test_codex_hook_never_overrides_native_policy(monkeypatch, tool, attached, policy_change):
    monkeypatch.setattr(classifier, "load_policy", lambda *a: dict(
        classifier.DEFAULT_POLICY, mode="enforce", relay="http://127.0.0.1:1", **policy_change))
    monkeypatch.setattr(classifier, "prepare_codex_sync", lambda *a: attached)
    monkeypatch.setattr(classifier, "write_audit", lambda *a: None)
    monkeypatch.setattr(classifier, "ask_watch", lambda *a, **kw: pytest.fail("watch-only approval"))
    output = io.StringIO()
    classifier.run_hook(stdin=io.StringIO(json.dumps({"hook_event_name": "PermissionRequest",
        "tool_name": tool, "session_id": "thread-1",
        "tool_input": {"command": "rm -rf /"}})), stdout=output, agent="codex")
    assert json.loads(output.getvalue()) == classifier.ESCALATE_FALLBACK


@pytest.mark.parametrize("method,extra", [
    ("mcpServer/elicitation/request", {"serverName": "example", "mode": "form",
                                    "message": "Approve this action?"}),
    ("mcpServer/elicitation/request", {"serverName": "example", "mode": "url",
                                    "url": "https://example.invalid/private-token"}),
    ("mcpServer/elicitation/request", {"mode": "openai/userVerification", "challenge": "secret"}),
    ("item/permissions/requestApproval", {"permissions": {"unknown": True}}),
    ("item/commandExecution/requestApproval", {"networkApprovalContext": {"host": "example.invalid"}}),
    ("item/commandExecution/requestApproval", {"additionalPermissions": {"unknown": True}}),
    ("item/commandExecution/requestApproval", {"availableDecisions": ["acceptForSession", "cancel"]}),
    ("item/future/requestApproval", {}),
])
def test_complex_native_request_has_one_non_answerable_card(sync, method, extra):
    _adapter, wire, cards = sync
    event = request()
    event["method"] = method
    event["params"].update(extra)
    wire.incoming.put(event)
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card["kind"] == "handoff" and card["alert"] == "ask"
    assert "private-token" not in json.dumps(card) and "secret" not in json.dumps(card)
    assert not cards.decide(card["id"], "allow")
    assert not cards.decide(card["id"], "deny")
    assert not any("result" in m for m in wire.sent)
    resolved(wire)
    until(lambda: not cards.pending())


def test_standalone_mcp_request_needs_no_turn_or_item_id(sync):
    _adapter, wire, cards = sync
    wire.incoming.put({"id": "consent", "method": "mcpServer/elicitation/request", "params": {
        "threadId": "thread-1", "serverName": "example", "mode": "form", "message": "Approve?"}})
    until(lambda: len(cards.pending()) == 1)
    resolved(wire, "consent")
    until(lambda: not cards.pending())


def consent_request(mode="form", schema=None):
    return {"id": "consent", "method": "mcpServer/elicitation/request", "params": {
        "threadId": "thread-1", "serverName": "test-tool", "mode": mode,
        "message": "Allow this tool action?", "requestedSchema": schema if schema is not None else {
            "type": "object", "properties": {}}}}


@pytest.mark.parametrize("decision,expected", [
    ("allow", {"action": "accept", "content": {}}),
    ("deny", {"action": "decline"}),
])
def test_empty_tool_consent_answers_native_action_once(sync, decision, expected):
    _adapter, wire, cards = sync
    wire.incoming.put(consent_request())
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card.get("kind") != "handoff" and not card["can_always"]
    assert "test-tool" in card["detail"]
    assert cards.decide(card["id"], decision)
    until(lambda: any(m.get("id") == "consent" and "result" in m for m in wire.sent))
    assert [m["result"] for m in wire.sent if m.get("id") == "consent" and "result" in m] == [expected]


def native_tool_consent_request():
    """Native pre-tool consent envelope observed on 2026-12-28; synthetic scope."""
    message = consent_request()
    message["params"].update(turnId="turn-1", environmentId=None, _meta={
        "codex_approval_kind": "mcp_tool_call", "persist": ["session", "always"],
        "tool_name": "probe", "tool_description": "Synthetic input test; no side effects",
        "tool_params": {"count": 0, "enabled": False, "target": "synthetic-folder"},
        "tool_params_display": [{"label": "Target", "value": "synthetic-folder"}],
    })
    return message


def test_native_tool_consent_preserves_complete_context_without_persistent_grant():
    message = native_tool_consent_request()
    before = json.dumps(message, sort_keys=True)
    card, answers = native_consent(message)
    assert "probe" in card["detail"]
    assert "Synthetic input test; no side effects" in card["detail"]
    assert '"count": 0' in card["detail"] and '"enabled": false' in card["detail"]
    assert '"target": "synthetic-folder"' in card["detail"]
    assert '"label": "Target"' in card["detail"]
    assert card["allow_label"] == "Allow once" and not card["can_always"]
    assert answers == {("allow", None): {"action": "accept", "content": {}},
                       ("deny", None): {"action": "decline"}}
    assert json.dumps(message, sort_keys=True) == before


@pytest.mark.parametrize("change", [
    lambda p: p["_meta"].update(codex_approval_kind="unknown"),
    lambda p: p["_meta"].update(new_scope="not displayed"),
    lambda p: p["_meta"].pop("tool_params"),
    lambda p: p["_meta"].update(tool_params=[]),
    lambda p: p["_meta"].update(tool_name=""),
    lambda p: p["_meta"].update(tool_description={"unexpected": True}),
    lambda p: p["_meta"].update(tool_params_display="not a list"),
    lambda p: p["_meta"].update(persist=["forever"]),
    lambda p: p["_meta"].update(tool_params={"invalid": float("nan")}),
    lambda p: p["_meta"].update(tool_description="x" * 2100),
    lambda p: p.update(environmentId="remote-fixture"),
    lambda p: p.pop("turnId"),
    lambda p: p.update(_meta="unreadable"),
])
def test_native_tool_consent_never_omits_unknown_or_unrenderable_scope(change):
    message = native_tool_consent_request()
    change(message["params"])
    assert native_consent(message) is None
    assert mcp_input_form(message) is None


def test_native_tool_consent_does_not_fall_through_to_an_incomplete_form(sync):
    _adapter, wire, cards = sync
    message = native_tool_consent_request()
    message["params"]["requestedSchema"]["properties"] = {"answer": {"type": "string"}}
    assert native_consent(message) is None
    assert mcp_input_form(message) is None
    wire.incoming.put(message)
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card["kind"] == "handoff" and not card.get("interaction")
    for decision, answer in (("allow", None), ("deny", None), ("always", None),
                             ("answer", '{"version":1,"values":{"answer":"yes"}}')):
        assert not cards.decide(card["id"], decision, answer)
    assert not any(m.get("id") == "consent" and "result" in m for m in wire.sent)


@pytest.mark.parametrize("decision,expected", [
    ("allow", {"action": "accept", "content": {}}), ("deny", {"action": "decline"}),
])
def test_native_tool_consent_context_reaches_card_and_exact_once_reply(sync, decision, expected):
    _adapter, wire, cards = sync
    wire.incoming.put(native_tool_consent_request())
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert "synthetic-folder" in card["detail"]
    assert not cards.decide(card["id"], "always")
    assert cards.decide(card["id"], decision)
    until(lambda: any(m.get("id") == "consent" and "result" in m for m in wire.sent))
    assert [m["result"] for m in wire.sent if m.get("id") == "consent" and "result" in m] == [expected]


@pytest.mark.parametrize("decision,permissions", [("allow", {"network": {"enabled": True}}), ("deny", {})])
def test_permission_consent_grants_only_the_requested_turn(sync, decision, permissions):
    _adapter, wire, cards = sync
    event = request()
    event["method"] = "item/permissions/requestApproval"
    event["params"]["permissions"] = {"network": {"enabled": True}}
    wire.incoming.put(event)
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card.get("kind") != "handoff"
    assert "turn" in card["allow_label"]
    assert cards.decide(card["id"], decision)
    until(lambda: any(m.get("id") == 10 and "result" in m for m in wire.sent))
    assert [m["result"] for m in wire.sent if m.get("id") == 10 and "result" in m] == [
        {"permissions": permissions, "scope": "turn"}]


def test_managed_network_consent_uses_offered_one_shot_decisions(sync):
    _adapter, wire, cards = sync
    event = request()
    event["params"].update(networkApprovalContext={"host": "example.test", "protocol": "https"},
                           availableDecisions=["accept", "cancel"])
    wire.incoming.put(event)
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card.get("kind") != "handoff" and "https" in card["detail"]
    assert "example.test" in card["detail"] and card["deny_label"] == "No, stop this turn"
    assert cards.decide(card["id"], "deny")
    until(lambda: any(m.get("id") == 10 and "result" in m for m in wire.sent))
    assert next(m["result"] for m in wire.sent if m.get("id") == 10 and "result" in m) == {"decision": "cancel"}


@pytest.mark.parametrize("mode", ["form", "openai/form", "openaiForm"])
@pytest.mark.parametrize("label,value", [("Yes", True), ("No", False), ("Decline request", None)])
def test_tool_boolean_form_preserves_the_selected_value(sync, mode, label, value):
    _adapter, wire, cards = sync
    wire.incoming.put(consent_request(mode, {"type": "object", "properties": {
        "confirmed": {"type": "boolean", "title": "Proceed?", "default": True}}, "required": ["confirmed"]}))
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card["kind"] == "handoff" and card["interaction"]["can_decline"]
    assert card["interaction"]["fields"] == [
        {"id": "confirmed", "label": "Proceed?", "kind": "boolean", "required": True}]
    assert not any("result" in m for m in wire.sent), "a default must never answer a prompt"
    assert not cards.decide(card["id"], "answer", label)
    if value is None:
        assert cards.decide(card["id"], "deny")
    else:
        assert cards.decide(card["id"], "answer", json.dumps({"version": 1, "values": {"confirmed": value}}))
    until(lambda: any(m.get("id") == "consent" and "result" in m for m in wire.sent))
    expected = {"action": "decline"} if value is None else {"action": "accept", "content": {"confirmed": value}}
    assert next(m["result"] for m in wire.sent if m.get("id") == "consent" and "result" in m) == expected


def test_tool_enum_labels_map_to_the_native_values(sync):
    _adapter, wire, cards = sync
    wire.incoming.put(consent_request(schema={"type": "object", "properties": {
        "scope": {"type": "string", "enum": ["once", "read"], "enumNames": ["This action", "Read only"]}}}))
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    field = card["interaction"]["fields"][0]
    assert field["options"] == ["once", "read"]
    assert field["option_details"] == ["This action", "Read only"]
    assert not cards.decide(card["id"], "answer", json.dumps({"version": 1, "values": {"scope": "Read only"}}))
    assert cards.decide(card["id"], "answer", json.dumps({"version": 1, "values": {"scope": "read"}}))
    until(lambda: any(m.get("id") == "consent" and "result" in m for m in wire.sent))
    assert next(m["result"] for m in wire.sent if m.get("id") == "consent" and "result" in m) == {
        "action": "accept", "content": {"scope": "read"}}


def test_titled_enum_preserves_its_const_values():
    from tapproval_wire import interaction_values
    card = mcp_input_form(consent_request(schema={"type": "object", "properties": {
        "scope": {"type": "string", "oneOf": [
            {"const": "r", "title": "Read"}, {"const": "w", "title": "Write"}]}}}))
    field = card["interaction"]["fields"][0]
    assert field["options"] == ["r", "w"] and field["option_details"] == ["Read", "Write"]
    assert interaction_values(card["interaction"], json.dumps({"version": 1, "values": {"scope": "w"}})) == {"scope": "w"}


def test_device_verification_explains_why_without_disclosing_the_challenge():
    from codex_approvals import handoff_card
    event = consent_request("openai/userVerification")
    event["params"]["challenge"] = "private-device-challenge"
    card = handoff_card(event)
    assert card["headline"] == "Device verification required"
    assert "device authentication" in card["detail"]
    assert "private-device-challenge" not in json.dumps(card)


def test_invalid_tool_choice_cannot_send_an_arbitrary_native_value(sync):
    _adapter, wire, cards = sync
    wire.incoming.put(consent_request(schema={"type": "object", "properties": {
        "confirmed": {"type": "boolean"}}}))
    until(lambda: len(cards.pending()) == 1)
    card_id = cards.pending()[0]["id"]
    assert not cards.decide(card_id, "answer", "arbitrary input")
    assert cards.pending()[0]["id"] == card_id
    assert not any(m.get("id") == "consent" and "result" in m for m in wire.sent)
    assert cards.decide(card_id, "answer", json.dumps({"version": 1, "values": {"confirmed": False}}))
    until(lambda: any(m.get("id") == "consent" and "result" in m for m in wire.sent))


@pytest.mark.parametrize("schema", [
    {"type": "object", "properties": {"password": {"type": "string"}}},
    {"type": "object", "properties": {}, "required": ["missing"]},
    {"type": "object", "properties": {}, "required": ""},
    {"type": "object", "properties": {}, "additionalProperties": True},
    {"type": "object", "properties": {}, "anyOf": []},
    {"type": "object", "properties": {"a": {"type": "boolean"}, "b": {"type": "boolean"}}},
    {"type": "object", "properties": {"x": {"type": "string", "enum": ["a", "b"], "enumNames": ["Same", "Same"]}}},
    {"type": "object", "properties": {"x": {"type": "string", "enum": ["a\nb"]}}},
    {"type": "object", "properties": {"x": {"type": "string", "enum": ["Decline request"]}}},
    {"type": "object", "properties": {"x": {"type": "boolean", "secretExtension": True}}},
])
def test_unrepresentable_tool_forms_remain_handoffs(schema):
    assert native_consent(consent_request(schema=schema)) is None


@pytest.mark.parametrize("mode", ["url", "openai/userVerification", "future"])
def test_no_tool_authentication_proof_is_invented(mode):
    assert native_consent(consent_request(mode)) is None


@pytest.mark.parametrize("permissions", [
    {"fileSystem": {"read": ["/repo/input"], "write": ["/repo/output"]}},
    {"fileSystem": {"entries": [{"access": "write", "path": {"type": "path", "path": "/repo"}}]}},
    {"fileSystem": {"entries": [{"access": "read", "path": {"type": "glob_pattern", "pattern": "/repo/**"}}], "globScanMaxDepth": 2}},
    {"fileSystem": {"entries": [{"access": "read", "path": {"type": "special", "value": {"kind": "project_roots"}}}]}},
    {"network": {"enabled": True}},
])
def test_permissions_show_the_complete_scope_and_freeze_the_response(permissions):
    event = request()
    event["method"] = "item/permissions/requestApproval"
    event["params"]["permissions"] = permissions
    original = json.loads(json.dumps(permissions))
    card, answers = native_consent(event)
    assert json.dumps(original, ensure_ascii=False, sort_keys=True, indent=2) in card["detail"]
    permissions.clear()
    assert answers[("allow", None)] == {"permissions": original, "scope": "turn"}
    assert answers[("deny", None)] == {"permissions": {}, "scope": "turn"}


@pytest.mark.parametrize("permissions", [
    {"futurePermission": True}, {"network": {"enabled": "yes"}},
    {"network": {"enabled": True, "future": True}},
    {"fileSystem": {"read": "all"}}, {"fileSystem": {"globScanMaxDepth": True}},
    {"fileSystem": {"entries": [{"access": "write", "path": {"type": []}}]}},
    {"fileSystem": {"entries": [{"access": "execute", "path": {"type": "path", "path": "/repo"}}]}},
    {"fileSystem": {"write": ["/" + "x" * 2000]}},
])
def test_unrecognized_or_truncated_permissions_never_become_answerable(permissions):
    event = request()
    event["method"] = "item/permissions/requestApproval"
    event["params"]["permissions"] = permissions
    assert native_consent(event) is None


def test_native_consent_refuses_a_missing_one_shot_choice():
    event = request()
    event["params"].update(networkApprovalContext={"host": "example.test", "protocol": "https"},
                           availableDecisions=["acceptForSession", "cancel"])
    assert native_consent(event) is None


@pytest.mark.parametrize("decision,expected", [("allow", "accept"), ("deny", "decline")])
def test_additional_command_permissions_keep_the_command_decision(sync, decision, expected):
    _adapter, wire, cards = sync
    event = request(command="read input")
    event["params"]["additionalPermissions"] = {"fileSystem": {"read": ["/repo/input"]}}
    wire.incoming.put(event)
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert "read input" in card["detail"] and "/repo/input" in card["detail"]
    assert cards.decide(card["id"], decision)
    until(lambda: any(m.get("id") == 10 and "result" in m for m in wire.sent))
    assert next(m["result"] for m in wire.sent if m.get("id") == 10 and "result" in m) == {"decision": expected}


def test_additional_permissions_without_the_working_directory_are_not_guessed():
    event = request()
    event["params"].pop("cwd")
    event["params"]["additionalPermissions"] = {"fileSystem": {"write": ["relative/path"]}}
    assert native_consent(event) is None


def test_oversized_tool_consent_is_not_silently_truncated():
    event = consent_request()
    event["params"]["message"] = "x" * 2001
    assert native_consent(event) is None


def test_tool_form_terms_are_shown_before_consent():
    event = consent_request(schema={"type": "object", "properties": {},
        "title": "One action", "description": "Creates a record in the connected service."})
    card, _answers = native_consent(event)
    assert "One action" in card["detail"]
    assert "Creates a record in the connected service." in card["detail"]
    event["params"]["requestedSchema"]["description"] = "x" * 2001
    assert native_consent(event) is None


def test_concurrent_native_requests_keep_their_distinct_response_shapes(sync):
    _adapter, wire, cards = sync
    wire.incoming.put(consent_request())
    event = request(request_id=77)
    event["method"] = "item/permissions/requestApproval"
    event["params"]["permissions"] = {"network": {"enabled": True}}
    wire.incoming.put(event)
    until(lambda: len(cards.pending()) == 2)
    for card in cards.pending():
        assert cards.decide(card["id"], "allow")
    until(lambda: len([m for m in wire.sent if "result" in m]) == 2)
    results = {m["id"]: m["result"] for m in wire.sent if "result" in m}
    assert results == {"consent": {"action": "accept", "content": {}},
                       77: {"permissions": {"network": {"enabled": True}}, "scope": "turn"}}


def test_tool_consent_still_requires_current_single_ownership(sync):
    adapter, wire, cards = sync
    adapter.ownership_guard = lambda _sid: False
    wire.incoming.put(consent_request())
    until(lambda: len(cards.pending()) == 1)
    assert cards.decide(cards.pending()[0]["id"], "allow")
    until(lambda: not adapter._pending)
    assert not any(m.get("id") == "consent" and "result" in m for m in wire.sent)


def test_phone_resolution_retracts_tool_consent_and_replay_never_answers(sync):
    _adapter, wire, cards = sync
    event = consent_request()
    wire.incoming.put(event)
    until(lambda: len(cards.pending()) == 1)
    old = cards.pending()[0]["id"]
    resolved(wire, "consent")
    until(lambda: not cards.pending())
    assert not cards.decide(old, "allow")
    wire.incoming.put(event)
    wire.incoming.put(request(request_id=99))
    until(lambda: len(cards.pending()) == 1)
    assert not any(m.get("id") == "consent" and "result" in m for m in wire.sent)


def test_lost_tool_answer_is_never_retried(sync):
    _adapter, wire, cards = sync
    original = wire.send
    attempted = []
    def send(message):
        if message.get("id") == "consent" and "result" in message:
            attempted.append(message)
            raise OSError("receipt lost")
        original(message)
    wire.send = send
    wire.incoming.put(consent_request())
    until(lambda: len(cards.pending()) == 1)
    assert cards.decide(cards.pending()[0]["id"], "allow")
    until(lambda: wire.closed)
    assert len(attempted) == 1


def test_unrenderable_question_and_mcp_consent_stay_visible_as_handoffs(sync):
    _adapter, wire, cards = sync
    question = request()
    question["method"] = "item/tool/requestUserInput"
    _adapter.handle(question, wire)
    until(lambda: len(cards.pending()) == 1)
    assert cards.pending()[0]["kind"] == "handoff"
    resolved(wire)
    until(lambda: not cards.pending())
    question["id"] = 11
    wire.incoming.put({"method": "item/started", "params": {
        "threadId": "thread-1", "item": {"id": "item-1", "type": "mcpToolCall"}}})
    wire.incoming.put(question)
    until(lambda: len(cards.pending()) == 1)
    assert cards.pending()[0]["kind"] == "handoff"
    resolved(wire, 11)


def input_request(count=1, **question_fields):
    return {"id": "question-request", "method": "item/tool/requestUserInput",
            "params": {"threadId": "thread-1", "turnId": "turn-1", "itemId": "input-item",
                       "isBlocking": True, "questions": [
                           dict({"id": "scope-%d" % index, "header": "Scope",
                                 "question": "Which folders?", "options": [
                                     {"label": "Project", "description": "Project folders only"},
                                     {"label": "Downloads", "description": "Downloaded files only"}]},
                                **question_fields) for index in range(count)]}}


def input_responses(wire):
    return [m for m in wire.sent if m.get("id") == "question-request" and "result" in m]


def input_answer(**values):
    return json.dumps({"version": 1, "values": values})


def test_ordinary_choices_are_one_reviewable_form_before_any_native_answer(sync):
    _adapter, wire, cards = sync
    wire.incoming.put(input_request(2))
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert len(card["interaction"]["fields"]) == 2
    assert not cards.decide(card["id"], "answer", json.dumps({"version": 1, "values": {"scope-0": "Project"}}))
    assert not input_responses(wire)
    assert cards.pending()[0]["id"] == card["id"]


def test_question_answers_use_native_ids_and_never_approve_commands(sync):
    _adapter, wire, cards = sync
    wire.incoming.put(input_request())
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card["kind"] == "handoff"  # Older clients cannot send permission for a form.
    field = card["interaction"]["fields"][0]
    assert field["label"] == "Scope\nWhich folders?"
    assert field["option_details"] == ["Project folders only", "Downloaded files only"]
    assert not card["can_always"]
    assert cards.decide(card["id"], "answer", input_answer(**{"scope-0": "Downloads"}))
    until(lambda: bool(input_responses(wire)))
    assert input_responses(wire) == [{"id": "question-request", "result": {
        "answers": {"scope-0": {"answers": ["Downloads"]}}}}]


def test_multiple_questions_send_one_complete_response_and_reject_old_page_taps(sync):
    _adapter, wire, cards = sync
    wire.incoming.put(input_request(2))
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert len(card["interaction"]["fields"]) == 2
    assert not cards.decide(card["id"], "answer", input_answer(**{"scope-0": "Project"}))
    assert not input_responses(wire)
    assert not cards.decide("previous-question-page", "answer", "Downloads")
    assert cards.decide(card["id"], "answer", input_answer(**{
        "scope-0": "Project", "scope-1": "Downloads"}))
    until(lambda: bool(input_responses(wire)))
    assert input_responses(wire)[0]["result"] == {"answers": {
        "scope-0": {"answers": ["Project"]}, "scope-1": {"answers": ["Downloads"]}}}


@pytest.mark.parametrize("decision,answer", [("allow", None), ("deny", None),
                                             ("answer", "not an offered choice"),
                                             ("answer", "Project\nDownloads"),
                                             ("answer", input_answer(**{"scope-0": "unknown"})),
                                             ("answer", input_answer(**{"scope-0": ["Project", "Downloads"]}))])
def test_invalid_question_response_is_refused_before_acceptance(sync, decision, answer):
    _adapter, wire, cards = sync
    wire.incoming.put(input_request())
    until(lambda: len(cards.pending()) == 1)
    card_id = cards.pending()[0]["id"]
    assert not cards.decide(card_id, decision, answer)
    assert cards.pending()[0]["id"] == card_id
    assert not input_responses(wire)
    assert cards.decide(card_id, "answer", input_answer(**{"scope-0": "Project"}))
    until(lambda: bool(input_responses(wire)))


def test_other_answer_has_typed_form_and_returns_exact_written_answer(sync):
    _adapter, wire, cards = sync
    wire.incoming.put(input_request(isOther=True))
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card["kind"] == "handoff"  # safe on clients without form support
    assert card["interaction"]["fields"][0]["allow_other"]
    answer = json.dumps({"version": 1, "values": {"scope-0": "Only archived examples"}})
    assert cards.decide(card["id"], "answer", answer)
    until(lambda: bool(input_responses(wire)))
    assert input_responses(wire)[0]["result"] == {
        "answers": {"scope-0": {"answers": ["Only archived examples"]}}}


def test_typed_native_questions_require_every_answer_before_acceptance(sync):
    _adapter, wire, cards = sync
    wire.incoming.put(input_request(2, options=None))
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert len(card["interaction"]["fields"]) == 2
    assert not cards.decide(card["id"], "allow")
    partial = json.dumps({"version": 1, "values": {"scope-0": "first"}})
    assert not cards.decide(card["id"], "answer", partial)
    assert len(cards.pending()) == 1 and not input_responses(wire)
    complete = json.dumps({"version": 1, "values": {"scope-0": "first", "scope-1": "second"}})
    assert cards.decide(card["id"], "answer", complete)
    until(lambda: bool(input_responses(wire)))
    assert input_responses(wire)[0]["result"] == {"answers": {
        "scope-0": {"answers": ["first"]}, "scope-1": {"answers": ["second"]}}}


@pytest.mark.parametrize("finish", ["resolved", "completed", "disconnect"])
def test_partial_questions_are_discarded_on_native_completion_or_disconnect(sync, finish):
    adapter, wire, cards = sync
    wire.incoming.put(input_request(2))
    until(lambda: len(cards.pending()) == 1)
    first = cards.pending()[0]["id"]
    assert not cards.decide(first, "answer", input_answer(**{"scope-0": "Project"}))
    if finish == "resolved":
        adapter.handle({"method": "serverRequest/resolved", "params": {
            "threadId": "thread-1", "requestId": "question-request"}}, wire)
    elif finish == "completed":
        adapter.handle({"method": "item/completed", "params": {
            "threadId": "thread-1", "item": {"id": "input-item"}}}, wire)
    else:
        adapter.close()
    assert not cards.pending()
    assert not adapter._pending
    assert not input_responses(wire)


@pytest.mark.parametrize("fields", [
    {"options": "invalid"}, {"isSecret": True}, {"isOther": "yes"},
    {"multiSelect": True}, {"id": ""}, {"question": "x" * 2001},
    {"options": [{"label": "same"}, {"label": "same"}]},
    {"options": [{"label": "a", "preview": "unrendered context"}]}, {"question": ""},
    {"options": [{"label": "a", "description": "x" * 2001}]},
])
def test_question_normalizer_does_not_drop_unrenderable_fields(fields):
    assert user_input_form(input_request(**fields)) is None


@pytest.mark.parametrize("changes", [{"futureConsentScope": "all"}, {"isBlocking": "yes"},
                                     {"autoResolutionMs": -1}, {"autoResolutionMs": False}])
def test_question_normalizer_refuses_unknown_or_malformed_request_metadata(changes):
    message = input_request()
    message["params"].update(changes)
    assert user_input_form(message) is None


def test_question_normalizer_rejects_duplicate_ids_and_preserves_every_option():
    message = input_request(2)
    message["params"]["questions"][1]["id"] = "scope-0"
    assert user_input_form(message) is None
    options = [{"label": "Choice %d" % i, "description": "Explanation %d" % i} for i in range(12)]
    normalized = user_input_form(input_request(options=options))
    assert len(normalized["interaction"]["fields"][0]["options"]) == 12


def test_question_form_preserves_multiline_labels_and_options_without_a_legacy_separator():
    label = "First line\nSecond  line"
    form = user_input_form(input_request(options=[{"label": label, "description": "Full reason"}]))
    assert form["interaction"]["fields"][0]["options"] == [label]
    assert user_input_form(input_request(options=[]))["interaction"]["fields"][0]["kind"] == "text"


def test_secret_question_handoff_does_not_copy_its_prompt(sync):
    _adapter, wire, cards = sync
    wire.incoming.put(input_request(isSecret=True, question="Private challenge preview"))
    until(lambda: len(cards.pending()) == 1)
    assert cards.pending()[0]["kind"] == "handoff"
    assert "Private challenge preview" not in json.dumps(cards.pending())


def test_native_question_resolution_during_page_admission_publishes_nothing(sync, monkeypatch):
    adapter, wire, cards = sync
    entered, release, exited = threading.Event(), threading.Event(), threading.Event()
    original = cards.submit

    def delayed(*args, **kwargs):
        entered.set()
        assert release.wait(2)
        result = original(*args, **kwargs)
        exited.set()
        return result

    monkeypatch.setattr(cards, "submit", delayed)
    wire.incoming.put(input_request())
    assert entered.wait(2)
    adapter.handle({"method": "serverRequest/resolved", "params": {
        "threadId": "thread-1", "requestId": "question-request"}}, wire)
    release.set()
    assert exited.wait(2)
    assert not cards.pending() and not input_responses(wire)


def test_answer_elsewhere_while_final_question_checks_ownership_wins(sync):
    adapter, wire, cards = sync

    def resolved_during_check(_thread):
        adapter.handle({"method": "serverRequest/resolved", "params": {
            "threadId": "thread-1", "requestId": "question-request"}}, wire)
        return True

    adapter.ownership_guard = resolved_during_check
    wire.incoming.put(input_request())
    until(lambda: len(cards.pending()) == 1)
    assert cards.decide(cards.pending()[0]["id"], "answer", input_answer(**{"scope-0": "Project"}))
    until(lambda: not adapter._pending)
    assert not input_responses(wire)


def test_question_replay_restarts_partial_form_with_stable_ids(sync):
    adapter, wire, cards = sync
    message = input_request(2)
    wire.incoming.put(message)
    until(lambda: len(cards.pending()) == 1)
    first = cards.pending()[0]["id"]
    assert not cards.decide(first, "answer", input_answer(**{"scope-0": "Project"}))
    adapter.close()
    assert not cards.pending()
    replacement = Wire()
    adapter.connect = lambda: replacement
    assert adapter.attach("thread-1")
    replacement.incoming.put(message)
    until(lambda: len(cards.pending()) == 1)
    assert cards.pending()[0]["id"] == first
    assert not cards.decide(first, "answer", input_answer(**{"scope-1": "Project"}))
    assert not input_responses(replacement)
    assert cards.decide(first, "answer", input_answer(**{
        "scope-0": "Downloads", "scope-1": "Project"}))
    until(lambda: bool(input_responses(replacement)))
    assert input_responses(replacement)[0]["result"]["answers"]["scope-0"] == {"answers": ["Downloads"]}


def test_question_socket_failure_never_retries_an_answer(sync):
    _adapter, wire, cards = sync
    original, attempted = wire.send, []

    def failing(message):
        if message.get("id") == "question-request" and "result" in message:
            attempted.append(message)
            raise OSError("connection lost after write")
        original(message)

    wire.send = failing
    wire.incoming.put(input_request())
    until(lambda: len(cards.pending()) == 1)
    assert cards.decide(cards.pending()[0]["id"], "answer", input_answer(**{"scope-0": "Project"}))
    until(lambda: wire.closed)
    assert len(attempted) == 1


def test_question_replay_and_concurrent_approval_remain_separate(sync):
    adapter, wire, cards = sync
    message = input_request()
    adapter.handle(message, wire)
    adapter.handle(message, wire)
    wire.incoming.put(request())
    until(lambda: len(cards.pending()) == 2)
    question = next(c for c in cards.pending() if c.get("interaction"))
    assert cards.decide(question["id"], "answer", input_answer(**{"scope-0": "Project"}))
    until(lambda: bool(input_responses(wire)))
    assert len(cards.pending()) == 1
    assert not any(m.get("id") == 10 and "result" in m for m in wire.sent)


def test_late_attach_does_not_turn_connector_consent_into_an_ordinary_question(sync):
    _adapter, wire, cards = sync
    wire.file_item = {"id": "input-item", "type": "mcpToolCall", "server": "example", "tool": "write"}
    wire.incoming.put(input_request())
    until(lambda: len(cards.pending()) == 1)
    assert cards.pending()[0]["kind"] == "handoff"
    assert "interaction" not in cards.pending()[0]
    assert not input_responses(wire)


def connector_item(**changes):
    return dict({"id": "input-item", "type": "mcpToolCall", "status": "inProgress",
                 "server": "example-service", "tool": "create_record", "arguments": {
                     "folder": "drafts", "body": "[visible](https://example.test/actual-destination)"},
                 "appContext": {"connectorId": "example-connector", "appName": "Example service",
                                "actionName": "Create a record", "linkId": "account-one"}}, **changes)


@pytest.mark.parametrize("started", [True, False])
def test_connector_question_shows_complete_native_context_before_answering(sync, started):
    _adapter, connection, cards = sync
    item = connector_item()
    connection.file_item = item
    if started:
        connection.incoming.put({"method": "item/started", "params": {
            "threadId": "thread-1", "turnId": "turn-1", "item": item}})
    connection.incoming.put(input_request(question="Create this record?", options=[
        {"label": "Allow this call", "description": "Create the displayed record once."},
        {"label": "Refuse", "description": "Do not create a record."}]))
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card["tier"] == "HIGH" and card["kind"] == "handoff" and not card["can_always"]
    form = card["interaction"]
    context = form["context"]
    assert "example-service" in context and "create_record" in context
    assert "Create a record" in context and "account-one" in context
    assert json.dumps(item["arguments"], ensure_ascii=False, sort_keys=True, indent=2) in context
    assert form["fields"][0]["label"] == "Scope\nCreate this record?"
    assert form["fields"][0]["options"] == ["Allow this call", "Refuse"]
    assert not cards.decide(card["id"], "allow")
    assert not cards.decide(card["id"], "deny")
    assert not cards.decide(card["id"], "answer", "Allow this call")
    assert cards.decide(card["id"], "answer", input_answer(**{"scope-0": "Refuse"}))
    until(lambda: bool(input_responses(connection)))
    assert input_responses(connection) == [{"id": "question-request", "result": {
        "answers": {"scope-0": {"answers": ["Refuse"]}}}}]


@pytest.mark.parametrize("changes", [
    {"arguments": "x" * 4001}, {"status": "completed"}, {"server": ""},
    {"arguments": None}, {"arguments": []},
    {"mcpAppUi": {"resourceUri": "ui://example/view"}}, {"mcpAppResourceUri": "ui://example/view"},
    {"appContext": {"connectorId": "example", "futureScope": "all"}},
    {"appContext": {"connectorId": "example", "resourceUri": "ui://example/view"}},
    {"futureScope": "all"}, {"readOnlyHint": "yes"}, {"arguments": {"count": float("nan")}},
])
def test_connector_request_with_unrenderable_context_stays_native(sync, changes):
    _adapter, connection, cards = sync
    connection.file_item = connector_item(**changes)
    connection.incoming.put(input_request())
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card["kind"] == "handoff" and "interaction" not in card
    assert not cards.decide(card["id"], "allow")
    assert not cards.decide(card["id"], "answer", input_answer(**{"scope-0": "Project"}))
    assert not input_responses(connection)


@pytest.mark.parametrize("other", [connector_item(), {"id": "input-item", "type": "dynamicToolCall"}])
def test_connector_question_refuses_ambiguous_matching_history(sync, other):
    adapter, connection, cards = sync
    original = adapter._rpc

    def ambiguous(method, params):
        if method == "thread/items/list":
            return {"data": [{"item": connector_item(), "turnId": "turn-1"},
                             {"item": other, "turnId": "turn-1"}], "nextCursor": None}
        return original(method, params)

    adapter._rpc = ambiguous
    connection.incoming.put(input_request())
    until(lambda: len(cards.pending()) == 1)
    assert "interaction" not in cards.pending()[0]
    assert not input_responses(connection)


@pytest.mark.parametrize("case", ["different-turn", "missing-turn", "completed-entry", "bad-cursor", "missing-known-item"])
def test_connector_question_never_borrows_stale_or_incomplete_context(sync, case):
    adapter, connection, cards = sync
    entry = {"item": connector_item(), "turnId": "turn-1"}
    page = {"data": [entry], "nextCursor": None}
    if case == "different-turn":
        entry["turnId"] = "earlier-turn"
    elif case == "missing-turn":
        entry.pop("turnId")
    elif case == "completed-entry":
        entry["completedAtMs"] = 1
    elif case == "bad-cursor":
        page["nextCursor"] = False
    else:
        adapter.handle({"method": "item/started", "params": {
            "threadId": "thread-1", "turnId": "turn-1", "item": connector_item()}}, connection)
        page["data"] = []
    original = adapter._rpc
    adapter._rpc = lambda method, params: page if method == "thread/items/list" else original(method, params)
    connection.incoming.put(input_request())
    until(lambda: len(cards.pending()) == 1)
    assert "interaction" not in cards.pending()[0]
    assert not input_responses(connection)


@pytest.mark.parametrize("finish", ["resolved", "completed", "disconnect", "ownership"])
def test_connector_question_obeys_native_completion_and_ownership(sync, finish):
    adapter, connection, cards = sync
    connection.file_item = connector_item()
    connection.incoming.put(input_request())
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card["interaction"]["context"]
    if finish == "resolved":
        adapter.handle({"method": "serverRequest/resolved", "params": {
            "threadId": "thread-1", "requestId": "question-request"}}, connection)
    elif finish == "completed":
        adapter.handle({"method": "item/completed", "params": {
            "threadId": "thread-1", "item": {"id": "input-item"}}}, connection)
    elif finish == "disconnect":
        adapter.close()
    else:
        adapter.ownership_guard = lambda _thread: False
        assert cards.decide(card["id"], "answer", input_answer(**{"scope-0": "Project"}))
    until(lambda: not cards.pending())
    assert not cards.decide(card["id"], "answer", input_answer(**{"scope-0": "Project"}))
    assert not input_responses(connection)


def test_resolved_replay_cannot_recreate_a_card(sync):
    adapter, wire, cards = sync
    wire.incoming.put(request())
    until(lambda: len(cards.pending()) == 1)
    adapter.handle({"method": "serverRequest/resolved", "params": {
        "threadId": "thread-1", "requestId": 10}}, wire)
    assert cards.pending() == [], "resolution must remove the card synchronously"
    adapter.handle(request(), wire)
    assert not adapter._pending and not cards.pending()


def test_resolution_during_queue_admission_never_publishes(sync, monkeypatch, capsys):
    adapter, wire, cards = sync
    entered, release, exited = threading.Event(), threading.Event(), threading.Event()
    submit = cards.submit

    def delayed(*args, **kwargs):
        entered.set()
        assert release.wait(2)
        result = submit(*args, **kwargs)
        exited.set()
        return result

    monkeypatch.setattr(cards, "submit", delayed)
    adapter.handle(request(), wire)
    assert entered.wait(2)
    adapter.handle({"method": "serverRequest/resolved", "params": {
        "threadId": "thread-1", "requestId": 10}}, wire)
    release.set()
    assert exited.wait(2)
    assert not cards.pending()
    assert "relay: queued" not in capsys.readouterr().err


def test_many_native_requests_and_integer_vs_string_ids_remain_distinct(sync):
    adapter, wire, cards = sync
    ids = list(range(48)) + ["0"]
    for identity in ids:
        adapter.handle(request(request_id=identity), wire)
    until(lambda: len(cards.pending()) == len(ids))
    assert len({c["id"] for c in cards.pending()}) == len(ids)
    for identity in ids:
        adapter.handle({"method": "serverRequest/resolved", "params": {
            "threadId": "thread-1", "requestId": identity}}, wire)
    assert not cards.pending()


def test_unattached_session_cannot_inject_an_approval(sync):
    adapter, wire, cards = sync
    adapter.handle(request(thread="unrelated"), wire)
    assert not adapter._pending and not cards.pending()


def test_reconciliation_recovers_only_loaded_waiting_sessions(monkeypatch):
    monkeypatch.setattr(classifier, "write_audit", lambda *_a: None)
    wire, cards = Wire(loaded=["waiting", "idle"]), CardQueue()
    wire.statuses["waiting"] = {"type": "active", "activeFlags": ["waitingOnApproval"]}
    wire.replay = [request(thread="waiting")]
    adapter = ApprovalSync(cards, connect=lambda: wire)
    try:
        adapter.reconcile()
        until(lambda: len(cards.pending()) == 1)
        resumes = [m["params"]["threadId"] for m in wire.sent if m.get("method") == "thread/resume"]
        assert resumes == ["waiting"]
        assert cards.pending()[0]["session_id"] == "waiting"
    finally:
        adapter.close()


def test_reconnect_reuses_pending_card_identity_and_keeps_resolved_tombstones(monkeypatch):
    monkeypatch.setattr(classifier, "write_audit", lambda *_a: None)
    first, second, third = Wire(), Wire(), Wire()
    connections = iter([first, second, third])
    cards = CardQueue()
    adapter = ApprovalSync(cards, connect=lambda: next(connections))
    try:
        assert adapter.attach("thread-1")
        adapter.handle(request(), first)
        until(lambda: len(cards.pending()) == 1)
        card_id = cards.pending()[0]["id"]
        adapter.close()
        assert not cards.pending()
        assert adapter.attach("thread-1")
        adapter.handle(request(), second)
        until(lambda: len(cards.pending()) == 1)
        assert cards.pending()[0]["id"] == card_id
        adapter.handle({"method": "serverRequest/resolved", "params": {
            "threadId": "thread-1", "requestId": 10}}, second)
        adapter.close()
        assert adapter.attach("thread-1")
        adapter.handle(request(), third)
        assert not cards.pending() and not adapter._pending
    finally:
        adapter.close()


def test_one_chat_is_said_as_one_chat_and_the_reason_is_logged_once(capsys):
    """2026-11-19: one chat that could not be linked told the wrist all of
    Codex's approvals were gone, and the log never said why."""
    import codex_approvals
    import watch_relay as relay
    relay._codex_sync_status(None)
    capsys.readouterr()
    source = open(codex_approvals.__file__, encoding="utf-8").read()
    for reason in ("Thread is not loaded on an accessible Codex server",
                   "Thread is loaded on multiple Codex servers",
                   "Codex server ownership could not be verified",
                   "Codex thread ownership is unavailable"):
        assert reason in source, "the hub no longer says: " + reason
        relay._codex_sync_status(reason)
        relay._codex_sync_status(reason)
        said = relay._CONDITIONS["codex_sync"][0]
        assert said.startswith("One Codex chat can't ask on the watch"), said
        assert capsys.readouterr().err.count("codex approvals: " + reason) == 1
    relay._codex_sync_status("[Errno 61] Connection refused")
    said = relay._CONDITIONS["codex_sync"][0]
    assert said.startswith("Codex approvals can't reach the watch"), said
    assert "Base" not in said
    err = capsys.readouterr().err
    assert "codex approvals: Codex unreachable" in err and "Errno" not in err
    relay._codex_sync_status(None)
    assert "codex_sync" not in relay._CONDITIONS


def test_connection_notice_reports_failure_and_recovery():
    import watch_relay as relay
    relay._codex_sync_status("unavailable")
    assert "codex_sync" in relay._CONDITIONS
    relay._codex_sync_status(None)
    assert "codex_sync" not in relay._CONDITIONS


def test_successful_reconciliation_clears_failed_hook_attach_on_same_socket():
    wire, statuses = Wire(), []
    adapter = ApprovalSync(CardQueue(), connect=lambda: wire, status=statuses.append)
    try:
        assert not adapter.attach("not-on-this-server")
        assert statuses[-1]
        wire.loaded.append("not-on-this-server")
        wire.statuses["not-on-this-server"] = {
            "type": "active", "activeFlags": ["waitingOnApproval"]}
        adapter.reconcile()
        assert statuses[-1] is None
        assert adapter.last_error is None
        assert not wire.closed
        assert [m["params"]["threadId"] for m in wire.sent
                if m.get("method") == "thread/resume"] == ["not-on-this-server"]
    finally:
        adapter.stop()


def test_initialize_does_not_clear_warning_before_reconciliation(monkeypatch):
    wire, statuses = Wire(), []
    adapter = ApprovalSync(CardQueue(), connect=lambda: wire, status=statuses.append)
    send = wire.send

    def fail_read(message):
        if message.get("method") == "thread/read":
            assert None not in statuses, "handshake alone must not declare recovery"
            wire.incoming.put({"id": message["id"], "error": {
                "code": -32603, "message": "private server failure"}})
        else:
            send(message)

    monkeypatch.setattr(wire, "send", fail_read)
    try:
        with pytest.raises(OSError, match="thread/read"):
            adapter.reconcile()
        assert None not in statuses
    finally:
        adapter.stop()


def test_successful_attachment_alone_does_not_clear_observer_failure():
    wire, statuses = Wire(), []
    adapter = ApprovalSync(CardQueue(), connect=lambda: wire, status=statuses.append)
    try:
        assert not adapter.attach("not-on-this-server")
        wire.loaded.append("not-on-this-server")
        assert adapter.attach("not-on-this-server")
        assert adapter.attach("thread-1")
        assert statuses and all(statuses)
        adapter.reconcile()
        assert statuses[-1] is None
    finally:
        adapter.stop()


def test_other_healthy_threads_cannot_clear_missing_target_warning():
    wire, statuses = Wire(), []
    adapter = ApprovalSync(CardQueue(), connect=lambda: wire, status=statuses.append)
    try:
        assert not adapter.attach("missing-target")
        assert adapter.attach("thread-1")
        adapter.reconcile()
        assert statuses and all(statuses)
        assert adapter.last_error
        assert not any(m.get("method") == "thread/resume"
                       and m["params"]["threadId"] == "missing-target" for m in wire.sent)
    finally:
        adapter.stop()


def test_native_thread_closure_retires_its_failed_attachment():
    wire, statuses = Wire(), []
    adapter = ApprovalSync(CardQueue(), connect=lambda: wire, status=statuses.append)
    try:
        assert not adapter.attach("closed-target")
        adapter.handle({"method": "thread/closed", "params": {
            "threadId": "closed-target"}}, wire)
        adapter.reconcile()
        assert statuses[-1] is None
        assert adapter.last_error is None
    finally:
        adapter.stop()


def test_failed_waiting_thread_attach_does_not_report_reconciliation_recovery(monkeypatch):
    wire, statuses = Wire(), []
    wire.statuses["thread-1"] = {"type": "active", "activeFlags": ["waitingOnApproval"]}
    adapter = ApprovalSync(CardQueue(), connect=lambda: wire, status=statuses.append)
    send = wire.send

    def fail_resume(message):
        if message.get("method") == "thread/resume":
            wire.incoming.put({"id": message["id"], "error": {
                "code": -32603, "message": "resume rejected"}})
        else:
            send(message)

    monkeypatch.setattr(wire, "send", fail_resume)
    try:
        adapter.reconcile()
        assert statuses and all(statuses)
        assert wire.closed
    finally:
        adapter.stop()


def test_reader_disconnect_reports_unavailable_and_withdraws_cards(monkeypatch):
    monkeypatch.setattr(classifier, "write_audit", lambda *_a: None)
    wire, statuses, cards = Wire(), [], CardQueue()
    adapter = ApprovalSync(cards, connect=lambda: wire, status=statuses.append)
    try:
        assert adapter.attach("thread-1")
        adapter.handle(request(), wire)
        until(lambda: len(cards.pending()) == 1)
        wire.incoming.put(None)
        # Closing the wire precedes the reader's status callback. Wait for
        # the externally visible disconnect result, not that intermediate step.
        until(lambda: wire.closed and statuses and statuses[-1]
              and not cards.pending())
        assert statuses and statuses[-1]
        assert adapter.last_error
        assert not cards.pending()
    finally:
        adapter.stop()


@pytest.fixture(params=[OSError, ValueError], ids=["full-log", "closed-log"])
def unavailable_diagnostics(monkeypatch, request):
    class Unavailable:
        def write(self, _text):
            raise request.param("diagnostic stream unavailable")
    # Replace this module's stream lookup, not pytest's or another worker's.
    with monkeypatch.context() as scoped:
        scoped.setattr(approvals, "sys", SimpleNamespace(stderr=Unavailable()))
        yield


def test_unavailable_diagnostics_still_publish_observer_failure(unavailable_diagnostics):
    statuses = []
    adapter = ApprovalSync(CardQueue(), connect=Wire, status=statuses.append)
    adapter._report_failure(OSError("connection lost"), "observe")
    assert statuses == ["connection lost"]
    assert adapter.last_error == "connection lost"
    assert adapter._healthy is False


def test_missing_diagnostic_stream_never_writes_to_stdout(monkeypatch, capsys):
    monkeypatch.setattr(approvals, "sys", SimpleNamespace(stderr=None))
    statuses = []
    adapter = ApprovalSync(CardQueue(), connect=Wire, status=statuses.append)
    adapter._report_failure(OSError("connection lost"), "observe")
    assert statuses == ["connection lost"]
    assert capsys.readouterr().out == ""


def test_unavailable_diagnostics_do_not_lose_new_approval(sync, unavailable_diagnostics):
    adapter, native, cards = sync
    adapter.handle(request(), native)
    until(lambda: len(cards.pending()) == 1)
    assert cards.pending()[0]["session_id"] == "thread-1"
    assert not any("result" in message for message in native.sent)


def test_unavailable_diagnostics_withdraw_every_card_and_wake_waiters(monkeypatch, sync):
    adapter, native, cards = sync
    adapter.handle(request(10), native)
    adapter.handle(request(11), native)
    until(lambda: len(cards.pending()) == 2)
    pending = [entry[0] for entry in adapter._pending.values()]
    waiter = threading.Event()
    adapter._responses["synthetic-waiter"] = (waiter, {})
    class Closed:
        def write(self, _text):
            raise ValueError("closed log")
    with monkeypatch.context() as scoped:
        scoped.setattr(approvals, "sys", SimpleNamespace(stderr=Closed()))
        adapter.close()
    assert not cards.pending()
    assert not adapter._pending
    assert all(done.is_set() for done in pending)
    assert waiter.is_set()
    assert native.closed
    assert not any("result" in message for message in native.sent)


def test_unavailable_diagnostics_do_not_end_recovery_loop(monkeypatch, unavailable_diagnostics):
    statuses, polls = [], []
    hub = approvals.ApprovalHub(CardQueue(), paths=lambda: [], status=statuses.append)
    def poll():
        polls.append(True)
        if len(polls) == 1:
            raise OSError("temporary discovery failure")
        hub._stop.set()
        return False
    monkeypatch.setattr(hub, "_poll_once", poll)
    monkeypatch.setattr(hub._wake, "wait", lambda _timeout: None)
    hub._observe()
    assert len(polls) == 2
    assert statuses and statuses[-1] == hub.RECONNECT_UNAVAILABLE


def test_observer_error_diagnostics_are_bounded_and_omit_server_text(monkeypatch, capsys):
    statuses = []
    adapter = ApprovalSync(CardQueue(), connect=Wire, status=statuses.append)
    send = Wire.send

    def fail_read(wire, message):
        if message.get("method") == "thread/read":
            wire.incoming.put({"id": message["id"], "error": {
                "code": -32603, "message": "private command and conversation"}})
        else:
            send(wire, message)

    monkeypatch.setattr(Wire, "send", fail_read)
    polls = []

    def next_poll(_seconds):
        polls.append(True)
        if len(polls) == 3:
            adapter._stop.set()

    monkeypatch.setattr(adapter._stop, "wait", next_poll)
    try:
        adapter._observe()
        entries = [json.loads(line.removeprefix("codex observer: "))
                   for line in capsys.readouterr().err.splitlines()
                   if line.startswith("codex observer: ")]
        assert len(polls) == 3
        assert len(entries) == 1, "identical failed polls must not spam diagnostics"
        assert entries[-1]["operation"] == "observe"
        assert entries[-1]["rpc_method"] == "thread/read"
        assert entries[-1]["rpc_code"] == -32603
        assert "private" not in json.dumps(entries)
        assert "thread-1" not in json.dumps(entries)
    finally:
        adapter.stop()


def test_failed_poll_keeps_warning_through_reconnect_until_complete_recovery(monkeypatch):
    first, second, statuses = Wire(), Wire(), []
    connections = iter([first, second])
    adapter = ApprovalSync(CardQueue(), connect=lambda: next(connections), status=statuses.append)
    send = first.send

    def fail_read(message):
        if message.get("method") == "thread/read":
            first.incoming.put({"id": message["id"], "error": {
                "code": -32603, "message": "read failed"}})
        else:
            send(message)

    monkeypatch.setattr(first, "send", fail_read)
    polls = []

    def next_poll(_seconds):
        polls.append(True)
        if len(polls) == 1:
            assert statuses and all(statuses)
        else:
            adapter._stop.set()

    monkeypatch.setattr(adapter._stop, "wait", next_poll)
    try:
        adapter._observe()
        assert len(polls) == 2
        assert first.closed and not second.closed
        assert statuses[-1] is None and adapter.last_error is None
        assert len([value for value in statuses if value is None]) == 1
    finally:
        adapter.stop()


def test_stopped_or_replaced_reader_cannot_report_connection_failure(monkeypatch):
    first, second, statuses = Wire(), Wire(), []
    adapter = ApprovalSync(CardQueue(), connect=lambda: first, status=statuses.append)
    entered, release, exited = threading.Event(), threading.Event(), threading.Event()

    def delayed_receive():
        entered.set()
        assert release.wait(2)
        raise EOFError("old socket")

    monkeypatch.setattr(first, "receive", delayed_receive)

    def read_old():
        adapter._read(first)
        exited.set()

    with adapter._lock:
        adapter._socket = first
        adapter._ever_connected = True
    reader = threading.Thread(target=read_old, daemon=True)
    reader.start()
    try:
        assert entered.wait(2)
        with adapter._lock:
            adapter._socket = second
        release.set()
        assert exited.wait(2)
        assert not statuses and not second.closed
        adapter.stop()
        adapter._read(second)
        assert not statuses
    finally:
        release.set()
        adapter.stop()


def test_terminal_input_is_a_native_approval_with_its_own_description(sync):
    _adapter, wire, cards = sync
    message = request(command="\n")
    message["params"].update(kind="writeStdin", approvalId="stdin-callback",
                             availableDecisions=["accept", "cancel"])
    wire.incoming.put(message)
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card["headline"] == "Send input to terminal"
    assert card["tier"] == "MEDIUM"
    assert card["deny_label"] == "No, stop this turn"
    assert cards.decide(card["id"], "allow")
    until(lambda: any(m.get("id") == 10 and m.get("result") == {"decision": "accept"}
                      for m in wire.sent))
    resolved(wire)


def test_joining_during_file_hook_fetches_the_exact_native_file_item(sync):
    _adapter, wire, cards = sync
    wire.file_item = {"id": "item-1", "type": "fileChange", "changes": [
        {"path": "/repo/app.py", "kind": {"type": "update"}, "diff": "+x"}]}
    message = request()
    message["method"] = "item/fileChange/requestApproval"
    wire.incoming.put(message)
    until(lambda: len(cards.pending()) == 1)
    assert "app.py" in cards.pending()[0]["headline"]
    rpc = next(m for m in wire.sent if m.get("method") == "thread/items/list")
    assert rpc["params"]["threadId"] == "thread-1"
    assert rpc["params"]["turnId"] == "turn-1"
    resolved(wire)
    until(lambda: not cards.pending())


def file_hook(tmp_path):
    patch = "*** Begin Patch\n*** Add File: /repo/app.py\n+approved\n*** End Patch"
    path = tmp_path / "rollout.jsonl"
    rows = [{"type": "session_meta", "payload": {"id": "thread-1"}},
            {"type": "response_item", "payload": {"type": "custom_tool_call",
             "name": "apply_patch", "call_id": "item-1", "input": patch,
             "internal_chat_message_metadata_passthrough": {"turn_id": "turn-1"}}}]
    path.write_text("\n".join(map(json.dumps, rows)) + "\n")
    return {"session_id": "thread-1", "turn_id": "turn-1", "tool_name": "apply_patch",
            "transcript_path": str(path), "tool_input": {"command": patch}, "cwd": "/repo"}


def test_pending_file_card_uses_exact_hook_call_before_history_is_persisted(sync, tmp_path):
    adapter, wire, cards = sync
    assert adapter.attach("thread-1", approval=file_hook(tmp_path))
    message = request()
    message["method"] = "item/fileChange/requestApproval"
    wire.incoming.put(message)
    until(lambda: len(cards.pending()) == 1)
    assert "app.py" in cards.pending()[0]["headline"]
    assert "/repo/app.py" in cards.pending()[0]["detail"]
    resolved(wire)
    until(lambda: not cards.pending())


def test_hook_patch_cannot_hide_a_folder_grant(sync, tmp_path):
    adapter, wire, cards = sync
    assert adapter.attach("thread-1", approval=file_hook(tmp_path))
    message = request()
    message["method"] = "item/fileChange/requestApproval"
    message["params"]["grantRoot"] = "/repo"
    wire.incoming.put(message)
    until(lambda: len(cards.pending()) == 1)
    assert cards.pending()[0]["kind"] == "handoff"
    assert not any(m.get("id") == message["id"] and "result" in m for m in wire.sent)
    resolved(wire)
    until(lambda: not cards.pending())


@pytest.mark.parametrize("mismatch", ["session_id", "turn_id", "itemId", "command", "metadata", "malformed"])
def test_file_hook_never_borrows_another_edit(tmp_path, mismatch):
    event = file_hook(tmp_path)
    message = request()
    message["method"] = "item/fileChange/requestApproval"
    if mismatch in ("session_id", "turn_id"):
        event[mismatch] = "another"
    elif mismatch == "itemId":
        message["params"]["itemId"] = "another"
    elif mismatch == "command":
        event["tool_input"]["command"] += "\n+another"
    elif mismatch == "metadata":
        path = tmp_path / "rollout.jsonl"
        path.write_text(path.read_text().replace('"id": "thread-1"', '"id": "another"'))
    else:
        event["tool_input"] = "invalid"
    assert approval_card(message, hook_event=event) is None


@pytest.mark.parametrize("tail", ['{"type": "event_msg", "payl', "\n", "not json\n", "[1]\n",
                                   "[" * 2000 + "0" + "]" * 2000 + "\n"],
                         ids=["partial", "blank", "invalid-json", "non-object", "deep"])
def test_a_file_card_keeps_its_file_while_codex_is_still_writing(tmp_path, tail):
    """One unreadable record in the read window (a half-written last line,
    a blank line) used to drop the file details, and the wrist got the
    generic hand-off card instead (2026-12-03 review)."""
    event = file_hook(tmp_path)
    with open(event["transcript_path"], "a") as handle:
        handle.write(tail)
    message = request()
    message["method"] = "item/fileChange/requestApproval"
    card = approval_card(message, hook_event=event)
    assert card is not None and "app.py" in card["headline"]


@pytest.mark.parametrize("position", ["metadata", "arguments"])
def test_unreadable_nested_hook_evidence_is_not_a_patch_identity(tmp_path, position):
    event = file_hook(tmp_path)
    path = tmp_path / "rollout.jsonl"
    lines = path.read_text().splitlines()
    nested = "[" * 2000 + "0" + "]" * 2000
    if position == "metadata":
        lines[0] = nested
    else:
        row = json.loads(lines[1])
        row["payload"].update(type="function_call", arguments=nested)
        lines[1] = json.dumps(row)
    path.write_text("\n".join(lines) + "\n")
    message = request()
    message["method"] = "item/fileChange/requestApproval"
    assert approval_card(message, hook_event=event) is None


def test_a_call_still_being_written_is_not_taken_as_the_edit(tmp_path):
    """A record without its newline may yet change: it is never evidence."""
    event = file_hook(tmp_path)
    path = tmp_path / "rollout.jsonl"
    path.write_text(path.read_text().rstrip("\n"))
    message = request()
    message["method"] = "item/fileChange/requestApproval"
    assert approval_card(message, hook_event=event) is None


def test_native_attach_route_requires_local_bootstrap_proof():
    from watch_relay import RelayHandler
    _handler, rules = RelayHandler.ROUTES["POST"]["/codex/attach"]
    assert rules == {"local": True, "lan_only": True, "key_file": True}


def test_hook_without_relay_configuration_cannot_attach():
    assert not classifier.prepare_codex_sync({"tool_name": "mcp__custom__tool"}, {})


def test_file_approval_requires_actual_changed_paths():
    message = request()
    message["method"] = "item/fileChange/requestApproval"
    assert approval_card(message) is None
    item = {"changes": [{"path": "/repo/app.py", "kind": {"type": "update"}, "diff": "+x"}]}
    card = approval_card(message, item)
    assert card["tool"] == "apply_patch"
    assert "app.py" in card["headline"]


def test_file_approval_keeps_content_risk_and_rename_destination():
    message = request()
    message["method"] = "item/fileChange/requestApproval"
    item = {"changes": [{"path": "/repo/migrate.sql", "kind": {
        "type": "update", "move_path": "/repo/new.sql"}, "diff": "+DROP TABLE users;"}]}
    card = approval_card(message, item)
    assert card["tier"] == "CRITICAL"
    assert "new.sql" in card["detail"]


class HandshakeSocket:
    def __init__(self, frames=b"", bad_accept=False):
        self.data = bytearray()
        self.frames = frames
        self.bad_accept = bad_accept
        self.writes = []
        self.closed = False

    def settimeout(self, timeout):
        pass

    def connect(self, path):
        pass

    def sendall(self, data):
        self.writes.append(data)
        if data.startswith(b"GET "):
            key = data.split(b"Sec-WebSocket-Key: ")[1].split(b"\r\n")[0]
            accept = base64.b64encode(hashlib.sha1(
                key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
            if self.bad_accept:
                accept = b"untrusted"
            self.data.extend(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                             b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n" + self.frames)

    def recv(self, size):
        data = bytes(self.data[:min(size, 7)])
        del self.data[:len(data)]
        return data

    def shutdown(self, *args):
        pass

    def close(self):
        self.closed = True


def websocket(monkeypatch, frames=b"", bad_accept=False):
    fake = HandshakeSocket(frames, bad_accept)
    monkeypatch.setattr("codex_approvals.socket.socket", lambda *a: fake)
    # The frames are this test's subject, not the socket family: a host
    # without Unix sockets still reads them through the fake.
    monkeypatch.setattr("codex_approvals.socket.AF_UNIX", 1, raising=False)
    return LocalWebSocket("/test/socket"), fake


def test_websocket_fragmentation_and_ping_preserve_json_message(monkeypatch):
    conn, fake = websocket(monkeypatch, b'\x01\x05{"id"\x89\x01?\x80\x03:1}')
    assert conn.receive() == {"id": 1}
    assert fake.writes[-1][0] == 138  # masked pong, not a JSON-RPC response
    conn.close()


@pytest.mark.parametrize("payload", [b"not json", b"[]", b"null", b"[" * 2000 + b"0" + b"]" * 2000],
                         ids=["invalid-json", "array", "null", "deep"])
def test_websocket_unreadable_objects_use_the_protocol_error_path(monkeypatch, payload):
    import struct
    conn, _fake = websocket(monkeypatch, b"\x81\x7e" + struct.pack("!H", len(payload)) + payload)
    try:
        with pytest.raises(ValueError):
            conn.receive()
    finally:
        conn.close()


def test_websocket_sends_masked_text_with_exact_payload(monkeypatch):
    conn, fake = websocket(monkeypatch)
    conn.send({"hello": "world"})
    frame = fake.writes[-1]
    assert frame[0] == 129 and frame[1] & 128
    mask = frame[2:6]
    payload = bytes(c ^ mask[i % 4] for i, c in enumerate(frame[6:]))
    assert json.loads(payload) == {"hello": "world"}
    conn.close()


def test_websocket_refuses_invalid_handshake(monkeypatch):
    with pytest.raises(ValueError, match="handshake"):
        websocket(monkeypatch, bad_accept=True)


def test_websocket_refuses_oversized_frame_before_reading_it(monkeypatch):
    import struct
    conn, _fake = websocket(monkeypatch, b"\x81\x7f" + struct.pack("!Q", MAX_MESSAGE + 1))
    with pytest.raises(ValueError, match="oversized"):
        conn.receive()
    conn.close()


@pytest.mark.parametrize("tamper", [False, True])
@pytest.mark.parametrize("tool", ["Bash", "mcp__custom__tool"])
def test_native_handoff_requires_relay_proof(monkeypatch, tamper, tool):
    raw = b'{"attached":true}'
    proof = classifier._relay_proof2("key", "nonce", 200, raw)

    class Reply:
        status = 200
        headers = {"X-Tapproval-Proof2": "forged" if tamper else proof}

        def read(self):
            return raw

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    monkeypatch.setattr(classifier, "_relay_key", lambda policy: "key")
    monkeypatch.setattr(classifier.wire, "signed_header", lambda *a: ("sig", "nonce"))
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **kw: Reply())
    assert classifier.prepare_codex_sync({"session_id": "thread-1", "tool_name": tool}, {
        "relay": "http://127.0.0.1:8977"}) is (not tamper)


def test_native_handoff_returns_no_hook_decision(monkeypatch):
    monkeypatch.setattr(classifier, "load_policy", lambda *a: dict(
        classifier.DEFAULT_POLICY, mode="enforce", relay="http://127.0.0.1:8977"))
    monkeypatch.setattr(classifier, "prepare_codex_sync", lambda *a: True)
    monkeypatch.setattr(classifier, "write_audit", lambda *a: None)
    monkeypatch.setattr(classifier, "ask_watch", lambda *a, **kw: pytest.fail("blocking hook used"))
    output = io.StringIO()
    classifier.run_hook(stdin=io.StringIO(json.dumps({"tool_name": "Bash",
        "session_id": "thread-1", "tool_input": {"command": "rm -r build"}})),
        stdout=output, agent="codex")
    assert "decision" not in json.loads(output.getvalue()).get("hookSpecificOutput", {})


def test_unavailable_native_handoff_never_creates_watch_only_approval(monkeypatch):
    monkeypatch.setattr(classifier, "load_policy", lambda *a: dict(
        classifier.DEFAULT_POLICY, mode="enforce", relay="http://127.0.0.1:8977"))
    monkeypatch.setattr(classifier, "prepare_codex_sync", lambda *a: False)
    monkeypatch.setattr(classifier, "write_audit", lambda *a: None)
    monkeypatch.setattr(classifier, "ask_watch", lambda *a, **kw: pytest.fail("watch-only approval"))
    output = io.StringIO()
    classifier.run_hook(stdin=io.StringIO(json.dumps({"tool_name": "Bash",
        "session_id": "thread-1", "tool_input": {"command": "rm -r build"}})),
        stdout=output, agent="codex")
    assert "decision" not in json.loads(output.getvalue())["hookSpecificOutput"]


@pytest.mark.parametrize("verdict", ["allow", "deny"])
def test_claude_watch_answers_never_enter_codex_adapter(monkeypatch, verdict):
    monkeypatch.setattr(classifier, "load_policy", lambda *a: dict(
        classifier.DEFAULT_POLICY, mode="enforce", auto_allow="NONE",
        relay="http://127.0.0.1:8977"))
    monkeypatch.setattr(classifier, "prepare_codex_sync",
                        lambda *a: pytest.fail("Claude approval entered Codex adapter"))
    monkeypatch.setattr(classifier, "write_audit", lambda *a: None)
    monkeypatch.setattr(classifier, "matches_user_allowlist", lambda *a: False)
    monkeypatch.setattr(classifier, "ask_watch", lambda *a, **kw: (verdict, None))
    output = io.StringIO()
    classifier.run_hook(stdin=io.StringIO(json.dumps({"tool_name": "Bash",
        "session_id": "claude-session", "tool_input": {"command": "rm -r build"}})),
        stdout=output)
    assert json.loads(output.getvalue())["hookSpecificOutput"]["decision"]["behavior"] == verdict


def test_same_native_id_in_different_active_sessions_is_independent(sync):
    adapter, wire, cards = sync
    wire.loaded.append("thread-2")
    assert adapter.attach("thread-2")
    adapter.handle(request(), wire)
    adapter.handle(request(thread="thread-2"), wire)
    until(lambda: len(cards.pending()) == 2)
    assert len({card["id"] for card in cards.pending()}) == 2
    adapter.handle({"method": "serverRequest/resolved", "params": {
        "threadId": "thread-1", "requestId": 10}}, wire)
    assert [card["session_id"] for card in cards.pending()] == ["thread-2"]


def test_review_notifications_do_not_create_human_approval_cards(sync):
    adapter, wire, cards = sync
    for method in ("item/started", "item/completed"):
        adapter.handle({"method": method, "params": {"threadId": "thread-1",
            "item": {"id": "review", "type": "commandExecution", "status": "completed"}}}, wire)
    assert not adapter._pending and not cards.pending()


def test_legacy_codex_hook_post_cannot_create_an_extra_card():
    from types import SimpleNamespace
    from watch_relay import RelayHandler
    replies = []
    handler = SimpleNamespace(_read_json=lambda: {"card": {"agent": "codex"}},
                              _send_json=lambda body: replies.append(body))
    RelayHandler._post_card(handler, "/card", {})
    assert replies == [{"id": "", "decision": "none"}]


def test_new_server_epoch_can_reuse_a_resolved_native_request_id(monkeypatch):
    from types import SimpleNamespace
    first, second = Wire(), Wire()
    connections = iter([first, second])
    cards = CardQueue()
    adapter = ApprovalSync(cards, connect=lambda: next(connections))
    adapter._custom_connect = False
    inode = [1]
    import codex_approvals
    monkeypatch.setattr(codex_approvals, "os", SimpleNamespace(
        path=codex_approvals.os.path, environ=codex_approvals.os.environ,
        stat=lambda _path: SimpleNamespace(st_dev=1, st_ino=inode[0])))
    try:
        assert adapter.attach("thread-1")
        adapter.handle(request(), first)
        until(lambda: len(cards.pending()) == 1)
        old_id = cards.pending()[0]["id"]
        adapter.handle({"method": "serverRequest/resolved", "params": {
            "threadId": "thread-1", "requestId": 10}}, first)
        adapter.close()
        inode[0] = 2
        assert adapter.attach("thread-1")
        adapter.handle(request(), second)
        until(lambda: len(cards.pending()) == 1)
        assert cards.pending()[0]["id"] != old_id
    finally:
        adapter.close()


class TestCodexTalkingBack:
    @pytest.fixture
    def setup(self, tmp_path, monkeypatch):
        import codex_sessions as sessions
        import codex_talk as talk
        sid = 'a0000000-0000-4000-8000-000000000001'
        home = tmp_path / 'codex'
        root = home / 'sessions'
        root.mkdir(parents=True)
        locks = home / 'thread-writer-locks'
        locks.mkdir()
        (locks / (sid + '.lock')).touch()
        workspace = tmp_path / 'workspace'
        workspace.mkdir()
        rollout = root / ('rollout-' + sid + '.jsonl')
        rollout.write_text(json.dumps({'type': 'session_meta', 'payload': {
            'id': sid, 'cwd': str(workspace), 'originator': 'codex-tui'}}) + '\n')
        monkeypatch.setenv('CODEX_HOME', str(home))
        monkeypatch.setattr(sessions.subprocess, 'run', lambda command, **_kwargs:
                            sessions.subprocess.CompletedProcess(command, 1, '', ''))
        spawned = []
        def spawn(command, log, cwd=None):
            spawned.append((command, log, cwd))
            return ''
        class Socket:
            def __init__(self):
                self.sent = []
                self.responses = []
                self.closed = False
                self.fail = None
                self.loaded = [sid]
            def send(self, value):
                self.sent.append(value)
                method = value.get('method')
                if method == 'initialized':
                    return
                if self.fail == method:
                    self.responses.append(EOFError('closed'))
                    return
                result = {'thread/loaded/list': {'data': self.loaded, 'nextCursor': None},
                          'thread/resume': {'thread': {'id': sid}},
                          'turn/start': {'turn': {'id': 'turn-2', 'status': 'inProgress'}}}.get(method, {})
                self.responses.append({'id': value['id'], 'result': result})
            def receive(self):
                value = self.responses.pop(0)
                if isinstance(value, Exception):
                    raise value
                return value
            def close(self):
                self.closed = True
        socket = Socket()
        monkeypatch.setattr(talk, '_shared_client',
                            lambda **kwargs: talk.Client(connect=lambda: socket))
        def unavailable():
            raise FileNotFoundError('no control socket')
        def send(text='check the fix', connect=None, **kwargs):
            return talk.send(sid, text, '/bin/codex', spawn, '/tmp/isolated-say.log',
                             connect=connect or unavailable, **kwargs)
        return talk, sessions, sid, rollout, workspace, socket, spawned, send

    def test_live_reply_is_one_same_thread_mutation_with_limits(self, setup):
        talk, _, sid, _, workspace, socket, spawned, send = setup
        assert send(connect=lambda: socket) == 'sent'
        calls = [m for m in socket.sent if m.get('method') == 'turn/start']
        assert len(calls) == 1
        params = calls[0]['params']
        assert params['threadId'] == sid
        assert params['sandboxPolicy'] == talk.POLICY
        assert params['approvalPolicy'] == 'on-request'
        assert params['approvalsReviewer'] == 'user'
        assert params['runtimeWorkspaceRoots'] == [str(workspace)]
        assert 'check the fix' in params['input'][0]['text']
        from tapproval_wire import codex_wrist_words
        assert codex_wrist_words(params['input'][0]['text']) == 'check the fix'
        assert params['input'][0]['text'].endswith('Reply concisely for the watch.')
        assert spawned == [] and socket.closed

    def test_codex_row_advertises_same_thread_sends(self, setup):
        _, sessions, _, path, _, _, _, _ = setup
        [row] = sessions.active_sessions(open_paths=[str(path)])
        assert row['can_send'] is True
        assert row['side_thread'] is False

    def test_a_moved_session_uses_its_latest_working_directory(self, setup):
        _, _, _, path, workspace, socket, spawned, send = setup
        moved = workspace.parent / 'moved-workspace'
        moved.mkdir()
        workspace.rmdir()
        with path.open('a') as handle:
            handle.write(json.dumps({'type': 'turn_context', 'payload': {'cwd': str(moved)}}) + '\n')
        assert send() == 'sent'
        assert not spawned
        [resume] = [m['params'] for m in socket.sent if m.get('method') == 'thread/resume']
        assert resume['runtimeWorkspaceRoots'] == [str(moved)]

    def test_lost_mutation_receipt_never_falls_back_or_retries(self, setup):
        _, _, _, _, _, socket, spawned, send = setup
        socket.fail = 'turn/start'
        assert 'check the session before retrying' in send(connect=lambda: socket)
        assert len([m for m in socket.sent if m.get('method') == 'turn/start']) == 1
        assert not spawned

    @pytest.mark.parametrize('failure', [TimeoutError, PermissionError, EOFError, OSError])
    def test_uncertain_native_connection_never_falls_back(self, setup, failure):
        _, _, _, _, _, _, spawned, send = setup
        def uncertain():
            raise failure('not verified')
        assert 'ownership could not be verified' in send(connect=uncertain)
        assert not spawned

    @pytest.mark.parametrize('failure', [FileNotFoundError, ConnectionRefusedError])
    def test_absent_owner_uses_shared_closed_resume_without_an_exec_writer(self, setup, failure):
        _, _, sid, _, _, socket, spawned, send = setup
        def absent():
            raise failure('absent')
        assert send(connect=absent) == 'sent'
        assert not spawned
        assert [m['params']['threadId'] for m in socket.sent
                if m.get('method') == 'thread/resume'] == [sid]

    def test_saved_session_resumes_its_exact_uuid_with_bounded_permissions(self, setup):
        talk, _, sid, _, workspace, socket, spawned, send = setup
        assert send('--dangerously-bypass-approvals-and-sandbox') == 'sent'
        assert not spawned
        [resume] = [m['params'] for m in socket.sent if m.get('method') == 'thread/resume']
        assert resume == dict(talk._thread_defaults(str(workspace)), threadId=sid, excludeTurns=True)
        [turn] = [m['params'] for m in socket.sent if m.get('method') == 'turn/start']
        assert turn['threadId'] == sid and turn['sandboxPolicy'] == talk.POLICY
        assert turn['approvalsReviewer'] == 'user'
        from tapproval_wire import codex_wrist_words
        assert codex_wrist_words(turn['input'][0]['text']) == '--dangerously-bypass-approvals-and-sandbox'

    def test_closed_shared_resume_lost_turn_receipt_never_spawns_or_retries(self, setup):
        _, _, _, _, _, socket, spawned, send = setup
        socket.fail = 'turn/start'
        assert 'check the session before retrying' in send()
        assert len([row for row in socket.sent if row.get('method') == 'turn/start']) == 1
        assert socket.closed and not spawned

    def test_closed_resume_refuses_another_thread_in_the_receipt(self, setup, monkeypatch):
        talk, _, _, _, _, _, spawned, send = setup
        class WrongThread:
            def rpc(self, method, params, **kwargs):
                assert method == 'thread/resume', 'must not submit input to a different thread'
                return {'thread': {'id': 'some-other-thread'}}
            def close(self):
                pass
        monkeypatch.setattr(talk, '_shared_client', lambda **kwargs: WrongThread())
        assert 'invalid resume receipt' in send()
        assert not spawned

    @pytest.mark.parametrize("receipt", [None, {}, {"thread": []},
        {"thread": {"id": "another-thread"}}])
    def test_live_resume_requires_the_requested_thread_before_sending(self, setup, monkeypatch, receipt):
        talk, _, _, _, _, socket, spawned, send = setup
        original = talk.Client.rpc

        def rpc(client, method, params, **kwargs):
            if method == "thread/resume":
                return receipt
            return original(client, method, params, **kwargs)

        monkeypatch.setattr(talk.Client, "rpc", rpc)
        assert "invalid resume receipt" in send(connect=lambda: socket)
        assert not any(m.get("method") == "turn/start" for m in socket.sent)
        assert socket.closed and not spawned

    def test_a_live_thread_on_another_server_is_never_resumed_headlessly(self, setup, monkeypatch):
        _, sessions, _, path, _, socket, spawned, send = setup
        monkeypatch.setattr(sessions.subprocess, 'run', lambda command, **_kwargs:
                            sessions.subprocess.CompletedProcess(command, 0, 'n' + str(path), ''))
        socket.loaded = []
        assert 'permission limits' in send(connect=lambda: socket)
        assert not spawned
        assert not any(m['method'] in ('thread/resume', 'turn/start') for m in socket.sent)

    @pytest.mark.parametrize('policy', [None, {}, {'approval_policy': 'never'},
        {'approval_policy': 'never', 'sandbox_policy': {'type': 'danger-full-access'}},
        {'approval_policy': 'unknown', 'sandbox_policy': {
            'type': 'workspace-write', 'network_access': False}},
        {'approval_policy': 'never', 'sandbox_policy': {
            'type': 'workspace-write', 'network_access': True}}])
    def test_queue_does_not_pretend_to_apply_limits(self, setup, monkeypatch, policy):
        talk, sessions, _, path, _, _, spawned, send = setup
        monkeypatch.setattr(sessions.subprocess, 'run', lambda command, **_kwargs:
                            sessions.subprocess.CompletedProcess(command, 0, 'n' + str(path), ''))
        with path.open('a') as handle:
            handle.write(json.dumps({'type': 'turn_context', 'payload': policy}) + '\n')
        assert not talk.queue_safe(str(path))
        assert 'permission limits' in send()
        assert not spawned

    @pytest.mark.parametrize('reviewer', ['missing', None, 'auto_review', 'guardian_subagent', 'unknown', {}])
    def test_live_queue_refuses_unverified_human_review(self, setup, monkeypatch, reviewer):
        talk, sessions, _, path, workspace, _, spawned, send = setup
        monkeypatch.setattr(sessions.subprocess, 'run', lambda command, **_kwargs:
                            sessions.subprocess.CompletedProcess(command, 0, 'n' + str(path), ''))
        policy = {'cwd': str(workspace), 'approval_policy': 'on-request',
                  'sandbox_policy': {'type': 'workspace-write', 'network_access': False},
                  'approvals_reviewer': 'user'}
        with path.open('a') as handle:
            handle.write(json.dumps({'type': 'turn_context', 'payload': policy}) + '\n')
            policy['approvals_reviewer'] = reviewer
            if reviewer == 'missing':
                policy.pop('approvals_reviewer')
            handle.write(json.dumps({'type': 'turn_context', 'payload': policy}) + '\n')
        commands = []
        assert not talk.queue_safe(str(path))
        assert 'permission limits' in send(runner=lambda *args, **kwargs: commands.append(args))
        assert commands == [] and spawned == []

    @pytest.mark.parametrize('policy', ['never', 'on-request', 'untrusted'])
    def test_recorded_restrictions_cannot_authorize_a_live_queue(self, setup, monkeypatch, policy):
        import subprocess
        _, sessions, sid, path, _, _, spawned, send = setup
        monkeypatch.setattr(sessions.subprocess, 'run', lambda command, **_kwargs:
                            sessions.subprocess.CompletedProcess(command, 0, 'n' + str(path), ''))
        with path.open('a') as handle:
            handle.write(json.dumps({'type': 'turn_context', 'payload': {
                'approval_policy': policy, 'approvals_reviewer': 'user', 'sandbox_policy': {
                    'type': 'workspace-write', 'network_access': False}}}) + '\n')
        commands = []
        def run(command, **kwargs):
            commands.append(command)
            return subprocess.CompletedProcess(command, 0, '', '')
        # A Terminal can change permissions without writing another turn_context.
        # Even a just-written, restricted context cannot guard queue consumption.
        assert 'permission limits' in send(runner=run)
        assert commands == [] and spawned == []

    @pytest.mark.parametrize('tail', [b'\xe2', b'\xf0\x9f', b'\xff\n'])
    def test_incomplete_utf8_context_is_unavailable_without_crashing_reply(self, setup, tail):
        talk, _, _, path, _, socket, spawned, send = setup
        with path.open('ab') as handle:
            handle.write(b'{"type":"turn_context","payload":{"cwd":"' + tail)
        assert talk.context(str(path)) is None
        assert send(connect=lambda: socket) == 'sent'
        turn = next(m for m in socket.sent if m.get('method') == 'turn/start')
        assert turn['params']['sandboxPolicy'] == talk.POLICY
        assert turn['params']['approvalsReviewer'] == 'user'
        assert not spawned

    def test_invalid_utf8_does_not_reuse_an_older_permission_context(self, setup):
        talk, _, _, path, _, _, _, _ = setup
        with path.open('ab') as handle:
            handle.write(json.dumps({'type': 'turn_context', 'payload': {
                'approvals_reviewer': 'user'}}).encode() + b'\n' + b'\xff')
        assert talk.context(str(path)) is None

    def test_claude_commands_are_not_sent_to_codex(self, setup):
        talk, _, _, _, _, _, spawned, send = setup
        assert 'not Claude Code commands' in send('/security-review')
        from tapproval_wire import codex_wrist_words
        assert codex_wrist_words(talk.message('/recap', brief=False)) == talk.RECAP
        assert not spawned

    def test_missing_codex_identity_never_falls_back_to_claude(self, setup, monkeypatch):
        import watch_relay as relay
        monkeypatch.setattr(classifier, 'ensure_codex_on_path', lambda: '/bin/codex')
        monkeypatch.setattr(relay, 'session_registry', lambda: pytest.fail('Claude path reached'))
        assert relay.say_to_session('missing-uuid', 'hi', agent='codex') == 'unknown Codex session'

    def test_codex_is_recognised_for_older_callers_without_an_agent(self, setup, monkeypatch):
        import watch_relay as relay
        import codex_talk
        _, _, sid, _, _, _, _, _ = setup
        monkeypatch.setattr(classifier, 'ensure_codex_on_path', lambda: '/bin/codex')
        monkeypatch.setattr(codex_talk, 'send', lambda *args, **kwargs: 'sent')
        monkeypatch.setattr(relay, 'session_registry', lambda: pytest.fail('Claude path reached'))
        assert relay.say_to_session(sid, 'hi') == 'sent'
        assert relay.say_to_session(sid, 'hi', agent='claude') == 'session belongs to Codex'

    def test_new_session_uses_last_agent_even_within_one_minute(self, setup, monkeypatch):
        import os
        import watch_relay as relay
        _, _, _, path, workspace, _, _, _ = setup
        mtime = path.stat().st_mtime
        row = {'name': 'workspace', 'path': str(workspace), 'minutes_ago': 0}
        monkeypatch.setattr(relay, '_claude_projects', lambda *_args: [row])
        monkeypatch.setattr(relay, 'transcript_origin', lambda _path: (str(workspace), 'cli'))
        monkeypatch.setattr(relay, 'transcripts_newest_first', lambda *_args: [(mtime - 1, 'cc', '', '')])
        # On Linux the workspace sits under /tmp, which is never offered as a project.
        monkeypatch.setattr(relay, 'SCRATCH_ROOTS', ())
        [project] = relay.known_projects()
        assert project['agent'] == 'codex'
        os.utime(path, (mtime - 2, mtime - 2))
        [project] = relay.known_projects()
        assert project.get('agent') is None  # Claude was later by one second.

    def test_new_codex_terminal_is_quoted_and_never_uses_claude_trust(self, setup, monkeypatch):
        import os
        import subprocess
        import watch_relay as relay
        talk, _, _, _, workspace, _, _, _ = setup
        received = []
        monkeypatch.setattr(talk, 'start', lambda cwd, text:
                            received.append((cwd, text)) or 'shared-thread')
        monkeypatch.setattr(relay, 'known_projects', lambda *_args: [{
            'path': str(workspace), 'name': 'workspace', 'minutes_ago': 0, 'agent': 'codex'}])
        monkeypatch.setattr(classifier, 'ensure_codex_on_path', lambda: '/opt/a path/codex')
        monkeypatch.setattr(relay, 'trust_folder', lambda _: pytest.fail('Claude trust reached'))
        monkeypatch.setattr(relay, 'signed_in', lambda **k: None if k.get('agent') == 'codex' else pytest.fail('Claude auth reached'))
        scripts = []
        def opened(command, **kwargs):
            assert command[0] == 'open'
            with open(command[1]) as handle:
                scripts.append(handle.read())
            os.unlink(command[1])
            return subprocess.CompletedProcess(command, 0, '', '')
        monkeypatch.setattr(relay.subprocess, 'run', opened)
        text = '--dangerously-bypass-approvals-and-sandbox $(touch no) å'
        assert relay.start_session(str(workspace), text, platform='darwin') == 'started'
        import shlex
        script = scripts[0].split(' && ', 1)[1].strip()
        assert received == [(str(workspace), text)]
        assert shlex.split(script) == ['/opt/a path/codex', 'resume', '--remote',
            'unix://' + talk.shared_socket()] + talk.attach_flags() + ['shared-thread']
        assert '$(touch no)' not in script
        assert 'approvals_reviewer="user"' in shlex.split(script)

    def test_unknown_activity_never_starts_a_second_writer(self, setup, monkeypatch):
        talk, _, _, _, _, _, spawned, send = setup
        monkeypatch.setattr(talk, 'activity', lambda *_args: None)
        assert 'activity could not be verified' in send()
        assert not spawned

    def test_an_existing_writer_lock_is_live_even_if_lsof_finds_nothing(self, setup):
        import tapproval_host
        talk, sessions, sid, path, _, socket, spawned, send = setup
        lock_path = sessions._home() + '/thread-writer-locks/' + sid + '.lock'
        with open(lock_path, 'rb') as handle:
            assert tapproval_host.try_lock(handle.fileno())
            assert talk.activity(str(path), sid) is True
            assert 'permission limits' in send()
        assert not spawned
        assert talk.activity(str(path), sid) is False

    def test_closed_legacy_reply_survives_an_unrelated_devicefs_mount(self, setup, monkeypatch):
        import os
        import subprocess
        talk, sessions, sid, path, _, socket, spawned, send = setup
        os.unlink(sessions._home() + '/thread-writer-locks/' + sid + '.lock')
        monkeypatch.setattr(talk._host, 'is_mac', lambda: True)
        mount = str(path.parent.parent / 'unrelated-DeviceFS')
        warning = ('lsof: WARNING: can\'t stat() devicefs file system %s\n'
                   '      Output information may be incomplete.\n'
                   '      assuming "dev=%x" from mount table\n' % (mount, path.stat().st_dev + 1))
        monkeypatch.setattr(talk.sessions.subprocess, 'run', lambda *a, **k:
                            subprocess.CompletedProcess(a[0], 1, '', warning))
        assert send() == 'sent'
        assert not spawned
        [turn] = [m['params'] for m in socket.sent if m.get('method') == 'turn/start']
        assert turn['threadId'] == sid and turn['input'][0]['text'] == talk.message('check the fix', True)

    def test_legacy_open_rollout_never_resumes_despite_devicefs_warning(self, setup, monkeypatch):
        import os
        import subprocess
        talk, sessions, sid, path, _, _, spawned, send = setup
        os.unlink(sessions._home() + '/thread-writer-locks/' + sid + '.lock')
        monkeypatch.setattr(talk._host, 'is_mac', lambda: True)
        mount = str(path.parent.parent / 'unrelated-DeviceFS')
        warning = ('lsof: WARNING: can\'t stat() devicefs file system %s\n'
                   '      Output information may be incomplete.\n'
                   '      assuming "dev=%x" from mount table\n' % (mount, path.stat().st_dev + 1))
        monkeypatch.setattr(talk.sessions.subprocess, 'run', lambda *a, **k:
                            subprocess.CompletedProcess(a[0], 0, 'n' + str(path) + '\n', warning))
        assert talk.activity(str(path), sid) is True
        assert 'permission limits' in send()
        assert not spawned

    @pytest.mark.parametrize('problem', [
        'same-device', 'target-mount', 'missing-device', 'extra-warning',
        'other-filesystem', 'relative-mount', 'linux', 'bad-exit', 'missing-file',
    ])
    def test_incomplete_legacy_activity_never_resumes(self, setup, monkeypatch, problem):
        import os
        import subprocess
        talk, sessions, sid, path, _, _, spawned, send = setup
        os.unlink(sessions._home() + '/thread-writer-locks/' + sid + '.lock')
        monkeypatch.setattr(talk._host, 'is_mac', lambda: problem != 'linux')
        mount = str(path.parent if problem == 'target-mount'
                    else path.parent.parent / 'unrelated-DeviceFS')
        if problem == 'relative-mount':
            mount = 'relative/DeviceFS'
        device = path.stat().st_dev + (problem != 'same-device')
        warning = ('lsof: WARNING: can\'t stat() devicefs file system %s\n'
                   '      Output information may be incomplete.\n'
                   '      assuming "dev=%x" from mount table\n' % (mount, device))
        if problem == 'missing-device':
            warning = warning[:warning.index('      assuming')]
        if problem == 'extra-warning':
            warning += 'lsof: cannot inspect a process\n'
        if problem == 'other-filesystem':
            warning = warning.replace('devicefs', 'apfs')
        if problem == 'missing-file':
            # Exercise the stat failure without changing rollout discovery.
            monkeypatch.setattr(talk.os, 'stat', lambda *_a, **_k: (_ for _ in ()).throw(OSError()))
        monkeypatch.setattr(talk.sessions.subprocess, 'run', lambda *a, **k:
                            subprocess.CompletedProcess(a[0], 2 if problem == 'bad-exit' else 1,
                                                        '', warning))
        # Calling activity directly also covers a missing target without
        # letting the send preflight's project lookup mask that failure.
        assert talk.activity(str(path), sid) is None
        if problem != 'missing-file':
            assert 'activity could not be verified' in send()
        assert not spawned

    @pytest.mark.parametrize('roots', [['/outside'], 'not-a-list', [None]])
    def test_queue_refuses_external_or_malformed_write_grants(self, setup, roots):
        talk, _, _, path, workspace, _, _, _ = setup
        with path.open('a') as handle:
            handle.write(json.dumps({'type': 'turn_context', 'payload': {
                'cwd': str(workspace), 'approval_policy': 'on-request',
                'approvals_reviewer': 'user', 'sandbox_policy': {
                    'type': 'workspace-write', 'network_access': False, 'writable_roots': roots}}}) + '\n')
        assert not talk.queue_safe(str(path))


@pytest.mark.parametrize('outcome', ['closed', 'live', 'incomplete', 'failed', 'timeout'])
def test_legacy_activity_performs_one_process_inspection(tmp_path, monkeypatch, outcome):
    import subprocess
    import codex_sessions as sessions
    import codex_talk as talk
    home = tmp_path / 'home'
    home.mkdir()
    path = home / 'rollout.jsonl'
    path.write_text('{}\n')
    monkeypatch.setenv('CODEX_HOME', str(home))
    monkeypatch.setattr(sessions, '_proc_open_paths', lambda _paths: set())
    calls = []

    def inspect(command, **kwargs):
        calls.append(command)
        assert kwargs['timeout'] == 3
        if outcome == 'timeout':
            raise subprocess.TimeoutExpired(command, 3)
        return subprocess.CompletedProcess(command, 2 if outcome == 'failed' else 1,
            'n' + str(path) + '\n' if outcome == 'live' else '',
            'inspection incomplete' if outcome == 'incomplete' else '')

    monkeypatch.setattr(sessions.subprocess, 'run', inspect)
    expected = True if outcome == 'live' else False if outcome == 'closed' else None
    assert talk.activity(str(path), 'legacy-thread') is expected
    assert len(calls) == 1, 'one wrist send must not repeat its process inspection'


# Review 2026-11-21 ---------------------------------------------------------

def _file_message():
    message = request()
    message["method"] = "item/fileChange/requestApproval"
    return message


@pytest.mark.parametrize("path,content", [
    ("/repo/app.py", "import db\nDROP TABLE users;"),
    ("/repo/app.py", "TRUNCATE orders;"),
    ("/repo/m.sql", "DROP TABLE users;"),
])
def test_a_new_file_from_codex_has_its_contents_read(path, content):
    """Codex hands an added file's contents as its `diff`, with no `+` on
    each line, so the content scan saw nothing: `DROP TABLE` in a new
    app.py read MEDIUM where Claude's Write of it reads CRITICAL."""
    item = {"changes": [{"path": path, "kind": {"type": "add"}, "diff": content}]}
    card = approval_card(_file_message(), item)
    claude = classifier.classify({"tool_name": "Write", "tool_input": {
        "file_path": path, "content": content}, "cwd": "/repo"})["risk"]
    assert card["tier"] == classifier.Risk(claude).name == "CRITICAL"


def test_a_new_file_already_written_as_added_lines_is_read_once():
    item = {"changes": [{"path": "/repo/app.py", "kind": {"type": "add"},
                         "diff": "+DROP TABLE users;"}]}
    assert approval_card(_file_message(), item)["tier"] == "CRITICAL"


@pytest.mark.parametrize("text,tier", [
    ("rm -rf ~", "CRITICAL"),
    ("git push --force origin main", "CRITICAL"),
    ("ls", "MEDIUM"),
    ("\n", "MEDIUM"),
])
def test_terminal_input_is_never_marked_below_what_it_would_run(text, tier):
    """Text typed into a live shell runs there: `rm -rf ~` sent as input
    read MEDIUM, and its notification offered Allow."""
    message = request(command=text)
    message["params"].update(kind="writeStdin", availableDecisions=["accept", "cancel"])
    card = approval_card(message)
    assert card["headline"] == "Send input to terminal"
    assert card["tier"] == tier


def test_a_long_reason_does_not_grow_the_card_without_end():
    message = request(command="ls")
    message["params"]["reason"] = "x" * 50000
    card = approval_card(message)
    assert len(card["detail"]) <= classifier.DETAIL_CHARS + 2000


def test_a_change_that_would_grant_a_whole_folder_stays_with_codex():
    """`grantRoot` asks to allow writes under a folder for the rest of the
    session; the card showed only the files, and Allow sent accept."""
    message = _file_message()
    message["params"]["grantRoot"] = "/repo"
    item = {"changes": [{"path": "/repo/app.py", "kind": {"type": "update"}, "diff": "+x"}]}
    assert approval_card(message, item) is None


def test_a_handshake_with_no_status_code_is_a_refusal_not_a_crash(monkeypatch):
    """`HTTP/1.1` with no code raised IndexError, which no watcher caught:
    the one Codex watcher thread died until the relay restarted."""
    fake = HandshakeSocket()

    def sendall(data):
        fake.writes.append(data)
        if data.startswith(b"GET "):
            fake.data.extend(b"HTTP/1.1\r\n\r\n")

    fake.sendall = sendall
    monkeypatch.setattr("codex_approvals.socket.socket", lambda *a: fake)
    monkeypatch.setattr("codex_approvals.socket.AF_UNIX", 1, raising=False)
    with pytest.raises(ValueError):
        LocalWebSocket("/test/socket").send({"hello": "world"})


def test_many_answered_requests_never_drop_the_connection(sync):
    """Past 4,096 answered requests every further answer closed the
    connection: every other waiting card left and came back a second later,
    and a tap in that second was lost."""
    adapter, wire, _cards = sync
    with adapter._lock:
        for n in range(4200):
            adapter._finish(("thread-1", n))
    assert not wire.closed
    assert len(adapter._finished) <= 4096


def test_a_connected_tools_question_is_what_the_wrist_shows():
    """Review 2026-11-21 (owner: show it): the card said only "Approve
    connected tool?", and the tool's own question was in a field the watch
    never draws for a question card."""
    message = consent_request(schema={"type": "object", "properties": {
        "confirmed": {"type": "boolean", "title": "Confirm"}}, "required": ["confirmed"]})
    message["params"]["message"] = "Delete repository acme/prod and all its forks?"
    card = mcp_input_form(message)
    assert card["kind"] == "handoff" and "interaction" in card
    assert "Delete repository acme/prod and all its forks?" in card["headline"]
    assert message["params"]["serverName"] in card["headline"]


def test_a_question_too_long_for_the_wrist_stays_with_codex():
    message = consent_request(schema={"type": "object", "properties": {
        "confirmed": {"type": "boolean", "title": "Confirm"}}, "required": ["confirmed"]})
    message["params"]["message"] = "Delete " + "x" * 1500 + "?"
    assert mcp_input_form(message) is None and native_consent(message) is None


def test_a_reply_cut_short_leaves_the_question_with_codex(monkeypatch):
    """#1371: an http.client error (a reply cut short, a bad status line) is
    not an OSError, so it escaped prepare_codex_sync and the hook lost its
    audit line. It is a failed attachment like any other: False."""
    import http.client
    import urllib.request

    def cut_short(*_args, **_kwargs):
        raise http.client.IncompleteRead(b"{")
    monkeypatch.setattr(urllib.request, "urlopen", cut_short)
    monkeypatch.setattr(classifier, "_relay_key", lambda _policy: "ab" * 32)
    assert classifier.prepare_codex_sync(
        {"session_id": "s1", "tool_name": "shell"},
        {"relay": "http://127.0.0.1:9"}) is False


import struct  # noqa: E402


def _frame(payload, opcode=1, final=True):
    head = bytes([(128 if final else 0) | opcode])
    length = len(payload)
    if length < 126:
        head += bytes([length])
    elif length <= 65535:
        head += bytes([126]) + struct.pack("!H", length)
    else:
        head += bytes([127]) + struct.pack("!Q", length)
    return head + payload


def test_one_oversized_message_is_skipped_and_the_link_stays(monkeypatch):
    """Whole-repo review, 2026-12-02: a message over the limit (a long
    command's output, a page of a long turn) was a broken connection, and
    closing it withdrew every Codex card waiting on that computer. The
    approval watcher now throws that one message away and reads on."""
    big = json.dumps({"method": "item/completed", "params": {"pad": "x" * 64}}).encode()
    frames = (_frame(big[:20], final=False) + _frame(b"", opcode=9)
              + _frame(big[20:], opcode=0) + _frame(b'{"id":1,"result":{}}'))
    fake = HandshakeSocket(frames, False)
    monkeypatch.setattr("codex_approvals.socket.socket", lambda *a: fake)
    monkeypatch.setattr("codex_approvals.socket.AF_UNIX", 1, raising=False)
    conn = LocalWebSocket("/test/socket", max_message=40, skip_oversized=True)
    assert conn.receive() == {"id": 1, "result": {}}
    assert conn.skipped == 1
    assert fake.writes[-1][0] == 138, "a ping inside the skipped message is still answered"
    conn.close()


def test_a_message_past_any_sense_still_closes_the_link(monkeypatch):
    # Skipping is for a large message, not an endless one.
    conn, _fake = websocket(monkeypatch, b"\x81\x7f" + struct.pack("!Q", 1 << 40))
    conn.skip_oversized = True
    with pytest.raises(ValueError, match="oversized"):
        conn.receive()
    conn.close()


def test_the_approval_watcher_opens_its_link_skipping_oversized_messages(monkeypatch):
    opened = []

    class Recorder:
        def __init__(self, path, **options):
            opened.append((path, options))

    monkeypatch.setattr("codex_approvals.LocalWebSocket", Recorder)
    adapter = ApprovalSync(CardQueue(), socket_path="/test/codex.sock")
    adapter.connect()
    assert opened == [("/test/codex.sock", {"skip_oversized": True})]



# Approval presentation: descriptive text never replaces the exact request.
def command_card(command, description=None, agent="codex"):
    tool_input = {"command": command}
    if description:
        tool_input["description"] = description
    return classifier.build_response(
        {"tool_name": "Bash", "tool_input": tool_input},
        dict(classifier.DEFAULT_POLICY), agent=agent)[2]


def test_codex_reason_is_prose_and_the_command_is_unchanged():
    command = "python3 -m pytest test_codex_approvals.py -q"
    card = command_card(command, "Check the approval fix")
    facts = dict(card["facts"])
    assert facts["Action"] == "Run tests?"
    assert facts["Purpose"] == "Check the approval fix"
    assert facts["Command"] == command == card["detail"]
    assert card["allow_label"] == "Yes, proceed"
    assert card["deny_label"] == "No, continue without running it"


@pytest.mark.parametrize("command", [
    "./scripts/maintenance.sh", "pytest tests; rm -rf build", "pytest tests\n./deploy.sh",
    "pytest $(./deploy.sh)", "find . -exec rm {} \\;", "'unterminated",
])
def test_unsummarized_effects_keep_the_exact_command_and_warning(command):
    facts = dict(command_card(command)["facts"])
    assert facts["Caution"] == "No effects summary"
    assert facts["Command"] == command


def test_git_push_retains_flags_and_full_destination():
    card = command_card("git push --force origin main")
    assert card["tier"] in ("HIGH", "CRITICAL")
    assert dict(card["facts"])["Command"] == "git push --force origin main"
    plain = command_card("git push origin main")
    assert dict(plain["facts"])["Target"] == "To origin/main"


@pytest.mark.parametrize("refspec", [":main", "+main", "main:release"])
def test_nonplain_push_refspecs_do_not_claim_an_ordinary_publish(refspec):
    command = "git push origin " + refspec
    facts = dict(command_card(command)["facts"])
    assert facts["Action"] == "Run git push?"
    assert facts["Command"] == command
    assert "Target" not in facts


def test_claude_keeps_its_useful_description():
    card = command_card("pytest tests", "Run tests to check the fix", agent="claude")
    assert card["headline"] == "Run tests to check the fix"
    assert dict(card["facts"])["Purpose"] == card["headline"]


@pytest.mark.parametrize("tool, inputs", [
    ("Edit", {"file_path": "/workspace/example/bridge.py",
              "old_string": "request_timeout = 2", "new_string": "request_timeout = 10"}),
    ("apply_patch", {"command": "*** Begin Patch\n*** Update File: /workspace/example/bridge.py\n"
                               "@@\n-request_timeout = 2\n+request_timeout = 10\n*** End Patch"}),
])
def test_edit_summary_reports_values_without_inventing_units(tool, inputs):
    card = classifier.wrist_card(tool, inputs, classifier.Risk.MEDIUM)
    facts = dict(card["facts"])
    assert facts["Change"] == "request_timeout: 2 → 10"
    assert "-request_timeout = 2" in facts["Patch"]
    assert "+request_timeout = 10" in facts["Patch"]
    assert facts["Target"] == "/workspace/example/bridge.py"


def test_native_reason_stays_separate_from_a_multiline_command(monkeypatch):
    monkeypatch.setattr(classifier, "load_policy", lambda *_: dict(classifier.DEFAULT_POLICY))
    command = "printf 'first\\n'\n\nprintf 'second\\n'"
    message = {"method": "item/commandExecution/requestApproval", "params": {
        "threadId": "thread", "turnId": "turn", "itemId": "item",
        "command": command, "reason": "Check both outputs",
    }}
    card = approval_card(message)
    assert card is not None
    facts = dict(card["facts"])
    assert facts["Command"] == command
    assert facts["Purpose"] == "Check both outputs"


def test_tool_facts_and_questions_do_not_opt_into_command_layout():
    card = classifier.wrist_card("mcp__test__lookup", {"project": "example"}, classifier.Risk.MEDIUM)
    assert not any(row[0] == "Approval" for row in card["facts"])
    question = classifier.wrist_card("AskUserQuestion", {"questions": [{
        "question": "Which?", "options": [{"label": "A"}, {"label": "B"}],
    }]}, classifier.Risk.MEDIUM)
    assert question["kind"] == "question"
    assert "facts" not in question


def test_presentation_keeps_quoted_spaces_and_patch_indentation():
    command = "printf 'two  spaces'\n\n  printf done"
    assert dict(command_card(command)["facts"])["Command"] == command
    card = classifier.wrist_card("Edit", {"file_path": "/workspace/a  b.py",
        "old_string": "    return 2", "new_string": "    return 10"}, classifier.Risk.MEDIUM)
    facts = dict(card["facts"])
    assert facts["Patch"] == "-    return 2\n+    return 10"
    assert facts["Target"] == "/workspace/a  b.py"


def test_edit_summary_preserves_spaces_inside_values():
    card = classifier.wrist_card("Edit", {"file_path": "/workspace/config.py",
        "old_string": "label = 'two  spaces'", "new_string": "label = 'two spaces'"},
        classifier.Risk.MEDIUM)
    assert dict(card["facts"])["Change"] == "label: 'two  spaces' → 'two spaces'"


def test_presentation_redacts_credentials_and_caps_code():
    token = "ghp_" + "a" * 40
    card = command_card("./" + token + ".sh")
    assert token not in json.dumps(card["facts"])
    assert len(classifier._approval_code("x" * (classifier.DETAIL_CHARS + 100))) == classifier.DETAIL_CHARS


def test_a_codex_look_around_is_rated_like_the_bare_command():
    # #1822: Codex wraps every command in `/bin/zsh -lc "…"`; the wrapper
    # alone must not raise a read to MEDIUM.
    command = '/bin/zsh -lc "ps -axo pid,ppid,etime,comm | grep -i codex | head -20"'
    assert approval_card(request(command=command))["tier"] == "SAFE"


def test_a_codex_card_names_the_chats_folder_as_claudes_does(tmp_path):
    """Every Codex card read "Codex" above its question: the folder reached
    the helper, but only Claude's hook ever put its name on the card
    (owner's wrist photo, 2026-12-18). With no folder it still says Codex."""
    from codex_approvals import handoff_card
    folder = tmp_path / "shop"
    folder.mkdir()
    named = classifier.repository_name(str(folder))
    event = request()
    event["params"]["cwd"] = str(folder)
    assert approval_card(event)["project"] == named == "shop"
    del event["params"]["cwd"]
    assert approval_card(event)["project"] == "Codex"
    consent = consent_request(schema={"type": "object", "properties": {}})
    consent["params"]["cwd"] = str(folder)
    assert native_consent(consent)[0]["project"] == "shop"
    handoff = consent_request("openai/userVerification")
    handoff["params"]["cwd"] = str(folder)
    assert handoff_card(handoff)["project"] == "shop"
    assert handoff_card(consent_request("openai/userVerification"))["project"] == "Codex"


def test_windows_reaches_codex_through_windows_own_calls(monkeypatch):
    """Python on Windows cannot name a Unix socket, so every Codex question
    stopped there with no card (helper issue #3, 2026-12-20)."""
    fake = HandshakeSocket(b"", False)
    opened = []
    monkeypatch.delattr("codex_approvals.socket.AF_UNIX", raising=False)
    monkeypatch.setattr("codex_approvals._host.native_windows", lambda: True)
    monkeypatch.setattr("codex_approvals._host.windows_unix_stream",
                        lambda path: opened.append(path) or fake)
    monkeypatch.setattr(fake, "connect", lambda path: pytest.fail("connected twice"),
                        raising=False)
    conn = LocalWebSocket("C:/home/codex.sock")
    assert opened == ["C:/home/codex.sock"]
    conn.send({"hello": "world"})
    assert fake.writes[-1][0] == 129
    conn.close()


def test_a_host_with_no_unix_sockets_at_all_still_says_so(monkeypatch):
    monkeypatch.delattr("codex_approvals.socket.AF_UNIX", raising=False)
    monkeypatch.setattr("codex_approvals._host.native_windows", lambda: False)
    with pytest.raises(OSError, match="no Unix sockets"):
        LocalWebSocket("/test/socket")


@pytest.mark.parametrize("windows, trusted, expected", [
    (True, True, True), (True, False, True),        # wired, trusted or not yet
    (True, None, False),                            # no Codex, or no hook of ours
    (False, True, False),                           # a Mac or Linux: not ours to start
])
def test_the_relay_starts_codex_service_only_on_a_wired_windows(monkeypatch, windows, trusted, expected):
    import watch_relay
    monkeypatch.setattr(watch_relay._host, "native_windows", lambda: windows)
    monkeypatch.setattr("ClaudeRiskClassifier.codex_hook_trusted", lambda: trusted)
    assert watch_relay.relay_starts_codex_service() is expected


def test_a_codex_service_that_will_not_start_is_said_and_taken_back(monkeypatch):
    import watch_relay

    def refuses():
        raise ValueError("Codex is not installed on your computer")
    said = lambda: [c for c in watch_relay.conditions() if c["key"] == "codex_shared_service"]  # noqa: E731
    try:
        monkeypatch.setattr("codex_talk.ensure_shared_service", refuses)
        assert watch_relay.start_codex_service() is False
        assert "cannot ask" in said()[0]["detail"]
        monkeypatch.setattr("codex_talk.ensure_shared_service", lambda: None)
        assert watch_relay.start_codex_service() is True
        assert not said()
    finally:
        watch_relay.clear_condition("codex_shared_service")


def test_a_codex_card_from_windows_is_marked_and_named_by_its_command():
    """The wrist card itself, as Codex sends the question there."""
    command = r'"C:\\Program Files\\PowerShell\\7\\pwsh.exe" -Command "Remove-Item -Recurse -Force \$HOME"'
    card = approval_card(request(command=command))
    assert card["tier"] == "CRITICAL"
    assert "pwsh" not in card["headline"] and "PowerShell" not in card["headline"]


def test_no_console_window_is_asked_for_only_on_windows(monkeypatch):
    import tapproval_host as host
    monkeypatch.setattr(host, "native_windows", lambda: True)
    assert host.no_console() == {"creationflags": 0x08000000}
    monkeypatch.setattr(host, "native_windows", lambda: False)
    assert host.no_console() == {}


def rich_tool_request():
    return consent_request(schema={"type": "object", "title": "Review before sharing", "properties": {
        "name": {"type": "string", "minLength": 1},
        "count": {"type": "integer", "minimum": 1, "maximum": 5},
        "confirmed": {"type": "boolean", "default": True},
        "folders": {"type": "array", "items": {"type": "string", "enum": ["project", "examples"]},
                    "minItems": 1},
        "note": {"type": "string"}}, "required": ["name", "count", "confirmed", "folders"]})


def test_rich_tool_form_preserves_all_types_and_requires_explicit_answers(sync):
    _adapter, connection, cards = sync
    connection.incoming.put(rich_tool_request())
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card["kind"] == "handoff" and card["interaction"]["can_decline"]
    assert "test-tool" in card["headline"] and "Review before sharing" in card["headline"]
    assert not cards.decide(card["id"], "allow")
    assert not cards.decide(card["id"], "answer", json.dumps({"version": 1, "values": {"name": "example"}}))
    values = {"name": "example", "count": 3, "confirmed": False, "folders": ["examples", "project"]}
    assert cards.decide(card["id"], "answer", json.dumps({"version": 1, "values": values}))
    until(lambda: any(m.get("id") == "consent" and "result" in m for m in connection.sent))
    replies = [m["result"] for m in connection.sent if m.get("id") == "consent" and "result" in m]
    assert replies == [{"action": "accept", "content": values}]
    assert not cards.decide(card["id"], "answer", json.dumps({"version": 1, "values": values}))


def test_rich_tool_form_decline_sends_no_partial_content(sync):
    _adapter, connection, cards = sync
    connection.incoming.put(rich_tool_request())
    until(lambda: len(cards.pending()) == 1)
    assert cards.decide(cards.pending()[0]["id"], "deny")
    until(lambda: any(m.get("id") == "consent" and "result" in m for m in connection.sent))
    assert [m["result"] for m in connection.sent if m.get("id") == "consent" and "result" in m] == [
        {"action": "decline"}]


@pytest.mark.parametrize("finish", ["resolved", "disconnect", "ownership"])
def test_rich_tool_form_obeys_native_ownership(sync, finish):
    adapter, connection, cards = sync
    connection.incoming.put(rich_tool_request())
    until(lambda: len(cards.pending()) == 1)
    card_id = cards.pending()[0]["id"]
    if finish == "resolved":
        adapter.handle({"method": "serverRequest/resolved", "params": {
            "threadId": "thread-1", "requestId": "consent"}}, connection)
    elif finish == "disconnect":
        adapter.close()
    else:
        adapter.ownership_guard = lambda _thread: False
        assert cards.decide(card_id, "deny")
    until(lambda: not cards.pending())
    assert not cards.decide(card_id, "deny")
    assert not any(m.get("id") == "consent" and "result" in m for m in connection.sent)


@pytest.mark.parametrize("field", [
    {"type": "string", "format": "password"}, {"type": "object"},
    {"type": "string", "pattern": "[A-Z]+"}, {"type": "boolean", "secretExtension": True},
])
def test_unknown_rich_form_constraints_keep_the_native_handoff(sync, field):
    _adapter, connection, cards = sync
    request = rich_tool_request()
    request["params"]["requestedSchema"]["properties"]["extra"] = field
    connection.incoming.put(request)
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card["kind"] == "handoff" and "interaction" not in card
    assert not cards.decide(card["id"], "deny")


def test_rich_tool_form_does_not_collect_credentials_or_truncate_terms():
    from codex_approvals import mcp_input_form
    request = rich_tool_request()
    request["params"]["requestedSchema"]["properties"]["api_key"] = {"type": "string"}
    assert mcp_input_form(request) is None
    request = rich_tool_request()
    request["params"]["message"] = "Terms " * 400
    assert mcp_input_form(request) is None
    request = rich_tool_request()
    request["params"]["mode"] = "url"
    assert mcp_input_form(request) is None


def test_single_tool_field_uses_reviewable_form_with_all_terms(sync):
    _adapter, connection, cards = sync
    event = consent_request(schema={"type": "object", "title": "Sharing terms",
        "description": "The selected folder will be sent to the connected service.",
        "properties": {"confirmed": {"type": "boolean", "title": "Share this folder?",
            "description": "Includes files in its subfolders.", "default": True}},
        "required": ["confirmed"]})
    connection.incoming.put(event)
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card["kind"] == "handoff" and "interaction" in card
    assert "Sharing terms" in card["headline"]
    assert "The selected folder will be sent" in card["headline"]
    field = card["interaction"]["fields"][0]
    assert field["label"] == "Share this folder?\nIncludes files in its subfolders."
    assert field["required"] is True and "default" not in field
    assert not cards.decide(card["id"], "allow")
    assert not cards.decide(card["id"], "answer", "Yes")
    assert not any("result" in message for message in connection.sent)
    assert cards.decide(card["id"], "answer", json.dumps({"version": 1, "values": {"confirmed": False}}))
    until(lambda: any(message.get("id") == "consent" and "result" in message for message in connection.sent))
    assert [message["result"] for message in connection.sent if message.get("id") == "consent"] == [
        {"action": "accept", "content": {"confirmed": False}}]


@pytest.mark.parametrize("field", [
    {"type": "boolean", "default": True},
    {"type": "string", "enum": ["once", "read"], "default": "once"},
])
def test_single_optional_tool_field_can_be_explicitly_omitted(sync, field):
    _adapter, connection, cards = sync
    connection.incoming.put(consent_request(schema={"type": "object", "properties": {"choice": field}}))
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card["kind"] == "handoff" and "interaction" in card
    assert card["interaction"]["fields"][0]["required"] is False
    assert not any("result" in message for message in connection.sent)
    assert cards.decide(card["id"], "answer", json.dumps({"version": 1, "values": {}}))
    until(lambda: any(message.get("id") == "consent" and "result" in message for message in connection.sent))
    assert [message["result"] for message in connection.sent if message.get("id") == "consent"] == [
        {"action": "accept", "content": {}}]


@pytest.mark.parametrize("change", ["duplicate_required", "unknown_constraint", "secret_title", "null_additional"])
def test_single_tool_field_cannot_bypass_shared_form_validation(sync, change):
    _adapter, connection, cards = sync
    schema = {"type": "object", "properties": {"choice": {"type": "boolean"}}, "required": ["choice"]}
    if change == "duplicate_required":
        schema["required"].append("choice")
    elif change == "unknown_constraint":
        schema["properties"]["choice"]["futureConstraint"] = True
    elif change == "secret_title":
        schema["properties"]["choice"]["title"] = "Secret credential"
    else:
        schema["additionalProperties"] = None
    connection.incoming.put(consent_request(schema=schema))
    until(lambda: len(cards.pending()) == 1)
    card = cards.pending()[0]
    assert card["kind"] == "handoff" and "interaction" not in card
    assert not cards.decide(card["id"], "allow")
    assert not cards.decide(card["id"], "answer", "Yes")
    assert not cards.decide(card["id"], "deny")
    assert not any("result" in message for message in connection.sent)


def test_device_verification_handoff_preserves_native_purpose_without_challenge():
    from codex_approvals import handoff_card
    event = consent_request("openai/userVerification")
    event["params"].update(serverName="calendar", title="Confirm account ownership",
                           description="Verify on the device before sharing this calendar.",
                           challenge="private-device-challenge")
    event["params"].pop("message", None)
    card = handoff_card(event)
    for value in ("calendar", "Confirm account ownership", "Verify on the device before sharing this calendar."):
        assert value in card["detail"]
    assert "private-device-challenge" not in json.dumps(card)
    assert card["kind"] == "handoff" and not card["can_always"]


def test_browser_handoff_identifies_the_step_without_exposing_its_private_url():
    from codex_approvals import handoff_card
    event = consent_request("url")
    event["params"].update(serverName="calendar", message="Connect your work calendar",
                           url="https://example.invalid/connect?token=private-browser-token")
    card = handoff_card(event)
    assert card["headline"] == "Browser step required"
    assert "calendar" in card["detail"] and "Connect your work calendar" in card["detail"]
    assert "private-browser-token" not in json.dumps(card)
    assert "example.invalid/connect" not in json.dumps(card)
    assert "computer or phone" in card["detail"]


@pytest.mark.parametrize("mode", ["url", "openai/userVerification"])
def test_auth_handoff_keeps_its_next_step_with_long_or_malformed_native_copy(mode):
    from codex_approvals import handoff_card
    event = consent_request(mode)
    event["params"].update(serverName="calendar", message="M" * 2200,
                           title="T" * 2200, description="D" * 2200,
                           challenge="private-challenge", url="https://example.invalid/private-url")
    card = handoff_card(event)
    assert len(card["detail"]) <= 2000
    assert card["detail"].endswith("on your computer or phone.")
    assert "Full details are in the session." in card["detail"]
    assert "private-challenge" not in json.dumps(card) and "private-url" not in json.dumps(card)
    event["params"].update(serverName={}, message=[], title=True, description=123)
    card = handoff_card(event)
    assert card["detail"].endswith("on your computer or phone.")
    assert "123" not in card["detail"] and "True" not in card["detail"]


@pytest.mark.parametrize("failure", ["timeout", "os_error"])
def test_service_probe_retains_failure_kind_without_retry_or_sensitive_output(monkeypatch, capsys, failure):
    import subprocess
    import e2e_codex_approvals as probe
    if failure == "timeout":
        underlying = subprocess.TimeoutExpired(["private-command"], 15,
            output="private-output", stderr="private-stderr")
        expected = {"type": "TimeoutExpired", "timeout": 15}
    else:
        underlying = OSError(13, "private-error", "private-path")
        underlying.winerror = 5
        expected = {"type": "PermissionError", "errno": 13, "winerror": 5}
    calls, conditions = [], []

    def fail():
        calls.append("start")
        raise ValueError("Service start unconfirmed") from underlying

    monkeypatch.setattr(probe.codex_talk, "ensure_shared_service", fail)
    monkeypatch.setattr(probe.watch_relay, "note_condition", lambda *a, **k: conditions.append(a[0]))
    assert probe.start_service_with_diagnostics() is False
    assert calls == ["start"]
    assert conditions == ["codex_shared_service"]
    assert probe.codex_talk.ensure_shared_service is fail
    output = capsys.readouterr()
    diagnostic = [line for line in output.err.splitlines() if line.startswith("service-start diagnostics: ")]
    assert len(diagnostic) == 1
    record = json.loads(diagnostic[0].split(": ", 1)[1])
    assert record["causes"] == [{"type": "ValueError"}, expected]
    assert type(record["elapsed_ms"]) is int and record["elapsed_ms"] >= 0
    assert not output.out
    assert "private-" not in output.err


def test_service_probe_success_keeps_one_call_and_no_failure_record(monkeypatch, capsys):
    import e2e_codex_approvals as probe
    calls, cleared = [], []

    def ensure():
        calls.append("start")

    monkeypatch.setattr(probe.codex_talk, "ensure_shared_service", ensure)
    monkeypatch.setattr(probe.watch_relay, "clear_condition", cleared.append)
    assert probe.start_service_with_diagnostics() is True
    assert calls == ["start"] and cleared == ["codex_shared_service"]
    assert probe.codex_talk.ensure_shared_service is ensure
    assert "service-start diagnostics:" not in capsys.readouterr().err


def test_service_probe_bounds_exception_cycles_and_ignores_non_numeric_details(monkeypatch, capsys):
    import e2e_codex_approvals as probe
    error, cause = ValueError("Service start unconfirmed"), RuntimeError("private-message")
    error.__cause__, cause.__cause__ = cause, error
    cause.timeout, cause.errno, cause.winerror = "private-timeout", True, "private-code"

    def fail():
        raise error

    monkeypatch.setattr(probe.codex_talk, "ensure_shared_service", fail)
    monkeypatch.setattr(probe.watch_relay, "note_condition", lambda *a, **k: None)
    assert probe.start_service_with_diagnostics() is False
    output = capsys.readouterr().err
    diagnostic = next(line for line in output.splitlines() if line.startswith("service-start diagnostics: "))
    assert json.loads(diagnostic.split(": ", 1)[1])["causes"] == [
        {"type": "ValueError"}, {"type": "RuntimeError"}]
    assert "private-" not in output
