"""Activity is conversation usage, independent of auto-approval settings."""
import json
import os
import time
from datetime import datetime, timezone

import pytest

import watch_dashboard as dashboard


NOW = datetime(2026, 10, 27, 12, tzinfo=timezone.utc).timestamp()
STAMP = "2026-10-27T10:00:00Z"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(dashboard, "CLAUDE_PROJECTS", str(tmp_path / "projects"))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex"))
    monkeypatch.setattr(dashboard, "_audit_log_path", lambda: str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("TZ", "UTC")
    if hasattr(time, "tzset"):
        time.tzset()
    elif time.timezone or time.altzone:
        pytest.skip("this host's clock cannot be set to UTC, and is not on it")
    dashboard._CONVERSATION_CACHE.clear()
    dashboard._ACTIVITY_STATE.clear()
    dashboard._RECAP_CACHE.clear()
    dashboard._OVERVIEW_CACHE.clear()
    yield
    dashboard._CONVERSATION_CACHE.clear()
    monkeypatch.undo()
    if hasattr(time, "tzset"):          # Windows has none: this line raised there
        time.tzset()


def write(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    return path


def claude(tmp_path, sid="cc", stamp=STAMP, output=10):
    return write(tmp_path / "projects" / "-garden" / (sid + ".jsonl"), [
        {"type": "assistant", "timestamp": stamp,
         "message": {"id": sid, "role": "assistant", "content": "Done",
                     "usage": {"output_tokens": output}}}])


def codex(tmp_path, outputs=(20,), sid="cx", stamp=STAMP):
    rows = [{"type": "session_meta", "payload": {"id": sid}},
            {"type": "response_item", "timestamp": stamp,
             "payload": {"type": "message", "role": "user",
                         "content": [{"type": "input_text", "text": "Check garden"}]}}]
    rows += [{"type": "event_msg", "timestamp": stamp,
              "payload": {"type": "token_count", "info": {
                  "total_token_usage": {"output_tokens": output}}}} for output in outputs]
    return write(tmp_path / "codex" / "sessions" / ("rollout-" + sid + ".jsonl"), rows)


def test_closed_sessions_are_counted_by_messages_not_file_modification(tmp_path):
    path = claude(tmp_path)
    os.utime(path, (1, 1))
    codex(tmp_path)
    facts = dashboard.conversation_activity(now=NOW)
    assert facts["sessions"] == facts["all_sessions"] == 2
    assert facts["agents"] == [{"agent": "codex", "sessions": 1},
                               {"agent": "claude", "sessions": 1}]


def test_single_agent_and_empty_have_no_invented_peer(tmp_path):
    assert dashboard.conversation_activity(now=NOW)["agents"] == []
    codex(tmp_path)
    facts = dashboard.conversation_activity(now=NOW)
    assert facts["agents"] == [{"agent": "codex", "sessions": 1}]


def test_calendar_day_is_not_a_rolling_24_hours(tmp_path, monkeypatch):
    if not hasattr(time, "tzset"):
        pytest.skip("this host's clock cannot be moved to another zone")
    monkeypatch.setenv("TZ", "Europe/Copenhagen")
    time.tzset()
    claude(tmp_path, "yesterday", "2026-10-26T22:30:00Z")
    claude(tmp_path, "today", "2026-10-26T23:30:00Z", 12)
    facts = dashboard.conversation_activity(now=NOW)
    assert facts["sessions"] == 1 and facts["all_sessions"] == 2
    assert facts["usage"][0]["today_output"] == 12


def test_codex_cumulative_snapshots_and_duplicate_rollouts_do_not_double_count(tmp_path):
    path = codex(tmp_path, outputs=(20, 20, 35, 35))
    copy = path.parent / "rollout-copy.jsonl"
    copy.write_bytes(path.read_bytes())
    facts = dashboard.conversation_activity(now=NOW)
    assert facts["sessions"] == 1
    assert facts["usage"][0]["today_output"] == 35


def test_streaming_claude_snapshots_count_one_message(tmp_path):
    path = claude(tmp_path)
    with path.open("a") as handle:
        handle.write(path.read_text())
    assert dashboard.conversation_activity(now=NOW)["usage"][0]["today_output"] == 10


def test_claude_identity_survives_a_copied_transcript(tmp_path):
    path = claude(tmp_path)
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    rows[0]["sessionId"] = "original-session"
    write(path, rows)
    write(path.parent / "copy.jsonl", rows)
    facts = dashboard.conversation_activity(now=NOW)
    assert facts["sessions"] == 1
    assert facts["usage"][0]["today_output"] == 10


def test_unknown_usage_is_not_zero_and_partial_data_is_marked(tmp_path):
    claude(tmp_path)
    codex(tmp_path, outputs=())
    facts = dashboard.usage_summary(now=NOW)
    assert facts["output_complete"] is False
    codex_usage = next(row for row in facts["agents"] if row["agent"] == "codex")
    assert codex_usage["measured"] is False
    assert codex_usage["today_output"] is None


def test_no_message_no_session_and_harness_messages_do_not_count(tmp_path):
    path = codex(tmp_path, outputs=())
    text = path.read_text().replace("Check garden", "<environment_context>setup")
    path.write_text(text)
    assert dashboard.conversation_activity(now=NOW)["sessions"] == 0


def test_append_partial_line_rotation_and_unchanged_file(tmp_path, monkeypatch):
    path = codex(tmp_path)
    assert dashboard.conversation_activity(now=NOW)["sessions"] == 1
    offsets = []
    original = dashboard._read_appended

    def read(path, offset, **kwargs):
        offsets.append(offset)
        return original(path, offset, **kwargs)

    monkeypatch.setattr(dashboard, "_read_appended", read)
    row = json.dumps({"type": "event_msg", "timestamp": STAMP, "payload": {
        "type": "token_count", "info": {"total_token_usage": {"output_tokens": 45}}}})
    with path.open("a") as handle:
        handle.write(row[:30])
    assert dashboard.conversation_activity(now=NOW)["usage"][0]["today_output"] == 20
    with path.open("a") as handle:
        handle.write(row[30:] + "\n")
    assert dashboard.conversation_activity(now=NOW)["usage"][0]["today_output"] == 45
    assert offsets and all(offset > 0 for offset in offsets)
    path.write_text("{}\n")
    assert dashboard.conversation_activity(now=NOW)["sessions"] == 0


def test_decisions_exclude_shadow_auto_approvals_and_parity_skips(tmp_path):
    rows = [dict(ts=STAMP, mode="shadow", decision="escalate"),
            dict(ts=STAMP, mode="enforce", decision="allow"),
            dict(ts=STAMP, mode="enforce", decision="escalate", watch="skipped-parity"),
            dict(ts=STAMP, mode="enforce", decision="escalate", agent="codex", watch="native"),
            dict(ts=STAMP, mode="enforce", decision="escalate", watch="allow"),
            dict(ts=STAMP, mode="enforce", decision="receipt", watch="deny",
                 agent="codex", audit_type="watch_receipt")]
    write(tmp_path / "audit.jsonl", rows)
    for facts in [dashboard.activity_summary(now=NOW), dashboard.recap_summary(now=NOW)]:
        assert facts["decisions_needed"] == 2
        assert facts["recorded_watch_answers"] == 2
    assert dashboard.activity_summary(now=NOW)["recent"][0]["agent"] == "codex"


def test_native_receipt_is_only_an_answer_not_another_prompt(tmp_path):
    import ClaudeRiskClassifier as classifier
    from codex_approvals import ApprovalSync
    from unittest.mock import patch
    path = tmp_path / "audit.jsonl"
    with patch.object(classifier, "load_policy", return_value={"audit_log": str(path)}):
        ApprovalSync._audit_answer({"session_id": "cx", "headline": "Tests", "tier": "LOW"}, "allow")
    facts = dashboard.activity_summary(now=NOW + 86400 * 365)
    assert facts["decisions_needed"] == 0
    assert dashboard.recap_summary(now=NOW)["recorded_watch_answers"] == 1


def test_future_message_is_retried_when_the_clock_reaches_it(tmp_path):
    codex(tmp_path, stamp="2026-10-27T12:01:00Z")
    assert dashboard.conversation_activity(now=NOW)["sessions"] == 0
    assert dashboard.conversation_activity(now=NOW + 120)["sessions"] == 1


def test_initial_history_scan_does_not_block_the_watch(tmp_path, monkeypatch):
    import threading
    release = threading.Event()

    def scan(**_kwargs):
        assert release.wait(2)
        return {"sessions": 0, "agents": [], "usage": []}

    monkeypatch.setattr(dashboard, "conversation_activity", scan)
    try:
        facts = dashboard.activity_summary(now=NOW, background=True)
        assert facts["sessions_loading"] is True
        assert facts["session_count"] is None
    finally:
        release.set()
        for thread in threading.enumerate():
            if thread.name == "activity-history":
                thread.join(2)
    assert dashboard.activity_summary(now=NOW, background=True)["session_count"] == 0


def _reads_from_the_start(monkeypatch):
    """Every transcript the next pass opens at its first byte."""
    restarted = []
    real = dashboard._read_appended

    def spy(path, offset, *args, **kwargs):
        if offset == 0:
            restarted.append(path)
        return real(path, offset, *args, **kwargs)
    monkeypatch.setattr(dashboard, "_read_appended", spy)
    return restarted


def test_a_second_pass_reads_no_transcript_again_however_many_there_are(
        tmp_path, monkeypatch):
    """Past 4,096 transcripts each one read pushed out the one the pass
    needed next, so every file was read from its first byte about every
    ten seconds (2026-11-14 review)."""
    folder = tmp_path / "projects" / "-garden"
    folder.mkdir(parents=True)
    row = json.dumps({"type": "assistant", "timestamp": STAMP,
                      "message": {"id": "m", "role": "assistant", "content": "Done",
                                  "usage": {"output_tokens": 1}}}) + "\n"
    for index in range(4200):
        (folder / ("s%04d.jsonl" % index)).write_text(row)
    assert dashboard.conversation_activity(now=NOW)["all_sessions"] == 4200
    restarted = _reads_from_the_start(monkeypatch)
    assert dashboard.conversation_activity(now=NOW)["all_sessions"] == 4200
    assert restarted == []


def test_a_transcript_that_is_gone_is_forgotten(tmp_path):
    """The relay runs for weeks: what it remembers is what is on the disk."""
    kept = claude(tmp_path, sid="kept")
    gone = claude(tmp_path, sid="gone")
    dashboard.conversation_activity(now=NOW)
    assert {str(kept), str(gone)} <= set(dashboard._CONVERSATION_CACHE)
    gone.unlink()
    assert dashboard.conversation_activity(now=NOW)["all_sessions"] == 1
    assert str(gone) not in dashboard._CONVERSATION_CACHE
    assert str(kept) in dashboard._CONVERSATION_CACHE


def test_one_far_future_line_does_not_freeze_the_rest(tmp_path):
    """Review 2026-11-21: a line stamped years ahead held the read position
    there, so nothing after it counted until the clock caught up."""
    path = claude(tmp_path, sid="ahead", stamp="2036-10-27T11:00:00Z")
    with open(path, "a") as handle:
        handle.write(json.dumps({"type": "assistant", "timestamp": STAMP, "message": {
            "id": "now", "role": "assistant", "content": "Done",
            "usage": {"output_tokens": 7}}}) + "\n")
    assert dashboard.conversation_activity(now=NOW)["sessions"] == 1


def _history(tmp_path, step):
    """Three Claude sessions and two Codex rollouts, written in two steps:
    streaming snapshots, cumulative counters, yesterday's and the window's
    usage, a harness line, a blank line and a half-written last line."""
    def assistant(mid, stamp, output, sid=None):
        row = {"type": "assistant", "timestamp": stamp,
               "message": {"id": mid, "role": "assistant", "content": "Done",
                           "usage": {"output_tokens": output}}}
        if sid:
            row["sessionId"] = sid
        return json.dumps(row) + "\n"

    def usage(stamp, output):
        return json.dumps({"type": "event_msg", "timestamp": stamp, "payload": {
            "type": "token_count", "info": {"total_token_usage": {"output_tokens": output}}}}) + "\n"

    def said(stamp, text, role="user"):
        return json.dumps({"type": "response_item", "timestamp": stamp, "payload": {
            "type": "message", "role": role,
            "content": [{"type": "input_text", "text": text}]}}) + "\n"
    projects = tmp_path / "projects" / "-garden"
    rollouts = tmp_path / "codex" / "sessions" / "2026" / "10" / "27"
    projects.mkdir(parents=True, exist_ok=True)
    rollouts.mkdir(parents=True, exist_ok=True)
    first = {
        projects / "a.jsonl": assistant("a1", "2026-10-27T05:00:00Z", 100, "sid-a")
        + assistant("a1", "2026-10-27T05:00:01Z", 140) + "\n"
        + assistant("a2", "2026-10-26T08:00:00Z", 999),
        projects / "b.jsonl": assistant("b1", "2026-10-25T09:00:00Z", 50, "sid-b"),
        projects / "c.jsonl": assistant("c1", "2026-10-27T11:30:00Z", 30, "sid-c")
        + '{"type": "assistant", "timest',
        rollouts / "rollout-x.jsonl": json.dumps({"type": "session_meta", "payload": {"id": "x"}})
        + "\n" + said("2026-10-27T03:00:00Z", "Check garden") + usage("2026-10-27T03:00:00Z", 20)
        + usage("2026-10-27T03:05:00Z", 20) + usage("2026-10-27T11:00:00Z", 55),
        rollouts / "rollout-y.jsonl": json.dumps({"type": "session_meta", "payload": {"id": "y"}})
        + "\n" + said("2026-10-26T07:00:00Z", "<environment_context>setup")
        + said("2026-10-26T07:01:00Z", "Water roses") + usage("2026-10-26T07:02:00Z", 70),
    }
    second = {
        projects / "a.jsonl": assistant("a3", "2026-10-27T11:59:00Z", 7),
        projects / "c.jsonl": 'amp": "2026-10-27T11:40:00Z", "message": {"id": "c2", '
        '"role": "assistant", "content": "Done", "usage": {"output_tokens": 4}}}\n',
        rollouts / "rollout-x.jsonl": usage("2026-10-27T11:50:00Z", 80),
        rollouts / "rollout-y.jsonl": said("2026-10-27T09:00:00Z", "And the tulips")
        + usage("2026-10-27T09:01:00Z", 90),
    }
    for path, text in (first if step == 1 else second).items():
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text)


def test_the_totals_of_a_history_read_in_two_steps(tmp_path):
    """The counts and usage the wrist shows, held exactly while how the
    lines are read changes (2026-12-03 review)."""
    _history(tmp_path, 1)
    facts = dashboard.conversation_activity(now=NOW)
    assert facts == {
        "sessions": 3, "agents": [{"agent": "codex", "sessions": 1},
                                  {"agent": "claude", "sessions": 2}],
        "all_sessions": 5, "all_agents": [{"agent": "codex", "sessions": 2},
                                          {"agent": "claude", "sessions": 3}],
        "first_day": "2026-10-25",
        "usage": [{"agent": "codex", "measured": True, "window_output": 35,
                   "today_output": 55},
                  {"agent": "claude", "measured": True, "window_output": 30,
                   "today_output": 170}]}
    _history(tmp_path, 2)
    facts = dashboard.conversation_activity(now=NOW)
    assert facts == {
        "sessions": 4, "agents": [{"agent": "codex", "sessions": 2},
                                  {"agent": "claude", "sessions": 2}],
        "all_sessions": 5, "all_agents": [{"agent": "codex", "sessions": 2},
                                          {"agent": "claude", "sessions": 3}],
        "first_day": "2026-10-25",
        "usage": [{"agent": "codex", "measured": True, "window_output": 80,
                   "today_output": 100},
                  {"agent": "claude", "measured": True, "window_output": 41,
                   "today_output": 181}]}


def test_the_history_is_read_a_line_at_a_time(tmp_path):
    """A relay start reads every transcript from its first byte; holding
    each one's lines in a list put the largest file in memory whole (363 MB
    on a real Mac, 2026-12-03 review)."""
    import tracemalloc
    path = tmp_path / "projects" / "-garden" / "big.jsonl"
    path.parent.mkdir(parents=True)
    row = json.dumps({"type": "user", "timestamp": STAMP,
                      "message": {"role": "user", "content": "x" * 2000}}) + "\n"
    path.write_text(row * 3000)
    tracemalloc.start()
    try:
        facts = dashboard.conversation_activity(now=NOW)
        _now, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert facts["all_sessions"] == 1
    assert peak < 1024 * 1024, "peak %d bytes for a %d-byte transcript" % (
        peak, path.stat().st_size)


def test_reading_a_file_that_is_gone_never_raises():
    """With ``each`` set, the error path read a name the vanished file had
    never let it assign (review 2026-12-20)."""
    seen = []
    assert dashboard._read_appended("/no/such/file", 0, each=lambda *a: seen.append(a)) == ([], 0, False)
    assert dashboard._read_appended("/no/such/file", 7) == ([], 7, False)
    assert seen == []


def _old_line(**changes):
    return dict({"type": "user", "timestamp": "2026-10-20T10:00:00.123Z", "sessionId": "s1",
                 "message": {"role": "user", "content": "hello"}}, **changes)


def _followed(tmp_path, monkeypatch, rows, parse_all):
    """A transcript's state, with the short cut or with every line parsed;
    and how many lines were parsed."""
    path = write(tmp_path / "projects" / "-garden" / "s1.jsonl", rows)
    dashboard._CONVERSATION_CACHE.clear()
    parsed = []
    with monkeypatch.context() as patch:
        if parse_all:
            patch.setattr(dashboard, "_already_counted", lambda *a: False)
        patch.setattr(dashboard, "_json_object", lambda line: parsed.append(line) or json.loads(line))
        state = dict(dashboard._conversation_file(str(path), "claude", "s1", NOW))
    for stamp in ("mtime", "identity"):         # the file's own, written anew each time
        del state[stamp]
    return state, len(parsed)


def test_an_old_line_that_adds_nothing_is_not_parsed(tmp_path, monkeypatch):
    """The first count after each relay start parsed every line ever
    written: 32 seconds of a whole processor (2026-12-31 review)."""
    rows = [_old_line() for _ in range(200)]
    short, parsed = _followed(tmp_path, monkeypatch, rows, False)
    assert parsed == 1 and short["days"] == {"2026-10-20"}


@pytest.mark.parametrize("line", [
    _old_line(sessionId="s2"),                                      # a new id
    _old_line(timestamp="2026-10-21T10:00:00Z"),                    # a new day
    _old_line(timestamp="2026-10-21T01:00:00+02:00"),               # another form
    _old_line(timestamp=STAMP),                                     # still in the window
    _old_line(timestamp="2030-01-01T00:00:00Z"),                    # a clock gone wrong
    _old_line(message={"id": "m", "role": "assistant", "content": "x",
                       "usage": {"output_tokens": 7}}),             # the first count
    _old_line(timestamp=None), _old_line(timestamp=5),
    _old_line(snapshot={"timestamp": "2026-10-20T10:00:00Z"}, timestamp=STAMP),
    _old_line(message={"role": "user", "content": '{"timestamp":"2026-10-20T10:00:00Z"}'}, timestamp=STAMP),
])
def test_the_short_cut_counts_what_parsing_every_line_counts(tmp_path, monkeypatch, line):
    rows = [_old_line(), _old_line(), line, _old_line(sessionId=line["sessionId"])]
    short, _ = _followed(tmp_path, monkeypatch, rows, False)
    whole, _ = _followed(tmp_path, monkeypatch, rows, True)
    assert short == whole


def test_the_running_token_total_survives_the_short_cut(tmp_path):
    old = "2026-10-20T10:00:00Z"
    path = codex(tmp_path, outputs=(20, 45), stamp=old)
    with open(path, "a") as handle:
        for row in ({"type": "response_item", "timestamp": STAMP, "payload": {
                        "type": "message", "role": "user", "content": [{"type": "input_text", "text": "Go"}]}},
                    {"type": "event_msg", "timestamp": STAMP, "payload": {
                        "type": "token_count", "info": {"total_token_usage": {"output_tokens": 60}}}}):
            handle.write(json.dumps(row) + "\n")
    assert dashboard.conversation_activity(now=NOW)["usage"][0]["today_output"] == 15
