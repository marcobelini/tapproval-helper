# -*- coding: utf-8 -*-
"""The hook: its contract with Claude Code, its decisions, and the cards it makes.

Moved verbatim from test_claude_risk_classifier.py (2026-12-18); the
shared helpers and fixtures are in tests_common.py.
"""
# ruff: noqa: F403, F405
from tests_common import *


class TestWristCard:
    """The watch-face contract: it has to be readable in one glance."""

    SAMPLES = [
        ("Bash", {"command": "rm -rf /home/user/project/build"}),
        ("Bash", {"command": "git push --force origin main"}),
        ("Bash", {"command": "x" * 500}),
        ("Bash", {"command": "sqlcmd -S db-prod-01 -Q \"" + "A" * 300 + "\""}),
        ("Write", {"file_path": "//fileserver-01/shared/A Very Long File Name Indeed.py"}),
        ("Edit", {"file_path": "app/handlers.py"}),
        ("mcp__github__create_pull_request", {"title": "y" * 200}),
        ("SomeFutureTool", {"blob": "z" * 200}),
    ]

    @pytest.mark.parametrize("tool,tool_input", SAMPLES)
    def test_headline_and_detail_respect_limits(self, tool, tool_input):
        card = crc.wrist_card(tool, tool_input, Risk.HIGH,
                              headline_chars=40, detail_chars=80)
        assert len(card["headline"]) <= 40
        assert len(card["detail"]) <= 80
        assert card["tier"] == "HIGH"

    @pytest.mark.parametrize("tool,tool_input", SAMPLES)
    def test_headline_is_never_empty(self, tool, tool_input):
        card = crc.wrist_card(tool, tool_input, Risk.MEDIUM)
        assert card["headline"].strip()

    def test_headline_has_no_newlines(self):
        # The headline is one line (it is also the notification's text);
        # the command keeps its own lines (owner, 2026-10-16).
        card = crc.wrist_card("Bash", {"command": "line one\nline two\nline three"}, Risk.LOW)
        assert "\n" not in card["headline"]
        assert card["detail"] == "line one\nline two\nline three"

    def test_rm_headline_is_human_readable(self):
        card = crc.wrist_card("Bash", {"command": "rm -rf build"}, Risk.HIGH)
        assert card["headline"].startswith("Delete build")

    def test_chained_command_headline_shows_remaining_count(self):
        card = crc.wrist_card("Bash", {"command": "ls && rm -rf build && echo ok"}, Risk.HIGH)
        assert "+2 more" in card["headline"]

    def test_write_headline_uses_the_basename(self):
        card = crc.wrist_card("Write", {"file_path": "/a/very/long/path/to/Report.py"}, Risk.MEDIUM)
        assert card["headline"] == "Write Report.py"

    def test_custom_limits_are_honoured(self):
        card = crc.wrist_card("Bash", {"command": "y" * 200}, Risk.LOW,
                              headline_chars=12, detail_chars=20)
        assert len(card["headline"]) <= 12
        assert len(card["detail"]) <= 20


class TestCardFacts:
    """A card for a tool the builder does not know answers one sentence —
    Claude wants to DO WHAT to WHAT THING — in words, never in JSON."""

    DESIGN = {"method": "finalize_plan",
              "projectId": "80b7c22c-6e00-401b-a786-e261a2fed502",
              "localDir": "./ds-bundle",
              "writes": ["components/**", "tokens/**", "fonts/**",
                         "_vendor/**", "styles.css"],
              "deletes": []}

    def test_headline_is_the_verb_phrase_not_the_tool(self):
        card = crc.wrist_card("DesignSync", self.DESIGN, Risk.MEDIUM)
        assert card["headline"] == "DesignSync · finalize plan"

    def test_facts_name_the_target_without_json(self):
        card = crc.wrist_card("DesignSync", self.DESIGN, Risk.MEDIUM)
        labels = [label for label, _ in card["facts"]]
        assert labels == ["project", "local dir", "writes"]
        assert card["facts"][0][1].startswith("80b7c22c")
        assert card["facts"][2][1] == "5 items"
        for char in "{}\"":
            assert char not in card["detail"]
        assert "project 80b7c22c" in card["detail"]

    def test_the_action_key_is_not_repeated_as_a_fact(self):
        card = crc.wrist_card("DesignSync", self.DESIGN, Risk.MEDIUM)
        assert "method" not in [label for label, _ in card["facts"]]

    def test_mcp_call_reads_as_server_and_action(self):
        card = crc.wrist_card("mcp__github__merge_pull_request",
                              {"owner": "acme", "repo": "platform",
                               "pull_number": 142, "merge_method": "squash"},
                              Risk.HIGH)
        assert card["headline"] == "Merge pull request · github"
        assert card["facts"][:3] == [["owner", "acme"], ["repo", "platform"],
                                     ["pull number", "142"]]

    def test_an_action_argument_joins_the_headline(self):
        card = crc.wrist_card("mcp__wordpress__content_authoring",
                              {"action": "posts.create", "site_id": 7,
                               "title": "Launch"}, Risk.HIGH)
        assert card["headline"] == "Content authoring · posts.create · wordpress"
        assert ["title", "Launch"] in card["facts"]

    def test_nested_input_collapses_to_counts(self):
        card = crc.wrist_card("SomeFutureTool",
                              {"payload": {"a": 1, "b": 2}, "rows": [1, 2, 3, 4],
                               "flag": True, "empty": None}, Risk.MEDIUM)
        assert card["facts"] == [["payload", "2 fields"], ["rows", "4 items"],
                                 ["flag", "yes"]]

    def test_a_path_keeps_its_tail(self):
        long_path = "/Users/someone/Developer/very/deep/tree/src/api/handlers.py"
        value = crc._fact_value(long_path, 24)
        assert value.startswith("…") and value.endswith("handlers.py")
        assert len(value) <= 24

    def test_values_arrive_whole(self):
        """2026-10-15: "Text should not be cut off in cards". At 32
        characters the project id lost its middle and a path its head —
        the very part a person checks before tapping Allow."""
        path = "/Users/someone/Developer/very/deep/tree/src/api/handlers.py"
        card = crc.wrist_card("SomeFutureTool",
                              {"projectId": self.DESIGN["projectId"],
                               "path": path,
                               "title": "Rename every widget in the "
                                        "design system to its new name"},
                              Risk.MEDIUM)
        assert card["facts"] == [
            ["project", self.DESIGN["projectId"]], ["path", path],
            ["title", "Rename every widget in the design system to its "
                      "new name"]]

    def test_the_longest_facts_still_fit_the_relays_body(self):
        huge = {key: "x" * 5000 for key in ("project", "path", "title")}
        card = crc.wrist_card("SomeFutureTool", huge, Risk.MEDIUM)
        assert all(len(v) == crc.FACT_CHARS for _, v in card["facts"])
        assert len(json.dumps(card).encode()) < watch_relay.MAX_BODY / 4

    @pytest.mark.private_layout
    def test_every_answer_is_a_target_a_finger_can_hit(self):
        """Design change 2 (the owner, 2026-10-16): one table of answer
        heights, 44 pt in the thread (since its answers follow the card in
        the thread's scroll, C3, 2026-10-21) and on the card's own screen. A minHeight typed
        as a bare number beside an answer is how "Always allow" ended up
        22 pt tall."""
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "WatchApp", "Tapproval", "Cards.swift")
        if not os.path.isfile(path):
            pytest.skip("no watch app in this layout")
        source = open(path, encoding="utf-8").read()
        table = re.search(r"enum AnswerTarget \{(.*?)\n\}", source, re.S).group(1)
        assert "static let thread: CGFloat = 44" in table
        assert "static let screen: CGFloat = 44" in table
        answers = source[source.index("struct DecisionButtons"):source.index("struct PlanEditsField")]
        heights = re.findall(r"minHeight: ([^)\n]+)", answers)
        assert heights, "no answer heights found"
        for height in heights:
            assert "AnswerTarget" in height, "an answer's height is a bare number: %s" % height
        assert answers.count("AnswerTarget.secondaryGap") == 2, \
            "No, keep planning and Always allow each sit a gap below the coloured answers"

    @pytest.mark.private_layout
    def test_a_drag_over_a_waiting_cards_answers_never_answers(self):
        """The guard the pinned bar had moves with the answers into the
        thread: a slow drag across "Yes" once approved a plan (2026-10-16)."""
        session = Path(__file__).with_name("WatchApp").joinpath(
            "Tapproval", "SessionDetail.swift").read_text()
        body = session[session.index("private func inlineAnswers"):]
        body = body[:body.index("\n    }\n")]
        for guard in (".allowsHitTesting(!dragging)", ".environment(\\.footDrag, footDrag)",
                      "footDrag.move()", "footDrag.lift()"):
            assert guard in body, guard

    @pytest.mark.private_layout
    def test_a_send_tapped_too_soon_buzzes_instead_of_going_quietly(self):
        """Proceed, Reply and Ask beside ignore a tap for a moment after a
        session's last card leaves. The tap went in silence and looked
        sent; each now buzzes "try again" (2026-11-22 review, the owner's
        choice)."""
        session = Path(__file__).with_name("WatchApp").joinpath(
            "Tapproval", "SessionDetail.swift").read_text()
        guards = re.findall(r"guard Self\.sendCounts\(cardsLeftAt: cardsLeftAt\) else \{([^}]*)\}",
                            session)
        assert len(guards) == 3, guards
        assert all("tooSoon()" in body for body in guards), guards
        body = session[session.index("static func tooSoon()"):]
        assert ".play(.retry)" in body[:body.index("\n    }\n")]

    @pytest.mark.private_layout
    def test_facts_wrap_on_the_card_screen_and_in_the_thread(self):
        """Wrapped on the card's own screen since 2026-10-15, and in the
        thread since 2026-10-16, where each was one line cut in the
        middle: no fact is cut anywhere a card is read."""
        swift = Path(__file__).with_name("WatchApp").joinpath(
            "Tapproval", "Cards.swift").read_text()
        assert "FactLines(facts: facts, size: 15)" in swift
        assert "FactLines(facts: facts, size: 13)" in swift
        body = swift[swift.index("struct FactLines"):swift.index("struct CardDetail")]
        assert ".lineLimit(" not in body and ".truncationMode(" not in body
        assert ".fixedSize(horizontal: false, vertical: true)" in body

    @pytest.mark.private_layout
    def test_a_waiting_card_is_drawn_once_and_whole_in_its_thread(self):
        """The owner's wrist photos of build 165 (2026-10-16): inside a
        session a waiting card's words were drawn twice and cut. Since C1
        + C3 (2026-10-21) the card is one thing in the thread: its words
        once, whole, and its answers directly under them; nothing pinned
        to the glass draws it again."""
        root = Path(__file__).with_name("WatchApp").joinpath("Tapproval")
        session = root.joinpath("SessionDetail.swift").read_text()
        cards = root.joinpath("Cards.swift").read_text()
        assert "struct CardAnswerBar" not in session, "the pinned answer bar is back"
        loop = session[session.index("ForEach(Self.threadCards(waiting: waiting))"):]
        loop = loop[:loop.index('Color.clear.frame(height: 1).id("bottom")')]
        assert loop.count("waitingCard(card, foot: foot)") == 1 and "CardRow(" not in loop
        card = session[session.index("private func waitingCard("):]
        card = card[:card.index("\n    }\n")]
        assert card.count("CardRow(card: card)") == 1
        assert card.index("CardRow(card: card)") < card.index("inlineAnswers(card)"), \
            "the answers are not under the card's words"
        assert "chevron.right" not in loop + card, "the chevron is back beside the card (C2)"
        foot = session[session.index("switch foot {"):]
        foot = foot[:foot.index("case .sends")]
        assert "case .answers: EmptyView()" in foot
        row = cards[cards.index("struct CardRow"):cards.index("struct CardAnswerControls")]
        assert "card.drawnHeadline" in row and "card.approvalHeading" in row, \
            "the thread's card lost its question or descriptive approval heading"
        assert ".lineLimit(" not in row and ".truncationMode(" not in row, \
            "the thread's card cuts its words"
        facts = cards[cards.index("struct FactLines"):cards.index("struct CardDetail")]
        assert ".lineLimit(" not in facts and ".truncationMode(" not in facts, \
            "a card's facts are cut"

    @pytest.mark.private_layout
    def test_an_answer_is_never_cut_where_it_is_chosen(self):
        """#580 made the answer rows wrap, and the multi-select rewrite the
        same evening dropped it unnoticed: in a thread's foot the plan's two
        Yes rows were back to "Yes, and use a…" (owner, 2026-10-16). An
        option's text must grow downwards, never be clipped."""
        swift = Path(__file__).with_name("WatchApp").joinpath(
            "Tapproval", "Cards.swift").read_text()
        option = swift[swift.index("Text(shown.label)"):]
        option = option[:option.index(".frame(maxWidth")]
        assert ".fixedSize(horizontal: false, vertical: true)" in option
        assert ".lineLimit(" not in option and ".truncationMode(" not in option

    @pytest.mark.private_layout
    def test_the_starting_rows_state_line_wraps_rather_than_cuts(self):
        """#672: a session asked for from the wrist shows "Starting · project",
        then "Check <computer> · project". One line read "Check Marco's M…"
        on 40 mm and lost the project on 49 mm; two still cut the project
        on 40 mm at XXL. It takes the lines it needs."""
        swift = Path(__file__).with_name("WatchApp").joinpath(
            "Tapproval", "Sessions.swift").read_text()
        row = swift[swift.index("struct StartingRow"):swift.index("struct DemoStrip")]
        note = row[row.index("Text(RelayModel.startingNote("):]
        note = note[:note.index("\n                }")]
        assert ".fixedSize(horizontal: false, vertical: true)" in note
        assert ".lineLimit(" not in note and ".truncationMode(" not in note

    @pytest.mark.private_layout
    def test_the_starting_rows_title_wraps_like_the_row_it_becomes(self):
        """#672: a session asked for from the wrist shows the wearer's ask
        as its title, held to one line: "What folder a…" on 40 mm. The
        real row it turns into has allowed three lines since 2026-10-12;
        the starting row allows the same."""
        swift = Path(__file__).with_name("WatchApp").joinpath(
            "Tapproval", "Sessions.swift").read_text()
        row = swift[swift.index("struct StartingRow"):swift.index("struct DemoStrip")]
        title = row[row.index("Text(starting.text)"):]
        title = title[:title.index(".frame(maxWidth")]
        assert ".lineLimit(3)" in title
        assert ".fixedSize(horizontal: false, vertical: true)" in title

    @pytest.mark.private_layout
    def test_the_activity_row_carries_no_count_beside_its_name(self):
        """Settings' Activity row read "Acti…" beside today's count on
        40 mm, at normal text and at XXL (2026-11-06). The count is the
        first thing on the screen the row opens; the row says only its
        name."""
        swift = Path(__file__).with_name("WatchApp").joinpath(
            "Tapproval", "SettingsScreens.swift").read_text()
        row = swift[swift.index('navRow("Activity"'):]
        row = row[:row.index("to: .activity)")]
        assert "count" not in row and "decisions_needed" not in row

    @pytest.mark.private_layout
    def test_recommended_has_a_line_of_its_own_in_an_answer_row(self):
        """The 2.0 screen test (2026-10-17): on 40 mm at XXL "Keep both
        (Recommended)" broke as "(Recommende / d)", one word wider than its
        row. The row shows the label, and "Recommended" on a smaller line
        of its own, where it fits whole; the answer sent is unchanged."""
        swift = Path(__file__).with_name("WatchApp").joinpath(
            "Tapproval", "Cards.swift").read_text()
        rows = swift[swift.index("struct QuestionOptionButtons"):swift.index("struct CardAnswerControls")]
        assert "Text(option)" not in rows, "an option row draws Claude's words raw"
        assert "Self.shownOption(option)" in rows
        assert 'Text("Recommended")' in rows
        assert "send(option)" in rows, "the answer sent must be the option as it came"

    @pytest.mark.private_layout
    def test_the_install_sentence_is_not_drawn_like_a_button(self):
        """Design review, proposal 11b (2026-12-13): the first screen's
        install sentence was in the accent, the colour of the tappable "See a
        demo" just above it, so it read as a second button. It is white on
        a code chip; "See a demo" keeps the accent and its place."""
        swift = Path(__file__).with_name("WatchApp").joinpath(
            "Tapproval", "Theme.swift").read_text()
        view = swift[swift.index("if let setupInstruction {"):]
        view = view[:view.index("// First setup: the step stays")]
        assert "wtAccent" not in view, "the sentence is in the accent colour, like a button"
        assert ".background(" in view, "the sentence sits on a code chip"
        demo = swift[swift.index('Button("See a demo"'):]
        assert "Color.wtAccent" in demo[:demo.index("}")]

    @pytest.mark.private_layout
    def test_the_tier_badge_on_the_card_screen_is_never_cut_or_wrapped(self):
        """#622: on a 40 mm face at XXL the card screen's capsule read
        "QUESTIO / N". The list's tier has been held to one line since
        2026-09-24; the card screen's badge must be too, and the heading
        chip and the "↓ Answers" jump give way instead — each to a line of
        its own, so that two unbreakable chips never share a row they
        cannot both fit."""
        swift = Path(__file__).with_name("WatchApp").joinpath(
            "Tapproval", "Cards.swift").read_text()
        detail = swift[swift.index("struct CardDetail"):]
        # Every card's risk is drawn by RiskMark since the design review's
        # proposal 5 (2026-12-13); the card screen's badge is one, so the
        # one-line, uncut rule is held there.
        badge = detail[detail.index("private var badge: some View"):]
        badge = badge[:badge.index("}")]
        assert "RiskMark(card: card)" in badge
        mark = swift[swift.index("struct RiskMark"):]
        mark = mark[:mark.index(".accessibilityElement(")]
        assert ".lineLimit(1)" in mark
        assert ".fixedSize()" in mark
        header = detail[detail.index("ViewThatFits(in: .horizontal)"):]
        header = header[:header.index("placeLine")]
        # Three ways to lay the row out: all on one line, the chip on its
        # own line, and the jump on its own line too.
        assert header.count("badge\n") == 3
        assert header.count("jumpButton(proxy)") == 3

    @pytest.mark.private_layout
    def test_permission_cards_keep_full_text_above_persistent_answers(self):
        """Owner's 2026-12-07 layout: all faces retain the exact request,
        with binary answers outside its scroll. Plans keep their own flow.
        Native UI tests check geometry and actual taps at XXL."""
        swift = Path(__file__).with_name("WatchApp").joinpath(
            "Tapproval", "Cards.swift").read_text()
        detail = swift[swift.index("private struct PermissionCardDetail"):swift.index("struct CardDetail:")]
        assert '.safeAreaInset(edge: .bottom' in detail
        assert 'Text(presentation.raw)' in detail
        assert '.lineLimit(' not in detail
        assert 'card.keepsApprovalDetailsOpen' in detail
        assert '!card.isQuestion && !card.isHandoff && card.planSource == nil' in swift

    def test_short_string_lists_are_spelled_out(self):
        assert crc._fact_value(["a", "b"], 32) == "a, b"
        assert crc._fact_value([], 32) == "none"

    def test_labels_are_words(self):
        assert crc._humanise_key("projectId") == "project"
        assert crc._humanise_key("file_path") == "file"
        assert crc._humanise_key("pull_number") == "pull number"
        assert crc._humanise_key("id") == "id"

    def test_facts_are_never_a_single_hidden_field(self):
        card = crc.wrist_card("mcp__db__run", {"host": "db-prod-01",
                                               "table": "users",
                                               "query": "DELETE FROM users"},
                              Risk.CRITICAL)
        assert ["host", "db-prod-01"] in card["facts"]
        assert ["table", "users"] in card["facts"]

    def test_commands_carry_readable_presentation_facts(self):
        card = crc.wrist_card("Bash", {"command": "ls"}, Risk.SAFE)
        assert card["facts"] == [["Approval", "command"], ["Action", "List files?"], ["Command", "ls"]]


class TestDecide:
    DEFAULT = dict(crc.DEFAULT_POLICY)

    QUIET = dict(crc.DEFAULT_POLICY, auto_allow_at_or_below="LOW")

    @pytest.mark.parametrize("risk,expected", [
        (Risk.SAFE, "allow"),
        (Risk.LOW, "allow"),
        (Risk.MEDIUM, "escalate"),
        (Risk.HIGH, "escalate"),
        (Risk.CRITICAL, "escalate"),
    ])
    def test_default_policy(self, risk, expected):
        """With --quiet on, the boring tiers are handled for you."""
        decision, _ = crc.decide(risk, self.QUIET)
        assert decision == expected

    def test_critical_can_be_configured_to_deny(self):
        policy = dict(self.DEFAULT, critical_action="deny")
        decision, _ = crc.decide(Risk.CRITICAL, policy)
        assert decision == "deny"

    def test_threshold_can_be_raised(self):
        policy = dict(self.DEFAULT, auto_allow_at_or_below="MEDIUM")
        assert crc.decide(Risk.MEDIUM, policy)[0] == "allow"
        assert crc.decide(Risk.HIGH, policy)[0] == "escalate"

    def test_critical_is_never_auto_allowed_even_at_max_threshold(self):
        policy = dict(self.DEFAULT, auto_allow_at_or_below="CRITICAL")
        assert crc.decide(Risk.CRITICAL, policy)[0] != "allow"

    def test_nothing_is_auto_allowed_by_default(self):
        """The classifier labels; it does not decide unless asked to."""
        for risk in (Risk.SAFE, Risk.LOW, Risk.MEDIUM, Risk.CRITICAL):
            assert crc.decide(risk, crc.DEFAULT_POLICY)[0] == "escalate"

    def test_invalid_threshold_fails_closed(self):
        policy = dict(self.DEFAULT, auto_allow_at_or_below="NONSENSE")
        # An unreadable setting must fail closed, never widen what is allowed.
        assert crc.decide(Risk.LOW, policy)[0] == "escalate"
        assert crc.decide(Risk.MEDIUM, policy)[0] == "escalate"


class TestLoadPolicy:
    def test_defaults_to_shadow_mode(self):
        assert crc.load_policy(env={})["mode"] == "shadow"

    def test_env_overrides_mode(self):
        assert crc.load_policy(env={"CLAUDE_RISK_MODE": "enforce"})["mode"] == "enforce"

    def test_config_file_is_merged(self, tmp_path):
        config = tmp_path / "policy.json"
        config.write_text(json.dumps({"auto_allow_at_or_below": "MEDIUM"}), encoding="utf-8")
        policy = crc.load_policy(env={"CLAUDE_RISK_CONFIG": str(config)})
        assert policy["auto_allow_at_or_below"] == "MEDIUM"
        assert policy["mode"] == "shadow"

    def test_broken_config_file_does_not_raise(self, tmp_path, capsys):
        config = tmp_path / "policy.json"
        config.write_text("{not json", encoding="utf-8")
        policy = crc.load_policy(env={"CLAUDE_RISK_CONFIG": str(config)})
        assert policy["mode"] == "shadow"
        assert "bad config" in capsys.readouterr().err


class TestBuildResponse:
    def test_shadow_mode_never_changes_behaviour(self, tmp_path):
        policy = dict(crc.DEFAULT_POLICY, mode="shadow", auto_allow_at_or_below="LOW",
                      audit_log=str(tmp_path / "a.jsonl"))
        event = {"tool_name": "Bash", "tool_input": {"command": "ls -la"}}
        response, audit, _ = crc.build_response(event, policy)
        assert _behavior(response) == "escalate"
        # ...but the classification is still recorded, which is the point.
        assert audit["decision"] == "allow"
        assert audit["tier"] == "SAFE"
        assert audit["mode"] == "shadow"

    def test_enforce_mode_acts_on_the_classification(self, tmp_path):
        policy = dict(crc.DEFAULT_POLICY, mode="enforce", auto_allow_at_or_below="LOW",
                      audit_log=str(tmp_path / "a.jsonl"))
        event = {"tool_name": "Bash", "tool_input": {"command": "ls -la"}}
        response, audit, _ = crc.build_response(event, policy)
        assert _behavior(response) == "allow"
        assert audit["effective"] == "allow"

    def test_response_names_the_hook_event(self, tmp_path):
        policy = dict(crc.DEFAULT_POLICY, audit_log=str(tmp_path / "a.jsonl"))
        response, _, _ = crc.build_response({"tool_name": "Read", "tool_input": {}}, policy)
        assert response["hookSpecificOutput"]["hookEventName"] == "PermissionRequest"


class TestAuditLog:
    def test_write_then_read_round_trip(self, tmp_path):
        policy = dict(crc.DEFAULT_POLICY, audit_log=str(tmp_path / "sub" / "audit.jsonl"))
        crc.write_audit({"tier": "SAFE", "decision": "allow"}, policy)
        crc.write_audit({"tier": "HIGH", "decision": "escalate"}, policy)
        entries = crc.read_audit(policy)
        assert [e["tier"] for e in entries] == ["SAFE", "HIGH"]

    def test_a_lone_surrogate_in_the_command_cannot_raise(self, tmp_path):
        """"Never raises" caught OSError only: a lone surrogate in a command
        string made json.dumps(ensure_ascii=False) + a UTF-8 write raise
        UnicodeEncodeError out of write_audit, into run_hook's outer except,
        which replaced a verdict the watch had already given with the
        fallback (2026-10-25 review)."""
        policy = dict(crc.DEFAULT_POLICY, audit_log=str(tmp_path / "audit.jsonl"))
        crc.write_audit({"tier": "HIGH", "command": "echo \ud800"}, policy)
        entries = crc.read_audit(policy)
        assert len(entries) == 1 and entries[0]["tier"] == "HIGH"

    def test_a_failure_of_any_kind_is_said_not_raised(self, tmp_path, monkeypatch, capsys):
        policy = dict(crc.DEFAULT_POLICY, audit_log=str(tmp_path / "audit.jsonl"))

        def broken(*args, **kwargs):
            raise ValueError("no")
        monkeypatch.setattr(crc.json, "dumps", broken)
        crc.write_audit({"tier": "HIGH"}, policy)
        assert "cannot write audit log" in capsys.readouterr().err

    def test_missing_log_reads_as_empty(self, tmp_path):
        policy = dict(crc.DEFAULT_POLICY, audit_log=str(tmp_path / "nope.jsonl"))
        assert crc.read_audit(policy) == []

    def test_corrupt_lines_are_skipped(self, tmp_path):
        path = tmp_path / "audit.jsonl"
        path.write_text('{"tier": "SAFE"}\nnot json\n{"tier": "HIGH"}\n', encoding="utf-8")
        entries = crc.read_audit(dict(crc.DEFAULT_POLICY, audit_log=str(path)))
        assert [e["tier"] for e in entries] == ["SAFE", "HIGH"]


class TestHookContract:
    """End-to-end: the stdin/stdout contract Claude Code actually depends on."""

    def _run(self, payload, env=None):
        environment = dict(os.environ)
        environment.pop("CLAUDE_RISK_MODE", None)
        environment.pop("CLAUDE_RISK_CONFIG", None)
        environment.pop("CLAUDE_RISK_RELAY", None)
        environment.update(env or {})
        return subprocess.run(
            [sys.executable, os.path.join(os.path.dirname(__file__) or ".",
                                          "ClaudeRiskClassifier.py")],
            input=payload, capture_output=True, text=True, env=environment, timeout=30,
        )

    def test_stdout_contains_only_json(self, tmp_path):
        event = {"session_id": "s", "tool_name": "Bash",
                 "tool_input": {"command": "ls -la"}, "cwd": str(tmp_path)}
        result = self._run(json.dumps(event),
                           {"CLAUDE_RISK_AUDIT_LOG": str(tmp_path / "a.jsonl")})
        assert result.returncode == 0
        parsed = json.loads(result.stdout)
        assert parsed["hookSpecificOutput"]["hookEventName"] == "PermissionRequest"

    def test_enforce_mode_allows_a_safe_command(self, tmp_path):
        event = {"tool_name": "Bash", "tool_input": {"command": "git status"}}
        result = self._run(json.dumps(event), {
            "CLAUDE_RISK_MODE": "enforce",
            "CLAUDE_RISK_AUTO_ALLOW": "LOW",
            "CLAUDE_RISK_AUDIT_LOG": str(tmp_path / "a.jsonl"),
        })
        assert _behavior(json.loads(result.stdout)) == "allow"

    def test_enforce_mode_escalates_a_dangerous_command(self, tmp_path):
        event = {"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}
        result = self._run(json.dumps(event), {
            "CLAUDE_RISK_MODE": "enforce",
            "CLAUDE_RISK_AUDIT_LOG": str(tmp_path / "a.jsonl"),
        })
        assert _behavior(json.loads(result.stdout)) == "escalate"

    @pytest.mark.parametrize("payload", ["", "   ", "not json", "[]", "null", '{"tool_name":'])
    def test_malformed_input_fails_closed_to_the_human(self, payload, tmp_path):
        result = self._run(payload, {"CLAUDE_RISK_AUDIT_LOG": str(tmp_path / "a.jsonl")})
        assert result.returncode == 0
        decision = _behavior(json.loads(result.stdout))
        assert decision == "escalate"

    def test_unwritable_audit_log_still_returns_a_decision(self, tmp_path):
        """An audit-log failure must never take the session down."""
        blocker = tmp_path / "blocker"
        blocker.write_text("i am a file, not a directory", encoding="utf-8")
        event = {"tool_name": "Bash", "tool_input": {"command": "ls"}}
        result = self._run(json.dumps(event),
                           {"CLAUDE_RISK_AUDIT_LOG": str(blocker / "audit.jsonl")})
        assert result.returncode == 0
        assert _behavior(json.loads(result.stdout))


class TestPipeHandling:
    """`--report | head` and quitting `less` early must not raise."""

    def test_truncated_pipe_exits_cleanly(self, tmp_path):
        log = tmp_path / "audit.jsonl"
        log.write_text("".join(
            '{"ts": "2026-08-14T10:00:00+00:00", "tier": "SAFE", '
            '"decision": "allow", "tool": "Read", "headline": "x"}\n'
            for _ in range(50)), encoding="utf-8")
        env = dict(os.environ,
                   CLAUDE_RISK_AUDIT_LOG=str(log),
                   CLAUDE_SETTINGS_PATH=str(tmp_path / "settings.json"))
        script = os.path.join(os.path.dirname(__file__) or ".", "ClaudeRiskClassifier.py")
        producer = subprocess.Popen([sys.executable, script, "--report"],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        head = subprocess.Popen(["head", "-2"], stdin=producer.stdout,
                                stdout=subprocess.PIPE, text=True)
        producer.stdout.close()
        head.communicate()
        producer.wait(timeout=30)
        assert producer.returncode == 0
        assert b"BrokenPipeError" not in producer.stderr.read()


class TestCommandHealthCheck:
    """settings.json can name an interpreter that later disappears. A hook
    that cannot start fails silently, so --status has to catch it."""

    def test_healthy_command_reports_no_problems(self):
        assert crc.check_command(crc._hook_command()) == []

    def test_missing_interpreter_is_reported(self, tmp_path):
        script = tmp_path / "s.py"
        script.write_text("", encoding="utf-8")
        problems = crc.check_command("/Applications/Gone.app/bin/python3 %s" % script)
        assert any("interpreter no longer exists" in p for p in problems)

    def test_missing_script_is_reported(self):
        problems = crc.check_command("%s /nowhere/ClaudeRiskClassifier.py" % sys.executable)
        assert any("script no longer exists" in p for p in problems)

    def test_bare_interpreter_not_on_path_is_reported(self, tmp_path):
        script = tmp_path / "s.py"
        script.write_text("", encoding="utf-8")
        problems = crc.check_command("python9nonexistent %s" % script)
        assert any("not on PATH" in p for p in problems)

    def test_quoted_paths_with_spaces_are_handled(self, tmp_path):
        folder = tmp_path / "My Developer"
        folder.mkdir()
        script = folder / "s.py"
        script.write_text("", encoding="utf-8")
        assert crc.check_command("%s '%s'" % (sys.executable, script)) == []

    def test_unparseable_command_is_reported(self):
        assert crc.check_command("'unbalanced") == ["the command in settings.json cannot be parsed"]

    def test_empty_command_is_reported(self):
        assert crc.check_command("") == ["the command in settings.json is empty"]

    def test_status_surfaces_a_broken_install(self, tmp_path, monkeypatch, capsys):
        settings = tmp_path / "settings.json"
        settings.write_text(json.dumps({"hooks": {"PermissionRequest": [
            {"matcher": "*", "hooks": [{"type": "command",
             "command": "/gone/python3 /gone/ClaudeRiskClassifier.py"}]}]}}), encoding="utf-8")
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(settings))
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "a.jsonl"))
        crc.run_status()
        out = capsys.readouterr().out
        assert "BROKEN" in out
        assert "Re-run --install" in out

    def test_status_stays_quiet_when_healthy(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "settings.json"))
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "a.jsonl"))
        crc.run_install()
        capsys.readouterr()
        crc.run_status()
        assert "BROKEN" not in capsys.readouterr().out


class TestDescriptionHeadlines:
    """The wrist shows the same words as the phone: Claude's own description
    of the tool call, not the raw command."""

    def test_description_becomes_the_headline(self):
        card = crc.wrist_card(
            "Bash",
            {"command": "cd /x && for p in 1 2 3; do gh pr view $p; done",
             "description": "Check mergeability of every open PR"},
            Risk.MEDIUM, 64, 80)
        assert card["headline"] == "Check mergeability of every open PR"
        assert card["detail"].startswith("cd /x")

    def test_falls_back_to_the_command_without_one(self):
        card = crc.wrist_card("Bash", {"command": "rm -rf build"},
                              Risk.HIGH, 64, 80)
        assert "Delete" in card["headline"]

    def test_long_descriptions_and_commands_arrive_whole(self):
        # Not cut to fit the face (2026-10-15, owner: "Text should not be
        # cut off in cards"): the card screen scrolls and the list row
        # clamps itself. The command is what an Allow approves.
        command = "gh api repos/o/r/pulls --paginate --jq " + "'.[] | .x' " * 40
        card = crc.wrist_card(
            "Bash", {"command": command, "description": "y " * 100},
            Risk.LOW)
        assert card["headline"] == ("y " * 100).strip()
        assert card["detail"] == " ".join(command.split())

    def test_a_commands_line_breaks_survive(self):
        # A here-document read as one run-on line; its lines are what an
        # Allow approves (owner, 2026-10-16).
        command = "cat > notes.txt <<'EOF'\nfirst line\nsecond   line\nEOF"
        card = crc.wrist_card("Bash", {"command": command}, Risk.MEDIUM)
        assert card["detail"] == "cat > notes.txt <<'EOF'\nfirst line\nsecond line\nEOF"

    def test_blank_description_is_ignored(self):
        card = crc.wrist_card("Bash", {"command": "git push", "description": "   "},
                              Risk.HIGH, 64, 80)
        assert "git push" in card["headline"]

    def test_wrist_window_outlives_nothing_but_is_generous(self):
        assert crc.DEFAULT_POLICY["relay_wait"] >= 60
        assert crc.WATCH_HOOK_TIMEOUT > float(
            crc.WATCH_ENV["CLAUDE_RISK_RELAY_WAIT"])


class TestLabellerByDefault:
    """Measurement showed the deciding half auto-allowed ~5% of prompts
    while carrying all of the misjudgement risk. So it is opt-in now."""

    def test_an_unknown_command_can_never_be_waved_through(self):
        risk, rules = crc.classify_bash("some-tool-nobody-taught-us --force")
        assert "unknown-command" in rules
        assert crc.decide(risk, crc.DEFAULT_POLICY)[0] == "escalate"
        quiet = dict(crc.DEFAULT_POLICY, auto_allow_at_or_below="LOW")
        assert crc.decide(risk, quiet)[0] == "escalate"

    def test_tiers_still_label_the_card(self):
        """The half that earns its keep: risk visible at a glance."""
        assert crc.classify_bash("git push --force origin main")[0] == Risk.CRITICAL
        assert crc.classify_bash("rm -rf build")[0] == Risk.HIGH
        assert crc.classify_bash("gh pr view 1")[0] == Risk.SAFE

    def test_quiet_writes_the_opt_in_for_every_session(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "s.json"))
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "a.jsonl"))
        crc.run_install()
        capsys.readouterr()
        crc.run_quiet(True)
        data = json.loads((tmp_path / "s.json").read_text())
        assert data["env"]["CLAUDE_RISK_AUTO_ALLOW"] == "LOW"
        crc.run_quiet(False)
        data = json.loads((tmp_path / "s.json").read_text())
        assert "CLAUDE_RISK_AUTO_ALLOW" not in data.get("env", {})

    def test_the_environment_can_opt_in(self, monkeypatch):
        monkeypatch.setenv("CLAUDE_RISK_AUTO_ALLOW", "LOW")
        assert crc.load_policy()["auto_allow_at_or_below"] == "LOW"


class TestQuestionCards:
    """AskUserQuestion renders as the question with the phone's exact
    option labels, one reviewable form — and the wrist's answers go
    back as the terminal's do: the call allowed with ``answers`` filled in."""

    EVENT_INPUT = {"questions": [{
        "question": "Lige/ulige uger findes allerede — hvordan udvides?",
        "header": "Uger",
        "options": [
            {"label": "Samme knap på alle rækker", "description": "x"},
            {"label": "Del hele ugen i to", "description": "y"},
            {"label": "Kun \"skifter hver anden uge\"", "description": "z"},
        ],
        "multiSelect": False,
    }]}

    def test_card_carries_question_and_exact_labels(self):
        card = crc.wrist_card("AskUserQuestion", self.EVENT_INPUT,
                              Risk.MEDIUM, 64, 80)
        assert card["kind"] == "question"
        assert card["headline"].startswith("Lige/ulige uger findes allerede")
        assert card["options"] == [
            "Samme knap på alle rækker",
            "Del hele ugen i to",
            'Kun "skifter hver anden uge"',
        ]

    def test_a_question_carries_its_heading_and_every_explanation(self):
        # Claude gives each answer a line saying what it means, and the
        # question a heading; the helper dropped both, so the wrist offered
        # bare names (owner, 2026-10-16: no part of a question is cut).
        card = crc.wrist_card("AskUserQuestion", self.EVENT_INPUT,
                              Risk.MEDIUM, 64, 80)
        assert card["question_header"] == "Uger"
        assert card["option_details"] == ["x", "y", "z"]
        long = "This explains the choice at length. " * 20
        card = crc.wrist_card("AskUserQuestion", {"questions": [{
            "question": "Which?", "options": [
                {"label": "A", "description": long}, {"label": "B"}]}]},
            Risk.MEDIUM, 64, 80)
        assert card["option_details"] == [long.strip(), ""], "whole, and in step"
        assert "question_header" not in card
        bare = crc.wrist_card("AskUserQuestion", {"questions": [{
            "question": "Which?", "options": [{"label": "A"}, {"label": "B"}]}]},
            Risk.MEDIUM, 64, 80)
        assert "option_details" not in bare, "nothing to show, nothing sent"

    def test_a_questions_line_breaks_survive(self):
        card = crc.wrist_card("AskUserQuestion", {"questions": [{
            "question": "First line\nSecond   line\n\n\n\nThird",
            "options": [{"label": "A"}]}]}, Risk.MEDIUM, 64, 80)
        assert card["headline"] == "First line\nSecond line\n\nThird"

    def test_a_long_question_reaches_the_wrist_whole(self):
        # The question is the thing being answered: the phone shows all of
        # it, and a wrist that cut it at 128 characters asked for a choice
        # whose reasons had been dropped (2026-10-15, "The design…").
        question = " ".join(["Decision 1 of 4: the home screen has two doors"]
                            + ["and this sentence explains why both stay"] * 9
                            + ["Keep both colours?"])
        assert len(question) > 300
        card = crc.wrist_card("AskUserQuestion",
                              {"questions": [{"question": question}]},
                              Risk.MEDIUM, 64, 80)
        assert card["headline"] == question

    def test_a_runaway_question_is_still_capped(self):
        # Whole, but not unbounded: the headline also rides in the push
        # notification, which Apple caps at 4 KB.
        card = crc.wrist_card("AskUserQuestion",
                              {"questions": [{"question": "x " * 5000}]},
                              Risk.MEDIUM, 64, 80)
        assert len(card["headline"]) == crc.TEXT_CHARS
        assert card["headline"].endswith("…")

    def test_a_question_is_still_redacted(self):
        secret = "ghp_" + "a" * 40
        card = crc.wrist_card("AskUserQuestion",
                              {"questions": [{"question": "Use %s?" % secret}]},
                              Risk.MEDIUM, 64, 80)
        assert secret not in card["headline"]

    def test_malformed_questions_fail_soft(self):
        card = crc.wrist_card("AskUserQuestion", {"questions": "junk"},
                              Risk.MEDIUM, 64, 80)
        assert card["headline"] == "Your agent has a question"
        assert "options" not in card

    TWO_QUESTIONS = {"questions": [
        {"question": "Which library?", "header": "Library", "multiSelect": False,
         "options": [{"label": "date-fns", "description": "a"},
                     {"label": "Luxon", "description": "b"}]},
        {"question": "Which features?", "header": "Features", "multiSelect": True,
         "options": [{"label": "Parsing", "description": "c"},
                     {"label": "Time zones", "description": "d"},
                     {"label": "Formatting", "description": "e"}]},
    ]}

    @staticmethod
    def _run_hook(tool_input, port, tmp_path, monkeypatch, wait="10", agent=None):
        import io
        monkeypatch.setenv("CLAUDE_RISK_MODE", "enforce")
        monkeypatch.setenv("CLAUDE_RISK_RELAY", "http://127.0.0.1:%d" % port)
        monkeypatch.setenv("CLAUDE_RISK_RELAY_WAIT", wait)
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "a.jsonl"))
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH",
                           str(tmp_path / "user-settings.json"))
        monkeypatch.delenv("CLAUDE_RISK_CONFIG", raising=False)
        monkeypatch.delenv("CLAUDE_RISK_AUTO_ALLOW", raising=False)
        out = io.StringIO()
        crc.run_hook(stdin=io.StringIO(json.dumps(
            {"tool_name": "AskUserQuestion", "session_id": "s",
             "tool_input": tool_input})), stdout=out, agent=agent)
        return json.loads(out.getvalue())["hookSpecificOutput"]

    @staticmethod
    def _answer_in_turn(queue, labels, seen=None):
        """The wearer, answering each card as it arrives."""
        def wearer():
            answered = set()
            for label in labels:
                card = _wait_until(
                    lambda: [c for c in queue.pending() if c["id"] not in answered],
                    what="the next question's card")[0]
                if seen is not None:
                    seen.append(card)
                answered.add(card["id"])
                queue.decide(card["id"], "answer", answer=label)
        threading.Thread(target=wearer, daemon=True).start()

    def test_an_answer_is_given_as_the_terminal_gives_it(self, live_relay,
                                                         tmp_path, monkeypatch):
        """The terminal answers AskUserQuestion by running it with
        ``answers`` filled in (2.1.300: input schema ``answers``, keyed by
        the question's text), and Claude reads "Your questions have been
        answered". A deny whose reason was the label read to Claude as a
        refusal; an allow without updatedInput is dropped for a tool that
        needs the user (runHooks guard, #563)."""
        port, queue = live_relay
        self._answer_in_turn(queue, [json.dumps({"version": 1, "values": {"q0": "Del hele ugen i to"}})])
        result = self._run_hook(self.EVENT_INPUT, port, tmp_path, monkeypatch)
        assert _behavior(result) == "allow"
        updated = result["decision"]["updatedInput"]
        assert updated["questions"] == self.EVENT_INPUT["questions"], \
            "the shown fields go back unchanged, or Claude Code refuses the answer"
        assert updated["answers"] == {
            self.EVENT_INPUT["questions"][0]["question"]: "Del hele ugen i to"}

    def test_every_question_reaches_the_wrist(self, live_relay, tmp_path,
                                              monkeypatch):
        """2026-10-15: a call with two questions put only the first on the
        wrist, and Claude took one label for the whole answer."""
        port, queue = live_relay
        seen = []
        self._answer_in_turn(queue, [json.dumps({"version": 1, "values": {"q0": "Luxon", "q1": ["Time zones"]}})], seen)
        result = self._run_hook(self.TWO_QUESTIONS, port, tmp_path, monkeypatch)
        assert _behavior(result) == "allow"
        assert result["decision"]["updatedInput"]["answers"] == {
            "Which library?": "Luxon", "Which features?": ["Time zones"]}
        assert len(seen) == 1
        fields = seen[0]["interaction"]["fields"]
        assert [f["options"] for f in fields] == [
            ["date-fns", "Luxon"], ["Parsing", "Time zones", "Formatting"]]
        assert fields[0]["label"] == "Library\nWhich library?"
        assert fields[1]["label"] == "Features\nWhich features?"

    def test_a_question_left_unanswered_leaves_all_of_them_to_the_terminal(
            self, live_relay, tmp_path, monkeypatch):
        """Half an answer is not an answer: the terminal asks them all."""
        port, queue = live_relay
        self._answer_in_turn(queue, [json.dumps({"version": 1, "values": {"q0": "Luxon"}})])
        result = self._run_hook(self.TWO_QUESTIONS, port, tmp_path, monkeypatch,
                                wait="1.5")
        assert _behavior(result) == "escalate"

    def test_codex_keeps_questions_in_its_native_client(self, live_relay, tmp_path,
                                             monkeypatch):
        """The watch hook must not answer an ordinary Codex question."""
        port, queue = live_relay
        result = self._run_hook(self.TWO_QUESTIONS, port, tmp_path, monkeypatch,
                                agent="codex")
        assert _behavior(result) == "escalate"
        assert not queue.pending()

    def test_one_card_per_question(self):
        cards = crc.question_cards({"headline": "x", "fingerprint": "f"},
                                   self.TWO_QUESTIONS, 64, 80)
        assert [c["headline"] for c in cards] == [
            "1 of 2 · Which library?", "2 of 2 · Which features?"]
        assert all(c["fingerprint"] == "f" for c in cards), \
            "each card is the same call, so the relay can withdraw it"
        assert crc.wrist_card("AskUserQuestion", self.TWO_QUESTIONS,
                              Risk.MEDIUM, 64, 80)["headline"] == "1 of 2 · Which library?"

    def test_the_cards_share_one_wait(self):
        """Two questions must not wait twice as long as the hook may live."""
        waits = []

        def ask(card, policy, project=None):
            waits.append(policy["relay_wait"])
            return "answer", json.dumps({"version": 1, "values": {
                "q0": "Luxon", "q1": ["Time zones"]}})

        verdict, answers = crc.ask_questions(
            {}, self.TWO_QUESTIONS, {"relay_wait": 10.0}, ask=ask)
        assert verdict == "answer" and len(answers) == 2
        assert waits == [10.0]

    def test_a_deny_on_any_card_denies_the_call(self):
        replies = iter([("deny", None)])
        verdict, answers = crc.ask_questions(
            {}, self.TWO_QUESTIONS, {"relay_wait": 10.0},
            ask=lambda card, policy, project=None: next(replies))
        assert (verdict, answers) == ("deny", None)

    def test_a_card_that_comes_back_unanswered_stops_the_rest(self):
        asked = []

        def ask(card, policy, project=None):
            asked.append(card)
            return "none", None

        assert crc.ask_questions({}, self.TWO_QUESTIONS, {"relay_wait": 10.0},
                                 ask=ask) == ("none", None)
        assert len(asked) == 1

    # Claude Code 2.1.300's extended form (behind a feature flag): a
    # question of kind "text" or "number" carries no options. These need
    # a validated form response, never an Allow without updatedInput.
    TYPED = {"questions": [
        {"question": "What should the branch be called?", "header": "Branch",
         "kind": "text"}]}
    MIXED = {"questions": [
        TWO_QUESTIONS["questions"][0],
        {"question": "How many retries?", "header": "Retries", "kind": "number"}]}

    @staticmethod
    def _eager_wearer(queue):
        """A wearer who answers every card that arrives: the first option,
        or Allow on a card without options. Returns the cards seen."""
        seen, stop = [], threading.Event()

        def wearer():
            while not stop.is_set():
                for card in queue.pending():
                    if card["id"] in [c["id"] for c in seen]:
                        continue
                    seen.append(card)
                    if card.get("options"):
                        queue.decide(card["id"], "answer", answer=card["options"][0])
                    else:
                        queue.decide(card["id"], "allow")
                time.sleep(0.02)
        threading.Thread(target=wearer, daemon=True).start()
        return seen, stop

    @pytest.mark.parametrize("asked", ["TYPED", "MIXED", "EVENT_INPUT", "TWO_QUESTIONS"])
    def test_an_old_client_cannot_allow_a_typed_form_without_answers(
            self, asked, live_relay, tmp_path, monkeypatch):
        """An older client sees a handoff; a forged Allow cannot consume it.
        Expiry leaves the original request with the native terminal."""
        port, queue = live_relay
        seen, stop = self._eager_wearer(queue)
        try:
            result = self._run_hook(getattr(self, asked), port, tmp_path,
                                    monkeypatch, wait="1.5")
            # The expired form is followed by a read-only native report.
            # Wait for the polling wearer to see that too: depending on
            # scheduling it used to see either one or two cards before stop.
            _wait_until(lambda: any(tapproval_wire.valid_handoff_report(c.get("interaction"))
                                    for c in seen), what="the native handoff report")
        finally:
            stop.set()
        assert _behavior(result) == "escalate"
        forms = [c for c in seen if tapproval_wire.valid_interaction(c.get("interaction"))]
        reports = [c for c in seen if tapproval_wire.valid_handoff_report(c.get("interaction"))]
        assert len(seen) == 2 and len(forms) == len(reports) == 1
        assert forms[0]["kind"] == "handoff" and forms[0]["interaction"]["version"] == 1
        assert reports[0]["kind"] == "handoff" and reports[0]["session_id"] == "s"
        assert not queue.decide(forms[0]["id"], "allow")
        assert not queue.decide(reports[0]["id"], "allow")
        assert queue.pending() == reports
        entry = json.loads(log_lines(tmp_path / "a.jsonl")[-1])
        assert entry["watch"] == "none"
        assert entry["effective"] == "escalate", \
            "the prompt is at the Mac, so the dashboard still counts it there"

    def test_plain_answer_does_not_bypass_typed_form_validation(self):
        asked = []

        def ask(card, policy, project=None):
            asked.append(card)
            return "answer", (card.get("options") or ["x"])[0]

        for tool_input in (self.TYPED, self.MIXED, {"questions": "junk"}):
            assert crc.ask_questions({}, tool_input, {"relay_wait": 10.0},
                                     ask=ask) == ("none", None)
        assert len(asked) == 2
        assert all(card.get("interaction") for card in asked)

    @pytest.mark.parametrize("asked,values,expected", [
        ("TYPED", {"q0": "feature/example"}, {"What should the branch be called?": "feature/example"}),
        ("MIXED", {"q0": "Luxon", "q1": 3}, {"Which library?": "Luxon", "How many retries?": "3"}),
    ])
    def test_typed_and_mixed_form_answers_reach_the_native_hook(
            self, asked, values, expected, live_relay, tmp_path, monkeypatch):
        port, queue = live_relay
        self._answer_in_turn(queue, [json.dumps({"version": 1, "values": values})])
        original = getattr(self, asked)
        result = self._run_hook(original, port, tmp_path, monkeypatch)
        assert _behavior(result) == "allow"
        assert result["decision"]["updatedInput"] == dict(original, answers=expected)
        entry = json.loads(log_lines(tmp_path / "a.jsonl")[-1])
        assert "answer" not in entry, "typed replies are not audit-log text"

    # Full forms preserve labels as arrays, including any embedded line
    # breaks. Only a native multi-select Other reply is converted to text.

    def test_a_multi_select_question_says_so_on_its_card(self):
        cards = crc.question_cards({}, self.TWO_QUESTIONS)
        assert "multi_select" not in cards[0], "single choice stays as it was"
        assert cards[1]["multi_select"] is True

    def test_several_labels_go_back_as_a_list(self):
        """2.1.300 takes a list of labels for a multiSelect question, as its
        own dialog gives them, and tells Claude "A, B"."""
        replies = iter([("answer", json.dumps({"version": 1, "values": {
            "q0": "Luxon", "q1": ["Parsing", "Time zones"]}}))])
        verdict, answers = crc.ask_questions(
            {}, self.TWO_QUESTIONS, {"relay_wait": 10.0},
            ask=lambda card, policy, project=None: next(replies))
        assert verdict == "answer"
        assert answers == {"Which library?": "Luxon",
                           "Which features?": ["Parsing", "Time zones"]}

    def test_one_label_on_a_multi_select_card_is_still_a_list(self):
        """Single selection still retains native multi-select cardinality."""
        replies = iter([("answer", json.dumps({"version": 1, "values": {
            "q0": "Luxon", "q1": ["Formatting"]}}))])
        _, answers = crc.ask_questions(
            {}, self.TWO_QUESTIONS, {"relay_wait": 10.0},
            ask=lambda card, policy, project=None: next(replies))
        assert answers["Which features?"] == ["Formatting"]

    def test_a_reply_that_is_not_the_options_is_passed_on_in_words(self):
        """Nothing is guessed: words that are not the card's labels go to
        Claude as they are, and Claude Code tells it to read them."""
        replies = iter([("answer", json.dumps({"version": 1, "values": {
            "q0": "Luxon", "q1": ["Parsing", "Something else"]}}))])
        _, answers = crc.ask_questions(
            {}, self.TWO_QUESTIONS, {"relay_wait": 10.0},
            ask=lambda card, policy, project=None: next(replies))
        assert answers["Which features?"] == "Parsing\nSomething else"

    def test_a_single_choice_answer_is_never_split(self):
        replies = iter([("answer", json.dumps({"version": 1, "values": {
            "q0": "date-fns\nLuxon", "q1": ["Parsing"]}}))])
        _, answers = crc.ask_questions(
            {}, self.TWO_QUESTIONS, {"relay_wait": 10.0},
            ask=lambda card, policy, project=None: next(replies))
        assert answers["Which library?"] == "date-fns\nLuxon"

    def test_several_labels_reach_the_hook_through_the_relay(
            self, live_relay, tmp_path, monkeypatch):
        port, queue = live_relay
        self._answer_in_turn(queue, [json.dumps({"version": 1, "values": {
            "q0": "Luxon", "q1": ["Parsing", "Time zones", "Formatting"]}})])
        result = self._run_hook(self.TWO_QUESTIONS, port, tmp_path, monkeypatch)
        assert _behavior(result) == "allow"
        assert result["decision"]["updatedInput"]["answers"]["Which features?"] == [
            "Parsing", "Time zones", "Formatting"]
        entry = json.loads(log_lines(tmp_path / "a.jsonl")[-1])
        assert "answer" not in entry, "form replies may include private Other text"

    def test_codex_does_not_invent_answers_for_multiple_questions(self, live_relay, tmp_path,
                                                monkeypatch):
        port, queue = live_relay
        result = self._run_hook(self.TWO_QUESTIONS, port, tmp_path, monkeypatch,
                                agent="codex")
        assert not _decision_message(result)
        assert not queue.pending()

    def test_an_allow_is_not_an_answer(self):
        """A bare Allow on a question card goes back without answers and
        Claude Code drops it. It leaves the question to the terminal."""
        assert crc.ask_questions(
            {}, self.EVENT_INPUT, {"relay_wait": 10.0},
            ask=lambda card, policy, project=None: ("allow", None)) == ("none", None)

    def test_ordinary_questions_use_one_reviewable_form(self):
        asked = []

        def answer(card, policy, project=None):
            asked.append(card)
            assert len(card["interaction"]["fields"]) == 2
            return "answer", json.dumps({"version": 1, "values": {
                "q0": "Luxon", "q1": ["Parsing", "Time zones"]}})

        result = crc.ask_questions({}, self.TWO_QUESTIONS, {"relay_wait": 10.0}, ask=answer)
        assert result == ("answer", {"Which library?": "Luxon", "Which features?": ["Parsing", "Time zones"]})
        assert len(asked) == 1

    def test_prefilled_response_cannot_override_the_wearers_answers(self, live_relay, tmp_path, monkeypatch):
        port, queue = live_relay
        original = dict(self.TWO_QUESTIONS, response="Model pre-filled reply", answers={"Which library?": "date-fns"})
        self._answer_in_turn(queue, [json.dumps({"version": 1, "values": {
            "q0": "Luxon", "q1": ["Parsing"]}})])
        result = self._run_hook(original, port, tmp_path, monkeypatch)
        updated = result["decision"]["updatedInput"]
        assert updated["questions"] == original["questions"]
        assert updated["answers"] == {"Which library?": "Luxon", "Which features?": ["Parsing"]}
        assert "response" not in updated
        assert original["response"] == "Model pre-filled reply", "do not mutate native request data"

    def test_full_form_preserves_more_than_four_questions_options_and_exact_text(self):
        questions = [{"header": "Choices", "question": "Which %d?" % n, "options": [
            {"label": "Choice %d\n  exact spacing" % i, "description": "Reason %d" % i}
            for i in range(6)]} for n in range(5)]
        schema, names = crc.question_form({"questions": questions})
        assert names == [q["question"] for q in questions]
        assert len(schema["fields"]) == 5
        for index, field in enumerate(schema["fields"]):
            assert field["label"] == "Choices\nWhich %d?" % index
            assert field["options"] == [o["label"] for o in questions[index]["options"]]
            assert field["option_details"] == [o["description"] for o in questions[index]["options"]]

    @pytest.mark.parametrize("change", [
        {"preview": "unrendered visual"}, {"question": ""}, {"header": None},
        {"options": "", "kind": "text"}, {"options": 0, "kind": "text"},
        {"options": [], "kind": "text", "multiSelect": True},
        {"question": "x" * 2001}, {"options": [{"label": "A", "preview": "unrendered context"}]},
    ])
    def test_unsupported_choice_fields_leave_the_entire_request_at_the_terminal(self, change):
        original = self.TWO_QUESTIONS["questions"]
        questions = [original[0], dict(original[1], **change)]
        asked = []
        assert crc.ask_questions({}, {"questions": questions}, {},
                                 ask=lambda *a, **k: asked.append(a)) == ("none", None)
        assert not asked

    @pytest.mark.parametrize("values", [
        {"q0": "Luxon"}, {"q0": "Luxon", "q1": "Parsing"},
        {"q0": "Luxon", "q1": ["Parsing", "Parsing"]}, {"q0": "", "q1": ["Parsing"]},
    ])
    def test_partial_or_malformed_choice_form_is_not_a_native_answer(self, values):
        assert crc.ask_questions({}, self.TWO_QUESTIONS, {}, ask=lambda *a, **k: (
            "answer", json.dumps({"version": 1, "values": values}))) == ("none", None)



class TestThePlanCard:
    """2026-09-25, on the owner's wrist: ExitPlanMode arrived as a generic
    card, "ExitPlanMode" over two fields cut to a few characters each,
    while the phone showed the plan and "Approve & auto mode" / "Suggest
    edits". A plan card is a question with the phone's answers: a watch
    from before plan cards shows the buttons, a newer one the plan too."""

    PLAN = ("# Roll out shared working principles\n\n## Steps\n"
            "- **Sync** `CLAUDE.md` into every repo\n- Add the CI check\n\n"
            "```bash\nsync.sh fleet\n```\n## Verification\n1. bats passes")

    def test_the_card_is_the_plan_not_the_tool(self):
        card = crc.wrist_card("ExitPlanMode", {"plan": self.PLAN, "planFilePath": "/p.md"},
                              Risk.MEDIUM)
        assert card["kind"] == "question" and card["plan_card"] is True
        assert card["headline"] == "Plan: Roll out shared working principles"
        assert card["options"] == ["Yes, auto-accept edits", "Yes, manually approve edits"]
        assert "ExitPlanMode" not in card["headline"]
        lines = card["plan"].splitlines()
        assert "• Sync CLAUDE.md into every repo" in lines, "markers gone, lines kept"
        assert "**" not in card["plan"] and "```" not in card["plan"] and "#" not in card["plan"]
        assert not card["plan"].startswith("Roll out"), "the title is the headline, not said twice"

    def test_a_long_plan_is_capped_on_a_word(self):
        # Cut only past what the relay can carry, and then said in words:
        # a bare " …" read as the plan's own last step (owner, 2026-10-16).
        card = crc.wrist_card("ExitPlanMode", {"plan": "word " * 4000}, Risk.MEDIUM)
        for field in ("plan", "plan_marked"):
            text = card.get(field) or card["plan"]
            assert text.endswith("\n\n" + crc.PLAN_CONTINUES), field
            assert len(text) <= crc.PLAN_CHARS + len(crc.PLAN_CONTINUES) + 2

    def test_a_plan_of_a_thousand_words_and_more_arrives_whole(self):
        steps = "".join("- Step %d: change the thing and check it twice\n" % n
                        for n in range(160))
        assert len(steps) > 7000
        card = crc.wrist_card("ExitPlanMode", {"plan": "# Title\n" + steps},
                              Risk.MEDIUM)
        assert card["plan"].endswith("• Step 159: change the thing and check it twice")

    def test_a_plan_of_ordinary_length_arrives_whole(self):
        # 2026-10-15: plans were cut at 2400 characters, mid-step.
        steps = "".join("- Step %d: change the thing and check it\n" % n
                        for n in range(100))
        assert len(steps) > 4000
        card = crc.wrist_card("ExitPlanMode", {"plan": "# Title\n" + steps},
                              Risk.MEDIUM)
        assert card["plan"].endswith("• Step 99: change the thing and check it")
        assert "…" not in card["plan"]

    def test_a_long_title_is_the_whole_headline(self):
        title = "Make every card on the wrist carry its whole text " * 4
        card = crc.wrist_card("ExitPlanMode",
                              {"plan": "# %s\n\n- one step" % title.strip()},
                              Risk.MEDIUM)
        assert card["headline"] == "Plan: " + title.strip()
        assert card["plan"] == "• one step", "said once, not twice"

    def test_the_biggest_card_still_fits_the_relays_body(self, live_relay,
                                                         monkeypatch):
        # Two copies of a plan at the cap, in a script where every letter
        # is three bytes: it must still reach the relay, or the card is
        # lost and only the ordinary prompt appears.
        port, queue = live_relay
        card = crc.wrist_card("ExitPlanMode",
                              {"plan": "# 計画\n" + "語語語語語語語語語 " * 1000},
                              Risk.MEDIUM)
        assert len(card["plan"]) > crc.PLAN_CHARS - 20
        # Waits of PATIENCE, which end at the answer: ten seconds let a
        # loaded Mac lose the card before it was answered (#1066).
        threading.Thread(
            target=lambda: queue.decide(
                _wait_until(queue.pending, timeout=PATIENCE,
                            what="the plan card")[0]["id"],
                "deny"),
            daemon=True).start()
        verdict, _ = crc.ask_watch(
            card, {"relay": "http://127.0.0.1:%d" % port, "relay_wait": PATIENCE})
        assert verdict == "deny"

    def test_windows_can_read_every_helper_source_its_own_way(self):
        """Five bytes mean nothing in Windows' default text encoding, and a
        file holding one cannot be read there without naming UTF-8. One
        character in a comment failed every Windows machine (2026-12-21)."""
        root = os.path.dirname(os.path.abspath(crc.__file__))
        names = sorted(name for name in os.listdir(root)
                       if name.endswith(".py") and not name.startswith(("test_", "tests_", "e2e_")))
        assert "ClaudeRiskClassifier.py" in names and "watch_relay.py" in names
        for name in names:
            raw = open(os.path.join(root, name), "rb").read()
            undefined = [byte for byte in (0x81, 0x8D, 0x8F, 0x90, 0x9D) if byte in raw]
            assert not undefined, "%s holds a character Windows cannot read by default" % name

    def test_an_answer_without_end_is_not_read_without_end(self, live_relay, monkeypatch):
        """Read before its proof is checked, with no limit: whatever held
        the relay's port could feed the hook until its timeout."""
        port, _queue = live_relay
        asked = []

        class Endless:
            status, headers = 200, {}

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read(self, size=None):
                asked.append(size)
                assert size is not None, "read with no limit"
                return b"x" * size
        import urllib.request
        monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: Endless())
        card = crc.wrist_card("Bash", {"command": "ls"}, Risk.HIGH)
        assert crc.ask_watch(card, {"relay": "http://127.0.0.1:%d" % port,
                                    "relay_wait": PATIENCE}) == ("none", None)
        assert asked == [crc.RELAY_ANSWER_MOST + 1]

    def test_the_wrist_offers_the_terminals_rows(self):
        """#560 (owner, 2026-10-15): a card answers as the terminal does.
        Claude Code 2.1.300's plan dialog on a Mac with auto mode reads
        "Yes, and use auto mode", "Yes, manually approve edits", and a
        text row labelled "No, keep planning", which is the plan screen's
        edits field. Until then the wrist copied the phone's
        "Approve & auto mode" (#511)."""
        card = crc.wrist_card("ExitPlanMode", {"plan": self.PLAN}, Risk.MEDIUM,
                              auto_mode=True)
        assert card["options"] == ["Yes, and use auto mode", "Yes, manually approve edits"]
        assert card["detail"] == ("Yes, and use auto mode · Yes, manually approve edits"
                                  " · No, keep planning")
        assert [crc.plan_decision(o) for o in card["options"]] == [
            ("allow", "", "auto"), ("allow", "", "default")]

    def test_without_auto_mode_the_first_row_accepts_edits(self):
        """The dialog's first Yes is "Yes, auto-accept edits" where auto
        mode is not available — and that row works everywhere, so it is
        what the card offers when nothing says auto is there."""
        card = crc.wrist_card("ExitPlanMode", {"plan": self.PLAN}, Risk.MEDIUM)
        assert card["options"] == ["Yes, auto-accept edits", "Yes, manually approve edits"]
        assert crc.plan_decision(card["options"][0]) == ("allow", "", "acceptEdits")

    def test_rows_no_hook_can_give_are_never_offered(self):
        """Clear context, bypass permissions and Ultraplan are terminal rows
        a hook cannot answer with (or, for bypass, cannot know is there)."""
        for auto in (True, False):
            options = " ".join(crc.wrist_card("ExitPlanMode", {"plan": self.PLAN},
                                              Risk.MEDIUM, auto_mode=auto)["options"])
            for word in ("clear context", "BYPASS", "Ultraplan"):
                assert word.lower() not in options.lower()

    def test_a_plan_titled_plan_is_not_said_twice(self):
        """#560's end-to-end check, 2026-10-15: "Plan: Plan: create
        marker.txt" on the wrist."""
        card = crc.wrist_card("ExitPlanMode", {"plan": "# Plan: create marker.txt\n\n1. Write it"},
                              Risk.MEDIUM)
        assert card["headline"] == "Plan: create marker.txt"
        assert not card["plan"].startswith("Plan:"), "the title is the headline, not said twice"

    def test_an_empty_plan_still_asks(self):
        card = crc.wrist_card("ExitPlanMode", {}, Risk.MEDIUM)
        assert card["headline"] == "Your agent has a plan" and card["options"]


class TestThePlanKnowsWhetherAutoModeIsThere:
    """The terminal shows "Yes, and use auto mode" only where auto mode is
    available, and decides that from state no hook can read (2.1.300). The
    card goes on positive evidence only: the transcript's
    ``permissionMode``, or user settings making auto the default."""

    def _transcript(self, tmp_path, *modes):
        path = tmp_path / "t.jsonl"
        path.write_text("".join(json.dumps({"type": "user", "permissionMode": m}) + "\n"
                                for m in modes), encoding="utf-8")
        return str(path)

    @pytest.fixture(autouse=True)
    def _no_user_settings(self, tmp_path, monkeypatch):
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "settings.json"))

    def test_a_session_that_has_been_in_auto_mode_has_it(self, tmp_path):
        assert crc.auto_mode_seen({"transcript_path": self._transcript(tmp_path, "auto", "plan")})

    def test_a_session_never_in_auto_mode_is_not_assumed_to_have_it(self, tmp_path):
        assert not crc.auto_mode_seen({"transcript_path": self._transcript(tmp_path, "default", "plan")})
        assert not crc.auto_mode_seen({})
        assert not crc.auto_mode_seen({"transcript_path": str(tmp_path / "missing.jsonl")})

    def test_auto_as_the_default_mode_counts(self, tmp_path):
        (tmp_path / "settings.json").write_text(
            json.dumps({"permissions": {"defaultMode": "auto"}}), encoding="utf-8")
        assert crc.auto_mode_seen({})

    def test_the_hook_builds_the_card_from_that_evidence(self, tmp_path):
        event = {"tool_name": "ExitPlanMode", "tool_input": {"plan": "# Ship it"},
                 "transcript_path": self._transcript(tmp_path, "auto", "plan")}
        _, _, card = crc.build_response(event, {"mode": "enforce"})
        assert card["options"][0] == "Yes, and use auto mode"
        event["transcript_path"] = self._transcript(tmp_path, "plan")
        _, _, card = crc.build_response(event, {"mode": "enforce"})
        assert card["options"][0] == "Yes, auto-accept edits"


class TestThePlanComesFromItsFile:
    """2026-10-13, a photo from the owner's wrist: "Claude has a plan" (its words then) and
    nothing to read. Claude Code now calls ExitPlanMode with an empty input
    and keeps the plan in a file the transcript names."""

    PLAN = "# Ship the desk retry\n\n- Ask Apple once more on a 5xx\n- token sk-ant-api03-" + "x" * 40

    def _setup(self, tmp_path, name="calm-river.md", text=None):
        plans = tmp_path / "plans"
        plans.mkdir(exist_ok=True)
        plan = plans / name
        plan.write_text(text or self.PLAN, encoding="utf-8")
        transcript = tmp_path / "session.jsonl"
        lines = [json.dumps({"type": "user", "message": {"content": "plan it"}}),
                 json.dumps({"type": "attachment", "attachment": {"type": "plan_mode",
                                                                  "planFilePath": str(plan)}})]
        transcript.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return plans, plan, transcript

    def _card(self, event, tmp_path, monkeypatch):
        monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
        policy = dict(crc.DEFAULT_POLICY, mode="enforce", audit_log=str(tmp_path / "a.jsonl"))
        _response, _audit, card = crc.build_response(event, policy)
        return card

    def test_the_transcript_names_the_plan_and_the_card_shows_it(self, tmp_path, monkeypatch):
        _plans, _plan, transcript = self._setup(tmp_path)
        card = self._card({"tool_name": "ExitPlanMode", "tool_input": {},
                           "transcript_path": str(transcript)}, tmp_path, monkeypatch)
        assert card["headline"] == "Plan: Ship the desk retry"
        assert "Ask Apple once more on a 5xx" in card["plan"]
        assert "sk-ant-api03-xxxx" not in card["plan"] + card["plan_marked"], "secrets redacted"
        # The fingerprint is the call's own input, which the relay matches by.
        assert card["fingerprint"] == crc._card_fingerprint("ExitPlanMode", {})

    def test_the_newest_plan_the_transcript_names_wins(self, tmp_path, monkeypatch):
        plans, _old, transcript = self._setup(tmp_path, "old.md", "# The old plan\n- x")
        newer = plans / "new.md"
        newer.write_text("# The new plan\n- y", encoding="utf-8")
        with open(transcript, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"type": "attachment",
                                     "attachment": {"planFilePath": str(newer)}}) + "\n")
        card = self._card({"tool_name": "ExitPlanMode", "tool_input": {},
                           "transcript_path": str(transcript)}, tmp_path, monkeypatch)
        assert card["headline"] == "Plan: The new plan"

    def test_a_path_the_call_names_must_be_in_the_plans_folder(self, tmp_path, monkeypatch):
        plans, plan, _t = self._setup(tmp_path)
        card = self._card({"tool_name": "ExitPlanMode", "tool_input": {"planFilePath": str(plan)}},
                          tmp_path, monkeypatch)
        assert card["headline"] == "Plan: Ship the desk retry"
        elsewhere = tmp_path / "notes.md"
        elsewhere.write_text("# Private notes\n- not a plan", encoding="utf-8")
        card = self._card({"tool_name": "ExitPlanMode",
                           "tool_input": {"planFilePath": str(elsewhere)}}, tmp_path, monkeypatch)
        assert card["headline"] == "Your agent has a plan" and "Private" not in card["plan"]
        secret = tmp_path / "id_rsa"
        secret.write_text("-----BEGIN KEY-----", encoding="utf-8")
        assert crc.plan_text({"planFilePath": str(secret)}, plans_dir=str(plans)) == ""

    def test_a_missing_file_still_asks(self, tmp_path, monkeypatch):
        _plans, plan, transcript = self._setup(tmp_path)
        plan.unlink()
        card = self._card({"tool_name": "ExitPlanMode", "tool_input": {},
                           "transcript_path": str(transcript)}, tmp_path, monkeypatch)
        assert card["headline"] == "Your agent has a plan" and card["options"]
        assert crc.plan_text({}, {"transcript_path": str(tmp_path / "none.jsonl")}) == ""

    def test_a_plan_in_the_input_is_still_used_first(self, tmp_path, monkeypatch):
        _plans, _plan, transcript = self._setup(tmp_path)
        assert crc.plan_text({"plan": "# Given\n- here"},
                             {"transcript_path": str(transcript)}).startswith("# Given")

    @pytest.mark.parametrize("said,behavior,mode,words", [
        ("Yes, and use auto mode", "allow", "auto", ""),
        ("Yes, auto-accept edits", "allow", "acceptEdits", ""),
        ("Yes, manually approve edits", "allow", "default", ""),
        # A card shown before the helper updated, answered after.
        ("Approve & auto mode", "allow", "auto", ""),
        ("Suggest edits: drop step two", "deny", None, "drop step two"),
        ("drop step two", "deny", None, "drop step two"),
        # Never a guess: an unknown row keeps planning, with its words.
        ("Yes, and switch to bypass", "deny", None, "Yes, and switch to bypass"),
    ])
    def test_each_answer_means_what_the_terminal_means(self, said, behavior, mode, words):
        got = crc.plan_decision(said)
        assert got[0] == behavior and got[2] == mode
        assert words in got[1]

    def test_approve_and_auto_mode_travels_as_a_mode_the_cli_accepts(self, live_relay,
                                                                     tmp_path, monkeypatch):
        import io
        port, queue = live_relay

        def answer_first_card():
            cards = _wait_until(queue.pending, what="the plan's card")
            queue.decide(cards[0]["id"], "answer", answer="Yes, and use auto mode")

        threading.Thread(target=answer_first_card, daemon=True).start()
        # A session that can use auto mode: the card offers its row.
        monkeypatch.setattr(crc, "auto_mode_seen", lambda event: True)
        monkeypatch.setenv("CLAUDE_RISK_MODE", "enforce")
        monkeypatch.setenv("CLAUDE_RISK_RELAY", "http://127.0.0.1:%d" % port)
        monkeypatch.setenv("CLAUDE_RISK_RELAY_WAIT", "10")
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "a.jsonl"))
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "user-settings.json"))
        monkeypatch.delenv("CLAUDE_RISK_CONFIG", raising=False)
        monkeypatch.delenv("CLAUDE_RISK_AUTO_ALLOW", raising=False)
        out = io.StringIO()
        crc.run_hook(stdin=io.StringIO(json.dumps(
            {"tool_name": "ExitPlanMode", "tool_input": {"plan": self.PLAN}})), stdout=out)
        result = json.loads(out.getvalue())["hookSpecificOutput"]
        # updatedInput is what makes Claude Code take the approval at all:
        # without it the CLI keeps its plan dialog open (#560).
        assert result["decision"] == {
            "behavior": "allow", "updatedInput": {"plan": self.PLAN},
            "updatedPermissions": [
                {"type": "setMode", "mode": "auto", "destination": "session"}]}

class TestThePlanKeepsItsFormatting:
    """2026-10-11, on the owner's wrist: a plan card lost its bold, and its
    headings read as body text, where the phone shows both. ``plan`` stays
    plain for every watch already sold; ``plan_marked`` keeps the inline
    marks and the shape for a watch that renders them."""

    PLAN = ("# Fix the merge conflicts\n\n## Context\n"
            "- **#830** was merged with a *different* D1\n"
            "  - it adds `name-change-signals.ts`\n"
            "    - and a ~~second~~ queue\n\n"
            "| Step | Who |\n|---|---|\n| Close #831 | me |\n\n---\n"
            "> Read [the note](https://example.org/n) first.\n\n"
            "```bash\ngh pr close 831\n```\n"
            "## Plan\n1. Close **#831** with a comment\n2. New PR for D2\n")

    def card(self, plan=None):
        return crc.wrist_card("ExitPlanMode", {"plan": plan or self.PLAN},
                              Risk.MEDIUM)

    def test_bold_italic_code_and_strike_reach_the_wrist(self):
        marked = self.card()["plan_marked"]
        assert "**#830**" in marked and "*different*" in marked
        assert "`name-change-signals.ts`" in marked and "~~second~~" in marked
        assert "1. Close **#831** with a comment" in marked.splitlines()

    def test_a_heading_is_a_bold_line_of_its_own(self):
        lines = self.card()["plan_marked"].splitlines()
        assert "**Context**" in lines and "**Plan**" in lines
        assert not any(line.lstrip().startswith("#") for line in lines)

    def test_a_heading_always_has_air_above_it(self):
        # The owner's photo: "## Plan" right under a paragraph read as one
        # more line of it. The phone sets a heading apart; so does this.
        marked = self.card("# T\nIntro line\n## Plan\n1. Close #831")["plan_marked"]
        assert "Intro line\n\n**Plan**\n1. Close #831" in marked

    def test_nesting_survives_as_indentation(self):
        lines = self.card()["plan_marked"].splitlines()
        assert "• **#830** was merged with a *different* D1" in lines
        assert "  • it adds `name-change-signals.ts`" in lines
        assert "    • and a ~~second~~ queue" in lines

    def test_block_markup_is_read_not_shown(self):
        marked = self.card()["plan_marked"]
        lines = marked.splitlines()
        assert "Step · Who" in lines and "Close #831 · me" in lines
        assert "Read the note first." in lines
        assert "  `gh pr close 831`" in lines, "code keeps its text, set apart"
        for gone in ("|---", "```", "](", "> ", "---"):
            assert gone not in marked, gone

    def test_the_title_is_still_said_once(self):
        card = self.card()
        assert card["headline"] == "Plan: Fix the merge conflicts"
        assert not card["plan_marked"].startswith("**Fix the merge")

    def test_the_plain_plan_is_unchanged_for_watches_already_sold(self):
        plan = self.card()["plan"]
        assert "**" not in plan and "`" not in plan and "#830 was merged" in plan

    def test_a_secret_in_a_plan_never_reaches_the_wrist(self):
        card = self.card("# Deploy\n- run with GITHUB_TOKEN=ghp_abcdefghijklmnop1234\n"
                         "- and `--password hunter2hunter2`")
        for field in ("plan", "plan_marked"):
            assert "ghp_abcdefghijklmnop1234" not in card[field], field
            assert "hunter2hunter2" not in card[field], field
            assert "\n" in card[field], "redaction keeps the lines"

    def test_the_cap_never_leaves_a_mark_open(self):
        plan = "# Long\n" + "**word** and more " * 600
        marked = self.card(plan)["plan_marked"]
        assert len(marked) <= crc.PLAN_CHARS + len(crc.PLAN_CONTINUES) + 2
        assert marked.endswith("\n\n" + crc.PLAN_CONTINUES)
        assert marked.count("**") % 2 == 0 and marked.count("`") % 2 == 0

    @pytest.mark.parametrize("line, read", [
        ("- **bold** and *em* with `code`", "• **bold** and *em* with `code`"),
        ("  * nested ~~gone~~ item", "  • nested ~~gone~~ item"),
        ("> a quote with [a link](https://x.y)", "a quote with a link"),
        ("plain \\*escaped\\*", "plain *escaped*"),
        ("<b>html</b> stays words", "html stays words"),
        ("| a | b |", "a · b"),
    ])
    def test_one_reading_of_a_line_on_both_sides_of_the_mac(self, line, read):
        """A plan card and a reply in the thread read Markdown alike, by
        tapproval_wire's rules (#731): marks kept, block markup read."""
        assert crc._plan_marked(line) == read
        assert watch_dashboard._marked_lines([line]) == read


class TestTheCardSaysWhereAndWhat:
    """The Wrist cards design, 2026-10-02. On 74% of 287 prompts the card
    named a worktree or a subfolder ("cranky-shannon-3187c0", "ios") where
    the phone named the repository, and an integration call read as its
    internal name ("ccd_pr · get status")."""

    @staticmethod
    def _repo(root, name):
        repo = root / name
        (repo / ".git" / "worktrees").mkdir(parents=True)
        return repo

    @staticmethod
    def _worktree(repo, folder):
        folder.mkdir(parents=True)
        (folder / ".git").write_text("gitdir: %s/.git/worktrees/%s\n" % (repo, folder.name),
                                     encoding="utf-8")
        return folder

    def test_a_scratch_worktree_names_its_repository(self, tmp_path):
        repo = self._repo(tmp_path, "acme")
        wt = self._worktree(repo, tmp_path / "scratch" / "wt-fix")
        assert crc.repository_name(str(wt)) == "acme"
        (wt / "src").mkdir()
        assert crc.repository_name(str(wt / "src")) == "acme"

    def test_a_desktop_worktree_names_its_repository(self, tmp_path):
        repo = self._repo(tmp_path, "familia-gateway")
        wt = self._worktree(repo, repo / ".claude" / "worktrees" / "cranky-shannon-3187c0")
        assert crc.repository_name(str(wt)) == "familia-gateway"

    def test_a_subfolder_names_its_repository(self, tmp_path):
        repo = self._repo(tmp_path, "Spyglass")
        (repo / "ios").mkdir()
        assert crc.repository_name(str(repo / "ios")) == "Spyglass"

    def test_no_repository_keeps_the_folder(self, tmp_path):
        (tmp_path / "plain").mkdir()
        assert crc.repository_name(str(tmp_path / "plain")) == "plain"
        assert crc.repository_name("/Users/x/Developer/some-repo") == "some-repo"

    def test_a_home_folder_under_git_is_never_the_repository(self, tmp_path, monkeypatch):
        home = self._repo(tmp_path, "home")
        _set_home(monkeypatch, home)
        (home / "projects" / "x").mkdir(parents=True)
        assert crc.repository_name(str(home / "projects" / "x")) == "x"

    def test_the_audit_and_the_card_name_the_repository(self, tmp_path):
        repo = self._repo(tmp_path, "acme")
        wt = self._worktree(repo, tmp_path / "wt-push")
        policy = dict(crc.DEFAULT_POLICY, audit_log=str(tmp_path / "a.jsonl"))
        _, audit, _ = crc.build_response(
            {"tool_name": "Read", "tool_input": {}, "cwd": str(wt)}, policy)
        assert audit["project"] == "acme"

    @pytest.mark.parametrize("tool,tool_input,headline", [
        ("mcp__ccd_pr__get_status", {}, "Check PR status"),
        ("mcp__github__push_files", {"owner": "acme", "repo": "x"}, "Push files to GitHub"),
        ("mcp__Claude_Code_iOS_Simulator__control", {"action": "launch"},
         "Launch the app in Simulator"),
        ("mcp__Claude_Code_iOS_Simulator__control", {"action": "open_url", "url": "x://y"},
         "Open a link in Simulator"),
        ("mcp__3cf8e385-7cb4-4d9d-b9cd-16ff8945fa3c__search_threads", {"query": "x"},
         "Search mail"),
        # A server named by an id is left out: it would read as noise.
        ("mcp__3cf8e385-7cb4-4d9d-b9cd-16ff8945fa3c__list_labels", {}, "List labels"),
        ("mcp__scheduled-tasks__update_scheduled_task", {"taskId": "t"},
         "Update scheduled task · scheduled tasks"),
    ])
    def test_an_integration_call_says_what_it_does(self, tool, tool_input, headline):
        assert crc.wrist_card(tool, tool_input, Risk.MEDIUM)["headline"] == headline

    def test_the_relay_adds_the_session_title(self, monkeypatch):
        import watch_relay
        monkeypatch.setattr(watch_relay, "card_session_title",
                            lambda sid: "Show multi-day appointment times" if sid == "s-1" else "")
        card = watch_relay.with_session_title({"session_id": "s-1", "headline": "x"})
        assert card["session_title"] == "Show multi-day appointment times"
        assert "session_title" not in watch_relay.with_session_title({"session_id": "other"})
        assert watch_relay.with_session_title({"headline": "no session"}) == {"headline": "no session"}

    def test_the_session_title_comes_from_the_registry_then_the_opening(self, tmp_path):
        import watch_dashboard
        path = _write_transcript(tmp_path, "-p", "abcd1234-0000.jsonl", [
            {"cwd": "/x", "message": {"role": "user", "content":
             "Show the multi-day appointment times per day on the calendar page please"}}])
        assert path
        named = watch_dashboard.card_session_title(
            "abcd1234-0000", projects_dir=str(tmp_path),
            registry={"abcd1234-0000": {"name": "HOV Testflight timeline"}})
        assert named == "HOV Testflight timeline"
        derived = watch_dashboard.card_session_title(
            "abcd1234-0000", projects_dir=str(tmp_path), registry={})
        assert derived and len(derived) <= 60
        assert watch_dashboard.card_session_title("", projects_dir=str(tmp_path), registry={}) == ""


class TestDontAskAgainIsTheTerminals:
    """#560 (owner, 2026-10-15): a prompt's "don't ask again" on the wrist
    is the terminal's row, in its words, applying what it applies. The
    suggestions below were captured from Claude Code 2.1.300's own
    PermissionRequest events that day, and the labels read off its screen
    for the same prompts. The one choice that differs on purpose: for a
    shell command the terminal shows and writes its own guessed prefix
    ("python3 *"); the watch names and writes the exact rule the
    suggestion carries, so its label says exactly what is allowed."""

    PY = [{"type": "addRules", "rules": [{"toolName": "Bash",
           "ruleContent": "python3 -c 'print(41+1)'"}], "behavior": "allow",
           "destination": "localSettings"}]
    TOUCH = [{"type": "addDirectories", "directories": ["/w/proj"], "destination": "session"},
             {"type": "setMode", "mode": "acceptEdits", "destination": "session"}]
    WRITE = [{"type": "setMode", "mode": "acceptEdits", "destination": "session"}]
    WRITE_OUTSIDE = [{"type": "setMode", "mode": "acceptEdits", "destination": "session"},
                     {"type": "addDirectories", "directories": ["/tmp/x", "/private/tmp/x"],
                      "destination": "session"}]
    FETCH = [{"type": "addRules", "destination": "localSettings", "rules": [
        {"toolName": "WebFetch", "ruleContent": "domain:example.com"}], "behavior": "allow"}]

    def _row(self, tool, suggestions, cwd="/w/proj"):
        return crc.dont_ask_row({"tool_name": tool, "cwd": cwd,
                                 "permission_suggestions": suggestions})

    def test_a_shell_command_names_the_exact_rule_it_writes(self):
        label, updates = self._row("Bash", self.PY)
        assert label == "Yes, and don\u2019t ask again for: python3 -c 'print(41+1)'"
        assert updates == self.PY

    def test_a_file_command_allows_its_folder_and_not_a_mode(self):
        """`touch` comes with a folder and accept-edits; the terminal's
        shell row shows and applies the folder only."""
        label, updates = self._row("Bash", self.TOUCH)
        assert label == "Yes, and always allow access to /w/proj from this project"
        assert updates == [self.TOUCH[0]]

    def test_a_file_tool_switches_to_accept_edits(self):
        label, updates = self._row("Write", self.WRITE)
        assert label == ("Yes, and switch to accept edits (auto-approve file edits"
                         " and common file commands) for this session")
        assert updates == self.WRITE

    def test_outside_the_workspace_the_folders_are_named_too(self):
        label, updates = self._row("Edit", self.WRITE_OUTSIDE)
        assert label == ("Yes, and switch to accept edits (auto-approve file edits"
                         " and common file commands) for this session; Yes, and always"
                         " allow access to /tmp/x, /private/tmp/x for this session")
        assert updates == self.WRITE_OUTSIDE

    def test_a_fetch_names_its_host(self):
        label, updates = self._row("WebFetch", self.FETCH)
        assert label == "Yes, and don't ask again for example.com"
        assert updates == self.FETCH

    @pytest.mark.parametrize("tool,suggestions", [
        # A destination the terminal's row never writes: user or shared
        # project settings reach every project, or every teammate.
        ("Bash", [dict(PY[0], destination="userSettings")]),
        ("Bash", [dict(PY[0], destination="projectSettings")]),
        ("WebFetch", [dict(FETCH[0], destination="userSettings")]),
        ("Bash", [dict(PY[0], behavior="deny")]),
        ("Bash", [{"type": "addRules", "rules": [{"toolName": "Write"}], "behavior": "allow",
                   "destination": "localSettings"}]),
        ("Bash", [{"type": "rule", "rule": "Bash(ls)"}]),
        ("Bash", [dict(PY[0], extra=1)]),
        ("Write", [{"type": "setMode", "mode": "bypassPermissions", "destination": "session"}]),
        ("WebFetch", [{"type": "addRules", "destination": "localSettings", "behavior": "allow",
                       "rules": [{"toolName": "WebFetch", "ruleContent": "domain:*"}]}]),
        ("mcp__srv__tool", [{"type": "addRules", "rules": [{"toolName": "mcp__srv__tool"}],
                             "behavior": "allow", "destination": "localSettings"}]),
        ("Bash", []),
        ("Bash", None),
    ])
    def test_anything_not_understood_offers_no_row(self, tool, suggestions):
        assert self._row(tool, suggestions) is None

    def test_too_many_or_too_long_is_no_row_as_in_the_terminal(self):
        many = [{"type": "addRules", "rules": [{"toolName": "Bash", "ruleContent": "c%d" % i}
                 for i in range(9)], "behavior": "allow", "destination": "localSettings"}]
        assert self._row("Bash", many) is None
        long = [dict(self.PY[0], rules=[{"toolName": "Bash", "ruleContent": "x" * 200}])]
        assert self._row("Bash", long) is None

    def _event(self, tool="Bash", suggestions=None, tool_input=None):
        return {"tool_name": tool, "session_id": "s1", "cwd": "/w/proj",
                "tool_input": tool_input or {"command": "python3 -c 'print(41+1)'"},
                "permission_suggestions": self.PY if suggestions is None else suggestions}

    def test_the_card_carries_the_label(self):
        _, _, card = crc.build_response(self._event(), {"mode": "enforce"})
        assert card["can_always"] is True
        assert card["always_label"] == "Yes, and don\u2019t ask again for: python3 -c 'print(41+1)'"

    def test_never_on_critical_nor_for_codex_nor_without_a_row(self):
        _, _, card = crc.build_response(self._event(tool_input={"command": "rm -rf /"}),
                                        {"mode": "enforce"})
        assert card["tier"] == "CRITICAL" and "always_label" not in card
        _, _, card = crc.build_response(self._event(), {"mode": "enforce"}, agent="codex")
        assert "always_label" not in card
        _, _, card = crc.build_response(self._event(suggestions=[{"type": "rule"}]),
                                        {"mode": "enforce"})
        assert card["can_always"] is True and "always_label" not in card

    def test_the_decision_carries_only_updates_the_cli_accepts(self):
        out = crc._permission_output("allow", updated_permissions=self.PY)
        assert out["decision"] == {"behavior": "allow", "updatedPermissions": self.PY}
        bad = [dict(self.PY[0], destination="userSettings")]
        assert crc._permission_output("allow", updated_permissions=bad)["decision"] == {
            "behavior": "allow"}
        assert "updatedPermissions" not in crc._permission_output(
            "deny", "no", updated_permissions=self.PY)["decision"]

    def _hook(self, port, tmp_path, event):
        import io
        import os as _os
        env_backup = dict(_os.environ)
        _os.environ.update({
            "CLAUDE_RISK_MODE": "enforce",
            "CLAUDE_RISK_RELAY": "http://127.0.0.1:%d" % port,
            "CLAUDE_RISK_RELAY_WAIT": "10",
            "CLAUDE_RISK_AUDIT_LOG": str(tmp_path / "a.jsonl"),
            "CLAUDE_SETTINGS_PATH": str(tmp_path / "user-settings.json"),
        })
        _os.environ.pop("CLAUDE_RISK_CONFIG", None)
        _os.environ.pop("CLAUDE_RISK_AUTO_ALLOW", None)
        try:
            out = io.StringIO()
            crc.run_hook(stdin=io.StringIO(json.dumps(event)), stdout=out)
            return json.loads(out.getvalue())["hookSpecificOutput"]
        finally:
            _os.environ.clear()
            _os.environ.update(env_backup)

    def _press(self, queue, decision):
        def worker():
            cards = _wait_until(lambda: queue.pending(from_watch=True), what="a card")
            queue.decide(cards[0]["id"], decision)
        threading.Thread(target=worker, daemon=True).start()

    def test_the_tap_writes_the_terminals_rule_and_the_relay_keeps_none(
            self, live_relay, tmp_path):
        port, queue = live_relay
        self._press(queue, "dont_ask")
        result = self._hook(port, tmp_path, self._event())
        assert result["decision"] == {"behavior": "allow", "updatedPermissions": self.PY}
        # Claude Code holds the rule now; the relay grants nothing itself,
        # so an identical ask that did reach the hook would queue a card.
        assert queue._session_allows == set()
        audit = [json.loads(line) for line in (tmp_path / "a.jsonl").read_text().splitlines()]
        assert audit[-1]["watch"] == "dont_ask" and audit[-1]["updates"] == self.PY

    def test_an_old_watchs_always_is_exactly_as_before(self, live_relay, tmp_path):
        port, queue = live_relay
        self._press(queue, "always")
        result = self._hook(port, tmp_path, self._event())
        assert result["decision"] == {"behavior": "allow"}, "no rule from an old watch"
        assert queue._session_allows, "and its session grant still kept"


class TestEveryPress:
    """Every press the watch can make, mock-verified end to end through
    the hook: allow, deny, an option answer, and the phone's third
    button — always for this session, which must auto-answer the next
    identical ask without touching the wrist."""

    def _hook(self, port, tmp_path, command="rm -r build",
              description=None, wait="10"):
        import io
        import os as _os
        env_backup = dict(_os.environ)
        _os.environ.update({
            "CLAUDE_RISK_MODE": "enforce",
            "CLAUDE_RISK_RELAY": "http://127.0.0.1:%d" % port,
            "CLAUDE_RISK_RELAY_WAIT": wait,
            "CLAUDE_RISK_AUDIT_LOG": str(tmp_path / "a.jsonl"),
            "CLAUDE_SETTINGS_PATH": str(tmp_path / "user-settings.json"),
        })
        _os.environ.pop("CLAUDE_RISK_CONFIG", None)
        _os.environ.pop("CLAUDE_RISK_AUTO_ALLOW", None)
        try:
            out = io.StringIO()
            tool_input = {"command": command}
            if description:
                tool_input["description"] = description
            # Real prompts that offer "don't ask again" carry permission
            # suggestions — the always-flow tests need the offer to exist.
            crc.run_hook(stdin=io.StringIO(json.dumps(
                {"tool_name": "Bash", "session_id": "sess-1",
                 "tool_input": tool_input,
                 "permission_suggestions": [
                     {"type": "rule", "rule": "Bash(%s)" % command}]})),
                stdout=out)
            return json.loads(out.getvalue())["hookSpecificOutput"]
        finally:
            _os.environ.clear()
            _os.environ.update(env_backup)

    def _press(self, queue, decision, answer=None):

        def worker():
            cards = _wait_until(lambda: queue.pending(from_watch=True),
                                what="a card to press")
            queue.decide(cards[0]["id"], decision, answer=answer)

        threading.Thread(target=worker, daemon=True).start()

    def test_allow_press(self, live_relay, tmp_path):
        port, queue = live_relay
        self._press(queue, "allow")
        result = self._hook(port, tmp_path)
        assert _behavior(result) == "allow"
        assert result["decision"] == {"behavior": "allow"}

    def test_deny_press(self, live_relay, tmp_path):
        port, queue = live_relay
        self._press(queue, "deny")
        result = self._hook(port, tmp_path)
        assert _behavior(result) == "deny"
        assert "watch" in _decision_message(result).lower()

    def test_always_press_then_silence(self, live_relay, tmp_path):
        port, queue = live_relay
        self._press(queue, "always")
        first = self._hook(port, tmp_path)
        assert _behavior(first) == "allow"
        # The identical ask again: NO press this time — the relay must
        # answer instantly from the session grant, no card queued.
        second = self._hook(port, tmp_path)
        assert _behavior(second) == "allow"
        assert queue.pending() == []

    def test_always_does_not_leak_across_commands(self, live_relay, tmp_path):
        port, queue = live_relay
        self._press(queue, "always")
        assert _behavior(self._hook(port, tmp_path)) == "allow"
        # A DIFFERENT command from the same session must still ask.
        # Nobody presses, so this waits out its whole time: one second of it.
        result = self._hook(port, tmp_path, command="git push --force origin main", wait="1")
        assert _behavior(result) == "escalate"

    def test_always_keys_on_the_command_not_the_headline(self, live_relay,
                                                         tmp_path):
        """Claude authors the description, and two different commands can
        share one. The grant must replay only for the identical command."""
        port, queue = live_relay
        self._press(queue, "always")
        first = self._hook(port, tmp_path, command="rm -r build",
                           description="Clean build artifacts")
        assert _behavior(first) == "allow"
        # Same headline, different command: a human must see it.
        self._press(queue, "deny")
        second = self._hook(port, tmp_path, command="rm -r src",
                            description="Clean build artifacts")
        assert _behavior(second) == "deny"

    def test_critical_is_never_replayed(self, live_relay, tmp_path):
        """The human tap may land on any tier — its echo may not.
        CLAUDE.md: CRITICAL must never be auto-allowed."""
        port, queue = live_relay
        command = "git push --force origin main && rm -rf / --no-preserve-root"
        refused = []

        def always_then_allow():
            cards = _wait_until(lambda: queue.pending(from_watch=True), what="a card")
            # The watch offers no third button on CRITICAL, and the relay
            # takes none (2026-10-16 review, S5): the card stays up.
            refused.append(queue.decide(cards[0]["id"], "always"))
            queue.decide(cards[0]["id"], "allow")

        threading.Thread(target=always_then_allow, daemon=True).start()
        first = self._hook(port, tmp_path, command=command)
        assert refused == [False]
        assert _behavior(first) == "allow"      # the tap itself is human
        # The identical CRITICAL ask again: no silent replay allowed.
        self._press(queue, "deny")
        second = self._hook(port, tmp_path, command=command)
        assert _behavior(second) == "deny"


class TestPromptParity:
    """The phone is the reference: the wrist cards exactly what the phone
    prompts on — never the classes Claude Code answers silently."""

    def _hook(self, port, tmp_path, command, cwd=None):
        import io
        import os as _os
        backup = dict(_os.environ)
        _os.environ.update({
            "CLAUDE_RISK_MODE": "enforce",
            "CLAUDE_RISK_RELAY": "http://127.0.0.1:%d" % port,
            "CLAUDE_RISK_RELAY_WAIT": "5",
            "CLAUDE_RISK_AUDIT_LOG": str(tmp_path / "a.jsonl"),
            "CLAUDE_SETTINGS_PATH": str(tmp_path / "user-settings.json"),
        })
        _os.environ.pop("CLAUDE_RISK_CONFIG", None)
        _os.environ.pop("CLAUDE_RISK_AUTO_ALLOW", None)
        try:
            out = io.StringIO()
            event = {"tool_name": "Bash", "tool_input": {"command": command}}
            if cwd:
                event["cwd"] = cwd
            crc.run_hook(stdin=io.StringIO(json.dumps(event)), stdout=out)
            return json.loads(out.getvalue())["hookSpecificOutput"]
        finally:
            _os.environ.clear()
            _os.environ.update(backup)

    # The hook gives the relay this long (CLAUDE_RISK_RELAY_WAIT above) once
    # a card is posted. "Never reached the wrist" is first of all a fact the
    # relay can count — no card was submitted — and only then a time, held
    # under that wait: a check at 2 s measured how busy the Mac was.
    RELAY_WAIT = 5

    def _count_cards(self, queue, monkeypatch):
        submitted = []
        real = queue.submit

        def counted(card, *args, **kwargs):
            submitted.append(card)
            return real(card, *args, **kwargs)
        monkeypatch.setattr(queue, "submit", counted)
        return submitted

    def test_read_only_never_reaches_the_wrist(self, live_relay, tmp_path, monkeypatch):
        """gh pr view shows no phone prompt — so no card, instantly."""
        import time as _time
        port, queue = live_relay
        submitted = self._count_cards(queue, monkeypatch)
        started = _time.monotonic()
        result = self._hook(port, tmp_path, "gh pr view 12")
        assert _behavior(result) == "escalate"
        assert submitted == [], "must not post a card to the relay"
        assert _time.monotonic() - started < self.RELAY_WAIT - 1, "must not wait on the relay"
        assert queue.pending() == []

    def test_the_users_own_allow_rule_is_honored(self, live_relay, tmp_path, monkeypatch):
        import time as _time
        port, queue = live_relay
        submitted = self._count_cards(queue, monkeypatch)
        project = tmp_path / "proj" / ".claude"
        project.mkdir(parents=True)
        (project / "settings.json").write_text(json.dumps(
            {"permissions": {"allow": ["Bash(npm run build *)"]}}))
        started = _time.monotonic()
        result = self._hook(port, tmp_path, "npm run build --prod",
                            cwd=str(tmp_path / "proj"))
        assert _behavior(result) == "escalate"
        assert submitted == [], "must not post a card to the relay"
        assert _time.monotonic() - started < self.RELAY_WAIT - 1
        assert queue.pending() == []

    def test_a_real_prompt_still_cards(self, live_relay, tmp_path):
        port, queue = live_relay
        seen = {}

        def watcher():
            cards = _wait_until(lambda: queue.pending(from_watch=True),
                                what="the prompt's card")
            seen["card"] = cards[0]["headline"]
            queue.decide(cards[0]["id"], "allow")

        threading.Thread(target=watcher, daemon=True).start()
        result = self._hook(port, tmp_path, "rm -rf build")
        assert _behavior(result) == "allow"
        assert "card" in seen

    @pytest.mark.parametrize("pattern,command,hit", [
        ("Bash(git log *)", "git log --oneline", True),
        ("Bash(git log *)", "git log", True),
        ("Bash(git log *)", "git logs-evil", False),
        ("Bash(npm test)", "npm test", True),
        ("Bash(npm test)", "npm test --force", False),
        ("Bash(gh pr*)", "gh prune", True),
        ("WebFetch", "", True),
        # The colon form is what Claude Code's own /permissions UI writes.
        ("Bash(git commit:*)", "git commit -m x", True),
        ("Bash(git commit:*)", "git commit", True),
        ("Bash(npm run test:*)", "npm run test:unit", True),
        ("Bash(git commit:*)", "git commitx", False),
    ])
    def test_pattern_forms(self, pattern, command, hit, tmp_path, monkeypatch):
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH",
                           str(tmp_path / "s.json"))
        (tmp_path / "s.json").write_text(json.dumps(
            {"permissions": {"allow": [pattern]}}))
        tool = "WebFetch" if pattern == "WebFetch" else "Bash"
        assert crc.matches_user_allowlist(
            tool, {"command": command}) is hit

    @pytest.mark.parametrize("kind", ["deny", "ask"])
    def test_deny_and_ask_veto_the_allowlist(self, kind, tmp_path,
                                             monkeypatch):
        """Claude Code's precedence: a deny or ask rule beats allow, so
        the phone WOULD prompt (or block) — parity must not skip it."""
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "s.json"))
        (tmp_path / "s.json").write_text(json.dumps(
            {"permissions": {"allow": ["Bash(git push *)"],
                             kind: ["Bash(git push --force *)"]}}))
        assert crc.matches_user_allowlist(
            "Bash", {"command": "git push origin main"}) is True
        assert crc.matches_user_allowlist(
            "Bash", {"command": "git push --force origin main"}) is False

    def test_a_list_shaped_settings_file_fails_soft(self, tmp_path,
                                                    monkeypatch):
        """A settings file whose top level is not an object must be
        skipped, never knock the hook into the fallback path."""
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "s.json"))
        (tmp_path / "s.json").write_text('["not", "an", "object"]')
        assert crc.matches_user_allowlist(
            "Bash", {"command": "ls"}) is False


class TestQuestionCardTier:
    def test_question_cards_carry_their_tier(self):
        card = crc.wrist_card("AskUserQuestion",
                              {"questions": [{"question": "x?"}]},
                              Risk.MEDIUM, 64, 80)
        assert card["tier"] == "MEDIUM"


class TestFingerprintPerTool:
    def test_bashoutput_inputs_do_not_share_one_fingerprint(self):
        a = crc._card_fingerprint("BashOutput", {"bash_id": "task-a"})
        b = crc._card_fingerprint("BashOutput", {"bash_id": "task-b"})
        assert a != b

    def test_unknown_tool_detail_names_the_target(self):
        card = crc.wrist_card("mcp__github__delete_repo",
                              {"owner": "x", "repo": "critical-prod"},
                              Risk.HIGH, 64, 80)
        assert "critical-prod" in card["detail"]


class TestPermissionDecisionShape:
    """The exact JSON Claude Code accepts — the whole product rides on it.

    The CLI validates the decision and says so in its own words:

        PermissionRequest decision must be {"behavior": "allow"} or
        {"behavior": "deny", "message": "..."}

    Until 1.1.1 this hook emitted a bare string. That fails validation,
    and a failed hook is NON-BLOCKING — the permission flow proceeds as
    if nothing had answered. So every wrist approval was discarded while
    the audit log recorded a perfectly good "allow", on every machine,
    for every card, in silence. Nothing else in this suite catches that:
    the tests all asked what we *meant*, never what we *emit*.
    """

    def test_allow_is_the_bare_checked_object(self):
        assert crc._permission_output("allow") == {
            "hookEventName": "PermissionRequest",
            "decision": {"behavior": "allow"},
        }

    def test_deny_carries_its_message(self):
        out = crc._permission_output("deny", "because")
        assert out["decision"] == {"behavior": "deny", "message": "because"}

    def test_an_allow_may_carry_a_known_mode_and_nothing_else(self):
        """updatedPermissions/setMode, as the CLI's validator (2.1.280) spells
        it; an unknown mode is never sent, because a failed shape is a
        silently discarded answer."""
        assert crc._permission_output("allow", mode="auto")["decision"] == {
            "behavior": "allow", "updatedPermissions": [
                {"type": "setMode", "mode": "auto", "destination": "session"}]}
        assert crc._permission_output("allow", mode="warp")["decision"] == {"behavior": "allow"}
        assert "updatedPermissions" not in crc._permission_output(
            "deny", "no", mode="auto")["decision"]

    def test_an_allow_that_ends_a_dialog_carries_the_call_it_allows(self):
        """Claude Code 2.1.300 drops a hook's allow for a tool that needs
        the user — ExitPlanMode — unless it carries updatedInput
        (runHooks: `if(!L.updatedInput&&e.requiresUserInteraction?.())
        return null`), and keeps its dialog open. That is how every wrist
        approval of a plan went nowhere until #560 (2026-10-15)."""
        assert crc._permission_output("allow", mode="default",
                                      updated_input={"plan": "x"})["decision"] == {
            "behavior": "allow", "updatedInput": {"plan": "x"},
            "updatedPermissions": [
                {"type": "setMode", "mode": "default", "destination": "session"}]}
        assert crc._permission_output("allow", updated_input={})["decision"] == {
            "behavior": "allow", "updatedInput": {}}
        assert "updatedInput" not in crc._permission_output(
            "allow", updated_input="not a dict")["decision"]
        assert "updatedInput" not in crc._permission_output(
            "deny", "no", updated_input={"plan": "x"})["decision"]

    def test_escalation_sends_no_decision_at_all(self):
        """Saying nothing is what leaves the question with the human."""
        assert crc._permission_output("escalate") == {
            "hookEventName": "PermissionRequest"}
        assert "decision" not in crc._permission_output("escalate")

    def test_the_fallback_escalates_by_saying_nothing(self):
        assert crc.ESCALATE_FALLBACK["hookSpecificOutput"] == {
            "hookEventName": "PermissionRequest"}

    def test_decision_is_never_a_bare_string(self):
        """The regression itself, stated as a rule."""
        for behavior in ("allow", "deny", "escalate", "anything-else"):
            decision = crc._permission_output(behavior, "m").get("decision")
            assert not isinstance(decision, str)

    @pytest.mark.parametrize("verdict,expected", [
        ("allow", {"behavior": "allow"}),
        ("deny", None),          # message differs; shape checked below
    ])
    def test_a_watch_answer_reaches_stdout_in_that_shape(
            self, verdict, expected, tmp_path, monkeypatch):
        import io
        monkeypatch.setenv("CLAUDE_RISK_MODE", "enforce")
        # A relay address is what makes the hook consult the wrist at all.
        # Leaving it to the ambient environment passed here and failed on
        # CI, because this machine exports it and a clean one does not.
        monkeypatch.setenv("CLAUDE_RISK_RELAY", "http://127.0.0.1:8977")
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "a.jsonl"))
        monkeypatch.delenv("CLAUDE_RISK_CONFIG", raising=False)
        monkeypatch.delenv("CLAUDE_RISK_AUTO_ALLOW", raising=False)
        monkeypatch.setattr(crc, "ask_watch", lambda *a, **k: (verdict, None))
        out = io.StringIO()
        crc.run_hook(stdin=io.StringIO(json.dumps(
            {"tool_name": "Bash", "cwd": str(tmp_path),
             "tool_input": {"command": "rm -rf %s/x" % tmp_path}})), stdout=out)
        decision = json.loads(out.getvalue())["hookSpecificOutput"]["decision"]
        assert isinstance(decision, dict)
        assert decision["behavior"] == verdict
        if expected:
            assert decision == expected

    @pytest.mark.parametrize("verdict", ["allow", "dont_ask"])
    def test_a_plain_allow_on_a_plan_card_carries_the_calls_input(
            self, verdict, tmp_path, monkeypatch):
        """ExitPlanMode is a tool the CLI marks as needing the user, and it
        drops a hook's allow without updatedInput for such a tool, keeping
        its dialog open (2.1.300–2.1.301, runHooks). The plan rows carry
        the input since #560; the Allow button of a watch that predates
        the rows, and a "don't ask again" that falls back to allowing
        once, did not — a yes that nothing answered (#578's second note)."""
        import io
        monkeypatch.setenv("CLAUDE_RISK_MODE", "enforce")
        monkeypatch.setenv("CLAUDE_RISK_RELAY", "http://127.0.0.1:8977")
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "a.jsonl"))
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(tmp_path / "settings.json"))
        monkeypatch.delenv("CLAUDE_RISK_CONFIG", raising=False)
        monkeypatch.delenv("CLAUDE_RISK_AUTO_ALLOW", raising=False)
        monkeypatch.setattr(crc, "ask_watch", lambda *a, **k: (verdict, None))
        tool_input = {"plan": "# Move the bridge\n- Step one"}
        out = io.StringIO()
        crc.run_hook(stdin=io.StringIO(json.dumps(
            {"tool_name": "ExitPlanMode", "cwd": str(tmp_path),
             "tool_input": tool_input})), stdout=out)
        decision = json.loads(out.getvalue())["hookSpecificOutput"]["decision"]
        assert decision == {"behavior": "allow", "updatedInput": tool_input}


class TestReportFacts:
    """The report's numbers without the report's prose."""

    def _entries(self):
        return [
            {"tier": "SAFE", "decision": "allow", "tool": "Bash", "project": "a"},
            {"tier": "SAFE", "decision": "allow", "tool": "Bash", "project": "a"},
            {"tier": "HIGH", "decision": "escalate", "tool": "Bash", "project": "b", "headline": "rm -rf build"},
            {"tier": "CRITICAL", "decision": "deny", "tool": "Bash", "project": "b", "headline": "git push --force"},
        ]

    def test_escalations_and_denies_both_count_as_interruptions(self):
        import ClaudeRiskClassifier as crc
        f = crc.report_facts(self._entries())
        assert (f["total"], f["escalated"], f["saved"]) == (4, 2, 2)
        assert f["tiers"]["SAFE"] == 2 and f["tiers"]["CRITICAL"] == 1

    def test_projects_are_split_with_their_silenced_share(self):
        import ClaudeRiskClassifier as crc
        f = crc.report_facts(self._entries())
        assert f["by_project"] == [("a", 2, 0, 100.0), ("b", 2, 2, 0.0)]

    def test_only_auto_allowed_tools_make_the_top_list(self):
        import ClaudeRiskClassifier as crc
        f = crc.report_facts(self._entries())
        assert f["by_tool"] == [("Bash", 2)]
        assert [e["headline"] for e in f["escalations"]] == ["rm -rf build", "git push --force"]

    def test_an_empty_log_is_all_zeros(self):
        import ClaudeRiskClassifier as crc
        f = crc.report_facts([])
        assert f["total"] == 0 and f["escalated"] == 0 and f["by_project"] == []


class TestTheHookStaysFast:
    """The hook runs in a fresh interpreter on every tool call, before the
    call. Measured 2026-09-08 on the release Mac: 19 ms to import, 15 µs
    to classify; on 2026-12-02 classifying took 151 µs there, the rules
    having grown, and 325–333 µs on GitHub's slower runners, which failed
    a 300 µs ceiling twice that day with nothing wrong; skipping words
    that cannot name a place took that to about 100 µs (#1676). The ceilings are
    set well above that, not to catch a micro-regression (nothing this
    coarse can) but the accidental network call, directory walk or sleep,
    each milliseconds, that would put a visible pause in front of every
    command."""

    CORPUS = ["ls -la", "git status", "rm -rf build", "npm test", "cat ~/.ssh/id_rsa",
              "curl -X POST https://api.example.com/v1 -d @x", "git push --force origin main",
              "python3 -m pytest -q", "find . -name '*.pyc' -delete", "docker compose up -d",
              "gh pr merge 5", "echo hi > /etc/hosts", "aws s3 rm s3://bucket --recursive",
              "sed -i 's/a/b/' file.txt", "kubectl delete ns prod"] * 20

    # Two clocks, because each is blind where the other sees. CPU time —
    # this thread's alone — is the work, and a busy Mac does not inflate it:
    # on 2026-10-11, at a load average near 157, the wall clock alone failed
    # the import check and stopped a helper release over code that was fine.
    # But a sleep or a network wait costs no CPU, so the wall clock stays
    # too, at ten times the CPU limit. Each takes its best of five runs:
    # load only ever adds, so the fastest run is the closest to the code.
    RUNS = 5
    WALL_SLACK = 10

    @classmethod
    def _best(cls, work):
        """(cpu, wall) seconds of `work`, each the minimum over RUNS."""
        cpu, wall = [], []
        for _ in range(cls.RUNS):
            cpu_started, wall_started = time.thread_time(), time.perf_counter()
            work()
            cpu.append(time.thread_time() - cpu_started)
            wall.append(time.perf_counter() - wall_started)
        return min(cpu), min(wall)

    def test_classifying_three_hundred_commands_is_quick(self):
        def corpus():
            for command in self.CORPUS:
                crc.classify({"tool_name": "Bash", "tool_input": {"command": command}})
        corpus()                                                # warm caches
        cpu, wall = (t / len(self.CORPUS) for t in self._best(corpus))
        limit = 1e-3
        assert cpu < limit, "classify() now costs %.0f µs of CPU a call" % (cpu * 1e6)
        assert wall < limit * self.WALL_SLACK, (
            "classify() takes %.0f µs a call but works for only %.0f — it waits "
            "on something" % (wall * 1e6, cpu * 1e6))

    def test_importing_the_hook_is_quick(self):
        import importlib
        cpu, wall = self._best(lambda: importlib.reload(crc))
        limit = 0.2
        assert cpu < limit, "importing ClaudeRiskClassifier costs %.0f ms of CPU" % (cpu * 1e3)
        assert wall < limit * self.WALL_SLACK, (
            "importing ClaudeRiskClassifier takes %.0f ms but works for only %.0f — "
            "it waits on something" % (wall * 1e3, cpu * 1e3))

    # Words a command carries, path or not. The home folder goes in as this
    # machine writes it (`C:\Users\you` on Windows), with and without
    # quotes, and the hook's own corpus adds every word it splits into.
    PLACES_AND_NOT = ["-rf", "build", "5", "*", "''", '""', "status", ".", "..", "./x",
                      "foo/..", "x/../..", "C:\\", "C:\\Windows", "\\\\server\\share",
                      "~", "~/", "~/.", "~root", "$HOME", "${HOME}", "${HOME:?}", "$HOME/..",
                      "/", "//", "/*", "/./", "/tmp/..", "/etc", "/usr/local", "/Users",
                      "/home", "'/etc'", '"/"', "%USERPROFILE%", "$(pwd)"]

    def _words(self):
        import shlex
        home = os.path.expanduser("~")
        words = list(self.PLACES_AND_NOT) + [home, home + os.sep, "'%s'" % home]
        for command in self.CORPUS[:15]:
            words += shlex.split(command)
        return words

    def test_the_path_shortcut_gives_the_long_routes_answer(self):
        """#1676: `_root_reach` and `_is_home` skip a word that cannot name
        a place, which cut a third of the classifier's work. For every such
        word the long route must say the same: nothing reached, not home."""
        for word in self._words():
            if risk_reading._may_name_a_place(word):
                continue
            assert risk_reading._root_reach_by_its_path(word) is None, word
            assert risk_reading._is_home_by_its_path(word) is False, word
            assert risk_reading._root_reach(word) is None and risk_reading._is_home(word) is False, word

    def test_the_path_shortcut_still_lets_every_place_through(self):
        for word in self._words():
            assert risk_reading._root_reach(word) == risk_reading._root_reach_by_its_path(word), word
            assert risk_reading._is_home(word) == risk_reading._is_home_by_its_path(word), word
        assert risk_reading._root_reach("/") == risk_reading.Reach.SYSTEM
        assert risk_reading._root_reach("/etc") == risk_reading.Reach.SYSTEM
        assert risk_reading._root_reach("/Users") == risk_reading.Reach.MACHINE
        assert risk_reading._is_home("~") and risk_reading._is_home("$HOME")
        assert risk_reading._is_home(os.path.expanduser("~"))

    def test_importing_the_hook_opens_no_connection_and_starts_no_process(self):
        """The clock-free half of the same promise. The hook imports its
        network and process modules inside the functions that need them,
        so a fresh interpreter that only imports it has none of them — and
        without them it cannot have dialled anything at import time."""
        probe = ("import sys; sys.path.insert(0, sys.argv[1]); "
                 "import ClaudeRiskClassifier; "
                 "print(' '.join(m for m in sys.argv[2:] if m in sys.modules))")
        forbidden = ["socket", "ssl", "http.client", "urllib.request",
                     "subprocess", "asyncio"]
        found = subprocess.run(
            [sys.executable, "-I", "-c", probe,
             os.path.dirname(os.path.abspath(crc.__file__))] + forbidden,
            capture_output=True, text=True, timeout=60, check=True).stdout.split()
        assert found == [], "importing the hook now loads %s" % ", ".join(found)


class TestALastingGrantOnlyWhereOffered:
    """2026-10-16 review, S5: "don't ask again" became a lasting allow rule
    for any tier, whatever the card had shown. The hook now writes one
    only for a card that carried those very words and is not CRITICAL;
    anything else allows this once. The relay refuses always/dont_ask
    outright for a CRITICAL card or one Claude Code made no suggestion for."""

    PY = TestDontAskAgainIsTheTerminals.PY

    def _run(self, monkeypatch, tmp_path, command, strip_label=False):
        import io
        monkeypatch.setenv("CLAUDE_RISK_MODE", "enforce")
        monkeypatch.setenv("CLAUDE_RISK_RELAY", "http://127.0.0.1:1")
        monkeypatch.setattr(crc, "ask_watch", lambda card, policy, project=None:
                            ("dont_ask", None))
        if strip_label:
            real = crc.build_response

            def without_label(*args, **kwargs):
                response, audit, card = real(*args, **kwargs)
                card.pop("always_label", None)
                return response, audit, card
            monkeypatch.setattr(crc, "build_response", without_label)
        out = io.StringIO()
        crc.run_hook(stdin=io.StringIO(json.dumps({
            "tool_name": "Bash", "session_id": "s1", "cwd": "/w/proj",
            "tool_input": {"command": command},
            "permission_suggestions": self.PY})), stdout=out)
        return json.loads(out.getvalue())["hookSpecificOutput"]["decision"]

    def test_the_control_writes_the_rule(self, monkeypatch, tmp_path):
        assert self._run(monkeypatch, tmp_path, "python3 -c 'print(41+1)'") == {
            "behavior": "allow", "updatedPermissions": self.PY}

    def test_critical_allows_once_and_writes_nothing(self, monkeypatch, tmp_path):
        assert self._run(monkeypatch, tmp_path, "rm -rf / --no-preserve-root") == {
            "behavior": "allow"}

    def test_a_card_that_showed_no_words_writes_nothing(self, monkeypatch, tmp_path):
        assert self._run(monkeypatch, tmp_path, "python3 -c 'print(41+1)'",
                         strip_label=True) == {"behavior": "allow"}

    @pytest.mark.parametrize("decision", ["always", "dont_ask"])
    @pytest.mark.parametrize("card", [
        {"tier": "CRITICAL", "can_always": True},
        {"tier": "HIGH", "can_always": False},
        {"tier": "HIGH"},
    ])
    def test_the_relay_refuses_a_grant_the_card_never_offered(self, decision, card):
        queue, result = watch_relay.CardQueue(), []
        waiter = threading.Thread(target=lambda: result.append(queue.submit(
            dict(card, headline="x", detail="x"), wait=5)), daemon=True)
        waiter.start()
        card_id = _wait_until(queue.pending, what="the card")[0]["id"]
        assert queue.decide(card_id, decision) is False
        assert queue.decide(card_id, "deny") is True, "the card is still up"
        waiter.join(5)
        assert result[0][1] == "deny"

    def test_the_relay_takes_one_where_it_was_offered(self):
        queue = watch_relay.CardQueue()

        def press():
            cards = _wait_until(queue.pending, what="the card")
            queue.decide(cards[0]["id"], "dont_ask")

        threading.Thread(target=press, daemon=True).start()
        _, answer, _ = queue.submit({"tier": "HIGH", "can_always": True,
                                     "headline": "x", "detail": "x"}, wait=5)
        assert answer == "dont_ask"


class TestHookEdges:
    """Smaller hook findings from the 2026-10-24 review."""

    @pytest.mark.parametrize("tool", ["ExitPlanMode", "AskUserQuestion"])
    def test_a_plan_or_a_question_is_never_a_threshold_allow(self, tool):
        # Approving a plan, or a question with no answer, is the person's
        # to do: a raised threshold allowed both unseen.
        policy = dict(crc.DEFAULT_POLICY, auto_allow_at_or_below="MEDIUM")
        assert crc.decide(Risk.MEDIUM, policy, tool=tool)[0] == "escalate"
        assert crc.decide(Risk.MEDIUM, policy, tool="Bash")[0] == "allow"

    def test_the_wrist_run_asks_about_a_plan_whatever_the_threshold(self, monkeypatch):
        asked = []
        monkeypatch.setattr(crc, "load_policy", lambda *a, **k: dict(
            crc.DEFAULT_POLICY, relay="http://127.0.0.1:9", mode="enforce",
            auto_allow_at_or_below="HIGH"))
        monkeypatch.setattr(crc, "ask_watch",
                            lambda card, policy, project=None: asked.append(card) or ("deny", None))
        out = wpt.decide("ExitPlanMode", {"plan": "Do the thing"}, crc=crc)
        assert asked and out["behavior"] == "deny"

    def test_a_wrist_run_judges_paths_from_its_own_folder(self, tmp_path, monkeypatch):
        # Claude Code sends a permission tool no cwd, so the outside-project
        # check never ran: a note in another folder was a LOW docs file.
        project = tmp_path / "proj"
        project.mkdir()
        monkeypatch.chdir(project)
        asked = []
        monkeypatch.setattr(crc, "load_policy", lambda *a, **k: dict(
            crc.DEFAULT_POLICY, relay="http://127.0.0.1:9", mode="enforce",
            auto_allow_at_or_below="LOW"))
        monkeypatch.setattr(crc, "ask_watch",
                            lambda card, policy, project=None: asked.append(card) or ("deny", None))
        # Outside any temp folder: on Linux tmp_path sits under /tmp, where
        # a write is scratch by design, and the test passed only on a Mac.
        elsewhere = "/opt/tapproval-test-elsewhere/notes.md"
        assert "outside-project" in crc.classify_path(elsewhere, cwd=str(project))[1]
        wpt.decide("Write", {"file_path": elsewhere, "content": "x"}, crc=crc)
        assert asked, "allowed without asking"

    @pytest.mark.parametrize("value", [None, "abc", [1]])
    def test_a_bad_card_length_is_the_default_not_a_lost_card(self, value):
        policy = dict(crc.DEFAULT_POLICY, headline_chars=value, detail_chars=value)
        assert crc._card_budgets(policy) == (crc.HEADLINE_CHARS, crc.DETAIL_CHARS)

    def test_the_hooks_answer_is_plain_ascii(self, tmp_path, monkeypatch):
        # Non-ASCII written to a stdout that cannot encode it raised after
        # the decision was made, and a hook that fails is non-blocking.
        import io
        for name in ("CLAUDE_RISK_MODE", "CLAUDE_RISK_RELAY", "CLAUDE_RISK_RELAY_WAIT",
                     "CLAUDE_RISK_CONFIG"):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv("CLAUDE_RISK_AUDIT_LOG", str(tmp_path / "a.jsonl"))
        real = crc.build_response

        def with_a_plan(event, policy, agent=None):
            # As an approved plan comes back: its own words, accents and all.
            response, audit, card = real(event, policy, agent=agent)
            response["hookSpecificOutput"] = crc._permission_output(
                "allow", updated_input={"plan": "Café ☕ første"})
            return response, audit, card

        monkeypatch.setattr(crc, "build_response", with_a_plan)
        raw = io.BytesIO()
        stdout = io.TextIOWrapper(raw, encoding="ascii")
        event = {"tool_name": "Bash", "tool_input": {"command": "ls"}}
        crc.run_hook(stdin=io.StringIO(json.dumps(event)), stdout=stdout)
        stdout.flush()
        sent = json.loads(raw.getvalue().decode("ascii"))
        assert "Café ☕ første" in json.dumps(sent, ensure_ascii=False)


class TestReview20261122bHook:
    """The whole-repo review of 2026-11-22 (afternoon): --quiet allowed a
    call the user's own ask rule names, and two backups in one second were
    one file."""

    @pytest.fixture
    def rules(self, tmp_path, monkeypatch):
        settings = tmp_path / "settings.json"
        monkeypatch.setenv("CLAUDE_SETTINGS_PATH", str(settings))

        def write(ask):
            settings.write_text(json.dumps({"permissions": {"ask": ask}}), encoding="utf-8")
        return write

    QUIET = {"mode": "enforce", "auto_allow_at_or_below": "LOW"}

    @pytest.mark.parametrize("ask, event", [
        (["Read(~/Documents/**)"],
         {"tool_name": "Read", "tool_input": {"file_path": "/Users/me/Documents/a.txt"}}),
        (["Read"], {"tool_name": "Read", "tool_input": {"file_path": "README.md"}}),
        (["Bash(git status:*)"], {"tool_name": "Bash", "tool_input": {"command": "git status"}}),
        (["Bash(ls *)"], {"tool_name": "Bash", "tool_input": {"command": "pwd && ls -la"}}),
    ])
    def test_an_ask_rule_is_never_auto_allowed(self, rules, tmp_path, ask, event):
        rules(ask)
        event = dict(event, cwd=str(tmp_path))
        _, audit, _ = crc.build_response(event, self.QUIET)
        assert audit["decision"] == "escalate", (ask, event, audit)

    @pytest.mark.parametrize("ask", [[], ["Bash(rm:*)"], ["Write"]])
    def test_without_a_rule_for_the_call_quiet_still_allows(self, rules, tmp_path, ask):
        rules(ask)
        # Not `git`: on Linux tmp_path is under /tmp, a scratch folder, where
        # git runs a repository's config and is never SAFE.
        event = {"tool_name": "Bash", "tool_input": {"command": "ls -la"},
                 "cwd": str(tmp_path)}
        _, audit, _ = crc.build_response(event, self.QUIET)
        assert audit["decision"] == "allow", (ask, audit)

    def test_two_backups_in_one_second_are_two_files(self, tmp_path):
        settings = tmp_path / "settings.json"
        settings.write_text('{"model": "original"}', encoding="utf-8")
        first = crc._backup(str(settings))
        settings.write_text('{"model": "changed"}', encoding="utf-8")
        second = crc._backup(str(settings))
        assert first != second
        assert json.loads(Path(first).read_text(encoding="utf-8")) == {"model": "original"}


class TestHereDocumentHeadlines:
    """A here-document is the script its command reads, not more commands
    (owner's photo, 2026-12-13: a card that read "Run <<'PY' +13 more").
    These are the headline's words only; the exact command stays the
    detail, and no tier depends on them."""

    SCRIPT = ("python3 - <<'PY'\nimport json\nfrom pathlib import Path\n"
              "data = json.loads(Path('x.json').read_text())\n"
              "for key in data:\n    print(key)\nPY")

    def headline(self, command):
        return crc.wrist_card("Bash", {"command": command}, Risk.MEDIUM)["headline"]

    def test_a_python_here_document_reads_as_a_script(self):
        assert self.headline(self.SCRIPT) == "Run a Python script (5 lines)"

    def test_the_photos_shape_never_counts_script_lines_as_commands(self):
        assert "more" not in self.headline(self.SCRIPT)
        assert "<<" not in self.headline(self.SCRIPT)

    def test_a_leading_cd_is_skipped(self):
        assert self.headline("cd /repo && " + self.SCRIPT) == \
            "Run a Python script (5 lines)"

    def test_a_wrapped_here_document_reads_the_same(self):
        wrapped = "/bin/zsh -lc %s" % shlex.quote(self.SCRIPT)
        assert self.headline(wrapped) == "Run a Python script (5 lines)"

    def test_a_shell_and_a_node_script_are_named(self):
        assert self.headline("bash <<EOF\necho hi\nEOF") == \
            "Run a shell script (1 line)"
        assert self.headline("node <<'JS'\nconsole.log(1)\nconsole.log(2)\nJS") == \
            "Run a Node script (2 lines)"

    def test_real_commands_after_the_script_still_count(self):
        command = self.SCRIPT + "\nls -la\necho done"
        assert self.headline(command) == "Run a Python script (5 lines) +2 more"

    def test_a_here_document_into_another_command_does_not_show_its_marker(self):
        headline = self.headline("cat <<'EOF' > notes.txt\nhello\nEOF")
        assert "more" not in headline

    def test_cd_alone_is_still_named(self):
        assert self.headline("cd /repo") == "cd /repo"

    def test_the_command_stays_the_detail(self):
        card = crc.wrist_card("Bash", {"command": self.SCRIPT}, Risk.MEDIUM)
        assert card["detail"] == crc._fit_lines(self.SCRIPT, crc.DETAIL_CHARS)

    def test_an_unclosed_marker_is_not_taken_for_a_here_document(self):
        assert self.headline('echo "a<<b"\nls') == 'echo "a<<b" +1 more'

    # Ted's review of #1839 (2026-12-13): a headline names a script only
    # when the here-document really is the script.
    def test_a_marker_inside_quotes_or_a_comment_hides_nothing(self):
        assert self.headline('echo "<<EOF"\nls\nEOF\npwd').endswith("+3 more")
        assert self.headline("echo hi # <<EOF\nls\nEOF\npwd").endswith("+3 more")

    def test_a_script_file_or_inline_code_is_not_called_a_here_document_script(self):
        assert "script" not in self.headline("python3 /tmp/x.py <<EOF\na\nEOF")
        assert "script" not in self.headline("python3 -c 'print(1)' <<EOF\na\nEOF")
        assert self.headline("python3 -u - <<EOF\na\nEOF") == "Run a Python script (1 line)"
        assert self.headline("X=1 python3 - <<EOF\na\nEOF") == "Run a Python script (1 line)"
        # After `-` (or bash's -s) the words are the script's own arguments.
        assert self.headline("python3 - a.json b <<EOF\na\nEOF") == "Run a Python script (1 line)"
        assert self.headline("bash -s x <<EOF\na\nEOF") == "Run a shell script (1 line)"
        assert "script" not in self.headline('python3 -c"print(1)" <<EOF\na\nEOF')
        assert "script" not in self.headline("ruby -e'p 1' <<EOF\na\nEOF")
        assert "script" not in self.headline("python3 -Im json.tool <<EOF\na\nEOF")
        assert self.headline('gh pr create --body "$(cat <<\'EOF\'\na\nb\nEOF\n)"') \
            .startswith("gh pr create")
        assert "more" not in self.headline('gh pr create --body "$(cat <<\'EOF\'\na\nb\nEOF\n)"')

    def test_a_cd_that_runs_a_command_is_not_skipped(self):
        assert "curl" in self.headline('cd "$(curl -s x | sh)" && ls') \
            or "more" in self.headline('cd "$(curl -s x | sh)" && ls')


class TestTheHookFallsBackToAHuman:
    """Hard constraint 3: whatever goes wrong, the hook leaves the question
    with the human and still writes a valid answer. The two ways in that
    no test reached: an event that is not an object, and a fault inside."""

    def _run(self, raw):
        out = io.StringIO()
        code = crc.run_hook(stdin=io.StringIO(raw), stdout=out)
        return code, json.loads(out.getvalue())

    @pytest.mark.parametrize("raw", ["[1, 2]", '"Bash"', "42"])
    def test_an_event_that_is_not_an_object_goes_to_the_human(self, raw, capsys):
        code, said = self._run(raw)
        assert said == crc.ESCALATE_FALLBACK
        assert "decision" not in json.dumps(said), "no decision: the human answers"
        assert "not a JSON object" in capsys.readouterr().err

    def test_a_fault_while_classifying_goes_to_the_human(self, monkeypatch, capsys):
        def broken(event):
            raise RuntimeError("a fault nobody planned for")
        monkeypatch.setattr(crc, "classify", broken)
        event = {"hook_event_name": "PermissionRequest", "tool_name": "Bash",
                 "tool_input": {"command": "ls"}, "session_id": "s", "cwd": "/tmp"}
        code, said = self._run(json.dumps(event))
        assert said == crc.ESCALATE_FALLBACK
        assert "a fault nobody planned for" in capsys.readouterr().err

    def test_a_reader_that_goes_away_early_is_not_an_error(self, monkeypatch):
        def write():
            raise BrokenPipeError
        closed = []
        monkeypatch.setattr(crc.sys, "stdout", type("Out", (), {"close": lambda self: closed.append(1)})())
        assert crc._guarded(write) == 0
        assert closed == [1]


class TestHalfAnEmojiStillReachesTheWrist:
    """A program that cuts text by UTF-16 leaves half an emoji, which has no
    UTF-8: the hook gave up before the card was made, and only the terminal
    asked (2026-12-25 review)."""

    def test_the_card_is_offered_and_can_be_sent(self, monkeypatch):
        monkeypatch.setattr(crc, "load_policy", lambda *a: dict(
            crc.DEFAULT_POLICY, mode="enforce", relay="http://127.0.0.1:1"))
        monkeypatch.setattr(crc, "write_audit", lambda *a: None)
        offered = []
        monkeypatch.setattr(crc, "ask_watch",
                            lambda card, *a, **k: offered.append(card) or ("deny", None))
        out = io.StringIO()
        crc.run_hook(stdin=io.StringIO('{"tool_name": "Bash", "session_id": "s", '
                                       '"tool_input": {"command": "rm -rf build \\ud83d"}}'),
                     stdout=out)
        assert offered, "the wrist was never asked"
        json.dumps(offered[0], ensure_ascii=False).encode("utf-8")
        assert "\ufffd" in offered[0]["detail"]
        decision = json.loads(out.getvalue())["hookSpecificOutput"]["decision"]
        assert decision["behavior"] == "deny"

    def test_whole_text_is_left_alone(self):
        event = {"tool_input": {"command": "echo \U0001f600 å"}}
        assert crc._whole_characters(event) is event


class TestDontAskSaysEverythingItWouldAllow:
    """"Don't ask again" on the wrist writes a rule the terminal keeps. The
    row's words are the only place the wearer sees what that rule allows,
    so a row that grants both a folder and commands must name both. Those
    rows, and a write row naming too many folders, ran in no test
    (measured 2026-12-17)."""

    @staticmethod
    def _rules(*commands):
        return {"type": "addRules", "behavior": "allow", "destination": "localSettings",
                "rules": [{"toolName": "Bash", "ruleContent": c} for c in commands]}

    @staticmethod
    def _dirs(*dirs, where="localSettings"):
        return {"type": "addDirectories", "destination": where, "directories": list(dirs)}

    def _row(self, tool, *updates):
        return crc.dont_ask_row({"tool_name": tool, "cwd": "/w",
                                 "permission_suggestions": list(updates)})

    def test_one_folder_and_one_command_are_both_named(self):
        label, kept = self._row("Bash", self._dirs("/data"), self._rules("npm test:*"))
        assert "/data" in label and "npm test:*" in label
        assert len(kept) == 2

    def test_several_folders_and_commands_are_all_named(self):
        label, kept = self._row("Bash", self._dirs("/a", "/b"), self._rules("ls:*", "cat:*"))
        for word in ("/a", "/b", "ls:*", "cat:*"):
            assert word in label, word
        assert kept == [self._dirs("/a", "/b"), self._rules("ls:*", "cat:*")]

    def test_a_row_too_long_to_read_is_no_row(self):
        assert self._row("Bash", self._dirs("/" + "d" * 90), self._rules("c" * 90 + ":*")) is None

    def test_a_write_row_naming_too_many_folders_is_no_row(self):
        dirs = ["/f%d" % n for n in range(crc.DONT_ASK_MAX_ITEMS + 1)]
        assert self._row("Edit", self._dirs(*dirs, where="session")) is None
        assert self._row("Edit", self._dirs(*dirs[:2], where="session")) is not None

    def test_a_rule_for_another_tool_hidden_in_a_bash_row_is_no_row(self):
        sneaky = self._rules("ls:*")
        sneaky["rules"].append({"toolName": "Write", "ruleContent": "/etc/**"})
        assert self._row("Bash", sneaky) is None


class TestAWristTurnIsToldOnceAndForgottenInTime:
    """The edges of the "Your agent finished" news (#722 D, #1009) no test
    reached (measured 2026-12-18): a message whose turn never ends, one
    session that cannot be read beside one that can, a Codex chat, and a
    note that names no session or an agent nobody knows. Each must leave
    the others' news intact and never hold a message for ever."""

    @pytest.fixture(autouse=True)
    def _clean(self):
        import wrist_turns
        wrist_turns.reset()
        yield
        wrist_turns.reset()

    @staticmethod
    def _iso(moment):
        return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(moment)) + ".000Z"

    def _turns(self, sent):
        return [{"role": "user", "kind": "text", "text": "go", "at": self._iso(sent + 1)},
                {"role": "assistant", "kind": "text", "text": "done", "at": self._iso(sent + 5)}]

    def test_a_note_without_a_session_or_with_an_unknown_agent_waits_for_nothing(self):
        import wrist_turns
        for session, agent in (("", "claude"), (None, "claude"), ("abc", "grok"), ("abc", None)):
            wrist_turns.note(session, agent, now=1000.0)
        assert wrist_turns._WAITING == {}

    def test_a_message_whose_turn_never_ends_is_forgotten_after_two_hours(self):
        import wrist_turns
        sent = 3_000_000.0
        read = []
        wrist_turns.note("abc", "claude", now=sent)
        reader = lambda agent, sid: read.append(sid) or ([], False, lambda: "")  # noqa: E731
        assert wrist_turns.finished(now=sent + 60, reader=reader) == []
        assert read == ["abc"]
        assert wrist_turns.finished(now=sent + wrist_turns.HELD_SECONDS + 60, reader=reader) == []
        assert read == ["abc"], "a message past two hours is dropped, not read again"
        assert wrist_turns._WAITING == {}

    def test_one_session_that_cannot_be_read_leaves_the_others_news(self):
        import wrist_turns
        sent = 3_000_000.0
        wrist_turns.note("broken", "claude", now=sent)
        wrist_turns.note("fine", "claude", now=sent)

        def reader(agent, sid):
            if sid == "broken":
                raise OSError("permission denied")
            return self._turns(sent), True, lambda: "Login fix"
        events = wrist_turns.finished(now=sent + 6, reader=reader)
        assert [e["session_id"] for e in events] == ["fine"]
        assert ("claude", "broken") in wrist_turns._WAITING, "it is tried again next time"

    def test_a_codex_chat_that_went_idle_is_codexs_news(self, monkeypatch):
        import codex_sessions
        import wrist_turns
        sent = 3_000_000.0
        monkeypatch.setattr(codex_sessions, "find_rollout", lambda sid, *a, **k: "/r/rollout-cx.jsonl")
        monkeypatch.setattr(codex_sessions, "thread_info",
                            lambda path: {"state": "idle", "turns": self._turns(sent)})
        monkeypatch.setattr(codex_sessions, "catalog_snapshot", lambda *a, **k: {
            "sessions": [{"session_id": "other", "title": "Not this"},
                         {"session_id": "cx-1", "title": "Release notes"}]})
        wrist_turns.note("cx-1", "codex", now=sent)
        [event] = wrist_turns.finished(now=sent + 6)
        assert (event["agent"], event["heading"], event["title"]) == (
            "codex", "Your agent finished", "Release notes")

    def test_a_codex_chat_still_working_is_not_finished(self, monkeypatch):
        import codex_sessions
        import wrist_turns
        sent = 3_000_000.0
        monkeypatch.setattr(codex_sessions, "find_rollout", lambda sid, *a, **k: "/r/rollout-cx.jsonl")
        monkeypatch.setattr(codex_sessions, "thread_info",
                            lambda path: {"state": "running", "turns": self._turns(sent)})
        wrist_turns.note("cx-1", "codex", now=sent)
        assert wrist_turns.finished(now=sent + 6) == []

    def test_a_codex_chat_with_no_catalog_is_still_told_without_a_title(self, monkeypatch):
        import codex_sessions
        import wrist_turns
        sent = 3_000_000.0
        monkeypatch.setattr(codex_sessions, "find_rollout", lambda sid, *a, **k: "/r/rollout-cx.jsonl")
        monkeypatch.setattr(codex_sessions, "thread_info",
                            lambda path: {"state": "idle", "turns": self._turns(sent)})
        monkeypatch.setattr(codex_sessions, "catalog_snapshot",
                            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("not loaded")))
        wrist_turns.note("cx-1", "codex", now=sent)
        [event] = wrist_turns.finished(now=sent + 6)
        assert event["title"] == ""

    def test_a_named_claude_session_is_told_by_its_name(self, monkeypatch):
        import wrist_turns
        monkeypatch.setattr(watch_dashboard, "session_registry",
                            lambda *a, **k: {"abc": {"name": "Ship 3.0.10"}})
        assert wrist_turns._claude_title("abc", "/nowhere.jsonl") == "Ship 3.0.10"

    def test_a_claude_title_that_cannot_be_read_is_empty_not_an_error(self, monkeypatch):
        import wrist_turns
        monkeypatch.setattr(watch_dashboard, "session_registry",
                            lambda *a, **k: (_ for _ in ()).throw(OSError("gone")))
        assert wrist_turns._claude_title("abc", "/nowhere.jsonl") == ""


class TestThePermissionToolFailsClosed:
    """A run started from the wrist asks this permission tool, not a person
    at the keyboard. Its own failures ran in no test (measured
    2026-12-18): a classifier that throws, one that cannot be loaded, a
    folder deleted under the run, and the protocol's odd lines. Each must
    end in a refusal in words, or a plain protocol error, and the tool
    must go on answering the next request."""

    class Throwing:
        """A classifier that fails on every call."""

        def __getattr__(self, name):
            def fail(*args, **kwargs):
                raise RuntimeError("classifier broke")
            return fail

    def test_it_loads_the_real_classifier(self):
        assert wpt._classifier() is crc

    def test_a_classifier_that_throws_is_a_refusal_in_words(self):
        out = wpt.decide("Bash", {"command": "ls"}, crc=self.Throwing(), cwd="/tmp")
        assert out["behavior"] == "deny"
        assert "could not ask your watch" in out["message"]
        assert "classifier broke" in out["message"]

    def test_an_answer_in_a_shape_nobody_expected_is_a_refusal(self):
        """Past the classifier's own guard: the watch's reply is read
        outside it, and a malformed one must still end in a refusal."""
        class Odd:
            def load_policy(self):
                return {"relay": "http://127.0.0.1:9"}

            def build_response(self, event, policy):
                return None, {"effective": "ask", "decision": "ask", "tier": "HIGH"}, {}

            def wrist_decision(self, *args, **kwargs):
                return {"not": "a decision"}, {}
        out = wpt.decide("Bash", {"command": "rm -rf build"}, crc=Odd(), cwd="/tmp")
        assert out["behavior"] == "deny"
        assert "could not ask your watch" in out["message"]

    def test_no_classifier_is_a_refusal_in_words(self, monkeypatch):
        monkeypatch.setattr(wpt, "_classifier", lambda: None)
        out = wpt.decide("Bash", {"command": "ls"}, crc=None, cwd="/tmp")
        assert out == {"behavior": "deny", "message": (
            "Tapproval could not read its own classifier on this computer, so it "
            "cannot describe this command to your watch. Answer it at the keyboard.")}

    def test_a_folder_deleted_under_the_run_still_gets_an_answer(self, monkeypatch):
        def gone():
            raise FileNotFoundError("deleted")
        monkeypatch.setattr(wpt.os, "getcwd", gone)
        monkeypatch.setattr(wpt, "_classifier", lambda: None)
        out = wpt.decide("Bash", {"command": "ls"})
        assert out["behavior"] == "deny"
        assert "own classifier" in out["message"], "the missing folder is not the failure"

    def _serve(self, lines):
        import io
        out = io.StringIO()
        wpt.serve(stdin=iter(lines), stdout=out, crc=crc)
        return [json.loads(line) for line in out.getvalue().splitlines()]

    def test_odd_lines_are_skipped_or_refused_and_the_next_is_answered(self):
        call = {"jsonrpc": "2.0", "id": "café-9", "method": "tools/list"}
        replies = self._serve([
            b"\n",                                                     # blank
            b'{"jsonrpc": "2.0", "method": "notifications/initialized"}\n',  # no answer
            b'{"jsonrpc": "2.0", "id": 7, "method": "resources/list"}\n',
            b"\xff\xfe\n",                                             # not UTF-8
            (json.dumps(call, ensure_ascii=False) + "\n").encode("utf-8"),
        ])
        assert [r.get("id") for r in replies] == [7, None, "café-9"]
        assert replies[0]["error"]["code"] == -32601
        assert "resources/list" in replies[0]["error"]["message"]
        assert replies[1]["error"]["code"] == -32700
        assert "result" in replies[2]


def test_a_test_never_sees_this_computers_plugins(tmp_path):
    """The shared fixture's guard, seen holding: without it this read
    ~/.claude/plugins, and a helper installed there as a plugin lent its
    enforce mode and the live relay's address to any Codex hook test."""
    assert crc._plugins_dir().startswith(str(tmp_path))
    assert "CLAUDE_PLUGIN_ROOT" not in os.environ
    assert crc._plugin_install() is None


class TestReview20261220Installer:
    @pytest.mark.parametrize("path", [
        "/opt/py(3)/bin/python3", "/a/$(x)/b", "/a&b/c", "/a;b/c", "/a`b`/c", "/a|b", "/a*b", "/a#b",
        "/has space/x", "/it's/x", "/a\"b/x"])
    def test_a_path_the_shell_would_read_as_more_than_a_name_is_quoted(self, monkeypatch, path):
        """Only spaces and quotes were looked for, so `py(3)` went into the
        hook command bare: sh failed on it and the hook never ran."""
        monkeypatch.setattr(crc._host, "is_windows", lambda: False)
        quoted = crc._quote_path(path)
        assert quoted != path, "bare, the shell reads it as more than a name"
        assert crc._split_command(quoted + " next") == [path, "next"]
        sh = shutil.which("sh")
        if sh:                       # and as a real shell reads it
            said = subprocess.run([sh, "-c", "printf '%s|' " + quoted + " next"],
                                  capture_output=True, text=True, timeout=30)
            assert said.stdout == path + "|next|", said.stderr

    @pytest.mark.parametrize("path", [
        "/usr/bin/python3", "/Users/me/.tapproval/ClaudeRiskClassifier.py",
        "/Users/Jörg/.tapproval/x.py", "/opt/py-3.12_a/bin/python3", "/a/b@c/d+e=f,g:h%i"])
    def test_a_path_that_was_bare_stays_bare(self, monkeypatch, path):
        """A changed hook command makes Codex ask its user to trust it again."""
        monkeypatch.setattr(crc._host, "is_windows", lambda: False)
        assert crc._quote_path(path) == path

    @pytest.mark.parametrize("path, was", [("/has space/x", "'/has space/x'"),
                                           ("/it's/x", "'/it'\\''s/x'")])
    def test_a_path_that_was_quoted_is_quoted_the_same_way(self, monkeypatch, path, was):
        monkeypatch.setattr(crc._host, "is_windows", lambda: False)
        assert crc._quote_path(path) == was

    def test_settings_saved_with_a_byte_order_mark_are_read(self, tmp_path):
        """Notepad and Windows PowerShell 5.1 write one; json refuses it, and
        the install said "not valid JSON" of a file that was."""
        path = tmp_path / "settings.json"
        path.write_bytes(b"\xef\xbb\xbf" + json.dumps({"env": {"A": "1"}}).encode())
        assert crc._read_settings(str(path)) == {"env": {"A": "1"}}
