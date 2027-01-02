# -*- coding: utf-8 -*-
"""The watch app's own source, read as text: what it shows and how.

Moved verbatim from test_claude_risk_classifier.py (2026-12-18); the
shared helpers and fixtures are in tests_common.py.
"""
# ruff: noqa: F403, F405
from tests_common import *


@pytest.mark.private_layout
class TestEverySwitchHasAName:
    """#1384 C4: three switches in Settings were Toggle(""), so VoiceOver
    said "switch, on" and never what it switched. The name stays hidden on
    screen (labelsHidden), where the row already says it."""

    def test_no_watch_switch_is_nameless(self):
        folder = Path(__file__).parent / "WatchApp" / "Tapproval"
        nameless = [path.name for path in sorted(folder.glob("*.swift"))
                    if 'Toggle("",' in path.read_text()]
        assert nameless == [], "a switch VoiceOver cannot name: %s" % nameless


@pytest.mark.private_layout
class TestReview20261122bWatch:
    """The whole-repo review of 2026-11-22 (afternoon), read in the Swift."""

    def test_the_bridge_log_is_the_owners_alone(self):
        source = (Path(__file__).parent / "WatchApp" / "Bridge" / "main.swift").read_text()
        opening = source[source.index('appendingPathComponent("bridge.log")'):][:900]
        assert "0o644" not in opening
        assert "O_CREAT, 0o600" in opening and "fchmod(fd, 0o600)" in opening

    def test_a_tap_in_the_pause_buzzes(self):
        source = (Path(__file__).parent / "WatchApp" / "Tapproval" / "RelayModel.swift").read_text()
        body = source[source.index("func answer(_ card: WristCard"):][:1600]
        pause = body[body.index("Self.tapCounts("):]
        assert pause.index("play(.retry)") < pause.index("return .ignored")


class TestAlertBuckets:
    """What a notification on a closed watch may offer is decided here, once,
    and travels with the card: the watch and the bridge only copy it. A
    double tap runs a notification's first action, so the bucket is what
    stands between a reflex and an approval."""

    @pytest.mark.parametrize("card,bucket", [
        ({"tier": "SAFE"}, "go"),
        ({"tier": "LOW"}, "go"),
        ({"tier": "MEDIUM"}, "careful"),
        ({"tier": "HIGH"}, "stop"),
        ({"tier": "CRITICAL"}, "stop"),
        ({"tier": "SAFE", "kind": "question"}, "ask"),
        ({"tier": "CRITICAL", "kind": "question", "plan": "x"}, "ask"),
    ])
    def test_every_tier_and_kind_has_its_bucket(self, card, bucket):
        assert watch_relay.alert_bucket(card) == bucket

    @pytest.mark.parametrize("card", [{}, {"tier": "WEIRD"}, {"tier": None}, {"tier": 3}])
    def test_anything_unrecognised_gets_the_strictest_bucket(self, card):
        assert watch_relay.alert_bucket(card) == "stop"

    def test_a_queued_card_carries_its_bucket(self):
        queue = watch_relay.CardQueue()
        thread = threading.Thread(target=lambda: queue.submit(
            {"tier": "MEDIUM", "headline": "x", "detail": "x"}, wait=5), daemon=True)
        thread.start()
        _wait_until(queue.pending, what="the card to be queued")
        card = queue.pending()[0]
        assert card["alert"] == "careful"
        queue.decide(card["id"], "deny")
        thread.join(timeout=5)

    def test_a_bucket_sent_by_the_hook_is_not_trusted(self):
        queue = watch_relay.CardQueue()
        thread = threading.Thread(target=lambda: queue.submit(
            {"tier": "CRITICAL", "alert": "go", "headline": "x", "detail": "x"},
            wait=5), daemon=True)
        thread.start()
        _wait_until(queue.pending, what="the card to be queued")
        card = queue.pending()[0]
        assert card["alert"] == "stop"
        queue.decide(card["id"], "deny")
        thread.join(timeout=5)

    @pytest.mark.parametrize("card,project", [
        ({"tier": "MEDIUM"}, "Your agent"),
        ({"tier": "MEDIUM", "project": ""}, "Your agent"),
        ({"tier": "MEDIUM", "project": "  "}, "Your agent"),
        ({"tier": "MEDIUM", "project": None}, "Your agent"),
        ({"tier": "MEDIUM", "agent": "codex"}, "Your agent"),
        ({"tier": "MEDIUM", "project": "acme"}, "acme"),
        # Ted's review, 2026-12-13: the name is an alert title now.
        ({"tier": "MEDIUM", "project": "acme\nplatform\t x"}, "acme platform x"),
        ({"tier": "MEDIUM", "project": "acme\x07\x1b[31m"}, "acme[31m"),
        ({"tier": "MEDIUM", "project": "a" * 80}, "a" * 39 + "…"),
        ({"tier": "MEDIUM", "project": "\x07"}, "Your agent"),
        ({"tier": "MEDIUM", "agent": "claude"}, "Your agent"),
        ({"tier": "MEDIUM", "agent": "someday-agent"}, "An agent"),
        ({"tier": "MEDIUM", "agent": ["codex"]}, "An agent"),
    ])
    def test_a_queued_card_always_names_who_asks(self, card, project):
        # The alert on a closed watch is titled "project · tier" from the
        # plain fields; a card with no project must not leave it blank.
        queue = watch_relay.CardQueue()
        thread = threading.Thread(target=lambda: queue.submit(
            dict(card, headline="x", detail="x"), wait=5), daemon=True)
        thread.start()
        _wait_until(queue.pending, what="the card to be queued")
        queued = queue.pending()[0]
        assert queued["project"] == project
        queue.decide(queued["id"], "deny")
        thread.join(timeout=5)

    def test_what_ios_shows_by_itself_names_no_other_company(self):
        """A closed watch's alert is drawn by iOS from these fields, under
        the App Store app's name, so the app cannot say them otherwise.
        The App Store allows no other company's product there (guideline
        4.1)."""
        import wrist_turns
        cards = crc.question_cards({"tier": "LOW"}, {})
        said = [cards[0]["headline"], crc._plan_card({"plan": ""}, Risk.LOW, 200, 200)["headline"],
                wrist_turns._event("codex", "s", 1.0, "t")["heading"],
                wrist_turns._event(None, "s", 1.0, "t")["heading"]]
        said += [watch_relay.asker_name({"agent": agent}) for agent in (None, "claude", "codex", "new")]
        assert said[:3] == ["Your agent has a question", "Your agent has a plan", "Your agent finished"]
        for words in said:
            assert not re.search("claude|codex|anthropic|openai", words, re.IGNORECASE), words

    def test_the_route_is_the_bridge_only_while_it_polls(self, monkeypatch):
        queue = watch_relay.CardQueue()
        assert queue.alert_route() is None, "no bridge has ever polled"
        queue.pending(from_bridge=True)
        assert queue.alert_route() == "bridge"
        # a watch's own poll is not a delivery route for a closed app
        fresh = watch_relay.CardQueue()
        fresh.pending(from_watch=True)
        assert fresh.alert_route() is None
        now = watch_relay.time.monotonic()
        monkeypatch.setattr(watch_relay.time, "monotonic",
                            lambda: now + watch_relay.CardQueue.BRIDGE_ALIVE_SECONDS + 1)
        assert queue.alert_route() is None, "a bridge that stopped polling is no route"

    def test_a_bridge_poll_does_not_count_as_a_watch(self):
        queue = watch_relay.CardQueue()
        queue.pending(from_bridge=True)
        assert queue.watch_seen_seconds_ago() is None


@pytest.mark.private_layout
class TestTheDoubleTapIsTheWatchsOwn:
    """The double tap is watchOS's own on every screen. Builds 184-187 ran
    a hidden button of ours (`.handGestureShortcut(.primaryAction)`) to
    choose where a pinch landed, and the watch lit it up on every tap:
    first as a pill, then as the whole screen darkening (the owner's
    wrist, 2026-10-25). One primary action is left, and it is visible:
    EndLine, the thread's last line, where the watch's own pinch stops
    instead of going round to the top. It is never a control that sends
    or answers, because a pinch on it would send or approve. The short
    screens over the thread keep StaysAtTheEnd."""

    INSIDE = {"SessionDetail.swift", "ArchiveSessionView.swift", "Cards.swift", "ReplySheet.swift"}

    def _sources(self):
        folder = os.path.join(_ROOT, "WatchApp", "Tapproval")
        if not os.path.isdir(folder):
            pytest.skip("no watch app in this layout")
        for name in sorted(os.listdir(folder)):
            if name.endswith(".swift"):
                with open(os.path.join(folder, name), encoding="utf-8") as handle:
                    yield name, handle.read()

    def test_the_only_double_tap_button_is_the_threads_end_line(self):
        found = [(name, source.count(".handGestureShortcut("))
                 for name, source in self._sources() if ".handGestureShortcut(" in source]
        assert found == [("SessionDetail.swift", 1)]
        source = dict(self._sources())["SessionDetail.swift"]
        end_line = source[source.index("struct EndLine: View {"):]
        end_line = end_line[:end_line.index("\n}\n")]
        assert "line.handGestureShortcut(.primaryAction, isEnabled: pinchable)" in end_line
        assert 'accessibilityIdentifier("endLine")' in end_line
        # No press look of the button's own: `.plain` dimmed the whole
        # screen on every pinch (builds 190 and 193); the line fades alone.
        assert ".buttonStyle(LineOnlyPress())" in end_line
        assert ".buttonStyle(.plain)" not in end_line
        press = source[source.index("private struct LineOnlyPress: ButtonStyle {"):]
        press = press[:press.index("\n}\n")]
        assert "configuration.isPressed" not in press

    def test_the_end_line_ends_the_thread_and_sends_nothing(self):
        source = dict(self._sources())["SessionDetail.swift"]
        call = source.index("EndLine(pinchable: onTop && !replying && archiving == nil) {")
        body = source[call:source.index("}", call)]
        assert "ExactScroll.Request(bottom: true" in body
        assert "send(" not in body and "answer" not in body.lower()
        thread_end = source.index(".coordinateSpace(.named(Self.threadSpace))")
        assert source.index("if liveAsk != nil { liveAskPanel }") < call < thread_end

    def test_only_screens_inside_a_session_keep_the_end(self):
        using = {name for name, source in self._sources()
                 if ".modifier(StaysAtTheEnd())" in source
                 or ".modifier(EndKeeper(" in source}
        assert using == self.INSIDE


@pytest.mark.private_layout
class TestTextFollowsTheTextSize:
    """#1384 C1 and C2 (2026-11-16 review): about 140 texts had a fixed
    point size, so neither the watch's text size nor the app's own Text
    size row changed them, and Settings' rows were a fixed 42 pt, under
    Apple's comfortable 44. Words go through `.scaled`; what stays fixed
    is named here with its reason.

    A button's words, and a tappable row's, keep their size and their one
    line: they neither grow nor wrap (owner, 2026-11-17, after seeing
    "Text / size" and "How it / works" wrap at Larger)."""

    # Marks rather than words; the words of a button or a row you tap; or
    # a layout that must fit one screen.
    FIXED = {
        "SettingsScreens.swift": {
            'Image(systemName: icon)',              # a row's glyph column
            'Image(systemName: state.light)',       # the same column: the status light
            'Image(systemName: "chevron.right")',   # the row's arrow
            '"circle.fill" : "square.fill"',        # an agent's dot
            'Text(label)',                          # a row's words; a keypad key
            'Text(value)',                          # a row's value
            'Text(state.word)',                     # the status row
            'Text(state.detail)',                   # the same row
            'Text(Self.lockedLine(',                # the unlock row
            'Text("\\(PurchaseModel.wholePrice(',  # its price
            'Image(systemName: symbol)',            # Write to Marco, Send them a link
            'Text(words)',
            'Image(systemName: "hand.raised")',     # Privacy policy, in How it works
            'Text("Privacy policy")',
            'Text(TextSize.names[index])',          # a choice in the Text size list
            'Image(systemName: "checkmark")',       # the choice ticked
            'Text("Back to A and B")',              # Agent names' way back
            'Text(named ? "Done" : "Skip")',        # and the end of "Which is which?"
            'Text("Prompts and replies look like this.")',  # the sample: sized by the choice
                                            # being shown, which the app's own
                                            # setting does not redraw in time
            'Image(systemName: "star.fill")',       # Rate Tapproval
            'Text("Rate Tapproval")',
            'Text(address.isEmpty',                 # the keypad's display
            'Text("Done")',                         # its Done key
        },
        # A session's row follows the text size (owner, 2026-11-17).
        "Sessions.swift": {
            'Image(systemName: "archivebox")',      # Archive behind a swipe
            'Image(systemName: "plus")',            # the New session row
            'Text("New session")',
            'Text("Check connection ›")',           # the stored list's way to Connection
        },
        "NewSession.swift": {
            '"checkmark" : "folder.fill"',          # a project's row (owner: fixed)
            'Text(project.name)',
            'Text(project.minutes_ago',
            'Image(systemName: "chevron.right")',   # a row's arrow; the Use and Model rows
            '.font(.system(size: 15))',             # the field you tap to type in
            '"chevron.up" : "chevron.down"',        # More models' fold mark
            '.font(.system(size: 15, weight: .semibold))',  # an agent to start with
            'Text(relay.lastWork(of:',              # and what it worked on last
            'Text("Name your agents")',             # the way to name them
        },
        # The Unlock screen's buttons already follow the text size; its
        # reading lines do too (design item 7, owner, 2026-11-25).
        "PaywallView.swift": set(),
        "DiagnosticsView.swift": {
            'image.font(.system(size: 15))',        # a check's glyph column
            'Text("Check again")',
            'Text("Address")',                      # the address row
            'Text(relayHost.isEmpty',
            'Text("Use automatic instead")',
            'Text("Details")',                      # the row down to the checks
            'Image(systemName: "chevron.right")',   # its arrow
        },
        "SessionDetail.swift": {
            'Image(systemName: "circle.fill")',     # a status dot
            'Image(systemName: "applewatch")',      # the sent-from-the-wrist mark
            '.font(.system(size: 13))',             # Send and Cancel of a question's dialog
            'Image(systemName: "arrow.down")',      # ↓, and the New answer pill
            'Text("Ask beside")',                   # the foot's buttons
            'Text(proceed.tile)',
            'Image(systemName: "text.bubble")',     # Reply
            'Text(ThreadReading.pillLabel(',        # the New answer pill
        },
        "ReplySheet.swift": {
            '.font(.system(size: 15))',             # a field you tap to type in
            'Text("Send as is")',
            'Text("Back")',
            'Image(systemName: icon)',              # a reply tile
            'Text(word)',
            'Text(section.title)',                  # More's section buttons
            'Text("\\(section.count)")',
            '"chevron.down" : "chevron.right"',
            'Image(systemName: "archivebox")',      # Archive session
            'Text("Archive session")',
            'Text("Here and on your computer")',
            'Image(systemName: "stop.circle")',     # Stop, above Archive
            'Text("Stop")',
            'Text("The session stays")',
            'Image(systemName: "pencil")',          # a command in More
            'Text(command.description ?? command.text)',
        },
        "ReplyBlocks.swift": {
            'Image(systemName: "chevron.left.forwardslash.chevron.right")',  # a code block's link
        },
        "ArchiveSessionView.swift": set(),
    }

    def _source(self, name):
        path = os.path.join(_ROOT, "WatchApp", "Tapproval", name)
        if not os.path.isfile(path):
            pytest.skip("no watch app in this layout")
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    def _fixed(self, name):
        """Each fixed size, with the line of the view it applies to: the
        nearest Image(, Text( or key( at or above it."""
        lines = self._source(name).split("\n")
        found = []
        for i, line in enumerate(lines):
            if ".font(.system(size:" not in line:
                continue
            for j in range(i, max(-1, i - 7), -1):
                if re.search(r"\b(Image|Text|key)\(", lines[j]):
                    found.append((i + 1, lines[j].strip()))
                    break
            else:
                found.append((i + 1, line.strip()))
        return found

    @pytest.mark.parametrize("name", ["SettingsScreens.swift", "SessionDetail.swift",
                                      "ReplySheet.swift", "ReplyBlocks.swift",
                                      "ArchiveSessionView.swift",
                                      "Sessions.swift", "NewSession.swift",
                                      "DiagnosticsView.swift", "PaywallView.swift"])
    def test_only_marks_buttons_and_the_keypad_keep_a_fixed_size(self, name):
        left = [(line, view) for line, view in self._fixed(name)
                if not any(mark in view for mark in self.FIXED[name])]
        assert left == [], "words with a fixed size: %r" % left

    def test_settings_rows_are_44_points_and_their_words_do_not_grow(self):
        source = self._source("SettingsScreens.swift")
        assert ".frame(height: 42)" not in source
        assert ".frame(height: 38)" not in source       # Rate Tapproval
        face = source[source.index("private func rowFace("):]
        face = face[:face.index("\n    }\n")]
        assert ".frame(height: 44)" in face
        assert ".scaled(" not in face
        assert "Text(label).font(.system(size: 13)).lineLimit(1)" in face


@pytest.mark.private_layout
class TestAnUntakenTapSaysWhy:
    """#1384 B1 and B4: a tap the computer did not take read "Too late",
    orange with a failure buzz, whether the computer had just restarted,
    the card was answered on the phone, or the question was given up on."""

    def _model(self):
        path = os.path.join(_ROOT, "WatchApp", "Tapproval", "RelayModel.swift")
        if not os.path.isfile(path):
            pytest.skip("no watch app in this layout")
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    def test_a_restarted_relay_is_not_too_late_and_not_an_unknown_tap(self):
        model = self._model()
        decide = model[model.index("func decide(_ card: WristCard"):]
        decide = decide[:decide.index("\n    }\n")]
        branch = decide[decide.index("case .notYet:"):decide.index("case .noLongerWaiting")]
        assert "Self.restartedNotice(" in branch
        assert "unknownTaps[" not in branch, "the computer said it did not take it"
        assert "cards.removeAll" not in branch, "the card stays to be tapped again"
        assert "notHereYet[card.id] = " in branch

    def test_a_card_due_back_is_not_announced_as_handled_elsewhere(self):
        model = self._model()
        adopt = model[model.index("func adopt(_ reported: [WristCard]"):]
        adopt = adopt[:adopt.index("\n    }\n")]
        gone = adopt[adopt.index("let gone = cards.first(where:"):adopt.index('"Handled elsewhere"')]
        assert "!restarted.contains(card.id)" in gone

    def test_answered_elsewhere_is_grey_and_soft(self):
        model = self._model()
        decide = model[model.index("func decide(_ card: WristCard"):]
        branch = decide[decide.index("case .noLongerWaiting("):]
        branch = branch[:branch.index("case .viaCloud(")]
        assert "Self.noLongerWaitingNotice(" in branch
        assert "haptic: .click" in branch


class TestAnICloudCardIsTheWholeCard:
    """A card has three definitions: what the watch decodes from /pending
    (WristCard), what the Mac bridge writes to iCloud, and what the watch
    reads back from iCloud. Nothing held them together, and a card that
    arrived through iCloud lost its plan, its facts, its session and its
    "always" (2026-09-30 review) — a plan card offered "Approve & auto
    mode" without the plan."""

    # WristCard's JSON key -> the iCloud record field that carries it.
    FIELDS = {"tier": "tier", "headline": "headline", "detail": "detail",
              "project": "project", "kind": "kind", "options": "options",
              "facts": "facts", "plan": "plan", "session_id": "sessionId",
              "can_always": "canAlways", "session_title": "sessionTitle",
              "plan_marked": "planMarked", "allow_label": "allowLabel",
              "deny_label": "denyLabel", "agent": "agent",
              "multi_select": "multiSelect", "question_header": "questionHeader",
              "option_details": "optionDetails"}
    # New form data has no legacy plaintext copy. Production deployment
    # remains a required gate before either writer is installed.
    ENCRYPTED_ONLY = {"interaction": "encInteraction"}
    # Fields the watch reads only from the relay, on purpose, each with its
    # reason. Production refuses a record with a field it does not know, so
    # the bridge may write one only after it is deployed there (CLAUDE.md);
    # moving it to FIELDS is that decision. plan_marked moved on 2026-10-12.
    # question_header and option_details moved on 2026-10-16.
    RELAY_ONLY = set()

    def _read(self, *parts):
        path = os.path.join(_ROOT, "WatchApp", *parts)
        if not os.path.isfile(path):
            pytest.skip("no watch app in this layout")
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    def test_the_computers_word_fits_its_place_in_the_sentence(self):
        """2026-11-16 review: with no computer name known the word is
        "your PC". Three sentences opened with it uncapitalised, and one
        put the capitalised form mid-sentence ("Answer on Your PC or
        iPhone")."""
        model = self._read("Tapproval", "RelayModel.swift")
        model += self._read("Tapproval", "RelayConditions.swift")
        assert not re.findall(r'footnote: "\\\(computer\)', model)
        detail = self._read("Tapproval", "SessionDetail.swift")
        for moved in ("ReplySheet.swift", "ReplyBlocks.swift", "ArchiveSessionView.swift"):
            detail += self._read("Tapproval", moved)
        assert 'session. \\(computer)' not in detail
        cards = self._read("Tapproval", "Cards.swift")
        assert "Continue on \\(relay.computer) or iPhone" in cards

    def test_every_card_list_the_watch_takes_says_whether_missing_means_gone(self):
        """2026-11-15 review: the iCloud branch called adopt() bare, so a
        card iCloud's copy did not hold yet was flashed "Handled
        elsewhere" on the first poll after the computer missed one."""
        model = self._read("Tapproval", "RelayModel.swift")
        takes = re.findall(r"\badopt\((?:fetched|cloudCards)\b[^\n]*", model)
        assert len(takes) == 2, takes
        assert all("missingMeansGone" in take for take in takes), takes

    def test_a_list_from_another_source_removes_and_forgets_nothing(self):
        """2026-11-16 review: #1375 silenced "Handled elsewhere" for a card
        iCloud's copy did not hold yet, but adopt() still took that copy
        as the whole list: the card left, its screen closed, the record of
        a tap not seen to arrive was dropped, and the card came back with
        a second buzz."""
        model = self._read("Tapproval", "RelayModel.swift")
        start = model.index("func adopt(_ reported: [WristCard]")
        body = model[start:model.index("\n    }\n", start)]
        assert "announceDepartures" not in model
        assert "Self.nextList(cards, fetched, missingMeansGone: missingMeansGone" in body
        assert "Self.keepingOrder(cards, fetched)" not in body
        for forgets in ("answeredHere.formIntersection(", "unknownTaps = unknownTaps.filter"):
            line = next(ln for ln in body.splitlines() if forgets in ln)
            before = body[:body.index(line)].rstrip().splitlines()[-1]
            assert "if missingMeansGone" in line or "if missingMeansGone" in before, line

    def test_the_route_that_worked_stays_on_this_watch_and_proves_nothing(self):
        """Design item 4 (owner, 2026-11-25): the watch remembers which
        route reached its computer, for the next launch. It is this
        watch's own fact, kept in local defaults beside the last list and
        never in iCloud's shared store; a remembered home address joins as
        a found computer, so it opens no pairing and carries no words
        before a proven answer; and it is never taken as the proven route."""
        model = self._read("Tapproval", "RelayModel.swift")
        start = model.index("// MARK: - The route that worked, kept for the next launch")
        section = model[start:model.index("private func provenCloudCards()", start)]
        assert "NSUbiquitousKeyValueStore" not in section
        assert "persist(" not in section
        assert "defaults: UserDefaults = .standard" in section
        assert "Candidate(kind: .bonjour, url: url)" in section
        assert "activeBase" not in section.split("enum LastRoute")[1]
        drop = model[model.index("func dropLastList()"):]
        drop = drop[:drop.index("\n    }\n")]
        assert "Self.forgetLastRoute()" in drop, "unpairing forgets the route"

    def test_a_poll_that_was_out_when_the_demo_began_is_dropped(self):
        """2026-11-15 review: refreshOnce looked at the demo once, before
        waits of up to fifteen seconds each. Every wait for an answer is
        now followed by a second look, before the answer is used."""
        model = self._read("Tapproval", "RelayModel.swift")
        poll = model[model.index("private func refreshOnce()"):]
        poll = poll[:poll.index("private struct TunnelResponse")]
        for wait, use in (("await Self.firstAnswer(", "if let (candidate, fetched) = direct"),
                          ("await CloudRelay.pendingCards()", "if let cloudCards = cloud")):
            between = poll[poll.index(wait):poll.index(use)]
            assert "if demoActive { return }" in between, wait

    def test_the_watch_asks_before_it_believes_a_card_list(self):
        """2026-11-15 review: fetchPending took any 200 as the computer."""
        model = self._read("Tapproval", "RelayModel.swift")
        fetch = model[model.index("private func fetchPending("):]
        fetch = fetch[:fetch.index("\n    }\n")]
        assert fetch.index("listMayBeUsed") < fetch.index("PendingResponse.self"), \
            "asked before the list is read"

    def test_more_sessions_asks_again_when_its_page_did_not_arrive(self):
        """2026-11-16 review: the row asked once per cursor and
        loadMoreSessions said nothing when the request failed, so one lost
        request left "More chats" spinning until the whole list was
        fetched again. The label says "More sessions" since design item
        8 (owner, 2026-11-25): the word the rest of the watch uses."""
        model = self._read("Tapproval", "RelayModel.swift")
        start = model.index("func loadMoreSessions() async -> Bool")
        body = model[start:model.index("\n    }\n", start)]
        assert body.count("return false") == 2 and "return true" in body
        row = self._read("Tapproval", "Sessions.swift")
        start = row.index('ProgressView("More sessions")')
        task = row[start:start + 500]
        assert "while !Task.isCancelled, await !relay.loadMoreSessions()" in task
        assert "Task.sleep(for: RelayModel.moreSessionsRetry)" in task

    def test_every_field_the_watch_decodes_has_an_icloud_field(self):
        model = self._read("Tapproval", "RelayModel.swift")
        keys = re.search(r"struct WristCard.*?enum CodingKeys: String, CodingKey \{(.*?)\}",
                         model, re.S).group(1)
        names = set(re.findall(r"case ([^\n]+)", keys))
        decoded = set()
        for line in names:
            for part in line.split(","):
                part = part.strip()
                decoded.add(part.split('"')[1] if '"' in part else part)
        decoded.discard("id")
        assert decoded - self.RELAY_ONLY == set(self.FIELDS) | set(self.ENCRYPTED_ONLY), \
            "a new card field needs an iCloud field here, or a reason in RELAY_ONLY"

    def test_a_relay_only_field_never_reaches_icloud_unannounced(self):
        # The day the bridge writes one, its CloudKit field must already be
        # in Production; moving it into FIELDS is that decision, made here.
        bridge = self._read("Bridge", "main.swift")
        for key in self.RELAY_ONLY:
            camel = re.sub(r"_(\w)", lambda m: m.group(1).upper(), key)
            assert 'record["%s"]' % camel not in bridge, key

    def test_the_bridge_writes_every_field(self):
        bridge = self._read("Bridge", "main.swift")
        for field in self.FIELDS.values():
            assert 'record["%s"]' % field in bridge, field

    def test_the_seed_registers_every_field_the_bridge_writes(self):
        """A Card field reaches the Production schema only through `--seed`
        then Deploy Schema Changes. The seed never learned plan, facts,
        sessionId or canAlways (2026-09-30), so Production lacked canAlways,
        and a bridge built from main had every mirrored card refused with
        "Cannot create or modify field 'canAlways'" (2026-10-02)."""
        bridge = self._read("Bridge", "main.swift")
        mirror = bridge.split("func mirror(", 1)[1].split("\nfunc ", 1)[0]
        written = set(re.findall(r'record\["(\w+)"\] =', mirror))
        seed = bridge.split('contains("--seed")', 1)[1].split("specimens.append(card)", 1)[0]
        seeded = set(re.findall(r'card\["(\w+)"\] =', seed))
        assert written and written <= seeded, sorted(written - seeded)
        # The same for "Claude finished" (#1009): its own record type.
        finishing = bridge.split("func mirrorFinished(", 1)[1].split("\nfunc ", 1)[0]
        wrote = set(re.findall(r'record\["(\w+)"\] =', finishing))
        seeded_finished = set(re.findall(r'finished\["(\w+)"\] =', seed))
        assert wrote and wrote <= seeded_finished, sorted(wrote - seeded_finished)
        # The encrypted fields are fields like any other to Production.
        sealed = set(re.findall(r'record\.encryptedValues\["(\w+)"\] =', mirror))
        seeded = set(re.findall(r'card\.encryptedValues\["(\w+)"\] =', seed))
        assert sealed and sealed <= seeded, sorted(sealed - seeded)

    def test_the_watch_reads_every_field_back(self):
        cloud = self._read("Tapproval", "CloudRelay.swift")
        for field in self.FIELDS.values():
            assert ('record["%s"]' % field in cloud
                    or 'plain: "%s")' % field in cloud), field

    # #645 S12: what is being done travels in CloudKit's encryptedValues,
    # which Apple cannot read without the wearer's keychain. Each plain field
    # here -> its sealed twin. headline and tier stay plain: the alert is
    # built from them on Apple's side.
    SEALED = {"detail": "encDetail", "plan": "encPlan", "facts": "encFacts"}

    def test_what_is_being_done_travels_sealed(self):
        bridge = self._read("Bridge", "main.swift")
        mirror = bridge.split("func mirror(", 1)[1].split("\nfunc ", 1)[0]
        cloud = self._read("Tapproval", "CloudRelay.swift")
        for plain, sealed in self.SEALED.items():
            assert 'record.encryptedValues["%s"] =' % sealed in mirror, sealed
            # Read sealed first, plain only when a bridge left none.
            assert 'sealed(record, "%s", plain: "%s")' % (sealed, plain) in cloud, sealed
        written = set(re.findall(r'record\.encryptedValues\["(\w+)"\] =', mirror))
        assert written == set(self.SEALED.values()) | set(self.ENCRYPTED_ONLY.values()), sorted(written)
        for plain, encrypted in self.ENCRYPTED_ONLY.items():
            assert 'record.encryptedValues["%s"] =' % encrypted in mirror
            assert 'record.encryptedValues["%s"]' % encrypted in cloud
            assert 'record["%s"]' % plain not in mirror
            assert 'record["%s"]' % plain not in cloud

    def test_the_readable_copies_go_once_the_watch_has_updated(self):
        # #820: each plain copy of a sealed field is written only while
        # this computer's watch has not shown it reads the sealed one.
        bridge = self._read("Bridge", "main.swift")
        mirror = bridge.split("func mirror(", 1)[1].split("\nfunc ", 1)[0]
        info = bridge.split("func mirrorRelayInfo(", 1)[1].split("\n}\n", 1)[0]
        for body, fields in ((mirror, self.SEALED), (info, ["token"])):
            for field in fields:
                written = re.findall(r'record\["%s"\] = (.+)' % field, body)
                assert written and all(w.startswith("encryptedOnly ? nil : ") for w in written), \
                    (field, written)
        assert "encryptedOnly = tunnel.updatedWatch == 1" in info
        assert "encryptedOnly ?" in info.split("let triple", 1)[1].split("\n", 1)[0], \
            "the flip alone must re-save relay-info, or its plain key stays"
        assert 'case updatedWatch = "updated_watch"' in bridge

    def test_a_plan_leaves_no_readable_copy_once_the_watch_has_updated(self):
        """2026-12-25 review: the plan's plain copy stopped with #820, but
        the same plan with its bold kept (planMarked, #461) still went out
        readable on every plan card, while the privacy page said Apple saw
        only the headline and the mark. Sealed, the marked text is the one
        to send: every watch that reads encPlan draws it."""
        bridge = self._read("Bridge", "main.swift")
        mirror = bridge.split("func mirror(", 1)[1].split("\nfunc ", 1)[0]
        written = re.findall(r'record\["planMarked"\] = (.+)', mirror)
        assert written == ["encryptedOnly ? nil : card.planMarked"], written
        sealed = re.findall(r'encryptedValues\["encPlan"\] = (.+)', mirror)
        assert sealed == ["card.planMarked ?? card.plan"], sealed
        model = self._read("Tapproval", "RelayModel.swift")
        source = model.split("var planSource: String? {", 1)[1].split("\n    }\n", 1)[0]
        assert "return plan" in source
        assert "MarkdownLines(text: plan" in self._read("Tapproval", "Cards.swift")

    def test_the_key_reaches_icloud_soon_after_a_start(self, tmp_path):
        """The bridge's first try at putting the relay's key in iCloud came
        before the relay it had just woken was listening, and the next try
        was five minutes later: a watch opened in that gap paired over
        Wi-Fi, with an "Allow" box on the Mac (seen in bridge.log after a
        restart, 2026-11-26: 'tunnel: none', then the tunnel 5 min 18 s
        later). Until one save has worked it tries every 10 s; then every
        half minute. Compiled and run, not read."""
        import shutil
        import subprocess
        source = self._read("Bridge", "main.swift")
        if not shutil.which("swiftc"):
            pytest.skip("no Swift compiler on this machine")
        start = source.index("func relayInfoDue(")
        end = source.index("\n}\n", start) + 3
        (tmp_path / "Due.swift").write_text(source[start:end])
        (tmp_path / "main.swift").write_text(
            "func due(_ t: Int, _ once: Bool, _ c: String?) -> String {\n"
            "    relayInfoDue(ticks: t, mirroredOnce: once, iCloud: c) ? \"1\" : \"0\" }\n"
            "print([due(0, false, \"available\"), due(5, false, \"available\"),\n"
            "       due(7, false, \"available\"), due(5, true, \"available\"),\n"
            "       due(150, true, \"available\"), due(5, false, \"noAccount\"),\n"
            "       due(0, false, \"noAccount\"), due(5, false, nil), due(15, true, \"available\")].joined())\n")
        binary = tmp_path / "due"
        built = subprocess.run(["swiftc", "-o", str(binary), str(tmp_path / "Due.swift"),
                                str(tmp_path / "main.swift")],
                               capture_output=True, text=True, timeout=300)
        assert built.returncode == 0, built.stderr[-2000:]
        ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
        # at start; every 10 s before the first save; not between; every
        # half minute after, so a new away address is not five minutes on
        # its way to a watch that knows no other (2026-12-31); not with no
        # iCloud account, except the start's try; and an account not yet
        # known is worth trying.
        assert ran.stdout.strip() == "110010111"
        loop = source.split("\nwhile true {", 1)[1]
        assert ("relayInfoDue(ticks: ticks, mirroredOnce: !lastMirroredInfo.isEmpty,"
                " iCloud: lastSeenICloud)") in loop

    def _run_bridge_piece(self, tmp_path, opening, body):
        """What ``body`` prints, with the bridge's own type compiled in."""
        import shutil
        import subprocess
        if not shutil.which("swiftc"):
            pytest.skip("no Swift compiler on this machine")
        source = self._read("Bridge", "main.swift")
        start = source.index(opening)
        end = source.index("\n}\n", start) + 3
        (tmp_path / "Piece.swift").write_text("import Foundation\n" + source[start:end])
        (tmp_path / "main.swift").write_text("import Foundation\n" + body)
        binary = tmp_path / "piece"
        built = subprocess.run(["swiftc", "-o", str(binary), str(tmp_path / "Piece.swift"),
                                str(tmp_path / "main.swift")],
                               capture_output=True, text=True, timeout=300)
        assert built.returncode == 0, built.stderr[-2000:]
        ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
        assert ran.returncode == 0, ran.stderr[-2000:]
        return ran.stdout.split()

    def test_the_same_certificate_is_not_saved_again(self, tmp_path):
        """2026-12-31 review: 1188 of this Mac's 1287 saves of the address
        note changed no address. The encoder writes a certificate's two
        fields in either order, so the same one read as new."""
        said = self._run_bridge_piece(tmp_path, "func pinNote(", """
struct TLSPin: Codable, Equatable { let port: Int; let sha256: String }
let pin = TLSPin(port: 8979, sha256: String(repeating: "ab", count: 32))
print(Set((0..<3000).compactMap { _ in pinNote(pin) }).count)
print(pinNote(pin)!.hasPrefix("{\\"port\\":8979,"))
""")
        assert said == ["1", "true"]
        source = self._read("Bridge", "main.swift")
        info = source.split("func mirrorRelayInfo(", 1)[1].split("\n}\n", 1)[0]
        assert "pinNote" in info and "JSONEncoder" not in info

    def test_the_computer_says_it_is_there(self, tmp_path):
        """2026-12-31 review: the address note stays in iCloud when the Mac
        is switched off, and the watch took it for a computer that is on:
        "All clear", with nobody there. The bridge now answers a watch that
        asks, and says it every four minutes besides."""
        said = self._run_bridge_piece(tmp_path, "func signOfLifeDue(", """
let first = Date(timeIntervalSince1970: 1_000_000), next = first + 31
func due(_ asked: Date?, _ answered: Date?, _ ago: TimeInterval) {
    print(signOfLifeDue(asked: asked, answered: answered, signedAgo: ago)) }
due(nil, nil, .infinity)     // at start, no watch ever asked
due(first, nil, 5)           // asked: at once
due(first, first, 30)        // answered, and nobody asks: quiet
due(next, first, 30)         // asked again
due(first, first, 241)       // four minutes without a word
""")
        assert said == ["true", "true", "false", "true", "true"]
        source = self._read("Bridge", "main.swift")
        tick = source.split("func tick() async", 1)[1].split("\n}\n", 1)[0]
        assert "if relayAnswered { await signOfLife() }" in tick, \
            "a bridge whose relay is silent carries no cards"
        sign = source.split("func signOfLife() async", 1)[1].split("\n}\n", 1)[0]
        fields = set(re.findall(r'record(?:\.encryptedValues)?\["(\w+)"\]', sign))
        assert fields == {"at"} and 'recordType: "Presence"' in sign, \
            "only what Production's schema already knows"

    def test_an_address_note_alone_proves_no_computer(self):
        model = self._read("Tapproval", "RelayModel.swift")
        proof = model.split("func cloudProvesAComputer(", 1)[1].split("\n    }\n", 1)[0]
        assert "isAnswered(by: $0.sign)" in proof
        assert proof.index("notePresence()") < proof.index("computerNotes()"), \
            "asked also while it is given up for gone, or it is never found again"
        cloud = self._read("Tapproval", "CloudRelay.swift")
        bridge = self._read("Bridge", "main.swift")
        assert '"computer-presence"' in cloud and '"computer-presence"' in bridge

    def test_a_waiting_card_outlives_a_relay_restart(self, tmp_path):
        """A relay that has just restarted lists nothing until each hook has
        posted its card again. One such look took the card out of iCloud and
        the next put it back, with a second buzz (#1930)."""
        said = self._run_bridge_piece(tmp_path, "struct AbsentCards {", """
var absent = AbsentCards()
let a: Set<String> = ["a"]
func look(_ pending: Set<String>) { print(absent.look(mirrored: a, pending: pending).count) }
look([]); look([]); look(a)              // back in time: kept
look([]); look([]); absent.relaySilent() // a silence starts the count again
look([]); look([]); look([])             // gone for good, on the third
""")
        assert said == ["0", "0", "0", "0", "0", "0", "0", "1"]
        source = self._read("Bridge", "main.swift")
        tick = source.split("func tick() async", 1)[1].split("\n}\n", 1)[0]
        assert "absentCards.look(mirrored: mirrored, pending: pendingIDs)" in tick
        assert "absentCards.relaySilent()" in tick
        # The once-a-minute sweep had the same fault: it may only remember.
        sweep = source.split("func reconcileCards(", 1)[1].split("\n}\n", 1)[0]
        assert "deleteRecord" not in sweep

    def test_a_refused_finished_is_tried_once_more_then_left(self, tmp_path):
        """A refusal was kept as an old save, so the sweep deleted a record
        that was never there and the bridge tried it again (#1930)."""
        said = self._run_bridge_piece(tmp_path, "struct FinishedRefusals {", """
var refusals = FinishedRefusals()
let start = Date(timeIntervalSince1970: 1_000_000)
func due(_ after: TimeInterval) { print(refusals.due("f", now: start + after)) }
due(0)
refusals.refused("f", now: start)
due(59); due(60)
refusals.refused("f", now: start + 60)
due(120); due(100_000)
refusals.keep(only: ["f"]); due(100_000)
refusals.keep(only: []); due(100_000)
""")
        assert said == ["true", "false", "true", "false", "false", "false", "true"]
        source = self._read("Bridge", "main.swift")
        saving = source.split("func mirrorFinished(", 1)[1].split("\n}\n", 1)[0]
        assert "finishedRefusals.due(event.id" in saving
        refused = saving.split("} catch {", 1)[1]
        assert "finishedRefusals.refused(event.id" in refused
        assert "finishedSaved[" not in refused

    def test_the_pairing_key_travels_sealed(self):
        bridge = self._read("Bridge", "main.swift")
        info = bridge.split("func mirrorRelayInfo(", 1)[1].split("\n}\n", 1)[0]
        assert 'record.encryptedValues["encToken"] = token' in info
        seed = bridge.split('contains("--seed")', 1)[1].split("for record in specimens", 1)[0]
        assert 'info.encryptedValues["encToken"]' in seed
        # Under a name of its own: the real "relay-info" already exists in
        # any account with a bridge, and a save by that name is refused, so
        # encToken never registered (2026-10-23).
        assert 'CKRecord.ID(recordName: "relay-info")' not in seed

    def test_the_tls_pin_travels_sealed(self):
        # #645 S4's certificate pin reaches an away watch through iCloud,
        # encrypted only, and is seeded so Production can learn it.
        bridge = self._read("Bridge", "main.swift")
        info = bridge.split("func mirrorRelayInfo(", 1)[1].split("\n}\n", 1)[0]
        assert 'record.encryptedValues["encTls"] = pin' in info
        assert 'record["tls' not in info
        assert "token, pin" in info, "a changed pin alone must be mirrored"
        seed = bridge.split('contains("--seed")', 1)[1].split("for record in specimens", 1)[0]
        assert 'info.encryptedValues["encTls"]' in seed
        cloud = self._read("Tapproval", "CloudRelay.swift")
        assert 'record.encryptedValues["encTls"]' in cloud
        # ...and the watch uses it: adopting the iCloud note pins it.
        model = self._read("Tapproval", "RelayModel.swift")
        adopt = model.split("func adopt(_ info: CloudRelay.RelayAddresses)", 1)[1].split("\n    }\n", 1)[0]
        assert "Self.adoptPin(from: info)" in adopt
        cloud = self._read("Tapproval", "CloudRelay.swift")
        assert 'sealed(record, "encToken", plain: "token")' in cloud


class TestAnICloudTapIsGreyUntilTheComputerHasIt:
    """#1384 B2 (2026-11-16 review): a tap saved in iCloud flashed the
    direct path's green "Allowed" at once, while the computer could be a
    minute away or off. Only the computer taking it may turn it green."""

    def _read(self, *parts):
        path = os.path.join(_ROOT, "WatchApp", *parts)
        if not os.path.isfile(path):
            pytest.skip("no watch app in this layout")
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    def test_no_icloud_save_says_allowed_before_the_computer_takes_it(self):
        model = self._read("Tapproval", "RelayModel.swift")
        decide = model[model.index("func decide(_ card: WristCard"):]
        decide = decide[:decide.index("\n    }\n")]
        assert "Self.sentThroughICloud(" not in decide, \
            "decide() flashes the green banner before the computer has the tap"
        assert decide.count("followICloudTap(card, decision, answer: answer)") == 2
        follow = model[model.index("private func followICloudTap("):]
        follow = follow[:follow.index("\n    }\n")]
        assert follow.index("sentThroughICloudPending(") \
            < follow.index("CloudRelay.decisionTaken(") \
            < follow.index("Self.sentThroughICloud(card, decision")
        green = follow[follow.index("if taken {"):]
        assert "Self.sentThroughICloud(" in green.split("} else {")[0]

    def test_taken_is_read_from_the_record_the_bridge_deletes(self):
        """The bridge deletes the Decision record once its relay has had
        it; the watch looks for that same record, by the same name."""
        cloud = self._read("Tapproval", "CloudRelay.swift")
        assert cloud.count('"decision-\\(cardID)"') == 1, "one home for the name"
        assert "recordName: decisionRecordName(cardID)" in cloud
        taken = cloud[cloud.index("static func decisionTaken("):]
        taken = taken[:taken.index("\n    }\n")]
        assert ".unknownItem ? true : nil" in taken
        bridge = self._read("Bridge", "main.swift")
        drain = bridge[bridge.index("func drainDecisions()"):]
        drain = drain[:drain.index("\n}\n")]
        assert drain.index("postDecision(") < drain.index("deleteRecord(withID: recordID)")


class TestTheBridgeReadsTheWholeCard:
    """The Mac bridge decodes /pending with a `Card` of its own, beside the
    watch's `WristCard`; nothing compared the two, and a field the watch
    reads but the bridge drops never reaches a watch away from home. The
    iCloud field tables above hold the record; this holds the decoder
    (2026-10-10 debt pass)."""

    # One card carrying every field, typed as the relay sends it.
    CARD = {"id": "c0ffee000001", "tier": "HIGH", "headline": "Run rm -rf build",
            "detail": "Deletes the build folder", "project": "tapproval",
            "kind": "question", "options": ["Yes", "No"], "alert": "careful",
            "plan": "1. Delete\n2. Rebuild", "facts": [["Command", "rm -rf build"]],
            "session_id": "s-1", "can_always": True, "session_title": "Release",
            "plan_marked": "**1.** Delete", "allow_label": "Yes, proceed",
            "deny_label": "No, continue without running it",
            "agent": "codex", "multi_select": True,
            "question_header": "Auth method", "option_details": ["a", "b"],
            "interaction": {"version": 1, "can_decline": True, "fields": [
                {"id": "name", "label": "Name", "kind": "text", "required": True}]}}

    def _read(self, *parts):
        path = os.path.join(_ROOT, "WatchApp", *parts)
        if not os.path.isfile(path):
            pytest.skip("no watch app in this layout")
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    @staticmethod
    def _wire_keys(source, struct):
        body = re.search(r"struct %s\b.*?enum CodingKeys: String, CodingKey \{(.*?)\n\s*\}"
                         % struct, source, re.S).group(1)
        keys = set()
        for line in re.findall(r"case ([^\n]+)", body):
            for part in line.split(","):
                part = part.strip()
                keys.add(part.split('"')[1] if '"' in part else part)
        return keys

    def test_the_bridge_decodes_every_field_the_watch_does(self):
        watch = self._wire_keys(self._read("Tapproval", "RelayModel.swift"), "WristCard")
        bridge = self._wire_keys(self._read("Bridge", "main.swift"), "Card")
        watch -= TestAnICloudCardIsTheWholeCard.RELAY_ONLY
        assert watch <= bridge, "the bridge drops %s" % sorted(watch - bridge)
        assert bridge <= set(self.CARD), "the fixture lacks %s" % sorted(bridge - set(self.CARD))

    def test_the_compiled_card_carries_every_field_through(self, tmp_path):
        """Not the key names but the types: the bridge's real Card, compiled,
        decodes the relay's card and encodes every field back out."""
        import json as _json
        import shutil
        import subprocess
        source = self._read("Bridge", "main.swift")
        if not shutil.which("swiftc"):
            pytest.skip("no Swift compiler on this machine")
        start = source.index("struct Card: Codable")
        depth, end = 0, None
        for i in range(source.index("{", start), len(source)):
            depth += {"{": 1, "}": -1}.get(source[i], 0)
            if depth == 0:
                end = i + 1
                break
        (tmp_path / "Card.swift").write_text("import Foundation\n" + source[start:end] + "\n"
                                            + self._read("Shared", "Interaction.swift"))
        (tmp_path / "main.swift").write_text(
            "import Foundation\n"
            "let data = FileHandle.standardInput.readDataToEndOfFile()\n"
            "let card = try JSONDecoder().decode(Card.self, from: data)\n"
            "let out = try JSONEncoder().encode(card)\n"
            "print(String(decoding: out, as: UTF8.self))\n")
        binary = tmp_path / "card"
        built = subprocess.run(["swiftc", "-o", str(binary), str(tmp_path / "Card.swift"),
                                str(tmp_path / "main.swift")],
                               capture_output=True, text=True, timeout=300)
        assert built.returncode == 0, built.stderr[-2000:]
        ran = subprocess.run([str(binary)], input=_json.dumps(self.CARD),
                             capture_output=True, text=True, timeout=30)
        assert ran.returncode == 0, ran.stderr[-1000:]
        back = _json.loads(ran.stdout)
        watch = self._wire_keys(self._read("Tapproval", "RelayModel.swift"), "WristCard")
        watch -= TestAnICloudCardIsTheWholeCard.RELAY_ONLY
        for key in watch | {"id", "alert"}:
            assert back.get(key) == self.CARD[key], key


class TestPhoneVocabulary:
    """The watch thread speaks the phone app's language: tool bursts
    become one phrase, and running background tasks are counted."""

    def test_consecutive_tools_become_one_phrase(self, tmp_path):
        lines = [{"cwd": "/x", "message": {"role": "user", "content": "go"}}]
        for name in ("Bash", "Bash", "Edit", "Grep"):
            lines.append({"message": {"role": "assistant",
                          "content": [{"type": "tool_use", "name": name}]}})
        lines.append({"message": {"role": "assistant",
                      "content": [{"type": "text", "text": "done"}]}})
        _write_transcript(tmp_path, "-p", "phrase01.jsonl", lines)
        turns = watch_dashboard.session_thread("phrase01",
                                           projects_dir=str(tmp_path))
        tool_turns = [t for t in turns if t["kind"] == "tool"]
        assert len(tool_turns) == 1
        assert tool_turns[0]["text"] == (
            "Ran 2 commands, edited a file, searched the code")

    def test_a_receipted_task_stops_counting(self, tmp_path, monkeypatch):
        """Launches minus receipts is the candidate set — and every
        candidate still has to be found on disk before it counts.

        This test used to assert the opposite, and its own fixture proved
        why that was wrong: the fake id it invented travelled through a real
        conversation, was read as a launch there, and reported a running
        task on the wrist for the rest of the day while the phone showed
        none. A task nobody can find is not a task.
        """
        import watch_dashboard
        lines = [
            {"cwd": "/x", "message": {"role": "user", "content": "go"}},
            {"message": {"role": "user", "content":
             "Command running in background with ID: abc123."}},
            {"message": {"role": "user", "content":
             "Command running in background with ID: stillgoing1."}},
            {"message": {"role": "user", "content":
             "<task-notification><task-id>abc123</task-id>"
             "<status>completed</status>done"}},
        ]
        _write_transcript(tmp_path, "-p", "tasks01.jsonl", lines)
        path = watch_relay._find_transcript("tasks01",
                                            projects_dir=str(tmp_path))
        # Give the unreceipted one an output file, the way a real task has.
        session = os.path.splitext(os.path.basename(path))[0]
        tasks = tmp_path / "tmp" / "claude-1" / "proj" / session / "tasks"
        tasks.mkdir(parents=True)
        (tasks / "stillgoing1.output").write_text("working\n", encoding="utf-8")
        monkeypatch.setenv("TMPDIR", str(tmp_path / "tmp"))
        watch_dashboard._THREAD_STATE.pop(path, None)
        _, running, _ = watch_relay._parse_thread(path, 14)
        assert running == 1     # abc123 receipted; stillgoing1 found on disk


class TestTheAnswerButtonsWordsRead:
    """Apple's Sufficient Contrast label asks 4.5:1 for text (2026-12-02):
    white Deny on the kit's #ff453a was 3.4:1, so Deny went a shade deeper.
    Reads the colours where they live, in Theme.swift."""

    @staticmethod
    def _colour(name):
        path = os.path.join(_ROOT, "WatchApp", "Tapproval", "Theme.swift")
        if not os.path.isfile(path):
            pytest.skip("the watch app's source lives in the product repo")
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        found = re.search(r"static let %s = Color\(red: ([\d.]+), green: ([\d.]+), blue: ([\d.]+)\)"
                          % re.escape(name), source)
        assert found, "%s is not a plain colour in Theme.swift" % name
        return tuple(float(v) for v in found.groups())

    def test_the_measure_is_apples(self):
        assert round(_wcag_ratio((1, 1, 1), (0, 0, 0)), 1) == 21.0
        assert round(_wcag_ratio((1, 1, 1), (1.0, 0.271, 0.227)), 1) == 3.4, "the old Deny"

    @pytest.mark.private_layout
    @pytest.mark.parametrize("fill, ink", [("wtDeny", None), ("wtAllow", "wtAllowInk")])
    def test_every_answer_buttons_word_reads(self, fill, ink):
        words = (1.0, 1.0, 1.0) if ink is None else self._colour(ink)
        got = _wcag_ratio(self._colour(fill), words)
        assert got >= 4.5, "%s's word reads at %.1f:1, under Apple's 4.5:1" % (fill, got)




@pytest.mark.private_layout
class TestEveryWordReads:
    """The 2026-12-05 audit for Apple's Sufficient Contrast label found nine
    places under 4.5:1 beside Deny and the grey hints. Each pair is measured
    from the colours where they live, over the ground it really sits on."""

    BLACK = (0.0, 0.0, 0.0)
    WHITE = (1.0, 1.0, 1.0)

    @staticmethod
    def _over(fg, alpha, bg):
        # By index, not zip(strict=): CI also runs this file on Python 3.9.
        return tuple(alpha * fg[i] + (1 - alpha) * bg[i] for i in range(3))

    def _source(self, name):
        path = os.path.join(_ROOT, "WatchApp", "Tapproval", name)
        if not os.path.isfile(path):
            pytest.skip("the watch app's source lives in the product repo")
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    _colour = staticmethod(TestTheAnswerButtonsWordsRead._colour)

    def test_the_words_on_a_panel_read(self):
        surface = self._colour("wtSurface")
        option = self._over(self.WHITE, 0.10, surface)
        amber = self._over(self.WHITE, 0.10, self._colour("wtAmberFill"))
        accent_text = self._colour("wtAccentText")
        red = (1.0, 0.271, 0.227)                       # the system red the Undo bar is tinted with
        undo_bar = self._over(red, 0.22, self._over(self.WHITE, 0.12, self.BLACK))
        low = self._colour("wtLow")
        pairs = {
            "Recommended on an option in the thread": (accent_text, option),
            "a quiet action on the amber card": (accent_text, amber),
            "Undo on its bar": (self._colour("wtRedText"), undo_bar),
            "LOW on its own tint": (low, self._over(low, 0.25, self.BLACK)),
            "a numeral on its violet disc in the thread":
                (self.WHITE, self._over(self._colour("wtAccent"), 0.24, option)),
        }
        for what, (ink, ground) in pairs.items():
            got = _wcag_ratio(ink, ground)
            assert got >= 4.5, "%s reads at %.2f:1, under Apple's 4.5:1" % (what, got)

    def test_a_row_being_archived_still_reads(self):
        found = re.search(r"isArchiving\(session\) && !pending \? ([\d.]+) : 1", self._source("Sessions.swift"))
        assert found, "the archiving row's dimming moved"
        grey = self._over((0.922, 0.922, 0.961), 0.6, self.BLACK)        # .secondary on black
        row = self._over(self.WHITE, 0.08, self.BLACK)
        got = _wcag_ratio(self._over(grey, float(found.group(1)), row), row)
        assert got >= 4.5, "its grey words read at %.2f:1" % got

    def test_no_word_is_faded_on_a_coloured_fill(self):
        settings, reply = self._source("SettingsScreens.swift"), self._source("ReplySheet.swift")
        price = settings[settings.index("wholePrice(product)), once"):][:200]
        assert ".opacity(" not in price, "the price line is faded on the accent again"
        archive = reply[reply.index('Text("Here and on your computer")'):][:200]
        assert ".opacity(" not in archive.split("}")[0], "the Archive row's subtitle is faded again"
        assert 'button("Archive", fill: .wtDeny' in self._source("ArchiveSessionView.swift"), "the Archive button left Deny's red"


class TestAWatchThatSpeaksDanish:
    """The wrist is Danish, and so is much of what gets typed on it.

    Found by review on 2026-09-11 against the real compiler rather than by
    reading. ``json.dumps`` at its default writes a \\u escape for any
    non-ASCII character, and AppleScript has no such escape: it does not
    mangle the text, it refuses to compile. Every session started from the
    wrist containing a Danish letter, an emoji or one of the smart quotes
    iOS substitutes as you type lost the Terminal route for the whole life
    of the feature — and nobody noticed, because the .command fallback
    uses the unescaped string and quietly worked.

    Compiled with osacompile, never osascript: running it would ask
    Terminal for an automation consent a test cannot give, and hang.
    """

    @staticmethod
    def _compiles(text, ensure_ascii=False):
        """(ok, what it said) for the AppleScript the relay would build."""
        import shlex as _shlex
        script = "cd %s && claude -- %s" % (_shlex.quote("/tmp/p"),
                                         _shlex.quote(text))
        apple = ('tell application "Terminal"\n'
                 "  activate\n"
                 "  do script %s\n"
                 "end tell" % json.dumps(script, ensure_ascii=ensure_ascii))
        with tempfile.TemporaryDirectory() as scratch:
            done = subprocess.run(["osacompile", "-o", os.path.join(scratch, "t.scpt"),
                                   "-e", apple],
                                  capture_output=True, text=True, timeout=30)
        return done.returncode == 0, ((done.stderr or "") + (done.stdout or "")).strip()

    @pytest.mark.parametrize("text", [
        "ordinary ascii",
        "k\u00f8r testene",                       # Danish
        "ship it \U0001f680",                     # emoji
        "fix the \u201csmart\u201d quotes",        # what iOS types for you
    ])
    def test_what_the_relay_builds_compiles(self, text):
        if sys.platform != "darwin" or not shutil.which("osacompile"):
            pytest.skip("osacompile only exists on macOS")
        ok, said = self._compiles(text)
        assert ok, said

    def test_the_old_escaping_is_what_broke_it(self):
        """Prove the bug, not just the fix. Without this the test above
        would pass on a version that was never broken in the first place."""
        if sys.platform != "darwin" or not shutil.which("osacompile"):
            pytest.skip("osacompile only exists on macOS")
        ok, said = self._compiles("k\u00f8r testene", ensure_ascii=True)
        assert not ok and "-2741" in said, said
        assert self._compiles("ordinary ascii", ensure_ascii=True)[0], (
            "ASCII was always fine; the fault is the escape, not the quoting")

    def test_the_relay_does_not_use_the_default(self):
        """Walked as syntax, not as text.

        The first version searched start_session's source for
        "ensure_ascii=False" and passed with the fix removed, because the
        comment explaining the fix says the same words. A check a comment
        can satisfy is not a check.
        """
        with open(watch_relay.__file__, encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        def function(name):
            return next(node for node in ast.walk(tree)
                        if isinstance(node, ast.FunctionDef) and node.name == name)
        # Every AppleScript literal goes through one helper, and the
        # helpers that build scripts must use it.
        for caller in ("_open_session_window", "ask_owner_to_pair"):
            calls = {node.func.id for node in ast.walk(function(caller))
                     if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
            assert "_applescript_literal" in calls, caller + " builds its own AppleScript literal"
        dumps = [node for node in ast.walk(function("_applescript_literal"))
                 if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Attribute)
                 and node.func.attr == "dumps"]
        assert dumps, "_applescript_literal no longer escapes with json.dumps"
        for call in dumps:
            kwargs = {kw.arg: kw.value for kw in call.keywords}
            assert "ensure_ascii" in kwargs, (
                "json.dumps at its default writes a \\u escape AppleScript "
                "cannot read — a Danish word becomes a compilation error")
            assert getattr(kwargs["ensure_ascii"], "value", None) is False


@pytest.mark.private_layout
class TestATapTriesEveryRoute:
    """#601 (a user's report, 2026-10-15): at the edge of the home Wi-Fi a
    tap failed with "Couldn't reach" while the away address would have
    carried it. The polls looked for cards over every route; the tap went
    only over the one used last. decide() must post through deliverTap,
    which races the routes as the polls do, never through the one route."""

    def _decide(self):
        swift = Path(__file__).with_name("WatchApp").joinpath(
            "Tapproval", "RelayModel.swift").read_text()
        start = swift.index("    func decide(_ card: WristCard")
        return swift[start:swift.index("\n    }\n", start)]

    def test_a_tap_goes_through_the_route_race(self):
        body = self._decide()
        assert "deliverTap(" in body
        assert 'postJSON("decision", body)' not in body, "a tap over one route only"

    def test_the_not_sent_notice_says_what_helps(self):
        swift = Path(__file__).with_name("WatchApp").joinpath(
            "Tapproval", "RelayModel.swift").read_text()
        start = swift.index("static func notSentNotice")
        notice = swift[start:swift.index("\n    }\n", start)]
        assert "On weak Wi-Fi, try turning the watch's Wi-Fi off." in notice


class TestTheWatchFollowsReduceMotion:
    """Apple's Reduced Motion label (2026-12-02): every animation goes
    through `withMotion` or `.motion(_:value:)` in Theme.swift, which drop
    it while the watch's Reduce Motion is on, and every clock-driven mark
    stands still then. A bare `withAnimation` added later moves regardless."""

    @staticmethod
    def _sources():
        paths = sorted(glob.glob(os.path.join(_ROOT, "WatchApp", "Tapproval", "*.swift")))
        if not paths:
            pytest.skip("the watch app's source lives in the product repo")
        for path in paths:
            with open(path, encoding="utf-8") as handle:
                yield os.path.basename(path), handle.read()

    @pytest.mark.private_layout
    def test_every_animation_asks_about_reduce_motion_first(self):
        bare = []
        for name, text in self._sources():
            for number, line in enumerate(text.splitlines(), 1):
                code = line.split("//", 1)[0]
                if name == "Theme.swift" and ("withAnimation(Motion.reduced" in code
                                              or "self.animation(Motion.reduced" in code):
                    continue
                if re.search(r"\bwithAnimation\b", code) or re.search(r"\.animation\([^)]*value:", code) \
                        or re.search(r"\.animation\(\.[a-zA-Z]+\(duration", code):
                    bare.append("%s:%d" % (name, number))
        assert not bare, "animations that ignore Reduce Motion: " + ", ".join(bare)

    @pytest.mark.private_layout
    def test_every_clock_driven_mark_stands_still_with_reduce_motion(self):
        for name, text in self._sources():
            for found in re.finditer(r"TimelineView\(\.animation\([^)]*\)", text):
                assert "still" in found.group(0), \
                    "%s: a TimelineView that keeps moving with Reduce Motion on" % name


@pytest.mark.skipif(not hasattr(time, "tzset"),
                    reason="the zone is set through TZ, which this host's time module cannot read")
class TestTodayIsTheWearersDay:
    """The audit log is written in UTC, and Today counted and clocked in
    UTC: a decision at 09:30 in Copenhagen read "07:30", and the day turned
    over at 02:00 (2026-09-30 review)."""

    @pytest.fixture(autouse=True)
    def _copenhagen(self, monkeypatch):
        monkeypatch.setenv("TZ", "Europe/Copenhagen")
        time.tzset()
        import watch_dashboard as wd
        wd._ACTIVITY_STATE.clear()
        yield
        monkeypatch.undo()
        time.tzset()

    def _log(self, tmp_path, stamps):
        log = tmp_path / "audit.jsonl"
        log.write_text("".join(json.dumps({
            "ts": ts, "tier": "HIGH", "decision": "escalate", "watch": "allow",
            "headline": "x"}) + "\n" for ts in stamps))
        return str(log)

    def test_the_clock_and_the_day_are_local(self, tmp_path):
        import watch_dashboard as wd
        from datetime import datetime
        now = datetime(2026, 9, 30, 12, 0).timestamp()            # local noon
        log = self._log(tmp_path, ["2026-09-29T23:30:00+00:00",   # 01:30 local, today
                                   "2026-09-30T07:30:00+00:00",   # 09:30 local
                                   "2026-09-29T21:30:00+00:00"])  # 23:30 local, yesterday
        stats = wd.activity_summary(audit_log=log, now=now)
        assert sorted(r["at"] for r in stats["recent"]) == ["01:30", "09:30"]

    def test_a_new_day_does_not_read_the_log_again_from_the_start(self, tmp_path, monkeypatch):
        import watch_dashboard as wd
        from datetime import datetime
        log = self._log(tmp_path, ["2026-09-30T07:30:00+00:00"])
        wd.activity_summary(audit_log=log, now=datetime(2026, 9, 30, 12, 0).timestamp())
        offsets = []
        real = wd._read_appended
        monkeypatch.setattr(wd, "_read_appended",
                            lambda path, offset: offsets.append(offset) or real(path, offset))
        wd.activity_summary(audit_log=log, now=datetime(2026, 10, 1, 9, 0).timestamp())
        assert offsets and offsets[0] > 0


class TestTheWatchLearnsWhichAgentsAreWired:
    """The wrist marks each card with its agent only once both agents are in
    use (owner, 2026-10-14). /health says which are wired on this Mac, so
    the marks can appear before the first Codex card does (M2 of #390)."""

    def test_claude_alone(self, tmp_path, monkeypatch):
        monkeypatch.setenv("CODEX_HOME", str(tmp_path / "none"))
        assert watch_relay.wired_agents() == ["claude"]

    def test_codex_counts_once_our_hook_is_in_its_hooks(self, tmp_path, monkeypatch):
        home = tmp_path / "codex"
        home.mkdir()
        monkeypatch.setenv("CODEX_HOME", str(home))
        (home / "hooks.json").write_text(json.dumps({"hooks": {}}))
        assert watch_relay.wired_agents() == ["claude"], "Codex here, our hook not"
        (home / "hooks.json").write_text(json.dumps({"hooks": {"PermissionRequest": [
            {"hooks": [{"type": "command", "command": crc._codex_command()}]}]}}))
        assert watch_relay.wired_agents() == ["claude", "codex"], "wired, trusted or not"

    def test_health_carries_it(self):
        import inspect
        assert '"agents": wired_agents()' in inspect.getsource(watch_relay.RelayHandler._get_health)


@pytest.mark.private_layout
class TestBonjourCandidatesAreReplaced:
    """The watch's Bonjour candidates are what the network says now, not
    everything it has ever heard (2026-10-26 review, L9). A browse replaces
    the list and an empty one clears it; a relay that publishes no address
    in its TXT record is resolved instead, and that address must replace
    the list too, or a relay that moves leaves its old addresses behind as
    candidates the watch keeps trying."""

    def _resolve(self):
        path = os.path.join(_ROOT, "WatchApp", "Tapproval", "Discovery.swift")
        if not os.path.isfile(path):
            pytest.skip("no watch app in this layout")
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        block = re.search(r"private func resolve\(_ endpoint: NWEndpoint\)(.*?)"
                          r"resolver = connection", source, re.S)
        assert block, "resolve() is not where this test looks for it"
        return block.group(1)

    def test_a_resolved_address_replaces_the_candidates(self):
        resolve = self._resolve()
        assert "self.discoveredURLs = [url]" in resolve
        assert "discoveredURLs.append" not in resolve

    def test_a_stale_resolve_cannot_replace_a_newer_browse(self):
        assert "self.resolver === connection" in self._resolve()


class TestTheAgentMarkIsReadable:
    """The agent's mark under each session's tile (owner, 2026-10-31). At a fixed
    7 pt in the secondary grey it was the one label in the row that ignored
    the wearer's text size, and on a watch set to large text it all but
    vanished. It follows `.scaled`, like the rest of the row, in a grey
    bright enough to read."""

    def _mark(self):
        path = os.path.join(_ROOT, "WatchApp", "Tapproval", "Sessions.swift")
        if not os.path.isfile(path):
            pytest.skip("no watch app in this layout")
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        block = re.search(r'AgentLetters\(agent: session\.agent\)(.*?)'
                          r"\.accessibilityIdentifier\(\"agentMark\"\)", source, re.S)
        assert block, "the agent mark is not where this test looks for it"
        return block.group(1)

    def test_the_mark_follows_the_text_size(self):
        mark = self._mark()
        assert ".scaled(" in mark
        assert ".font(.system(size:" not in mark

    def test_the_mark_is_not_the_faint_grey(self):
        assert ".foregroundStyle(.secondary)" not in self._mark()


class TestTheWatchNamesTheComputer:
    """The watch says the computer's own name, or "your PC", never "Mac"
    (owner, 2026-10-15): the helper also runs on Linux, and a wearer whose
    computer is not a Mac was told to go to one. The few strings left are
    true only of a Mac, and are named here."""

    ALLOWED = {
        "new sessions need a Mac",          # the relay's status key, matched
        "Starting sessions needs a Mac.",   # the wrist opens macOS Terminal
        "Tapproval on Marco’s Mac Mini",    # the demo's computer (2026-09-18)
        "Marco's Mac Mini",
    }

    def test_no_user_facing_string_says_mac(self):
        root = os.path.join(_ROOT, "WatchApp", "Tapproval")
        if not os.path.isdir(root):
            pytest.skip("no watch app in this layout")
        found = []
        for name in sorted(os.listdir(root)):
            if not name.endswith(".swift"):
                continue
            with open(os.path.join(root, name), encoding="utf-8") as handle:
                for number, line in enumerate(handle, 1):
                    if line.lstrip().startswith("//"):
                        continue
                    for literal in re.findall(r'"((?:[^"\\\n]|\\.)*)"', line):
                        if re.search(r"\bMac\b", literal) and literal not in self.ALLOWED:
                            found.append("%s:%d %s" % (name, number, literal))
        assert not found, "\n".join(found)


class TestTheWatchUsesFourTextSizes:
    """The owner chose four text sizes for the watch app (F2, 2026-10-18):
    17, 15, 13 and 11 pt, where fourteen had grown one call site at a time.
    A size outside the four is a fifth size, which is how the fourteen came
    about, so it fails here rather than in a screenshot weeks later."""

    SIZES = {11, 13, 15, 17}
    # Not text: each is a glyph or a numeral drawn at a size of its own.
    NOT_TEXT = {
        5: "the dot between a thread's parts (SessionDetail)",
        7: "the waiting dot in a thread (SessionDetail)",
        19: "the hide-swipe eye icon (Sessions)",
        34: "Activity's two big numerals (SettingsScreens)",
    }
    SIZE = re.compile(
        r"(?:system\(size:|scaled\(|\bsize:)\s*"
        r"(?:compact\s*\?\s*(\d+)\s*:\s*)?(\d+)")
    BUILT_IN = re.compile(
        r"\.font\(\.(?:largeTitle|title|title2|title3|headline|subheadline"
        r"|body|callout|footnote|caption|caption2)\)")

    def _sources(self):
        root = Path(__file__).with_name("WatchApp").joinpath("Tapproval")
        for path in sorted(root.glob("*.swift")):
            for number, line in enumerate(path.read_text().splitlines(), 1):
                if not line.strip().startswith("//"):
                    yield "%s:%d" % (path.name, number), line

    @pytest.mark.private_layout
    def test_every_text_size_is_one_of_the_four(self):
        stray = []
        for where, line in self._sources():
            for match in self.SIZE.finditer(line):
                for size in filter(None, match.groups()):
                    size = int(size)
                    if size not in self.SIZES and size not in self.NOT_TEXT:
                        stray.append("%s: %d pt" % (where, size))
        assert not stray, "a fifth text size: " + ", ".join(stray)

    @pytest.mark.private_layout
    def test_no_text_uses_a_built_in_style(self):
        """A built-in style (.headline, .footnote …) is a size of the
        system's choosing, which is a fifth size by another name."""
        found = ["%s" % where for where, line in self._sources()
                 if self.BUILT_IN.search(line)]
        assert not found, "built-in text style at " + ", ".join(found)

    @pytest.mark.private_layout
    def test_a_waiting_card_comes_to_rest_below_the_bar(self):
        """The thread scrolls under the time and back, so a scroll aimed at
        the glass's top put a card's tier under the time once the thread was
        long enough to reach it (F2's sizes, 2026-10-18, on 40 mm)."""
        swift = Path(__file__).with_name("WatchApp").joinpath(
            "Tapproval", "SessionDetail.swift").read_text()
        end = swift[swift.index("private func scrollToEnd"):]
        end = end[:end.index("\n    }\n")]
        assert "anchor: Self.belowTheBar(topEdge)" in end
        assert "anchor: .top)" not in end

    def test_the_guard_reads_every_form_a_size_takes(self):
        lines = ['.font(.system(size: 14, weight: .semibold))',
                 '.scaled(compact ? 12 : 13, .medium)',
                 'FactLines(facts: facts, size: 12)',
                 '.scaled(16)']
        found = [int(s) for line in lines for m in self.SIZE.finditer(line)
                 for s in m.groups() if s]
        assert found == [14, 12, 13, 12, 16]
        assert self.BUILT_IN.search('Text("x").font(.headline)')
        assert not self.BUILT_IN.search('.font(.system(size: 13))')



class TestADeclinedArchiveCanBeAskedAgain:
    """The Claude app's session asks the wrist before it archives itself.
    A Deny there used to leave the tap asking nothing for five minutes
    (2026-11-14 review, #1340)."""

    CARD = {"tier": "MEDIUM", "tool": "Bash", "headline": "archive",
            "detail": "x", "session_id": "arch1decline"}

    def _answered(self, monkeypatch, decision, session_id="arch1decline"):
        monkeypatch.setattr(watch_dashboard, "_ARCHIVE_ASKED", {})
        watch_dashboard.note_archive_asked("arch1decline-and-the-rest-of-its-id")
        watch_dashboard.note_archive_asked("another-session")
        queue = watch_relay.CardQueue()
        threading.Thread(target=lambda: queue.submit(
            dict(self.CARD, session_id=session_id), 2.0), daemon=True).start()
        [card] = _wait_until(queue.pending, what="the card")
        assert queue.decide(card["id"], decision) is True

    def test_a_deny_lifts_the_hold(self, monkeypatch):
        self._answered(monkeypatch, "deny")
        assert watch_dashboard.archive_asked("arch1decline-and-the-rest-of-its-id") is False
        assert watch_dashboard.archive_progress("arch1decline-and-the-rest-of-its-id") == ""
        # Another session's ask is its own.
        assert watch_dashboard.archive_asked("another-session") is True

    def test_an_allow_keeps_it(self, monkeypatch):
        self._answered(monkeypatch, "allow")
        assert watch_dashboard.archive_asked("arch1decline-and-the-rest-of-its-id") is True

    def test_a_card_with_no_session_lifts_nothing(self, monkeypatch):
        self._answered(monkeypatch, "deny", session_id="")
        assert watch_dashboard.archive_asked("arch1decline-and-the-rest-of-its-id") is True
        assert watch_dashboard.archive_asked("another-session") is True


def _swift_strings(source):
    """Every string literal in a Swift file as (line, text), with the code
    inside `\\(…)` read as code: a name in there is a literal of its own."""
    found = []

    def code(i, end, depth_close):
        depth = 0
        while i < end:
            if source.startswith("//", i):
                stop = source.find("\n", i)
                i = end if stop < 0 else stop
            elif source.startswith("/*", i):
                i = source.index("*/", i) + 2
            elif source[i] in '#"' and re.match(r'#*"', source[i:i + 8]):
                i = string(i, end)
            else:
                if source[i] == "(":
                    depth += 1
                elif source[i] == ")":
                    if depth_close and depth == 0:
                        return i + 1
                    depth -= 1
                i += 1
        return i

    def string(i, end):
        line = source.count("\n", 0, i) + 1
        hashes, quote = re.match(r'(#*)("""|")', source[i:i + 12]).groups()
        close, escape = quote + hashes, "\\" + hashes
        i += len(hashes) + len(quote)
        text = ""
        while not source.startswith(close, i):
            if source.startswith(escape + "(", i):
                i = code(i + len(escape) + 1, end, True)
                text += "…"
            elif source.startswith(escape, i):
                i += len(escape) + 1
            else:
                text += source[i]
                i += 1
        found.append((line, text))
        return i + len(close)

    code(0, len(source), False)
    return found


@pytest.mark.private_layout
class TestNoOtherCompanysNameInTheApp:
    """The App Store's guideline 4.1: the app may not carry
    another company's product names, marks or look. What a person can read
    in it is held here; the listing is held in WatchApp/asc."""

    NAMES = re.compile(r"claude|codex|chatgpt|anthropic|openai|\bopus\b|\bsonnet\b|\bhaiku\b"
                       r"|\bgpt|\bC[CX]\b", re.IGNORECASE)
    #: What a helper on the computer sends, matched to the letter and then
    #: said in other words. Never shown. Nothing a person reads goes here.
    WIRE = {
        "open it in the Claude app", "Codex chats are unavailable", "codex refused",
        "claude not on PATH", "codex signed out", "Codex session",
        "Codex wrist messages use words, not Claude Code commands",
        # AgentMark: the names it takes out of the helper's sentences.
        "Claude Code or Codex", "the Claude app", "Codex Desktop", "Claude Code", "Claude", "Codex",
        "Claude has a question", "Claude has a plan", "Codex needs your approval",
    }

    def _shown(self, source):
        """The literals that name a product and are not a key (`codex`,
        `-demoCodex`, a sign-in address: one word, no capital first)."""
        return [(line, text) for line, text in _swift_strings(source)
                if self.NAMES.search(text) and text not in self.WIRE
                and not re.fullmatch(r"-?[a-z][^\s…]*", text)]

    def test_nothing_the_app_can_show_names_one(self):
        root = Path(__file__).parent / "WatchApp"
        files = [path for folder in ("Tapproval", "Shared", "TapprovalWidgets", "Container")
                 for path in sorted((root / folder).rglob("*.swift"))]
        assert len(files) > 30, "the app's source is not where this looks"
        named = ["%s:%d %r" % (path.name, line, text[:80]) for path in files
                 for line, text in self._shown(path.read_text(encoding="utf-8"))]
        assert named == [], "the App Store app says another company's name"

    def test_the_wire_words_are_only_ever_matched(self):
        """The list above is not a way round the test: outside AgentMark a
        wire sentence stands after `case`, `==` or in a constructor's
        comparison, never in a Text or a return."""
        root = Path(__file__).parent / "WatchApp" / "Tapproval"
        for path in sorted(root.glob("*.swift")):
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if any('"%s"' % word in line for word in self.WIRE):
                    assert not re.search(r'(Text|Label|return|title:|name:)\s*\(?\s*"(%s)"'
                                         % "|".join(map(re.escape, self.WIRE)), line), (path.name, number)

    def test_the_apps_settings_file_names_none(self):
        root = Path(__file__).parent / "WatchApp"
        for path in sorted(root.glob("*/Info.plist")) + sorted(root.glob("*/*.storekit")):
            text = path.read_text(encoding="utf-8").replace("app.tapproval.unlock.codex", "")
            assert not self.NAMES.search(text), path

    def test_the_texts_the_app_carries_name_none(self):
        """The privacy policy is read inside the app (Settings → How it
        works), and it named the agents until 2026-12-24. Every file Xcode
        copies into an app is either read here or holds no words."""
        root = Path(__file__).parent
        project = (root / "WatchApp" / "Tapproval.xcodeproj" / "project.pbxproj").read_text(encoding="utf-8")
        carried = {name for name in re.findall(r"/\* (\S+) in Resources \*/", project)
                   if not name.endswith((".xcassets", ".storekit"))}
        assert carried == {"PRIVACY.md"}, "a new file goes into the app: read it for names here"
        assert not self.NAMES.findall((root / "PRIVACY.md").read_text(encoding="utf-8"))

    def test_the_guard_can_fail(self):
        for planted in ('Text("Unlock Codex")', 'let a = "Works with Claude Code"',
                        'Text("Ask \\(on ? "Claude" + name : "it")!")'.replace('"Claude" +', '"Claude is" +'),
                        'Text("CX unlocked")', 'let m = "Opus 5"', 'return """\n  Sign in to ChatGPT\n  """'):
            assert self._shown(planted), planted
        for fine in ('case "codex":', '"-demoCodex"', '// Text("Codex")', 'Text("\\(agent == "codex" ? "2" : "1")")',
                     '"https://auth.openai.com/codex/device"', 'Text("Account")'):
            assert not self._shown(fine), fine

    def test_the_colour_is_our_own(self):
        """The warm orange the app wore until 3.0.12 read as another
        company's. Violet since, the same as the owner's other app."""
        root = Path(__file__).parent / "WatchApp"
        for path in sorted(root.rglob("*.swift")):
            assert "coral" not in path.read_text(encoding="utf-8").lower(), path.name


class TestInteractionReceiptsReachTheWatch:
    """Compile the bridge's real receipt path against isolated cloud/HTTP stand-ins."""

    def _read(self, *parts):
        path = os.path.join(_ROOT, "WatchApp", *parts)
        if not os.path.isfile(path) and parts[0] in ("Shared", "Bridge"):
            path = os.path.join(_ROOT, "bridge", *parts[1:])
        if not os.path.isfile(path):
            pytest.skip("no Watch source in this layout")
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    def test_receipt_cache_restart_keeps_confirmed_outcome_private(self, tmp_path):
        import shutil
        import subprocess
        import sys
        if sys.platform != "darwin" or not shutil.which("swiftc"):
            pytest.skip("the Mac bridge requires CryptoKit and Swift")
        harness = r'''
import Foundation
let folder = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
let file = folder.appendingPathComponent("receipts.sealed")
let key = "isolated-receipt-test-key"
let privateAnswer = "private answer must not appear on disk"
if CommandLine.arguments.contains("--restore-only") {
    let restored = InteractionReceiptCache(storage: file, key: key, now: 13)
    let accepted = restored.outcome(id: "card", changeTag: "one", verdict: "answer", answer: privateAnswer, now: 13) == .accepted
    let refused = restored.outcome(id: "refused", changeTag: "two", verdict: "deny", answer: nil, now: 13) == .refused("answered-elsewhere")
    print(accepted && refused ? "restored" : "missing")
    exit(accepted && refused ? 0 : 1)
}
var results: [String: Bool] = [:]
var cache = InteractionReceiptCache(storage: file, key: key, now: 10)
results["saved"] = cache.remember(id: "card", changeTag: "one", verdict: "answer", answer: privateAnswer,
    outcome: .accepted, now: 10)
let data = try Data(contentsOf: file)
results["noPlaintextAnswer"] = data.range(of: Data(privateAnswer.utf8)) == nil
let restored = InteractionReceiptCache(storage: file, key: key, now: 11)
results["restartKeepsAcceptance"] = restored.outcome(id: "card", changeTag: "one", verdict: "answer", answer: privateAnswer, now: 11) == .accepted
results["changedAnswerNotAccepted"] = restored.outcome(id: "card", changeTag: "one", verdict: "answer", answer: "changed", now: 11) == nil
results["changedRecordNotAccepted"] = restored.outcome(id: "card", changeTag: "two", verdict: "answer", answer: privateAnswer, now: 11) == nil
results["changedVerdictNotAccepted"] = restored.outcome(id: "card", changeTag: "one", verdict: "deny", answer: privateAnswer, now: 11) == nil
let wrongKey = InteractionReceiptCache(storage: file, key: "other-test-key", now: 11)
results["changedKeyNotAccepted"] = wrongKey.outcome(id: "card", changeTag: "one", verdict: "answer", answer: privateAnswer, now: 11) == nil
let expired = InteractionReceiptCache(storage: file, key: key, now: 86410)
results["expiredNotAccepted"] = expired.outcome(id: "card", changeTag: "one", verdict: "answer", answer: privateAnswer, now: 86410) == nil
let future = InteractionReceiptCache(storage: file, key: key, now: 9)
results["clockRollbackNotAccepted"] = future.outcome(id: "card", changeTag: "one", verdict: "answer", answer: privateAnswer, now: 9) == nil
var changed = data
changed[changed.count / 2] ^= 1
try changed.write(to: file)
let corrupt = InteractionReceiptCache(storage: file, key: key, now: 11)
results["corruptionNotAccepted"] = corrupt.outcome(id: "card", changeTag: "one", verdict: "answer", answer: privateAnswer, now: 11) == nil
try data.write(to: file)
_ = cache.remember(id: "refused", changeTag: "two", verdict: "deny", answer: nil,
    outcome: .refused("answered-elsewhere"), now: 12)
_ = cache.remember(id: "untagged", changeTag: nil, verdict: "deny", answer: nil,
    outcome: .accepted, now: 12)
_ = cache.remember(id: "retry", changeTag: "three", verdict: "deny", answer: nil,
    outcome: .retry, now: 12)
let after = InteractionReceiptCache(storage: file, key: key, now: 13)
results["refusalSurvives"] = after.outcome(id: "refused", changeTag: "two", verdict: "deny", answer: nil, now: 13) == .refused("answered-elsewhere")
results["noUnversionedEvidence"] = after.outcome(id: "untagged", changeTag: nil, verdict: "deny", answer: nil, now: 13) == nil
results["noRetryEvidence"] = after.outcome(id: "retry", changeTag: "three", verdict: "deny", answer: nil, now: 13) == nil
var unwritable = InteractionReceiptCache(storage: folder, key: key, now: 20)
results["writeFailureReported"] = !unwritable.remember(id: "memory", changeTag: "one", verdict: "deny", answer: nil,
    outcome: .accepted, now: 20)
results["writeFailureKeepsMemory"] = unwritable.outcome(id: "memory", changeTag: "one", verdict: "deny", answer: nil, now: 21) == .accepted
let permissions = try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber
results["privatePermissions"] = permissions?.intValue == 0o600
let boundedFile = folder.appendingPathComponent("bounded.sealed")
var bounded = InteractionReceiptCache(storage: boundedFile, key: key, now: 10)
let largeAnswer = String(repeating: "a", count: 60000)
for index in 0..<40 {
    _ = bounded.remember(id: "large-\(index)", changeTag: "one", verdict: "answer", answer: largeAnswer,
        outcome: .accepted, now: Double(index + 10))
}
let boundedData = try Data(contentsOf: boundedFile)
let boundedRestart = InteractionReceiptCache(storage: boundedFile, key: key, now: 50)
results["boundedDiskSize"] = boundedData.count <= 2 * 1024 * 1024 + 128
results["newestEvidenceKept"] = boundedRestart.outcome(id: "large-39", changeTag: "one", verdict: "answer", answer: largeAnswer, now: 50) == .accepted
results["evictedEvidenceNotInvented"] = boundedRestart.outcome(id: "large-0", changeTag: "one", verdict: "answer", answer: largeAnswer, now: 50) == nil
print(String(decoding: try JSONSerialization.data(withJSONObject: results), as: UTF8.self))
'''
        (tmp_path / "Interaction.swift").write_text(self._read("Shared", "Interaction.swift"))
        (tmp_path / "main.swift").write_text(harness)
        binary = tmp_path / "receipt-cache"
        built = subprocess.run(["swiftc", "-module-cache-path", str(tmp_path / "modules"), "-o", str(binary),
                                str(tmp_path / "Interaction.swift"), str(tmp_path / "main.swift")],
                               capture_output=True, text=True, timeout=300)
        assert built.returncode == 0, built.stderr[-4000:]
        folder = tmp_path / "store"
        folder.mkdir()
        ran = subprocess.run([str(binary), str(folder)], capture_output=True, text=True, timeout=30)
        assert ran.returncode == 0, ran.stderr[-2000:]
        results = json.loads(ran.stdout)
        assert len(results) == 19 and all(results.values()), results
        restarted = subprocess.run([str(binary), str(folder), "--restore-only"], capture_output=True, text=True, timeout=30)
        assert restarted.returncode == 0 and restarted.stdout.strip() == "restored", restarted.stderr

    def test_form_paths_never_use_deletion_as_success(self):
        model = self._read("Tapproval", "RelayModel.swift")
        follow = model.split("private func finishICloudInteraction(", 1)[1].split("\n    }\n", 1)[0]
        assert "CloudRelay.interactionReceipt(cardID:" in follow
        assert "decisionTaken(" not in follow
        assert follow.index("case .accepted(") < follow.index("Self.sentThroughICloud(")
        assert "verdict == decision && received == answer" in follow
        for path in ("case .viaCloud(let standing?):", "case .viaCloud(nil):"):
            assert "finishICloudInteraction(" in model.split(path, 1)[1].split("\n        case ", 1)[0]
        cloud = self._read("Tapproval", "CloudRelay.swift")
        correction = cloud.split("if privateAnswer, let there, case .refused", 1)[1].split("let settled =", 1)[0]
        assert "populateDecision(there" in correction and "save(there)" in correction
        bridge = self._read("Bridge", "main.swift")
        drain = bridge.split("func drainDecisions()", 1)[1].split("\n}\n", 1)[0]
        assert drain.index("recordInteractionReceipt(") < drain.index("postDecision(")
        assert "continue" in drain.split("recordInteractionReceipt(", 1)[1].split("postDecision(", 1)[0]

    def test_the_real_bridge_receipt_path_survives_refusal_and_failed_saves(self, tmp_path):
        import json as _json
        import shutil
        import subprocess
        import sys
        if sys.platform != "darwin" or not shutil.which("swiftc"):
            pytest.skip("the Mac bridge requires CloudKit and Swift")
        bridge = self._read("Bridge", "main.swift")

        def function(name):
            start = bridge.index(name)
            end = bridge.index("\n}\n", start) + 3
            return bridge[start:end]

        harness = r'''
import Foundation
import CloudKit
var answerPosts = 0
var httpStatus = 200
var httpBody = Data(#"{"ok":true}"#.utf8)
var lastPostedAnswer: String?
var savedStates: [String] = []
var unmirrored: [String] = []
var answered: Set<String> = []
var interactionReceiptCache = InteractionReceiptCache()
var interactionReceiptKey: String?
let interactionReceiptStorage = URL(fileURLWithPath: CommandLine.arguments[1])
var bootstrapSecret = "isolated-bridge-receipt-key"
func bootstrapToken() -> String? { bootstrapSecret }
func log(_ text: String) {}
func relayRequest(_ path: String) -> URLRequest { URLRequest(url: URL(string: "http://127.0.0.1/" + path)!) }
@MainActor func relayData(for request: URLRequest) async throws -> (Data, URLResponse) {
    answerPosts += 1
    let body = try JSONSerialization.jsonObject(with: request.httpBody!) as! [String: Any]
    lastPostedAnswer = body["answer"] as? String
    return (httpBody, HTTPURLResponse(url: request.url!, statusCode: httpStatus, httpVersion: nil, headerFields: nil)!)
}
@MainActor func unmirror(_ id: String) async { unmirrored.append(id) }
enum SaveError: Error { case isolatedFailure }
@MainActor final class IsolatedDatabase {
    var failNext = false
    func save(_ record: CKRecord) async throws -> CKRecord {
        if failNext { failNext = false; throw SaveError.isolatedFailure }
        savedStates.append(record["receiptV1"] as? String ?? "missing")
        return record
    }
}
let database = IsolatedDatabase()
@MainActor func cloud<T>(_ action: (IsolatedDatabase) async throws -> T) async throws -> T { try await action(database) }
func request(_ id: String, encrypted: Bool = true) -> CKRecord {
    let record = CKRecord(recordType: "Decision", recordID: CKRecord.ID(recordName: "decision-" + id))
    record["cardId"] = id; record["verdict"] = "answer"; record["marker"] = 1 as Int64
    record["receiptV1"] = "pending"
    if encrypted { record.encryptedValues["encAnswer"] = "isolated private answer" }
    else { record["answer"] = "must not be read" }
    return record
}
'''
        harness += function("func postInteractionDecision(") + "\n"
        harness += "@MainActor " + function("func recordInteractionReceipt(") + "\n"
        harness += r'''
var results: [String: Bool] = [:]
database.failNext = true
await recordInteractionReceipt(request("accepted"), cardID: "accepted", verdict: "answer")
results["failedSaveKeepsResult"] = answerPosts == 1 && savedStates.isEmpty && unmirrored.isEmpty
await recordInteractionReceipt(request("accepted"), cardID: "accepted", verdict: "answer")
results["retryDoesNotRepost"] = answerPosts == 1 && savedStates == ["accepted"] && unmirrored == ["accepted"]
results["encryptedAnswerForwarded"] = lastPostedAnswer == "isolated private answer"
httpBody = Data(#"{"ok":false,"reason":"answered-elsewhere"}"#.utf8)
let refused = request("refused")
await recordInteractionReceipt(refused, cardID: "refused", verdict: "answer")
results["refusalIsNotAcceptance"] = refused["receiptV1"] as? String == "refused" && refused["marker"] as? Int64 == 2
results["refusalKeepsCard"] = !unmirrored.contains("refused") && !answered.contains("refused")
results["reasonPreserved"] = refused["receiptReason"] as? String == "answered-elsewhere"
httpStatus = 503
let retry = request("retry")
let savesBefore = savedStates.count
await recordInteractionReceipt(retry, cardID: "retry", verdict: "answer")
results["temporaryFailureStaysPending"] = retry["receiptV1"] as? String == "pending" && savedStates.count == savesBefore
httpStatus = 200
httpBody = Data(#"{"ok":true}"#.utf8)
await recordInteractionReceipt(request("retry"), cardID: "retry", verdict: "answer")
results["recoveryCanAccept"] = answered.contains("retry")
let postsBefore = answerPosts
let plain = request("plain", encrypted: false)
await recordInteractionReceipt(plain, cardID: "plain", verdict: "answer")
results["noPlaintextFallback"] = answerPosts == postsBefore && plain["receiptV1"] as? String == "refused"
await recordInteractionReceipt(request("one"), cardID: "another", verdict: "answer")
results["identityMismatchNeverPosted"] = answerPosts == postsBefore
let future = request("future"); future["receiptV1"] = "future"
await recordInteractionReceipt(future, cardID: "future", verdict: "answer")
results["futureProtocolNeverPosted"] = answerPosts == postsBefore
database.failNext = true
await recordInteractionReceipt(request("rotated"), cardID: "rotated", verdict: "answer")
let beforeRotation = answerPosts
bootstrapSecret = "new-isolated-bridge-receipt-key"
httpBody = Data(#"{"ok":false,"reason":"answered-elsewhere"}"#.utf8)
let rotated = request("rotated")
await recordInteractionReceipt(rotated, cardID: "rotated", verdict: "answer")
results["keyRotationDoesNotReplayOldAcceptance"] = answerPosts == beforeRotation + 1 && rotated["receiptV1"] as? String == "refused"
httpBody = Data(#"{"ok":true}"#.utf8)
let dismiss = request("dismiss", encrypted: false); dismiss["verdict"] = "dismiss"
let beforeDismissal = answerPosts
await recordInteractionReceipt(dismiss, cardID: "dismiss", verdict: "dismiss")
results["dismissalReceiptExplicit"] = dismiss["receiptV1"] as? String == "accepted" && dismiss["marker"] as? Int64 == 2
results["dismissalCarriesNoAnswer"] = answerPosts == beforeDismissal + 1 && lastPostedAnswer == nil
results["dismissedReportUnmirrored"] = unmirrored.contains("dismiss")
let badDismiss = request("bad-dismiss"); badDismiss["verdict"] = "dismiss"
await recordInteractionReceipt(badDismiss, cardID: "bad-dismiss", verdict: "dismiss")
results["dismissalWithAnswerRefused"] = answerPosts == beforeDismissal + 1 && badDismiss["receiptV1"] as? String == "refused"
results["refusedDismissalKeepsReport"] = !unmirrored.contains("bad-dismiss")
print(String(decoding: try JSONSerialization.data(withJSONObject: results), as: UTF8.self))
'''
        (tmp_path / "Interaction.swift").write_text(self._read("Shared", "Interaction.swift"))
        (tmp_path / "main.swift").write_text(harness)
        binary = tmp_path / "receipts"
        built = subprocess.run(["swiftc", "-o", str(binary), str(tmp_path / "Interaction.swift"), str(tmp_path / "main.swift")],
                               capture_output=True, text=True, timeout=300)
        assert built.returncode == 0, built.stderr[-4000:]
        ran = subprocess.run([str(binary), str(tmp_path / "receipts.sealed")], capture_output=True, text=True, timeout=30)
        assert ran.returncode == 0, ran.stderr[-2000:]
        results = _json.loads(ran.stdout)
        assert len(results) == 17 and all(results.values()), results


@pytest.mark.private_layout
class TestSettingsButtonSnapshot:
    def test_a_toolbar_copy_disappearing_keeps_the_same_on_glass_target(self, tmp_path):
        """Run the actual UI helper against a controlled three-to-two AX change.

        The stand-ins model the failure captured in #2073's xcresults;
        real navigation and hit-testing are checked by ArchivedListUITests.
        """
        import json
        import shutil
        import subprocess
        import sys
        if sys.platform != "darwin" or not shutil.which("swiftc"):
            pytest.skip("the UI helper uses the Mac's CoreGraphics and Swift")
        source = (Path(__file__).parent / "WatchApp" / "TapprovalUITests"
                  / "StoreScreenshotsUITests.swift").read_text()
        start = source.index("    func tapSettingsButton(")
        helper = source[start:source.index("    /// Launch at the text size", start)]
        harness = r'''
import Foundation
import CoreGraphics

enum ElementType { case window, button }
protocol XCUIElementSnapshot {
    var identifier: String { get }
    var elementType: ElementType { get }
    var frame: CGRect { get }
    var children: [XCUIElementSnapshot] { get }
}
struct Snapshot: XCUIElementSnapshot {
    let identifier: String
    let elementType: ElementType
    let frame: CGRect
    var children: [XCUIElementSnapshot] = []
}
final class Screen {
    let scenario: String
    let glass = CGRect(x: 10, y: 20, width: 180, height: 220)
    let target = CGRect(x: 128, y: 32, width: 28, height: 24)
    let offGlass = CGRect(x: 250, y: 250, width: 28, height: 24)
    var frames: [CGRect] = []
    var errors: [String] = []
    var taps: [[Double]] = []
    init(_ scenario: String) {
        self.scenario = scenario
        // The first accessibility copy is not the on-glass toolbar button.
        frames = scenario == "missing" ? [] : scenario == "outside" ? [offGlass]
            : [offGlass, target, target]
    }
}
var current: Screen!
func XCTFail(_ message: String, file: StaticString = #filePath, line: UInt = #line) {
    current.errors.append(message)
}
struct Coordinate {
    let screen: Screen
    let point: CGPoint
    func withOffset(_ vector: CGVector) -> Coordinate {
        Coordinate(screen: screen, point: CGPoint(x: point.x + vector.dx, y: point.y + vector.dy))
    }
    func tap() { screen.taps.append([Double(point.x), Double(point.y)]) }
}
struct Element {
    let screen: Screen
    let index: Int?  // nil is the containing window, never a toolbar copy
    func waitForExistence(timeout: TimeInterval) -> Bool {
        let existed = index.map { screen.frames.indices.contains($0) } ?? true
        // CI: index 2 existed during the wait, then only two copies remained.
        if screen.scenario == "shrinking", screen.frames.count == 3 {
            screen.frames.removeLast()
        }
        return existed
    }
    var frame: CGRect {
        guard let index else { return screen.glass }
        guard screen.frames.indices.contains(index) else {
            XCTFail("stale index \(index) with \(screen.frames.count) toolbar copies")
            return .zero
        }
        return screen.frames[index]
    }
    func coordinate(withNormalizedOffset vector: CGVector) -> Coordinate {
        let bounds = frame
        return Coordinate(screen: screen, point: CGPoint(
            x: bounds.minX + vector.dx * bounds.width, y: bounds.minY + vector.dy * bounds.height))
    }
    func snapshot() throws -> XCUIElementSnapshot {
        if screen.scenario == "snapshot-error" { throw NSError(domain: "fixture", code: 1) }
        return Snapshot(identifier: "window", elementType: .window, frame: screen.glass,
                        children: screen.frames.map {
                            Snapshot(identifier: "gearshape", elementType: .button, frame: $0)
                        })
    }
}
struct Query {
    let screen: Screen
    var window = false
    func matching(identifier: String) -> Query { self }
    var firstMatch: Element { Element(screen: screen, index: window ? nil : 0) }
    var allElementsBoundByIndex: [Element] {
        screen.frames.indices.map { Element(screen: screen, index: $0) }
    }
}
final class XCUIApplication {
    let screen: Screen
    init(_ screen: Screen) { self.screen = screen }
    var buttons: Query { Query(screen: screen) }
    var windows: Query { Query(screen: screen, window: true) }
}
'''
        harness += "\nextension XCUIApplication {\n" + helper + "}\n"
        harness += r'''
var results: [String: Any] = [:]
for scenario in ["stable", "shrinking", "missing", "outside", "snapshot-error"] {
    current = Screen(scenario)
    XCUIApplication(current).tapSettingsButton()
    results[scenario] = ["errors": current.errors, "taps": current.taps]
}
print(String(decoding: try JSONSerialization.data(withJSONObject: results), as: UTF8.self))
'''
        (tmp_path / "main.swift").write_text(harness)
        binary = tmp_path / "settings-button"
        built = subprocess.run(["swiftc", "-o", str(binary), str(tmp_path / "main.swift")],
                               capture_output=True, text=True, timeout=300)
        assert built.returncode == 0, built.stderr[-4000:]
        ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
        assert ran.returncode == 0, ran.stderr[-2000:]
        results = json.loads(ran.stdout)
        for scenario in ("stable", "shrinking"):
            assert results[scenario] == {"errors": [], "taps": [[142, 44]]}, results
        for scenario in ("missing", "outside", "snapshot-error"):
            assert results[scenario]["errors"], results
            assert results[scenario]["taps"] == [], results
