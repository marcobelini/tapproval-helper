"""Shared form semantics and refusal before a card is consumed."""
# ruff: noqa: F403, F405
from tests_common import *


def form_field(kind="text", **changes):
    return dict({"id": "field", "label": "Your answer", "kind": kind, "required": True}, **changes)


def form_answer(values):
    return json.dumps({"version": 1, "values": values})


def elicitation_event(**changes):
    return dict({"hook_event_name": "Elicitation", "session_id": "form-session",
                 "mcp_server_name": "test-server", "message": "Review these settings",
                 "mode": "form", "requested_schema": {
                     "type": "object", "required": ["count", "enabled"],
                     "properties": {"count": {"type": "integer", "minimum": 1, "maximum": 5},
                                    "enabled": {"type": "boolean", "default": True},
                                    "note": {"type": "string"}}}}, **changes)


class TestClaudeElicitation:
    @pytest.fixture(autouse=True)
    def no_detached_network(self, monkeypatch):
        # Reporter behavior is exercised separately, never against a live relay.
        monkeypatch.setattr(crc, "report_native_handoff", lambda *a, **k: False)

    POLICY = {"mode": "enforce", "relay": "http://127.0.0.1:1", "relay_wait": 86400}

    def test_native_response_keeps_types_and_omits_unanswered_optional_fields(self, monkeypatch):
        seen = []

        def ask(card, policy, project=None):
            seen.append((card, policy))
            return "answer", form_answer({"count": 2, "enabled": False})

        monkeypatch.setattr(crc, "ask_watch", ask)
        reply = crc.elicitation_response(elicitation_event(), self.POLICY)
        assert reply == {"hookSpecificOutput": {"hookEventName": "Elicitation", "action": "accept",
                                               "content": {"count": 2, "enabled": False}}}
        card, policy = seen[0]
        assert card["kind"] == "handoff" and not card["can_always"]
        assert card["headline"] == "test-server: Review these settings"
        assert policy["relay_wait"] == crc.ELICITATION_WAIT_SECONDS
        assert watch_relay.alert_bucket(card) == "ask"
        assert self.POLICY["relay_wait"] == 86400
        event = elicitation_event()
        event.pop("mode")  # The documented mode is optional for form requests.
        assert crc.elicitation_card(event) == card

    @pytest.mark.parametrize("verdict,answer", [
        ("allow", None), ("dont_ask", None), ("none", None),
        ("answer", "yes"), ("answer", form_answer({"count": 2})),
        ("answer", form_answer({"count": True, "enabled": False})),
        ("answer", form_answer({"count": 8, "enabled": False})),
        ("answer", form_answer({"count": 2, "enabled": False, "extra": "words"})),
    ])
    def test_no_permission_or_invalid_answer_becomes_native_accept(self, monkeypatch, verdict, answer):
        monkeypatch.setattr(crc, "ask_watch", lambda *a, **k: (verdict, answer))
        assert crc.elicitation_response(elicitation_event(), self.POLICY) is None

    def test_decline_is_native_decline_without_content_or_permission(self, monkeypatch):
        monkeypatch.setattr(crc, "ask_watch", lambda *a, **k: ("deny", None))
        assert crc.elicitation_response(elicitation_event(), self.POLICY) == {
            "hookSpecificOutput": {"hookEventName": "Elicitation", "action": "decline"}}

    @pytest.mark.parametrize("changes", [
        {"mode": "url", "url": "https://example.com/login"}, {"mode": "future"}, {"mode": None},
        {"url": "https://example.com/login"}, {"session_id": ""}, {"mcp_server_name": 4},
        {"message": "x" * 1501}, {"requested_schema": None},
        {"requested_schema": {"type": "object", "properties": {}}},
        {"requested_schema": {"type": "object", "properties": {"password": {"type": "string"}}}},
        {"requested_schema": {"type": "object", "properties": {"nested": {"type": "object"}}}},
        {"requested_schema": {"type": "object", "title": True,
                              "properties": {"name": {"type": "string"}}}},
    ])
    def test_authentication_and_unsupported_forms_stay_native_without_waiting(self, monkeypatch, changes):
        with mock.patch.object(crc, "ask_watch", side_effect=AssertionError("must not post")):
            assert crc.elicitation_response(elicitation_event(**changes), self.POLICY) is None

    @pytest.mark.parametrize("changes", [{"mode": "shadow"}, {"relay": ""}, {"relay_wait": 0}])
    def test_disabled_or_zero_wait_does_not_intercept_input(self, changes):
        with mock.patch.object(crc, "ask_watch", side_effect=AssertionError("must not post")):
            assert crc.elicitation_response(elicitation_event(), dict(self.POLICY, **changes)) is None

    def test_hook_emits_only_native_json_and_never_audits_the_answer(self, monkeypatch, capsys):
        monkeypatch.setattr(crc, "load_policy", lambda: self.POLICY)
        private_answer = form_answer({"count": 2, "enabled": False, "note": "private test answer"})
        monkeypatch.setattr(crc, "ask_watch", lambda *a, **k: ("answer", private_answer))
        with mock.patch.object(crc, "build_response", side_effect=AssertionError("not a permission")), \
             mock.patch.object(crc, "write_audit", side_effect=AssertionError("no private audit")):
            output = io.StringIO()
            assert crc.run_hook(io.StringIO(json.dumps(elicitation_event())), output) == 0
        assert json.loads(output.getvalue())["hookSpecificOutput"]["content"]["note"] == "private test answer"
        assert capsys.readouterr().err == ""
        monkeypatch.setattr(crc, "ask_watch", mock.Mock(side_effect=ValueError("private test answer")))
        output = io.StringIO()
        assert crc.run_hook(io.StringIO(json.dumps(elicitation_event())), output) == 0
        assert output.getvalue() == ""
        assert "private test answer" not in capsys.readouterr().err

    @pytest.mark.parametrize("decision", ["answer", "deny"])
    def test_real_isolated_relay_rejects_bad_tap_then_returns_native_answer(self, live_relay, monkeypatch, decision):
        port, queue = live_relay
        monkeypatch.setenv("CLAUDE_RISK_MODE", "enforce")
        monkeypatch.setenv("CLAUDE_RISK_RELAY", "http://127.0.0.1:%d" % port)
        monkeypatch.setenv("CLAUDE_RISK_RELAY_WAIT", "3")
        output = io.StringIO()
        runner = threading.Thread(target=crc.run_hook, args=(io.StringIO(json.dumps(elicitation_event())), output))
        runner.start()
        try:
            card = _wait_until(lambda: queue.pending(), what="isolated elicitation card")[0]
            assert not queue.decide(card["id"], "allow")
            assert not queue.decide(card["id"], "answer", form_answer({"count": "2", "enabled": False}))
            answer = form_answer({"count": 2, "enabled": False}) if decision == "answer" else None
            assert queue.decide(card["id"], decision, answer)
            assert not queue.decide(card["id"], "deny")  # The first response owns this request.
        finally:
            runner.join(timeout=5)
        assert not runner.is_alive()
        native = json.loads(output.getvalue())["hookSpecificOutput"]
        assert native["action"] == ("accept" if decision == "answer" else "decline")
        assert native.get("content") == ({"count": 2, "enabled": False} if decision == "answer" else None)
        assert queue.pending() == []

    def test_native_fallback_has_empty_stdout_when_nobody_answers(self, monkeypatch):
        monkeypatch.setattr(crc, "load_policy", lambda: self.POLICY)
        monkeypatch.setattr(crc, "ask_watch", lambda *a, **k: ("none", None))
        output = io.StringIO()
        assert crc.run_hook(io.StringIO(json.dumps(elicitation_event())), output) == 0
        assert output.getvalue() == ""


class TestClaudeElicitationMigration:
    def installed(self, **changes):
        return dict({"env": dict(crc.WATCH_ENV), "permissions": {"defaultMode": "default"},
                     "hooks": {"PermissionRequest": [{"matcher": "*", "hooks": [
                         {"type": "command", "command": crc._hook_command(),
                          "timeout": crc.WATCH_HOOK_TIMEOUT}]}],
                         "Stop": [{"hooks": [{"type": "command", "command": "another-handler"}]}]}}, **changes)

    @pytest.mark.parametrize("mode", ["enforce", "shadow", None])
    def test_existing_install_gains_only_the_missing_form_hook_once(self, settings, mode):
        data = self.installed()
        if mode is None:
            data.pop("env")
        else:
            data["env"]["CLAUDE_RISK_MODE"] = mode
        before = json.dumps(data)
        settings.write_text(before)
        assert crc.ensure_elicitation_hook() is True
        after = json.loads(settings.read_text())
        added = after["hooks"].pop("Elicitation")
        assert after == data, "migration changed permissions, environment or existing hooks"
        assert added == [{"matcher": "*", "hooks": [{"type": "command",
                          "command": data["hooks"]["PermissionRequest"][0]["hooks"][0]["command"],
                          "timeout": crc.ELICITATION_HOOK_TIMEOUT}]}]
        backups = list(settings.parent.glob(settings.name + ".bak-*"))
        assert len(backups) == 1 and backups[0].read_text() == before
        migrated = settings.read_text()
        assert crc.ensure_elicitation_hook() is False
        assert settings.read_text() == migrated
        assert list(settings.parent.glob(settings.name + ".bak-*")) == backups

    def test_foreign_form_hooks_and_the_source_shell_are_preserved(self, settings, monkeypatch):
        monkeypatch.setattr(crc._host, "is_windows", lambda: True)
        data = self.installed()
        source = data["hooks"]["PermissionRequest"][0]["hooks"][0]
        source["shell"] = "powershell"
        other = {"matcher": "one-server", "hooks": [{"type": "command", "command": "foreign-hook"}]}
        data["hooks"]["Elicitation"] = [other]
        settings.write_text(json.dumps(data))
        assert crc.ensure_elicitation_hook() is True
        after = json.loads(settings.read_text())
        assert after["hooks"]["Elicitation"][0] == other
        handler, = crc._settings_handlers(after, "Elicitation")
        assert handler["shell"] == source["shell"]
        assert handler["command"] == source["command"]
        assert after["hooks"]["PermissionRequest"] == data["hooks"]["PermissionRequest"]

    @pytest.mark.parametrize("entries", ["custom", 42, [42], [{"hooks": "custom"}]])
    def test_unknown_form_event_shapes_are_not_rewritten(self, settings, entries):
        data = self.installed()
        data["hooks"]["Elicitation"] = entries
        before = json.dumps(data)
        settings.write_text(before)
        assert crc.ensure_elicitation_hook() is False
        assert settings.read_text() == before
        assert not list(settings.parent.glob(settings.name + ".bak-*"))

    def test_existing_scoped_form_hook_is_not_expanded_or_retimed(self, settings):
        data = self.installed()
        data["hooks"]["Elicitation"] = [{"matcher": "one-server", "hooks": [
            {"type": "command", "command": crc._hook_command(), "timeout": 17}]}]
        before = json.dumps(data)
        settings.write_text(before)
        assert crc.ensure_elicitation_hook() is False
        assert settings.read_text() == before

    @pytest.mark.parametrize("change", ["scoped", "duplicate", "async", "prompt", "bad-shell", "disabled", "bad-env"])
    def test_ambiguous_or_disabled_install_is_not_expanded(self, settings, change):
        data = self.installed()
        entry = data["hooks"]["PermissionRequest"][0]
        handler = entry["hooks"][0]
        if change == "scoped":
            entry["matcher"] = "Bash"
        elif change == "duplicate":
            entry["hooks"].append(dict(handler))
        elif change == "async":
            handler["async"] = True
        elif change == "prompt":
            handler["type"] = "prompt"
        elif change == "bad-shell":
            handler["shell"] = 42
        elif change == "disabled":
            data["disableAllHooks"] = True
        else:
            data["env"] = "custom"
        before = json.dumps(data)
        settings.write_text(before)
        assert crc.ensure_elicitation_hook() is False
        assert settings.read_text() == before

    @pytest.mark.parametrize("content", [None, "{broken", "[]", '{"hooks":{"Stop":[]}}'])
    def test_absent_plugin_only_or_unreadable_settings_are_not_created(self, settings, content, monkeypatch):
        monkeypatch.setenv("CLAUDE_PLUGIN_ROOT", str(settings.parent / "plugin"))
        if content is not None:
            settings.write_text(content)
        assert crc.ensure_elicitation_hook() is False
        assert settings.read_text() == content if content is not None else not settings.exists()

    @pytest.mark.parametrize("operation", ["_backup", "_write_settings"])
    def test_failed_migration_leaves_the_original_settings(self, settings, monkeypatch, operation):
        before = json.dumps(self.installed())
        settings.write_text(before)
        def fail(*args):
            raise OSError("fixture refusal")
        monkeypatch.setattr(crc, operation, fail)
        assert crc.ensure_elicitation_hook() is False
        assert settings.read_text() == before

    def test_an_observed_concurrent_settings_edit_is_not_overwritten(self, settings, monkeypatch):
        data = self.installed()
        settings.write_text(json.dumps(data))
        backup = crc._backup
        def edit_during_backup(path):
            saved = backup(path)
            changed = json.loads(settings.read_text())
            changed["permissions"]["defaultMode"] = "plan"
            settings.write_text(json.dumps(changed))
            return saved
        monkeypatch.setattr(crc, "_backup", edit_during_backup)
        assert crc.ensure_elicitation_hook() is False
        after = json.loads(settings.read_text())
        assert after["permissions"]["defaultMode"] == "plan"
        assert "Elicitation" not in after["hooks"]

    def test_existing_startup_path_migrates_both_hooks_once(self, settings):
        data = self.installed()
        settings.write_text(json.dumps(data))
        watch_relay._wire_archive_hook()
        after = json.loads(settings.read_text())
        assert len(crc._settings_handlers(after, "Elicitation")) == 1
        assert len(crc._settings_handlers(after, "ElicitationResult")) == 1
        assert len(crc._settings_handlers(after, "PreToolUse")) == 1
        assert len(crc._settings_handlers(after, crc.GATE_EVENT)) == 1
        backups = list(settings.parent.glob(settings.name + ".bak-*"))
        assert len(backups) == 3
        text = settings.read_text()
        watch_relay._wire_archive_hook()
        assert settings.read_text() == text
        assert list(settings.parent.glob(settings.name + ".bak-*")) == backups

    def test_session_start_runs_both_migrations_without_starting_a_relay(self, monkeypatch):
        calls = []
        monkeypatch.setattr(crc, "ensure_archive_hook", lambda: calls.append("archive") or False)
        monkeypatch.setattr(crc, "ensure_elicitation_hook", lambda: calls.append("forms") or False, raising=False)
        monkeypatch.setattr(crc, "ensure_elicitation_result_hook", lambda: calls.append("results") or False)
        watch_relay._wire_archive_hook()
        assert calls == ["archive", "forms", "results"]

    @pytest.mark.parametrize("command", ["another-copy", "not-python", "extra-arguments", "inline-environment"])
    def test_a_plugin_cannot_wire_an_older_terminal_copy_or_a_custom_command(self, settings, command):
        data = self.installed()
        handler = data["hooks"]["PermissionRequest"][0]["hooks"][0]
        if command == "another-copy":
            handler["command"] = "%s%s %s" % (crc._run_prefix(), crc._quote_path(sys.executable),
                                               crc._quote_path(str(settings.parent / "old" / "ClaudeRiskClassifier.py")))
        elif command == "not-python":
            handler["command"] = "echo %s" % crc._quote_path(os.path.abspath(crc.__file__))
        elif command == "inline-environment":
            handler["command"] = "CLAUDE_RISK_MODE=shadow " + handler["command"]
        else:
            handler["command"] += " --status"
        before = json.dumps(data)
        settings.write_text(before)
        assert crc.ensure_elicitation_hook() is False
        assert settings.read_text() == before

    def test_a_mixed_version_import_cannot_break_session_start(self, monkeypatch):
        called = []
        monkeypatch.setattr(crc, "ensure_archive_hook", lambda: called.append("archive") or False)
        monkeypatch.delattr(crc, "ensure_elicitation_hook")
        watch_relay._wire_archive_hook()
        assert called == ["archive"]

    @pytest.mark.parametrize("failed", ["archive", "forms"])
    def test_one_failed_migration_does_not_skip_the_other(self, monkeypatch, failed, capsys):
        calls = []
        def run(name):
            calls.append(name)
            if name == failed:
                raise OSError("private fixture error")
            return True
        monkeypatch.setattr(crc, "ensure_archive_hook", lambda: run("archive"))
        monkeypatch.setattr(crc, "ensure_elicitation_hook", lambda: run("forms"))
        monkeypatch.setattr(crc, "ensure_elicitation_result_hook", lambda: calls.append("results") or False)
        watch_relay._wire_archive_hook()
        assert calls == ["archive", "forms", "results"]
        assert "private fixture error" not in capsys.readouterr().err


class TestClaudeElicitationWiring:
    def test_install_toggle_repair_and_uninstall_preserve_other_hooks(self, settings, capsys):
        other = {"type": "command", "command": "another-handler", "timeout": 4}
        settings.write_text(json.dumps({"hooks": {"Elicitation": [{"matcher": "other-server", "hooks": [other]}]}}))
        assert crc.run_install() == 0
        assert crc.run_watch() == 0
        data = json.loads(settings.read_text())
        assert data["hooks"]["Elicitation"][0]["hooks"] == [other]
        handler, = crc._settings_handlers(data, "Elicitation")
        assert handler["timeout"] == crc.ELICITATION_HOOK_TIMEOUT
        assert len(crc._settings_handlers(data)) == 1
        handler["timeout"] = 10
        settings.write_text(json.dumps(data))
        assert crc.run_watch() == 0  # Already on still repairs the new event.
        data = json.loads(settings.read_text())
        assert crc._settings_handlers(data, "Elicitation")[0]["timeout"] == crc.ELICITATION_HOOK_TIMEOUT
        assert crc.run_install() == 0
        assert len(crc._settings_handlers(json.loads(settings.read_text()), "Elicitation")) == 1
        assert crc.run_watch(False) == 0
        data = json.loads(settings.read_text())
        assert crc._settings_handlers(data, "Elicitation")[0]["timeout"] == 10
        assert crc.run_uninstall() == 0
        assert json.loads(settings.read_text())["hooks"]["Elicitation"] == [{"matcher": "other-server", "hooks": [other]}]
        capsys.readouterr()

    def test_unreadable_existing_event_is_left_unchanged(self, settings, capsys):
        original = json.dumps({"hooks": {"Elicitation": "do not replace"}})
        settings.write_text(original)
        assert crc.run_install() == 1
        assert settings.read_text() == original
        capsys.readouterr()

    def test_plugin_wires_form_event_with_a_bounded_timeout(self):
        manifest = _helper_manifest("hooks", "hooks.json")
        handler, = crc._settings_handlers(manifest, "Elicitation")
        permission, = crc._settings_handlers(manifest)
        assert handler["command"] == permission["command"]
        assert handler["timeout"] == crc.ELICITATION_HOOK_TIMEOUT
        assert handler["timeout"] > crc.ELICITATION_WAIT_SECONDS + crc.RELAY_REPLY_GRACE

    def test_older_install_cannot_suppress_a_plugins_new_form_hook(self, settings, monkeypatch):
        monkeypatch.setenv("CLAUDE_PLUGIN_ROOT", os.path.dirname(os.path.abspath(crc.__file__)))
        command = crc._hook_command()
        data = {"env": crc.WATCH_ENV, "hooks": {"PermissionRequest": [
            {"hooks": [{"command": command}]}]}}
        settings.write_text(json.dumps(data))
        with mock.patch.object(crc, "check_command", return_value=[]):
            assert crc._installed_copy_asks()
            assert not crc._installed_copy_asks("Elicitation")
            data["hooks"]["Elicitation"] = [{"hooks": [{"command": command}]}]
            settings.write_text(json.dumps(data))
            assert crc._installed_copy_asks("Elicitation")
            data["hooks"]["Elicitation"][0]["matcher"] = "other-server"
            settings.write_text(json.dumps(data))
            assert not crc._installed_copy_asks("Elicitation")
            assert not crc._installed_copy_asks("Elicitation", match_subject="test-server")
            assert crc._installed_copy_asks("Elicitation", match_subject="other-server")
            data["hooks"]["Elicitation"][0]["matcher"] = "(test|other)-server"
            settings.write_text(json.dumps(data))
            assert crc._installed_copy_asks("Elicitation", match_subject="test-server")
            data["hooks"]["Elicitation"][0]["matcher"] = "[invalid"
            settings.write_text(json.dumps(data))
            assert not crc._installed_copy_asks("Elicitation", match_subject="test-server")


@pytest.mark.parametrize("field,value", [
    (form_field(), "written answer"),
    (form_field("single", options=["one", "two"]), "two"),
    (form_field("single", options=["one"], allow_other=True), "another answer"),
    (form_field("multi", options=["one", "two"]), ["two", "one"]),
    (form_field("boolean"), False),
    (form_field("integer", minimum=0, maximum=9), 3),
    (form_field("number", minimum=0, maximum=9), 3.25),
])
def test_shared_form_preserves_native_value_types(field, value):
    schema = tapproval_wire.interaction_schema([field])
    assert schema
    values = tapproval_wire.interaction_values(schema, form_answer({"field": value}))
    assert values == {"field": value}
    assert type(values["field"]) is type(value)


@pytest.mark.parametrize("field,value", [
    (form_field(), 7),
    (form_field(min_length=2), "a"),
    (form_field(max_length=2), "three"),
    (form_field("single", options=["one", "two"]), "three"),
    (form_field("multi", options=["one", "two"]), ["one", "one"]),
    (form_field("multi", options=["one", "two"]), ["three"]),
    (form_field("multi", options=["one"], min_items=1), []),
    (form_field("multi", options=["one"], allow_other=True), [""]),
    (form_field("boolean"), "false"),
    (form_field("boolean"), 0),
    (form_field("integer"), True),
    (form_field("integer"), 3.5),
    (form_field("integer", maximum=9), 10),
    (form_field("number", minimum=0), -1),
    (form_field("number"), float("inf")),
    (form_field("number"), float("nan")),
])
def test_invalid_form_answers_are_not_coerced(field, value):
    schema = tapproval_wire.interaction_schema([field])
    with pytest.raises(ValueError):
        tapproval_wire.interaction_values(schema, form_answer({"field": value}))


@pytest.mark.parametrize("answer", [
    '{"version":1,"values":{"field":"one","field":"two"}}',
    '{"version":true,"values":{"field":"one"}}',
    '{"version":2,"values":{"field":"one"}}',
    '{"version":1,"values":{}}',
    '{"version":1,"values":{"field":"one","extra":"two"}}',
    '{"version":1,"values":{"field":"one"},"approve":true}',
    "not json", "[]", "null", "x" * 16001,
])
def test_malformed_missing_duplicate_or_unknown_answers_fail(answer):
    schema = tapproval_wire.interaction_schema([form_field()])
    with pytest.raises(ValueError):
        tapproval_wire.interaction_values(schema, answer)


def test_optional_fields_are_omitted_and_never_populated_from_defaults():
    schema = tapproval_wire.interaction_schema([form_field(required=False)])
    assert tapproval_wire.interaction_values(schema, form_answer({})) == {}
    assert tapproval_wire.interaction_schema([form_field(default="yes")]) is None


def test_plain_form_context_is_preserved_without_changing_the_answer():
    context = 'Tool arguments:\n{"body": "[caption](https://example.test/destination)"}'
    schema = tapproval_wire.interaction_schema([form_field()], context=context)
    assert schema["context"] == context
    assert tapproval_wire.interaction_values(schema, form_answer({"field": "choice"})) == {"field": "choice"}


@pytest.mark.parametrize("context", [None, "", True, 3, [], {}, "x" * 4001])
def test_malformed_form_context_never_disappears_silently(context):
    schema = dict(tapproval_wire.interaction_schema([form_field()]), context=context)
    assert not tapproval_wire.valid_interaction(schema)
    with pytest.raises(ValueError):
        tapproval_wire.interaction_values(schema, form_answer({"field": "choice"}))


@pytest.mark.parametrize("field", [
    form_field("unknown"), form_field(required="true"), form_field(maximum=5),
    form_field("integer", minimum=True), form_field("number", maximum=float("inf")),
    form_field("integer", minimum=5, maximum=2),
    form_field("single", options=["one", "one"]),
    form_field("single", options=["one"], option_details=["first", "second"]),
    form_field("text", pattern=".*"),
])
def test_schema_never_drops_unknown_or_inapplicable_constraints(field):
    assert tapproval_wire.interaction_schema([field]) is None


@pytest.mark.parametrize("decision,answer", [
    ("allow", None), ("deny", None), ("answer", form_answer({"field": 7})),
    ("answer", form_answer({"extra": "wrong"})),
])
def test_relay_rejects_bad_form_tap_before_consuming_card(decision, answer):
    queue = watch_relay.CardQueue()
    schema = tapproval_wire.interaction_schema([form_field()])
    card_id = "0123456789ab"
    queue._pending[card_id] = {"kind": "handoff", "interaction": schema}
    assert not queue.decide(card_id, decision, answer)
    assert card_id in queue._pending and card_id not in queue._decisions
    assert queue.decide(card_id, "answer", form_answer({"field": "valid"}))
    assert not queue.decide(card_id, "answer", form_answer({"field": "second"}))


def test_relay_preserves_long_form_envelope_and_only_explicit_native_decline():
    queue = watch_relay.CardQueue()
    fields = [form_field(id=str(i)) for i in range(3)]
    schema = tapproval_wire.interaction_schema(fields, can_decline=True)
    answer = form_answer({str(i): "x" * 1800 for i in range(3)})
    queue._pending["0123456789ab"] = {"kind": "handoff", "interaction": schema}
    assert queue.decide("0123456789ab", "answer", answer)
    assert queue._decisions["0123456789ab"] == ("answer", answer)
    queue._pending["0123456789ac"] = {"kind": "handoff", "interaction": schema}
    assert queue.decide("0123456789ac", "deny")


def test_native_mcp_form_preserves_all_fields_and_constraints_without_defaults():
    requested = {"type": "object", "required": ["name", "count", "enabled", "region", "checks"], "properties": {
        "name": {"type": "string", "title": "Name", "minLength": 2, "maxLength": 20, "default": "NOT AN ANSWER"},
        "count": {"type": "integer", "minimum": 1, "maximum": 5},
        "enabled": {"type": "boolean", "default": True},
        "region": {"type": "string", "oneOf": [{"const": "eu", "title": "Europe"}, {"const": "us", "title": "United States"}]},
        "checks": {"type": "array", "items": {"anyOf": [{"const": "fast", "title": "Fast checks"},
                                                              {"const": "full", "title": "Full checks"}]}, "minItems": 1, "maxItems": 2},
        "note": {"type": "string"}}}
    schema = tapproval_wire.mcp_form_schema(requested)
    assert schema and len(schema["fields"]) == 6 and schema["can_decline"]
    assert "NOT AN ANSWER" not in json.dumps(schema)
    assert schema["fields"][3]["options"] == ["eu", "us"]
    assert schema["fields"][3]["option_details"] == ["Europe", "United States"]
    values = {"name": "trial", "count": 2, "enabled": False, "region": "eu", "checks": ["full"]}
    assert tapproval_wire.interaction_values(schema, form_answer(values)) == values
    with pytest.raises(ValueError):
        tapproval_wire.interaction_values(schema, form_answer(dict(values, count=6)))


@pytest.mark.parametrize("field", [
    {"type": "object", "properties": {}},
    {"type": "string", "pattern": "[a-z]+"},
    {"type": "array", "items": {"type": "number"}},
    {"type": "string", "enum": ["a"], "oneOf": [{"const": "b", "title": "B"}]},
    {"type": "string", "enum": ["a", "a"]},
    {"type": "array", "items": {"anyOf": [{"const": "a", "title": "A", "secret": True}]}},
    {"type": "string", "format": "password"},
])
def test_unknown_mcp_constraints_do_not_disappear(field):
    assert tapproval_wire.mcp_form_schema({"type": "object", "properties": {"field": field}}) is None


@pytest.mark.parametrize("kind,valid,invalid", [
    ("email", "person@example.com", "not an email"),
    ("uri", "https://example.com/a%20b", "https://example.com/a%QQ"),
    ("date", "2028-02-29", "2027-02-29"),
    ("date-time", "2026-12-25T13:00:00+01:00", "2026-12-25T13:00:00"),
])
def test_native_string_formats_are_validated(kind, valid, invalid):
    schema = tapproval_wire.mcp_form_schema({"type": "object", "properties": {
        "value": {"type": "string", "format": kind}}, "required": ["value"]})
    assert tapproval_wire.interaction_values(schema, form_answer({"value": valid})) == {"value": valid}
    with pytest.raises(ValueError):
        tapproval_wire.interaction_values(schema, form_answer({"value": invalid}))


@pytest.mark.parametrize("field", [
    {"type": "string", "title": False},
    {"type": "string", "description": 0},
    {"type": "array", "items": {"type": "integer", "anyOf": [{"const": "x", "title": "X"}]}},
    {"type": "array", "items": {"enum": ["x"], "anyOf": [{"const": "x", "title": "X"}]}},
])
def test_mcp_form_does_not_discard_malformed_metadata_or_ambiguous_types(field):
    assert tapproval_wire.mcp_form_schema({"type": "object", "properties": {"field": field}}) is None


def test_mcp_nullable_required_metadata_means_no_required_fields():
    schema = tapproval_wire.mcp_form_schema({"type": "object", "required": None,
                                           "properties": {"name": {"type": "string", "title": None}}}, nullable=True)
    assert schema and not schema["fields"][0]["required"]
    assert tapproval_wire.interaction_values(schema, form_answer({})) == {}


FORMAT_CASES = [
    ("email", "person@example.com", True),
    ("email", "person+tag@sub.example.com", True),
    ("email", '"two words"@example.com', True),
    ("email", '"person"@example.com', True),
    ("email", "person@[192.0.2.1]", True),
    ("email", "person@[IPv6:2001:db8::1]", True),
    ("email", "person@[999.0.0.1]", False),
    ("email", "person@[IPv6:bad:address]", False),
    ("email", "person@-example.com", False),
    ("email", "person@exam_ple.com", False),
    ("email", "person..name@example.com", False),
    ("email", "Name <person@example.com>", False),
    ("email", "person(comment)@example.com", False),
    ("email", "person@exämple.com", False),
    ("email", "person@example.com\n", False),
    ("uri", "https://example.com/a%20b?x=1#part", True),
    ("uri", "urn:example:part", True),
    ("uri", "mailto:person@example.com", True),
    ("uri", "https://[2001:db8::1]/", True),
    ("uri", "https://[not-an-ip]/", False),
    ("uri", "https://example.com/%QQ", False),
    ("uri", "https://example.com/a b", False),
    ("uri", "https://example.com/é", False),
    ("uri", "/relative/path", False),
    ("uri", "https://[V1.example]/", True),
    ("uri", "file:///tmp/example", True),
    ("uri", "https://example.com:abc/", False),
    ("uri", "https://example.com/q#one#two", False),
    ("uri", "https://example.com/q?list[]=1", False),
    ("uri", "https://example.com/q?list%5B%5D=1", True),
    ("uri", "urn:", True),
    ("uri", "https://example.com/\n", False),
    ("date", "2028-02-29", True),
    ("date", "2000-02-29", True),
    ("date", "1900-02-29", False),
    ("date", "2027-02-29", False),
    ("date", "2026-04-31", False),
    ("date", "0000-01-01", False),
    ("date", "2026-12-25Z", False),
    ("date-time", "2026-12-25T13:00:00+01:00", True),
    ("date-time", "2026-12-25t13:00:00.123z", True),
    ("date-time", "2026-12-25T13:00:00-00:00", True),
    ("date-time", "2016-12-31T23:59:60Z", True),
    ("date-time", "2017-01-01T00:59:60+01:00", True),
    ("date-time", "2026-12-25T13:00:00+00:60", False),
    ("date-time", "2026-12-25T13:00:00+24:00", False),
    ("date-time", "2026-12-25T24:00:00Z", False),
    ("date-time", "2026-12-25T13:00:00", False),
    ("date-time", "2016-12-31T12:59:60Z", False),
    ("date-time", "2016-12-30T23:59:60Z", False),
]


@pytest.mark.parametrize("kind,value,expected", FORMAT_CASES)
def test_form_string_formats_preserve_valid_values_and_reject_invalid_ones(kind, value, expected):
    schema = tapproval_wire.interaction_schema([form_field(format=kind)])
    if expected:
        assert tapproval_wire.interaction_values(schema, form_answer({"field": value})) == {"field": value}
    else:
        with pytest.raises(ValueError):
            tapproval_wire.interaction_values(schema, form_answer({"field": value}))


def test_compiled_watch_format_validation_matches_helper_vectors(tmp_path):
    import shutil
    from pathlib import Path
    if not shutil.which("swiftc"):
        pytest.skip("no Swift compiler on this host")
    root = Path(__file__).resolve().parent
    source = root / "WatchApp/Shared/Interaction.swift"
    if not source.exists():
        source = root / "bridge/Interaction.swift"
    assert source.exists(), "shared form validator is absent from the source/export"
    main = tmp_path / "main.swift"
    main.write_text('''import Foundation
struct Probe: Decodable {
    let field: InteractionField?; let value: String
    enum CodingKeys: String, CodingKey { case field, value }
    init(from decoder: Decoder) throws {
        let box = try decoder.container(keyedBy: CodingKeys.self)
        field = try? box.decode(InteractionField.self, forKey: .field)
        value = try box.decode(String.self, forKey: .value)
    }
}
let probes = try JSONDecoder().decode([Probe].self, from: FileHandle.standardInput.readDataToEndOfFile())
let results = probes.map { $0.field?.accepts(.text($0.value)) ?? false }
print(String(decoding: try JSONEncoder().encode(results), as: UTF8.self))
''')
    binary = tmp_path / "formats"
    built = subprocess.run(["swiftc", "-o", str(binary), str(source), str(main)],
                           capture_output=True, text=True, timeout=300)
    assert built.returncode == 0, built.stderr[-2000:]
    cases = list(FORMAT_CASES)
    for kind, value, _ in FORMAT_CASES:
        for changed in (value + " ", value + "\n", value[:-1], value.upper(), value.replace("0", "9", 1)):
            cases.append((kind, changed, tapproval_wire._interaction_format(kind, changed)))
    probes = [{"field": form_field(format=kind), "value": value} for kind, value, _ in cases]
    expected = [valid for _, _, valid in cases]
    for bad in (None, True, 123, "password"):
        field = form_field(format=bad)
        assert tapproval_wire.interaction_schema([field]) is None
        probes.append({"field": field, "value": "person@example.com"})
        expected.append(False)
    ran = subprocess.run([str(binary)], input=json.dumps(probes), capture_output=True, text=True, timeout=30)
    assert ran.returncode == 0, ran.stderr[-2000:]
    observed = json.loads(ran.stdout)
    assert len(observed) == len(expected)
    mismatches = [dict(probes[index], expected=value, actual=observed[index])
                  for index, value in enumerate(expected) if observed[index] != value]
    assert not mismatches, mismatches[:10]


def test_compiled_watch_context_is_required_preserved_and_part_of_draft_identity(tmp_path):
    import shutil
    from pathlib import Path
    if not shutil.which("swiftc"):
        pytest.skip("no Swift compiler on this host")
    root = Path(__file__).resolve().parent
    source = root / "WatchApp/Shared/Interaction.swift"
    if not source.exists():
        source = root / "bridge/Interaction.swift"
    assert source.exists(), "shared form validator is absent from the source/export"
    main = tmp_path / "main.swift"
    main.write_text(r'''import Foundation
let data = FileHandle.standardInput.readDataToEndOfFile()
let schemas = try JSONSerialization.jsonObject(with: data) as! [[String: Any]]
var results: [Bool] = []
for schema in schemas {
    let data = try JSONSerialization.data(withJSONObject: schema)
    let payload = try JSONDecoder().decode(InteractionPayload.self, from: data)
    guard let form = payload.form, form.isSupported else { results.append(false); continue }
    let encoded = try JSONEncoder().encode(form)
    let roundtrip = try JSONSerialization.jsonObject(with: encoded) as! [String: Any]
    precondition(roundtrip["context"] as? String == schema["context"] as? String)
    precondition(form.canHide == (schema["can_hide"] as? Bool ?? false))
    precondition(roundtrip["can_hide"] as? Bool == schema["can_hide"] as? Bool)
    precondition(form.answer(["field": .text("No")]) != nil)
    results.append(true)
}
func identity(_ context: String) throws -> InteractionDraftIdentity {
    var schema = schemas[0]
    schema["context"] = context
    let form = try JSONDecoder().decode(InteractionForm.self, from: JSONSerialization.data(withJSONObject: schema))
    return InteractionDraftIdentity(cardID: "same-id", agent: "", sessionID: "session", headline: "Request", detail: "", form: form)
}
let old = try identity("Scope: one call")
let changed = try identity("Scope: every call")
var store = InteractionDraftStore()
store.save(InteractionDraft(values: ["field": .text("No")]), for: old, now: 1)
store.reconcile([changed], authoritative: false, now: 2)
precondition(store.draft(for: changed, now: 3).isEmpty)
precondition(store.draft(for: old, now: 4).isEmpty)
print(String(decoding: try JSONEncoder().encode(results), as: UTF8.self))
''')
    binary = tmp_path / "context"
    built = subprocess.run(["swiftc", "-module-cache-path", str(tmp_path / "modules"), "-o", str(binary),
                            str(source), str(main)], capture_output=True, text=True, timeout=300)
    assert built.returncode == 0, built.stderr[-2000:]
    base = tapproval_wire.interaction_schema([form_field()])
    contexts = ["Server: example\n[visible](https://example.test/actual)", "🙂" * 4000,
                "e\u0301" * 2000, "", None, True, 123, [], {}, "🙂" * 4001, "e\u0301" * 2001]
    probes = [base] + [dict(base, context=context) for context in contexts] + [dict(base, future_scope="all")]
    probes += [dict(base, can_hide=value) for value in (True, False, None, 1, "true", [], {})]
    probes += [dict(base, can_hide=True, can_decline=True)]
    expected = [tapproval_wire.valid_interaction(schema) for schema in probes]
    ran = subprocess.run([str(binary)], input=json.dumps(probes), capture_output=True, text=True, timeout=30)
    assert ran.returncode == 0, ran.stderr[-2000:]
    assert json.loads(ran.stdout) == expected


def test_plan_changes_preserve_lines_indentation_and_unicode_without_granting_a_mode():
    edits = "Keep step one.\n\nChange the example to:\n    prøv(\"🚀\")\n    return False"
    card = crc.wrist_card("ExitPlanMode", {"plan": "# A plan\n- One step"}, crc.Risk.MEDIUM)
    event = {"tool_name": "ExitPlanMode", "tool_input": {"plan": "original", "allowedPrompts": []}}
    reply, _note = crc.decision_for("answer", crc.PLAN_EDITS + " " + edits, event, card)
    decision = reply["decision"]
    assert decision["behavior"] == "deny"
    assert edits in decision["message"]
    assert "updatedPermissions" not in decision and "updatedInput" not in decision
    assert event["tool_input"] == {"plan": "original", "allowedPrompts": []}


@pytest.mark.parametrize("answer", [None, True, 123, {}, ["No"], "", " \n", "Suggest edits: \n",
                                    "Yes, and use auto mode", "Yes,  manually approve edits",
                                    "Suggest edits: " + "a" * 2000])
def test_bad_plan_reply_keeps_the_same_card_waiting(answer):
    import watch_relay
    card = crc.wrist_card("ExitPlanMode", {"plan": "# A plan\n- One step"}, crc.Risk.MEDIUM)
    queue = watch_relay.CardQueue()
    queue._pending["plan"] = dict(card, id="plan")
    assert not queue.decide("plan", "answer", answer)
    assert queue._pending["plan"]["options"] == card["options"]
    assert "plan" not in queue._decisions
    assert crc.plan_decision(answer, card["options"])[0] is None
    output, _note = crc.decision_for("answer", answer,
                                    {"tool_name": "ExitPlanMode", "tool_input": {"plan": "original"}}, card)
    assert output is None, "a malformed plan reply became a generic question answer"


def test_plan_mode_choice_remains_exact_and_legacy_phone_alias_is_scoped():
    offered = [crc.PLAN_AUTO, crc.PLAN_MANUAL]
    for value, expected in ((crc.PLAN_AUTO, "auto"), (crc.PLAN_MANUAL, "default"),
                            (crc.PLAN_AUTO_PHONE, "auto")):
        assert crc.plan_decision(value, offered) == ("allow", "", expected)
    assert crc.plan_decision(crc.PLAN_AUTO_PHONE, [crc.PLAN_ACCEPT_EDITS, crc.PLAN_MANUAL])[0] is None


@pytest.mark.private_layout
def test_compiled_watch_plan_changes_reach_native_hook_without_reformatting(tmp_path):
    import shutil
    from pathlib import Path
    if not shutil.which("swiftc"):
        pytest.skip("no Swift compiler on this host")
    source = (Path(__file__).resolve().parent / "WatchApp/Tapproval/RelayModel.swift").read_text()
    start = source.index("    nonisolated static func planEdits(")
    end = source.index("\n    }", start) + len("\n    }")
    method = source[start:end]
    main = tmp_path / "main.swift"
    main.write_text('import Foundation\nenum ActualPlanWriter {\n' + method + '\n}\n' + '''
let words = try JSONDecoder().decode([String].self, from: FileHandle.standardInput.readDataToEndOfFile())
let values = words.map { ActualPlanWriter.planEdits($0) }
print(String(decoding: try JSONEncoder().encode(values), as: UTF8.self))
''')
    binary = tmp_path / "plan-replies"
    built = subprocess.run(["swiftc", "-module-cache-path", str(tmp_path / "modules"), "-o", str(binary), str(main)],
                           capture_output=True, text=True, timeout=300)
    assert built.returncode == 0, built.stderr[-2000:]
    values = ["  drop\nstep two ", "Keep:\n    prøv(\"🚀\")\n    return False", "First\n\nSecond",
              "Use this literal:\nYes, and use auto mode", "Keep two  spaces and a\ttab", "e\u0301\n• next"]
    ran = subprocess.run([str(binary)], input=json.dumps(values), capture_output=True, text=True, timeout=30)
    assert ran.returncode == 0, ran.stderr[-2000:]
    outputs = json.loads(ran.stdout)
    assert outputs == [crc.PLAN_EDITS + " " + value.strip() for value in values]
    for index, value in enumerate(values):
        answer = outputs[index]
        behavior, message, mode = crc.plan_decision(answer, [crc.PLAN_ACCEPT_EDITS, crc.PLAN_MANUAL])
        assert behavior == "deny" and mode is None
        assert value.strip() in message


@pytest.mark.parametrize("answer,expected_mode", [
    (crc.PLAN_MANUAL, "default"), (crc.PLAN_AUTO_PHONE, "auto"),
    (crc.PLAN_EDITS + " Keep:\n    two  spaces", None),
])
def test_a_valid_plan_reply_can_follow_a_refused_reply_without_losing_text(answer, expected_mode):
    import watch_relay
    card = crc.wrist_card("ExitPlanMode", {"plan": "# A plan\n- One step"}, crc.Risk.MEDIUM, auto_mode=True)
    queue = watch_relay.CardQueue()
    queue._pending["plan"] = dict(card, id="plan")
    assert not queue.decide("plan", "answer", "Suggest edits: \n")
    assert queue.decide("plan", "answer", answer)
    assert queue._decisions["plan"] == ("answer", answer)
    event = {"tool_name": "ExitPlanMode", "tool_input": {"plan": "original", "allowedPrompts": []}}
    reply, _note = crc.decision_for(*queue._decisions["plan"], event, card)
    decision = reply["decision"]
    if expected_mode is None:
        assert decision["behavior"] == "deny" and "Keep:\n    two  spaces" in decision["message"]
        assert "updatedPermissions" not in decision
    else:
        assert decision["behavior"] == "allow" and decision["updatedInput"] == event["tool_input"]
        assert decision["updatedPermissions"] == [{"type": "setMode", "mode": expected_mode, "destination": "session"}]


@pytest.mark.private_layout
def test_compiled_plan_review_requires_exact_text_current_terms_and_purchase_identity(tmp_path):
    import shutil
    from pathlib import Path
    if not shutil.which("swiftc"):
        pytest.skip("no Swift compiler on this host")
    root = Path(__file__).resolve().parent
    model = (root / "WatchApp/Tapproval/RelayModel.swift").read_text()
    def function(signature):
        start = model.index(signature)
        end = model.index("\n    }", start) + len("\n    }")
        return model[start:end]
    source = '''import Foundation
import SwiftUI
enum AgentMark {
    static func heading(_ value: String) -> String { value }
    static func place(_ value: String, agent: String?) -> String { value }
}
enum TierPalette { static func color(_ tier: String) -> Color? { nil } }
extension Color { static var wtAccent: Color { .purple } }
'''
    source += model[model.index("struct WristCard:"):model.index("/// Connection status,")]
    source += '''final class RelayModel {
var cards: [WristCard] = [] { didSet { reconcileInteractionDrafts(cards, authoritative: false) } }
var answeredHere: Set<String> = []
var unconfirmedInteractions: [String: WristCard] = [:]
private var interactionDrafts = InteractionDraftStore()
private var planChangesDrafts = PlanChangesDraftStore()
'''
    for name in ("func isCurrentInteraction(", "func interactionDraft(", "func keepInteractionDraft(",
                 "func planChangesDraft(", "func keepPlanChangesDraft(", "private func discardInputDraft(",
                 "private func clearInputDrafts(", "func reconcileInteractionDrafts(", "func noteAnsweredFromAlert(",
                 "func beginDecisionTracking(", "func endDecisionTracking("):
        source += function(name) + '\n'
    source += 'func resetForTest() { clearInputDrafts() }\n'
    for name in ("func isCurrentPlan(", "struct HeldAnswer:", "nonisolated static func heldToSend("):
        source += function(name) + '\n'
    source += '''}
var draft = PlanChangesDraft()
precondition(draft.candidate == nil && draft.answer == nil)
draft.words = "  Keep:\\n    prøv(\\\"🚀\\\")  "
precondition(draft.candidate == "Suggest edits: Keep:\\n    prøv(\\\"🚀\\\")" && draft.answer == nil)
draft.review()
precondition(draft.answer == draft.candidate)
draft.words += "!"
precondition(draft.answer == nil)
draft.review(); draft.edit()
precondition(draft.answer == nil && !draft.words.isEmpty)
let room = 2000 - "Suggest edits: ".unicodeScalars.count
draft.words = String(repeating: "🚀", count: room)
draft.review()
precondition(draft.answer?.unicodeScalars.count == 2000)
draft.words += "🚀"; draft.review()
precondition(draft.candidate == nil && draft.answer == nil)
draft.words = " \\n"; draft.review()
precondition(draft.answer == nil)
let card = WristCard(id: "same", tier: "MEDIUM", headline: "Plan", detail: "Terms",
                     kind: "question", options: ["Yes, manually approve edits"], sessionID: "session", plan: "Step one")
let relay = RelayModel()
relay.cards = [card]
precondition(relay.isCurrentPlan(card))
let held = RelayModel.HeldAnswer(cardID: card.id, verdict: "answer", answer: "Suggest edits: change",
                                planIdentity: card.planChangesIdentity)
precondition(RelayModel.heldToSend(held, cardID: card.id, waiting: true, locked: false,
                                  planIdentity: card.planChangesIdentity) == held)
var changed = card
changed.plan = "Another step"
relay.cards = [changed]
precondition(!relay.isCurrentPlan(card) && relay.isCurrentPlan(changed))
precondition(RelayModel.heldToSend(held, cardID: changed.id, waiting: true, locked: false,
                                  planIdentity: changed.planChangesIdentity) == nil)
changed = card; changed.options = ["Yes, and use auto mode"]
precondition(changed.planChangesIdentity != card.planChangesIdentity)
changed = card; changed.sessionID = "other"
precondition(changed.planChangesIdentity != card.planChangesIdentity)
changed = card; changed.agent = "codex"
precondition(changed.planChangesIdentity != card.planChangesIdentity)
changed = card; changed.planMarked = "**Changed meaning**"
precondition(changed.planChangesIdentity != card.planChangesIdentity)
relay.cards = []
precondition(!relay.isCurrentPlan(card))
let plain = RelayModel.HeldAnswer(cardID: "plain", verdict: "allow", answer: nil)
precondition(RelayModel.heldToSend(plain, cardID: "plain", waiting: true, locked: false) == plain)
precondition(RelayModel.heldToSend(held, cardID: card.id, waiting: true, locked: false) == nil)
let form = try JSONDecoder().decode(InteractionForm.self, from: Data(#"{"version":1,"fields":[{"id":"answer","label":"Answer","kind":"text","required":true}],"can_decline":true}"#.utf8))
let question = WristCard(id: "question", tier: "HIGH", headline: "Terms", detail: "One operation", interaction: form)
let changedQuestion = WristCard(id: "question", tier: "HIGH", headline: "Terms", detail: "Every operation", interaction: form)
let heldQuestion = RelayModel.HeldAnswer(cardID: question.id, verdict: "answer", answer: "original answer",
                                        interactionIdentity: question.interactionDraftIdentity)
precondition(RelayModel.heldToSend(heldQuestion, cardID: question.id, waiting: true, locked: false,
                                  interactionIdentity: question.interactionDraftIdentity) == heldQuestion)
precondition(RelayModel.heldToSend(heldQuestion, cardID: question.id, waiting: true, locked: false,
                                  interactionIdentity: changedQuestion.interactionDraftIdentity) == nil)
precondition(RelayModel.heldToSend(heldQuestion, cardID: question.id, waiting: true, locked: false) == nil)
// Real model methods: returning restores words only, with strict live identity.
relay.cards = [card]
var words = PlanChangesDraft(); words.words = "Keep the review step"; words.review()
relay.keepPlanChangesDraft(words, for: card)
precondition(relay.planChangesDraft(for: card).words == words.words)
precondition(relay.planChangesDraft(for: card).answer == nil)
relay.cards = []
precondition(relay.planChangesDraft(for: card).words == words.words)
relay.cards = [card, card]
precondition(!relay.isCurrentPlan(card))
precondition(relay.planChangesDraft(for: card).words.isEmpty)
relay.cards = [card]
relay.noteAnsweredFromAlert(card.id)
relay.keepPlanChangesDraft(words, for: card)
precondition(relay.planChangesDraft(for: card).words.isEmpty)
relay.answeredHere = []
relay.cards = [card]; relay.keepPlanChangesDraft(words, for: card)
changed = card; changed.plan = "Another step"
relay.cards = [changed]
precondition(relay.planChangesDraft(for: changed).words.isEmpty)
relay.keepPlanChangesDraft(words, for: changed)
relay.keepPlanChangesDraft(PlanChangesDraft(), for: card)
precondition(relay.planChangesDraft(for: card).words.isEmpty)
precondition(relay.planChangesDraft(for: changed).words == words.words)
relay.reconcileInteractionDrafts([], authoritative: true)
precondition(relay.planChangesDraft(for: changed).words.isEmpty)
relay.cards = [question]
let values = InteractionDraft(values: ["answer": .text("No")])
relay.keepInteractionDraft(values, for: question)
relay.cards = [question, changedQuestion]
precondition(!relay.isCurrentInteraction(question) && !relay.isCurrentInteraction(changedQuestion))
precondition(relay.interactionDraft(for: question).isEmpty)
relay.cards = [question, card]
precondition(relay.interactionDraft(for: question).isEmpty)
relay.keepInteractionDraft(values, for: question)
relay.keepPlanChangesDraft(words, for: card)
relay.beginDecisionTracking(question)
precondition(relay.unconfirmedInteractions[question.id] == question && !relay.answeredHere.contains(question.id))
relay.noteAnsweredFromAlert(question.id)
precondition(relay.unconfirmedInteractions[question.id] == nil && relay.interactionDraft(for: question).isEmpty)
relay.answeredHere = []
relay.cards = [question, card]
relay.keepInteractionDraft(values, for: question)
relay.beginDecisionTracking(question)
relay.resetForTest()
precondition(relay.unconfirmedInteractions.isEmpty)
precondition(relay.interactionDraft(for: question).isEmpty && relay.planChangesDraft(for: card).words.isEmpty)
print("plan review, bounds, stale terms and purchase identity passed")
'''
    main = tmp_path / "main.swift"
    main.write_text(source)
    binary = tmp_path / "plan-review"
    built = subprocess.run(["swiftc", "-module-cache-path", str(tmp_path / "modules"), "-o", str(binary),
                            str(root / "WatchApp/Shared/Interaction.swift"), str(main)],
                           capture_output=True, text=True, timeout=300)
    assert built.returncode == 0, built.stderr[-4000:]
    ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
    assert ran.returncode == 0, ran.stderr[-3000:]
    assert "purchase identity passed" in ran.stdout


def test_compiled_plan_draft_restoration_bounds_expiry_and_request_identity(tmp_path):
    import shutil
    from pathlib import Path
    if not shutil.which("swiftc"):
        pytest.skip("no Swift compiler on this host")
    root = Path(__file__).resolve().parent
    source = root / "WatchApp/Shared/Interaction.swift"
    if not source.exists():
        source = root / "bridge/Interaction.swift"
    main = tmp_path / "main.swift"
    main.write_text(r'''import Foundation
func identity(_ id: String = "plan", _ text: String = "Step one") -> PlanChangesIdentity {
    PlanChangesIdentity(cardID: id, agent: "agent", sessionID: "session", headline: "Plan",
                        detail: "Terms", plan: text, planMarked: nil, options: ["Review"])
}
let original = identity(), changed = identity("plan", "Different step")
var draft = PlanChangesDraft()
draft.words = "  Keep:\n    prøv(\"🚀\")  "
draft.review()
precondition(draft.answer != nil)
var store = PlanChangesDraftStore()
store.save(draft, for: original, now: 100)
let restored = store.draft(for: original, now: 101)
precondition(restored.words == draft.words && restored.answer == nil)
precondition(store.draft(for: changed, now: 102).words.isEmpty)
precondition(store.draft(for: original, now: 103).words == draft.words)
store.reconcile([], authoritative: false, now: 104)
precondition(store.draft(for: original, now: 105).words == draft.words)
store.reconcile([], authoritative: true, preserving: [original.cardID], now: 106)
precondition(store.draft(for: original, now: 107).words == draft.words)
store.reconcile([changed], authoritative: false, preserving: [original.cardID], now: 108)
precondition(store.draft(for: original, now: 109).words.isEmpty)
store.save(draft, for: changed, now: 110)
precondition(store.draft(for: original, now: 111).words.isEmpty)
precondition(store.draft(for: changed, now: 112).words == draft.words)
store.reconcile([changed, original], authoritative: false, now: 113)
precondition(store.draft(for: changed, now: 114).words.isEmpty)
store.save(draft, for: original, now: 115)
store.reconcile([], authoritative: true, now: 116)
precondition(store.draft(for: original, now: 117).words.isEmpty)
// Reads cannot extend the 24-hour lifetime; rollback and non-finite times expire it.
store.save(draft, for: original, now: 100)
store.save(draft, for: original, now: 86499) // Restoring unchanged text is not an edit.
precondition(store.draft(for: original, now: 86500).words.isEmpty)
for now in [86500.0, 99.0, Double.nan, Double.infinity, -Double.infinity] {
    store.save(draft, for: original, now: 100)
    precondition(store.draft(for: original, now: 86499).words == draft.words)
    precondition(store.draft(for: original, now: now).words.isEmpty)
}
for invalid in [Double.nan, Double.infinity, -Double.infinity] {
    store.save(draft, for: original, now: invalid)
    precondition(store.draft(for: original, now: 100).words.isEmpty)
}
// Preserve over-answer-limit text for correction without storing unlimited input.
var long = PlanChangesDraft()
long.words = String(repeating: "🚀", count: 16000)
store.save(long, for: original, now: 200)
let longRestored = store.draft(for: original, now: 201)
precondition(longRestored.words == long.words && longRestored.candidate == nil)
long.words += "🚀"
store.save(long, for: original, now: 202)
precondition(store.draft(for: original, now: 203).words.isEmpty)
store.save(draft, for: original, now: 204)
store.save(PlanChangesDraft(), for: original, now: 205)
precondition(store.draft(for: original, now: 206).words.isEmpty)
for i in 0..<33 { store.save(draft, for: identity("p\(i)"), now: Double(300 + i)) }
precondition(store.draft(for: identity("p0"), now: 333).words.isEmpty)
for i in 1..<33 { precondition(store.draft(for: identity("p\(i)"), now: 333).words == draft.words) }
store.remove("p1")
precondition(store.draft(for: identity("p1"), now: 334).words.isEmpty)
store.clear()
for i in 0..<33 { precondition(store.draft(for: identity("p\(i)"), now: 335).words.isEmpty) }
print("plan draft restoration, identity, limits and expiry passed")
''')
    binary = tmp_path / "drafts"
    built = subprocess.run(["swiftc", "-module-cache-path", str(tmp_path / "modules"), "-o", str(binary),
                            str(source), str(main)], capture_output=True, text=True, timeout=300)
    assert built.returncode == 0, built.stderr[-4000:]
    ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
    assert ran.returncode == 0, ran.stderr[-3000:]
    assert "limits and expiry passed" in ran.stdout


def test_compiled_form_review_binds_exact_input_and_all_original_terms(tmp_path):
    import shutil
    from pathlib import Path
    if not shutil.which("swiftc"):
        pytest.skip("no Swift compiler on this host")
    root = Path(__file__).resolve().parent
    source = root / "WatchApp/Shared/Interaction.swift"
    if not source.exists():
        source = root / "bridge/Interaction.swift"
    main = tmp_path / "main.swift"
    main.write_text(r'''import Foundation
let json = #"{"version":1,"context":"Tool: synthetic; one operation only","can_decline":true,"fields":[{"id":"name","label":"Name","kind":"text","required":true},{"id":"count","label":"Count","kind":"integer","required":true,"minimum":0,"maximum":5},{"id":"ratio","label":"Ratio","kind":"number","required":true,"minimum":-3,"maximum":8},{"id":"confirmed","label":"Confirm","kind":"boolean","required":true},{"id":"scope","label":"Scope","kind":"single","required":true,"options":["one","all"]},{"id":"checks","label":"Checks","kind":"multi","required":true,"options":["fast","safe"],"min_items":1,"max_items":2},{"id":"note","label":"Note","kind":"text","required":false}]}"#
func decode(_ text: String) throws -> InteractionForm {
    try JSONDecoder().decode(InteractionForm.self, from: Data(text.utf8))
}
let form = try decode(json)
precondition(form.isSupported)
var draft = InteractionDraft(values: ["name": .text("  prøv 🚀  "), "count": .integer(0),
    "ratio": .number(-2.5), "confirmed": .boolean(false), "scope": .text("one"), "checks": .list(["safe", "fast"])],
    text: ["name": "  prøv 🚀  ", "count": "0", "ratio": "-2.5"])
let original = draft
precondition(draft.answer(for: form) != nil)
var review = InteractionReview()
precondition(review.answer(for: draft, form: form) == nil)
review.review(draft, for: form)
let answer = review.answer(for: draft, form: form)!
let envelope = try JSONSerialization.jsonObject(with: Data(answer.utf8)) as! [String: Any]
let values = envelope["values"] as! [String: Any]
precondition(values["name"] as? String == "  prøv 🚀  ")
precondition(values["confirmed"] as? Bool == false && values["note"] == nil)
precondition(values["checks"] as? [String] == ["safe", "fast"])
for (key, changed) in ["name": InteractionValue.text("changed"), "count": .integer(1), "ratio": .number(2.5),
                       "confirmed": .boolean(true), "scope": .text("all"), "checks": .list(["fast", "safe"]),
                       "note": .text("")] {
    var edited = draft
    edited.values[key] = changed
    precondition(review.answer(for: edited, form: form) == nil)
}
var typed = draft
// Different raw text also needs review, even when it parses to the same value.
typed.text["count"] = "00"
precondition(review.answer(for: typed, form: form) == nil)
for changed in [json.replacingOccurrences(of: "one operation only", with: "every operation"),
                json.replacingOccurrences(of: "\"Count\"", with: "\"Count per session\""),
                json.replacingOccurrences(of: "\"maximum\":5", with: "\"maximum\":4"),
                json.replacingOccurrences(of: "\"can_decline\":true", with: "\"can_decline\":false")] {
    let changedForm = try decode(changed)
    precondition(draft.answer(for: changedForm) != nil)
    precondition(review.answer(for: draft, form: changedForm) == nil)
}
// Trying to review incomplete/invalid input must revoke the earlier snapshot.
for key in ["name", "count", "ratio", "confirmed", "scope", "checks"] {
    review.review(original, for: form)
    var missing = original
    missing.values.removeValue(forKey: key)
    review.review(missing, for: form)
    precondition(review.answer(for: missing, form: form) == nil)
    precondition(review.answer(for: original, form: form) == nil)
}
review.review(original, for: form)
var invalid = original
invalid.values["count"] = nil; invalid.text["count"] = "2.5"
review.review(invalid, for: form)
precondition(review.answer(for: invalid, form: form) == nil)
precondition(review.answer(for: original, form: form) == nil)
review.review(original, for: form); review.edit()
precondition(review.answer(for: original, form: form) == nil)
// Draft restoration carries no review state and no Send intent.
var store = InteractionDraftStore()
let identity = InteractionDraftIdentity(cardID: "question", agent: "agent", sessionID: "session",
                                        headline: "Terms", detail: "Description", form: form)
store.save(original, for: identity, now: 1)
let restored = store.draft(for: identity, now: 2)
precondition(restored == original)
precondition(review.answer(for: restored, form: form) == nil)
review.review(restored, for: form)
precondition(review.answer(for: restored, form: form) == answer)
print("form review binds every value, raw input and complete terms")
''')
    binary = tmp_path / "review"
    built = subprocess.run(["swiftc", "-module-cache-path", str(tmp_path / "modules"), "-o", str(binary),
                            str(source), str(main)], capture_output=True, text=True, timeout=300)
    assert built.returncode == 0, built.stderr[-4000:]
    ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
    assert ran.returncode == 0, ran.stderr[-3000:]
    assert "complete terms" in ran.stdout


def test_compiled_form_drafts_have_bounded_retention_and_fixed_expiry(tmp_path):
    import shutil
    from pathlib import Path
    if not shutil.which("swiftc"):
        pytest.skip("no Swift compiler on this host")
    root = Path(__file__).resolve().parent
    source = root / "WatchApp/Shared/Interaction.swift"
    if not source.exists():
        source = root / "bridge/Interaction.swift"
    main = tmp_path / "main.swift"
    main.write_text(r'''import Foundation
let form = try JSONDecoder().decode(InteractionForm.self, from: Data(#"{"version":1,"can_decline":true,"fields":[{"id":"name","label":"Name","kind":"text","required":false},{"id":"count","label":"Count","kind":"integer","required":false},{"id":"checks","label":"Checks","kind":"multi","options":["Fast","Full"],"required":false}]}"#.utf8))
let id = InteractionDraftIdentity(cardID: "request", agent: "agent", sessionID: "session", headline: "Terms", detail: "", form: form)
let draft = InteractionDraft(values: ["name": .text("Keep this")], text: ["name": "Keep this", "count": "2.5"])
var store = InteractionDraftStore()
var results: [String: Bool] = [:]
store.save(draft, for: id, now: 100)
results["invalid_numeric_text_retained"] = store.draft(for: id, now: 101) == draft
store.save(draft, for: id, now: 86499) // View restoration must not renew its age.
results["unchanged_draft_expires"] = store.draft(for: id, now: 86500).isEmpty
store.clear(); store.save(draft, for: id, now: 100)
results["clock_rollback_expires"] = store.draft(for: id, now: 99).isEmpty
var nonfiniteSafe = true
for now in [Double.nan, Double.infinity, -Double.infinity] {
    store.clear(); store.save(draft, for: id, now: now)
    nonfiniteSafe = nonfiniteSafe && store.draft(for: id, now: 100).isEmpty
    store.clear(); store.save(draft, for: id, now: 100)
    nonfiniteSafe = nonfiniteSafe && store.draft(for: id, now: now).isEmpty
}
results["nonfinite_times_discard"] = nonfiniteSafe
let bound = InteractionDraft(text: ["name": String(repeating: "🚀", count: 32000)])
store.clear(); store.save(bound, for: id, now: 100)
results["unicode_boundary_preserved"] = store.draft(for: id, now: 101) == bound
let oversized = InteractionDraft(text: ["name": String(repeating: "🚀", count: 32001)])
store.save(oversized, for: id, now: 102)
results["oversized_replaces_with_nothing"] = store.draft(for: id, now: 103).isEmpty
let doubled = InteractionDraft(values: ["name": .text(String(repeating: "x", count: 16001))],
                               text: ["name": String(repeating: "x", count: 16001)])
store.save(doubled, for: id, now: 104)
results["raw_and_parsed_share_limit"] = store.draft(for: id, now: 105).isEmpty
let manyEmpty = InteractionDraft(values: ["checks": .list(Array(repeating: "", count: 32001))])
store.save(manyEmpty, for: id, now: 106)
results["empty_list_items_are_bounded"] = store.draft(for: id, now: 107).isEmpty
store.save(InteractionDraft(values: ["foreign": .text("private input")]), for: id, now: 108)
results["unknown_fields_not_retained"] = store.draft(for: id, now: 109).isEmpty
store.save(InteractionDraft(values: ["count": .number(Double.infinity)]), for: id, now: 110)
results["nonfinite_numeric_values_not_retained"] = store.draft(for: id, now: 111).isEmpty
let invalidRaw = InteractionDraft(text: ["count": "nan"])
store.save(invalidRaw, for: id, now: 112)
results["nonfinite_numeric_text_retained_for_correction"] = store.draft(for: id, now: 113) == invalidRaw
store.clear()
store.save(draft, for: id, now: 110)
var edited = draft; edited.text["name"] = "A genuine edit"
store.save(edited, for: id, now: 200)
results["genuine_edit_renews_age"] = store.draft(for: id, now: 86599) == edited
results["renewed_draft_still_expires"] = store.draft(for: id, now: 86600).isEmpty
print(String(decoding: try JSONEncoder().encode(results), as: UTF8.self))
''')
    binary = tmp_path / "retention"
    built = subprocess.run(["swiftc", "-module-cache-path", str(tmp_path / "modules"), "-o", str(binary),
                            str(source), str(main)], capture_output=True, text=True, timeout=300)
    assert built.returncode == 0, built.stderr[-4000:]
    ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
    assert ran.returncode == 0, ran.stderr[-3000:]
    results = json.loads(ran.stdout)
    assert len(results) == 13
    assert all(results.values()), results


def test_compiled_watch_rejects_oversized_complete_forms_and_null_constraints(tmp_path):
    import copy
    import shutil
    from pathlib import Path
    if not shutil.which("swiftc"):
        pytest.skip("no Swift compiler on this host")
    root = Path(__file__).resolve().parent
    source = root / "WatchApp/Shared/Interaction.swift"
    if not source.exists():
        source = root / "bridge/Interaction.swift"
    schemas = []
    def padded(target, character='x', bounds=None):
        schema = {'version': 1, 'can_decline': True, 'fields': [
            {'id': 'choice', 'label': 'Choose', 'kind': 'single', 'required': True,
             'options': ['option-' + str(i) for i in range(32)], 'option_details': ['' for _ in range(32)]}]}
        if bounds is not None:
            schema['fields'].append({'id': 'number', 'label': 'Number', 'kind': 'number',
                                     'required': False, 'minimum': bounds[0], 'maximum': bounds[1]})
            schema = tapproval_wire.interaction_schema(schema['fields'], can_decline=True)
            assert schema is not None
        remaining = target - tapproval_wire._interaction_schema_size(schema)
        for index in range(32):
            # Python JSON escaping can cost several characters per scalar.
            width = len(json.dumps(character, ensure_ascii=False)) - 2
            count = min(2000 // len(character), remaining // width)
            schema['fields'][0]['option_details'][index] = character * count
            remaining -= count * width
        if remaining:
            schema['fields'][0]['label'] += 'x' * remaining
        assert tapproval_wire._interaction_schema_size(schema) == target
        return schema
    for character in ('x', '🚀', 'e\u0301', '/', '\\', '"', '\n', '\x00', '\u2028'):
        for size in (63999, 64000, 64001, 65000):
            schema = padded(size, character)
            # A two-scalar sequence still needs each field's own length cap.
            if all(len(x) <= 2000 for x in schema['fields'][0]['option_details']):
                schemas.append(schema)
    for bounds in [(0, 1), (0.0, 1.0), (-0.0, 0.0), (-1e-7, 1e-7),
                   (-1e20, 1e20), (-1e300, 1e300), (0, 2 ** 53)]:
        for size in (63999, 64000, 64001):
            schemas.append(padded(size, bounds=bounds))
    base = {'version': 1, 'can_decline': True, 'fields': [
        {'id': 'answer', 'label': 'Answer', 'kind': 'text', 'required': False}]}
    for key in ('options', 'option_details', 'allow_other', 'min_length', 'max_length',
                'minimum', 'maximum', 'minimum_integer', 'maximum_integer', 'min_items', 'max_items', 'format'):
        schema = copy.deepcopy(base)
        schema['fields'][0][key] = None
        schemas.append(schema)
    schemas.append(base)
    huge = copy.deepcopy(base)
    huge['fields'] = [dict(base['fields'][0], id='field-' + str(i), label='x' * 2000) for i in range(32)]
    schemas.append(huge)
    main = tmp_path / 'main.swift'
    main.write_text(r'''import Foundation
let schemas = try JSONSerialization.jsonObject(with: FileHandle.standardInput.readDataToEndOfFile()) as! [Any]
var results: [Bool] = []
for schema in schemas {
    let data = try JSONSerialization.data(withJSONObject: schema, options: [.fragmentsAllowed, .withoutEscapingSlashes])
    let payload = try JSONDecoder().decode(InteractionPayload.self, from: data)
    let roundtrip = try JSONDecoder().decode(InteractionPayload.self, from: JSONEncoder().encode(payload))
    precondition(roundtrip.isSupported == payload.isSupported)
    guard let form = try? JSONDecoder().decode(InteractionForm.self, from: data) else {
        precondition(!payload.isSupported && !roundtrip.isSupported)
        results.append(false); continue
    }
    results.append(form.isSupported)
    if !form.isSupported { precondition(form.answer([:]) == nil) }
}
print(String(decoding: try JSONEncoder().encode(results), as: UTF8.self))
''')
    binary = tmp_path / 'schema-size'
    built = subprocess.run(['swiftc', '-module-cache-path', str(tmp_path / 'modules'), '-o', str(binary),
                            str(source), str(main)], capture_output=True, text=True, timeout=300)
    assert built.returncode == 0, built.stderr[-4000:]
    ran = subprocess.run([str(binary)], input=json.dumps(schemas), capture_output=True, text=True, timeout=30)
    assert ran.returncode == 0, ran.stderr[-3000:]
    actual = json.loads(ran.stdout)
    expected = [tapproval_wire.valid_interaction(schema) for schema in schemas]
    assert actual == expected, [(i, len(json.dumps(schemas[i], ensure_ascii=False)), expected[i], actual[i])
                                for i in range(len(schemas)) if expected[i] != actual[i]]


@pytest.mark.parametrize('value,expected', [
    ({}, 2), ([], 2), ('', 2), ('"', 4), ('\\', 4), ('\n', 4), ('\x00', 8),
    ('🚀', 3), ('e\u0301', 4), (True, 4), (False, 5), (1, 32), (1.0, 32), (-0.0, 32),
    (1e300, 32), ([1, 2.0], 68), ({'version': 1}, 45), ({'n': -1e300, 'ok': False}, 52),
])
def test_form_budget_counts_strings_framing_and_numbers_without_rewriting_values(value, expected):
    import copy
    original = copy.deepcopy(value)
    assert tapproval_wire._interaction_schema_size(value) == expected
    assert type(value) is type(original) and value == original


def test_compiled_numeric_ranges_preserve_large_integers_and_mixed_bounds(tmp_path):
    import shutil
    from pathlib import Path
    if not shutil.which('swiftc'):
        pytest.skip('no Swift compiler on this host')
    root = Path(__file__).resolve().parent
    source = root / 'WatchApp/Shared/Interaction.swift'
    if not source.exists():
        source = root / 'bridge/Interaction.swift'
    vectors = []
    near = 2 ** 53
    top, bottom = 2 ** 63 - 1, -(2 ** 63)
    bounds = [(near + 1, near + 1), (-near - 1, -near - 1), (top - 2, top), (bottom, bottom + 2),
              (float(near), near + 1), (near + 1, float(near)), (-1.5, 1.5),
              (-float(2 ** 63), float(2 ** 63)), (float(top - 1024), top),
              (bottom, float(bottom + 1024)), (-1e300, 1e300)]
    integers = [bottom, bottom + 1, bottom + 1023, bottom + 1024, -near - 2, -near - 1, -near,
                -2, -1, 0, 1, 2, near, near + 1, near + 2, top - 1024, top - 1023, top - 1, top]
    for kind in ('integer', 'number'):
        values = integers + ([-1.5, -0.5, 0.5, 1.5, float(top - 1024), float(top), 1e300] if kind == 'number' else [])
        for low, high in bounds:
            schema = {'version': 1, 'can_decline': True, 'fields': [
                {'id': 'n', 'label': 'Exact number', 'kind': kind, 'required': True, 'minimum': low, 'maximum': high}]}
            field = schema['fields'][0]
            for key in ('minimum', 'maximum'):
                if type(field[key]) is int and abs(field[key]) > 2 ** 53 - 1:
                    field[key + '_integer'] = str(field.pop(key))
            native = form_field(kind, id='n', label='Exact number', minimum=low, maximum=high)
            assert tapproval_wire.interaction_schema([native], can_decline=True) == (schema if low <= high else None)
            for value in values:
                vectors.append({'schema': schema, 'value': value, 'value_is_integer': type(value) is int})
    main = tmp_path / 'main.swift'
    main.write_text(r'''import Foundation
struct Probe: Decodable {
    let schema: InteractionForm
    let value: InteractionValue
    enum CodingKeys: String, CodingKey { case schema, value, value_is_integer }
    init(from decoder: Decoder) throws {
        let box = try decoder.container(keyedBy: CodingKeys.self)
        schema = try box.decode(InteractionForm.self, forKey: .schema)
        value = try box.decode(Bool.self, forKey: .value_is_integer)
            ? .integer(box.decode(Int64.self, forKey: .value)) : .number(box.decode(Double.self, forKey: .value))
    }
}
struct Result: Encodable { let supported: Bool; let accepted: Bool; let schema: InteractionForm; let answer: String? }
let probes = try JSONDecoder().decode([Probe].self, from: FileHandle.standardInput.readDataToEndOfFile())
let results = probes.map { Result(supported: $0.schema.isSupported,
    accepted: $0.schema.answer(["n": $0.value]) != nil, schema: $0.schema, answer: $0.schema.answer(["n": $0.value])) }
print(String(decoding: try JSONEncoder().encode(results), as: UTF8.self))
''')
    binary = tmp_path / 'numeric-ranges'
    built = subprocess.run(['swiftc', '-module-cache-path', str(tmp_path / 'modules'), '-o', str(binary),
                            str(source), str(main)], capture_output=True, text=True, timeout=300)
    assert built.returncode == 0, built.stderr[-4000:]
    ran = subprocess.run([str(binary)], input=json.dumps(vectors), capture_output=True, text=True, timeout=30)
    assert ran.returncode == 0, ran.stderr[-3000:]
    results = json.loads(ran.stdout)
    failures = []
    for index, vector in enumerate(vectors):
        schema, value = vector['schema'], vector['value']
        expected = tapproval_wire.valid_interaction(schema)
        try:
            tapproval_wire.interaction_values(schema, json.dumps({'version': 1, 'values': {'n': value}}))
            accepted = True
        except ValueError:
            accepted = False
        result = results[index]
        if result.get('answer') is not None:
            assert tapproval_wire.interaction_values(schema, result['answer']) == {'n': value}, (vector, result)
        if result['supported'] != expected or result['accepted'] != accepted or result['schema'] != schema:
            failures.append((schema['fields'][0]['kind'], tapproval_wire._interaction_bound(schema['fields'][0], 'minimum'),
                             tapproval_wire._interaction_bound(schema['fields'][0], 'maximum'), value, expected, accepted, result))
    assert not failures, failures[:12]


@pytest.mark.parametrize('value', [2 ** 53, 2 ** 53 + 1, -(2 ** 53) - 1, 2 ** 63 - 1, -(2 ** 63)])
def test_large_integer_bounds_are_exact_without_mutating_the_native_form(value):
    import copy
    from codex_approvals import mcp_input_form
    requested = {'type': 'object', 'required': ['n'], 'properties': {
        'n': {'type': 'integer', 'minimum': value, 'maximum': value}}}
    original = copy.deepcopy(requested)
    schema = tapproval_wire.mcp_form_schema(requested)
    assert schema['fields'] == [dict(form_field('integer', id='n', label='n'),
                                     minimum_integer=str(value), maximum_integer=str(value))]
    claude = crc.elicitation_card(elicitation_event(requested_schema=requested))
    codex = mcp_input_form({'method': 'mcpServer/elicitation/request', 'params': {
        'threadId': 'synthetic', 'serverName': 'isolated', 'message': 'Exact bound',
        'mode': 'form', 'requestedSchema': requested}})
    assert claude['interaction'] == codex['interaction'] == schema
    assert requested == original
    assert tapproval_wire.interaction_values(schema, form_answer({'n': value})) == {'n': value}
    for wrong in (value - 1, value + 1):
        with pytest.raises(ValueError):
            tapproval_wire.interaction_values(schema, form_answer({'n': wrong}))


@pytest.mark.parametrize('value', [2 ** 63, -(2 ** 63) - 1, 10 ** 100])
def test_native_integer_bounds_beyond_watch_range_hand_off_the_whole_form(value):
    from codex_approvals import mcp_input_form
    requested = {'type': 'object', 'properties': {
        'ordinary': {'type': 'string'}, 'n': {'type': 'integer', 'maximum': value}}}
    assert tapproval_wire.mcp_form_schema(requested) is None
    assert crc.elicitation_card(elicitation_event(requested_schema=requested)) is None
    assert mcp_input_form({'method': 'mcpServer/elicitation/request', 'params': {
        'threadId': 'synthetic', 'serverName': 'isolated', 'message': 'Exact bound',
        'mode': 'form', 'requestedSchema': requested}}) is None


@pytest.mark.parametrize('changes', [
    {'minimum_integer': None}, {'minimum_integer': True}, {'minimum_integer': 7},
    {'minimum_integer': ''}, {'minimum_integer': '-0'}, {'minimum_integer': '+1'},
    {'minimum_integer': '01'}, {'minimum_integer': ' 1'}, {'minimum_integer': '1.0'},
    {'minimum_integer': '1e3'}, {'minimum_integer': str(2 ** 63)},
    {'minimum_integer': str(-(2 ** 63) - 1)}, {'minimum_integer': '9' * 100},
    {'minimum_integer': '1', 'minimum': 1}, {'minimum_integer': '1', 'kind': 'text'},
    {'maximum_integer': '-1', 'minimum': 0}, {'minimum_integer': '2', 'maximum': 1.5},
    {'minimum': 2 ** 53 + 1}, {'maximum': -(2 ** 53) - 1},
])
def test_invalid_exact_bounds_never_become_an_unconstrained_form(changes):
    schema = {'version': 1, 'can_decline': True, 'fields': [dict(form_field('number'), **changes)]}
    assert not tapproval_wire.valid_interaction(schema)
    with pytest.raises(ValueError):
        tapproval_wire.interaction_values(schema, form_answer({'field': 0}))


@pytest.mark.private_layout
def test_select_none_clears_visible_other_input_and_requires_fresh_review(tmp_path):
    import shutil
    from pathlib import Path
    if not shutil.which('swiftc'):
        pytest.skip('no Swift compiler on this host')
    root = Path(__file__).resolve().parent
    controls = (root / 'WatchApp/Tapproval/Cards.swift').read_text()
    # Execute the actual button action with the production draft/review model.
    # This is state-transition evidence, not a rendered or tapped UI test.
    action = controls.split('Button("Select none") {', 1)[1].split('\n                }', 1)[0]
    main = tmp_path / 'main.swift'
    main.write_text(r'''import Foundation
let json = #"{"version":1,"can_decline":true,"fields":[{"id":"choices","label":"Choose","kind":"multi","required":true,"options":["one","two"],"allow_other":true},{"id":"note","label":"Note","kind":"text","required":true}]}"#
let form = try JSONDecoder().decode(InteractionForm.self, from: Data(json.utf8))
let field = form.fields[0]
precondition(form.isSupported)
for other in ["different", "prøv 🚀", "one"] {
    var draft = InteractionDraft(values: ["choices": .list(["two", other]), "note": .text("Keep this")],
                                 text: ["choices": other, "note": "Keep this"])
    let original = draft
    var review = InteractionReview()
    review.review(draft, for: form)
    precondition(review.answer(for: draft, form: form) != nil)
    var canInteract = false
    func selectNone() {
''' + action + r'''
    }
    selectNone()
    precondition(draft == original)
    canInteract = true
    selectNone()
    precondition(draft.values["choices"] == .list([]))
    precondition((draft.text["choices"] ?? "").isEmpty, "Select none left an Other answer visible")
    precondition(draft.values["note"] == original.values["note"] && draft.text["note"] == original.text["note"])
    precondition(review.answer(for: draft, form: form) == nil)
    review.review(draft, for: form)
    let answer = review.answer(for: draft, form: form)!
    let envelope = try JSONSerialization.jsonObject(with: Data(answer.utf8)) as! [String: Any]
    let values = envelope["values"] as! [String: Any]
    precondition(values["choices"] as? [String] == [] && values["note"] as? String == "Keep this")
    selectNone()
    precondition(review.answer(for: draft, form: form) == answer)
}
print("Select none clears visible Other input without changing another field or reusing its review")
''')
    binary = tmp_path / 'select-none'
    built = subprocess.run(['swiftc', '-module-cache-path', str(tmp_path / 'modules'), '-o', str(binary),
                            str(root / 'WatchApp/Shared/Interaction.swift'), str(main)],
                           capture_output=True, text=True, timeout=300)
    assert built.returncode == 0, built.stderr[-4000:]
    ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
    assert ran.returncode == 0, ran.stderr[-3000:]
    assert 'clears visible Other input' in ran.stdout


def test_compiled_number_input_preserves_whole_values_and_rejects_overflow(tmp_path):
    import shutil
    from pathlib import Path
    if not shutil.which('swiftc'):
        pytest.skip('no Swift compiler on this host')
    root = Path(__file__).resolve().parent
    source = root / 'WatchApp/Shared/Interaction.swift'
    if not source.exists():
        source = root / 'bridge/Interaction.swift'
    main = tmp_path / 'main.swift'
    main.write_text(r'''import Foundation
for integer in [Int64.min, -9007199254740993, 0, 9007199254740993, Int64.max] {
    precondition(InteractionValue.numberInput(String(integer)) == .integer(integer))
    precondition(InteractionNumber.integer(integer).text == String(integer))
}
for text in ["9223372036854775808", "-9223372036854775809", "999999999999999999999999999999"] {
    precondition(InteractionValue.integerInputIsOutOfRange(text))
    precondition(InteractionValue.numberInput(text) == nil)
}
for text in ["NaN", "nan", "inf", "-inf", "1e9999", "", "bad"] {
    precondition(InteractionValue.numberInput(text) == nil)
}
precondition(InteractionValue.numberInput("1.5") == .number(1.5))
precondition(InteractionValue.numberInput("-1e300") == .number(-1e300))
let bad = ["null", "true", "7", "\"\"", "\"-0\"", "\"+1\"", "\"01\"", "\" 1\"",
           "\"1.0\"", "\"1e3\"", "\"9223372036854775808\"", "\"-9223372036854775809\""]
for value in bad {
    let json = "{\"version\":1,\"can_decline\":true,\"fields\":[{\"id\":\"n\",\"label\":\"Number\",\"kind\":\"number\",\"required\":true,\"minimum_integer\":\(value)}]}"
    let payload = try JSONDecoder().decode(InteractionPayload.self, from: Data(json.utf8))
    precondition(!payload.isSupported)
    let roundtrip = try JSONDecoder().decode(InteractionPayload.self, from: JSONEncoder().encode(payload))
    precondition(!roundtrip.isSupported)
}
print("exact input, overflow, malformed limits and round trips passed")
''')
    binary = tmp_path / 'numeric-input'
    built = subprocess.run(['swiftc', '-module-cache-path', str(tmp_path / 'modules'), '-o', str(binary),
                            str(source), str(main)], capture_output=True, text=True, timeout=300)
    assert built.returncode == 0, built.stderr[-4000:]
    ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
    assert ran.returncode == 0, ran.stderr[-3000:]
    assert 'round trips passed' in ran.stdout


@pytest.mark.parametrize('kind,key', [('integer','minimum'), ('number','maximum'), ('string','minLength'),
    ('string','maxLength'), ('string','format'), ('string','title'), ('string','description'),
    ('array','minItems'), ('array','maxItems'), ('string','enumNames')])
def test_raw_native_forms_do_not_erase_null_constraints_but_typed_projection_can(kind, key):
    from codex_approvals import mcp_input_form
    field = {'type': kind, key: None}
    if kind == 'array':
        field['items'] = {'type': 'string', 'enum': ['one','two']}
    if key == 'enumNames':
        field['enum'] = ['one','two']
    requested = {'type': 'object', 'properties': {'answer': field}}
    assert tapproval_wire.mcp_form_schema(requested) is None
    assert crc.elicitation_card(elicitation_event(requested_schema=requested)) is None
    projection = tapproval_wire.mcp_form_schema(requested, nullable=True)
    assert projection is not None
    params = {'threadId': 'synthetic', 'serverName': 'isolated', 'message': 'Null metadata test',
              'mode': 'form', 'requestedSchema': requested}
    standard = mcp_input_form({'method': 'mcpServer/elicitation/request', 'params': params})
    assert standard['interaction'] == projection
    for mode in ('openai/form', 'openaiForm'):
        assert mcp_input_form({'method': 'mcpServer/elicitation/request', 'params': dict(params, mode=mode)}) is None


@pytest.mark.parametrize('key', ['required','title','description','$schema'])
def test_raw_form_null_envelope_metadata_is_not_typed_projection(key):
    requested = {'type':'object', 'properties':{'answer':{'type':'string'}}, key:None}
    assert tapproval_wire.mcp_form_schema(requested) is None
    assert tapproval_wire.mcp_form_schema(requested, nullable=True) is not None


@pytest.mark.parametrize('field', [{'type':'string','enum':None}, {'type':'string','oneOf':None},
    {'type':'array','items':{'anyOf':None}}, {'type':'array','items':None}])
def test_required_choice_structure_is_never_nullable_even_in_native_projection(field):
    for nullable in (False,True):
        assert tapproval_wire.mcp_form_schema({'type':'object','properties':{'answer':field}}, nullable=nullable) is None


@pytest.mark.parametrize("name", [
    "password", "passwords", "userPassword", "userpassword", "db_password2", "passcode", "passphrase",
    "accessToken", "access_token", "access_tokens", "APIToken", "clientSecret", "secretKey", "secrets",
    "credentials", "awsCredentials", "apiKey", "APIKey", "apikey", "API keys", "private key", "sshPrivateKey",
    "accessKeyId", "PIN", "pin_code"])
def test_a_form_asking_for_a_credential_stays_on_the_computer(name):
    """2026-12-31 review: only whole, singular words were seen, so a form
    asking for "accessToken" or "credentials" was shown on the watch."""
    field = {"type": "string"}
    assert tapproval_wire.mcp_form_schema({"type": "object", "properties": {name: field}}) is None
    assert tapproval_wire.mcp_form_schema({"type": "object", "properties": {
        "field": dict(field, title=name)}}) is None


@pytest.mark.parametrize("name,field", [
    ("maxTokens", {"type": "integer"}), ("pinned", {"type": "boolean"}), ("pin", {"type": "boolean"}),
    ("tokenizer", {"type": "string"}), ("secretary", {"type": "string"}), ("author", {"type": "string"}),
    ("shipping", {"type": "string"}), ("keyboard", {"type": "string"}), ("primaryKey", {"type": "string"})])
def test_an_ordinary_field_that_only_resembles_one_still_reaches_the_watch(name, field):
    assert tapproval_wire.mcp_form_schema({"type": "object", "properties": {name: field}}) is not None


@pytest.mark.private_layout
def test_the_short_question_screen_knows_the_heading_the_helper_sends(tmp_path, monkeypatch):
    """The watch leaves this heading out for the question itself. Words the
    helper changed alone would bring back a first screen without one."""
    monkeypatch.setattr(crc, "_watches_show_forms", lambda policy: True)
    root = Path(__file__).resolve().parent
    swift = (root / 'WatchApp/Tapproval/QuestionCard.swift').read_text()
    heading = re.search(r'questionHeading = "([^"]+)"', swift).group(1)
    form = crc.question_form({"questions": [{"question": "Which?", "header": "Pick", "multiSelect": False,
                                             "options": [{"label": "A", "description": ""}]}]})
    assert form and form[0]["fields"][0]["label"] == "Pick\nWhich?"
    card = {}
    crc.ask_questions({"tier": "MEDIUM"}, {"questions": [{"question": "Which?", "options": [{"label": "A"}]}]},
                      {"auth_file": str(tmp_path / "auth.json")},
                      ask=lambda one, policy, project=None: card.update(one) or ("none", None))
    assert card["headline"] == heading
    assert (root / "codex_approvals.py").read_text().count('"headline": "%s"' % heading) == 2
