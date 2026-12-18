"""What every test file under this folder shares.

Kept small on purpose: only isolation that must hold for test files that do
not exist yet, so a new file cannot forget it.
"""
import pytest

# The topic files' shared helpers assert too: rewritten like a test file's,
# so a failing helper says what it compared (#1117).
pytest.register_assert_rewrite("tests_common")


@pytest.fixture(autouse=True)
def _no_real_grok(tmp_path, monkeypatch):
    """No test may read or write the owner's real Grok Build setup.

    Grok Build's terminal app keeps its settings and hooks in ~/.grok and
    shares the `grok`/`agent` command names through ~/.cursor
    (design/grok-build-agent.md). The Codex installer's first test run wrote
    into the real ~/.codex before its fixture existed (2026-10-04), so this
    one exists before any code touches Grok. The default world is a machine
    without Grok; tests about Grok create the folder under tmp_path."""
    monkeypatch.setenv("GROK_HOME", str(tmp_path / "no-grok"))
    monkeypatch.setenv("TAPPROVAL_GROK_HOME", str(tmp_path / "no-grok"))
    monkeypatch.setenv("CURSOR_CONFIG_DIR", str(tmp_path / "no-cursor"))
