# -*- coding: utf-8 -*-
"""Releasing the helper and its website: the sync, the changelog, the public repository.

Moved verbatim from test_claude_risk_classifier.py (2026-12-18); the
shared helpers and fixtures are in tests_common.py.
"""
# ruff: noqa: F403, F405
from tests_common import *


class TestSiteRules:
    """Deployment-specific rules. The tool ships knowing nothing about any
    particular infrastructure; you name your own servers in config."""

    @pytest.fixture(autouse=True)
    def _isolate(self):
        """Site rules are module-wide, so reset them around every test."""
        crc.configure_site_rules({})
        yield
        crc.configure_site_rules({})

    def test_no_site_rules_by_default(self):
        assert risk_reading.SITE_RULES == []
        risk, _ = crc.classify_bash("cp out.csv //fileserver-01/data/")
        assert risk < Risk.HIGH

    def test_named_host_in_a_command_is_high(self):
        crc.configure_site_rules({"sensitive_hosts": ["db-prod-01"]})
        risk, rules = crc.classify_bash('sqlcmd -S db-prod-01 -Q "SELECT 1"')
        assert risk == Risk.HIGH
        assert "sensitive-host" in rules

    def test_named_host_in_a_path_is_high(self):
        crc.configure_site_rules({"sensitive_hosts": ["fileserver-01"]})
        risk, rules = crc.classify_path("//fileserver-01/shared/Report.py")
        assert risk == Risk.HIGH
        assert "sensitive-host" in rules

    def test_matches_either_path_separator(self):
        crc.configure_site_rules({"sensitive_hosts": ["fileserver-01"]})
        for path in ("//fileserver-01/x", "\\\\fileserver-01\\x"):
            assert crc.classify_path(path)[0] == Risk.HIGH, path

    def test_matching_is_case_insensitive(self):
        crc.configure_site_rules({"sensitive_hosts": ["db-prod-01"]})
        assert crc.classify_bash("ping DB-PROD-01")[0] == Risk.HIGH

    def test_host_named_in_file_content_is_high(self):
        crc.configure_site_rules({"sensitive_hosts": ["db-prod-01"]})
        result = crc.classify({"tool_name": "Write",
                               "tool_input": {"file_path": "notes.md",
                                              "content": "connect to db-prod-01"}})
        assert result["risk"] == Risk.HIGH
        assert "sensitive-host" in result["rules"]

    def test_hostnames_are_matched_literally_not_as_regex(self):
        """A dotted hostname must not behave as a wildcard pattern."""
        crc.configure_site_rules({"sensitive_hosts": ["db.prod.example"]})
        assert crc.classify_bash("ping db.prod.example")[0] == Risk.HIGH
        assert crc.classify_bash("ping dbXprodYexample")[0] < Risk.HIGH

    def test_blank_and_missing_entries_are_ignored(self):
        assert crc.configure_site_rules({"sensitive_hosts": ["", "  ", None]}) == []
        assert crc.configure_site_rules({}) == []
        assert crc.configure_site_rules({"sensitive_hosts": None}) == []

    def test_load_policy_installs_the_rules(self, tmp_path, monkeypatch):
        config = tmp_path / "policy.json"
        config.write_text(json.dumps({"sensitive_hosts": ["db-prod-01"]}), encoding="utf-8")
        monkeypatch.setenv("CLAUDE_RISK_CONFIG", str(config))
        crc.load_policy()
        assert crc.classify_bash("ping db-prod-01")[0] == Risk.HIGH


@pytest.mark.private_layout
class TestEveryCommittingScriptSaysWhoItIs:
    """CLAUDE.md constraint 5: commits made by scripts are the project's.
    sync-helper.sh set the identity script-wide; deploy-testflight.sh
    committed "Ship build N" on whatever the machine's git config said,
    which on a fresh clone is a person (2026-09-25 review)."""

    def test_a_script_that_commits_exports_the_project_identity(self):
        # The public helper ships neither script that commits; the sync runs
        # this suite in that layout (and refused 1.1.22 until this skip).
        if not os.path.isfile(os.path.join(_ROOT, "sync-helper.sh")):
            pytest.skip("no committing scripts in this layout")
        scripts = glob.glob(os.path.join(_ROOT, "*.sh")) + glob.glob(
            os.path.join(_ROOT, "WatchApp", "*.sh"))
        committing = []
        for path in scripts:
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
            # A tag records its tagger the way a commit records its committer.
            if re.search(r"\bgit\b[^\n]*\b(commit|tag -s)\b", text):
                committing.append(path)
                assert re.search(r'^export GIT_AUTHOR_NAME="Tapproval"', text, re.M), path
                assert "GIT_COMMITTER_EMAIL" in text, path
        assert len(committing) >= 2, committing


@pytest.mark.private_layout
class TestSyncHelperFlags:
    def test_a_dry_run_is_a_dry_run_whatever_the_order(self):
        path = os.path.join(_ROOT, "sync-helper.sh")
        if not os.path.isfile(path):
            pytest.skip("no sync script in this layout")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        assert '"${1:-}" = "--check"' not in text, "flags read by position again"
        assert "--check) CHECK=1" in text and "--anyway) ANYWAY=1" in text


@pytest.mark.private_layout
class TestThePublicRepoCarriesNoWebsite:
    """The website moved to Lovable (#1428) and the public repository's
    docs/ copy, still built by GitHub Pages, was retired on 2026-12-02. The
    README's pictures are all that goes over, into img/; before that,
    the whole of helper/docs went over, and once a gitignored .env with it
    (2026-10-19 review). The copy block itself runs here."""

    def _block(self):
        with open(os.path.join(_ROOT, "sync-helper.sh"), encoding="utf-8") as handle:
            script = handle.read()
        block = script[script.index('rm -rf "$dest/docs"'):]
        return block[:block.index('"$dest/img/"') + len('"$dest/img/"')]

    def test_only_the_readmes_pictures_go_over(self, tmp_path):
        repo = tmp_path / "repo"
        img = repo / "helper" / "docs" / "img"
        img.mkdir(parents=True)
        for name in ("tapproval-demo.gif", "how-it-fits.svg", "app-store-qr.svg", "card.png"):
            (img / name).write_text(name)
        (repo / "helper" / "docs" / "index.html").write_text("old site")
        (repo / "helper" / "docs" / ".env").write_text("SECRET=1")
        clone = tmp_path / "clone"
        (clone / "docs").mkdir(parents=True)
        (clone / "docs" / "index.html").write_text("published before")
        subprocess.run(["bash", "-c", "set -euo pipefail\ndest=%s\n%s"
                        % (shlex.quote(str(clone)), self._block())],
                       cwd=str(repo), check=True, capture_output=True)
        assert not (clone / "docs").exists(), "the retired docs/ is still published"
        assert sorted(os.listdir(clone / "img")) == ["app-store-qr.svg", "how-it-fits.svg",
                                                      "tapproval-demo.gif"]

    def test_every_picture_the_readme_shows_is_published(self):
        with open(os.path.join(_ROOT, "helper", "README.md"), encoding="utf-8") as handle:
            readme = handle.read()
        shown = re.findall(r'src="([^"]+)"', readme)
        assert shown and "docs/" not in " ".join(shown)
        block = self._block()
        for src in shown:
            assert src.startswith("img/"), src
            assert "helper/docs/" + src in block, src
            assert os.path.isfile(os.path.join(_ROOT, "helper", "docs", src)), src

    def test_the_public_page_wears_violet_not_the_old_orange(self):
        """App Review read the warm orange as another company's (4.1,
        2026-12-23). The badge and the diagram kept it until 2026-12-30."""
        readme = os.path.join(_ROOT, "helper", "README.md")
        with open(readme, encoding="utf-8") as handle:
            texts = {"README.md": handle.read()}
        for src in re.findall(r'src="(img/[^"]+\.svg)"', texts["README.md"]):
            with open(os.path.join(_ROOT, "helper", "docs", src), encoding="utf-8") as handle:
                texts[src] = handle.read()
        assert "img/how-it-fits.svg" in texts
        for name, text in texts.items():
            for old in ("d97757", "b4532f", "fbeee8"):
                assert old not in text.lower(), "%s still has #%s" % (name, old)


@pytest.mark.private_layout
def test_the_readme_names_what_the_computer_may_ask_before_the_watch_step():
    """A newcomer stopped by a macOS box has nowhere to look (device check,
    2026-12-10, #1743): the README names each box and what to do, after
    step 2 and before the watch step, as the website's setup page does."""
    with open(os.path.join(_ROOT, "helper", "README.md"), encoding="utf-8") as handle:
        readme = handle.read()
    asks = readme.index("**If your computer asks:**")
    assert readme.index("**2. On your computer") < asks < readme.index("**3. On your watch")
    for box in ("Install the command line developer tools?",
                "Background Items Added: Tapproval",
                "Accept incoming network connections?"):
        assert asks < readme.index(box) < readme.index("**3. On your watch"), box

class TestTheSyncPublishesOnlyMain:
    """sync-helper.sh copied the working tree, so an uncommitted edit or an
    unmerged branch reached every user as it sat on disk (2026-10-05
    review). Run for real in a throwaway clone; GitHub is rewritten to a
    path that does not exist, so nothing leaves this machine."""

    def _clone(self, tmp_path):
        import subprocess as sp
        script = os.path.join(_ROOT, "sync-helper.sh")
        if not os.path.isfile(script):
            pytest.skip("sync-helper.sh lives in the product repo only")
        origin = tmp_path / "origin"
        origin.mkdir()
        env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null",
                   GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
        def run(*a, cwd):
            return sp.run(a, cwd=cwd, env=env, capture_output=True, text=True, check=True)
        run("git", "init", "-q", "-b", "main", cwd=origin)
        (origin / "sync-helper.sh").write_text(open(script, encoding="utf-8").read())
        (origin / "a.txt").write_text("a\n")
        run("git", "add", ".", cwd=origin)
        run("git", "commit", "-q", "-m", "one", cwd=origin)
        work = tmp_path / "work"
        run("git", "clone", "-q", str(origin), str(work), cwd=tmp_path)
        return work, env, run

    @staticmethod
    def _sync(work, env, *flags):
        import subprocess as sp
        env = dict(env, GIT_CONFIG_COUNT="1",
                   GIT_CONFIG_KEY_0="url./nonexistent/.insteadOf",
                   GIT_CONFIG_VALUE_0="https://github.com/")
        return sp.run(["bash", str(work / "sync-helper.sh"), "--check", *flags],
                      cwd=work, env=env, capture_output=True, text=True, timeout=60)

    def test_an_uncommitted_edit_is_refused(self, tmp_path):
        work, env, _run = self._clone(tmp_path)
        (work / "a.txt").write_text("edited\n")
        done = self._sync(work, env)
        assert done.returncode == 1 and "not committed" in done.stderr

    def test_anyway_does_not_cover_a_dirty_tree(self, tmp_path):
        work, env, _run = self._clone(tmp_path)
        (work / "new.py").write_text("x = 1\n")
        done = self._sync(work, env, "--anyway")
        assert done.returncode == 1 and "not committed" in done.stderr

    def test_a_commit_main_does_not_have_is_refused(self, tmp_path):
        work, env, run = self._clone(tmp_path)
        (work / "b.txt").write_text("b\n")
        run("git", "add", ".", cwd=work)
        run("git", "commit", "-q", "-m", "unmerged", cwd=work)
        done = self._sync(work, env)
        assert done.returncode == 1 and "1 ahead" in done.stderr

    def test_a_clean_main_passes_the_gate(self, tmp_path):
        work, env, _run = self._clone(tmp_path)
        done = self._sync(work, env)
        # Past the gate it goes on to clone the public repo, which the
        # rewrite above sends nowhere: a failure, but not this one.
        assert "not committed" not in done.stderr and "is not main" not in done.stderr
        assert "nonexistent" in done.stderr or "fatal" in done.stderr


@pytest.mark.private_layout
class TestEveryPublicWorkflowIsPublished:
    """sync-helper.sh copies workflows by name, one line each. A workflow
    added under helper/.github/workflows without its line is tested here,
    reviewed here, and never runs anywhere — the release attestation would
    have been exactly that."""

    def test_the_sync_copies_every_workflow_under_helper(self):
        script = os.path.join(_ROOT, "sync-helper.sh")
        if not os.path.exists(script):
            pytest.skip("sync-helper.sh lives in the product repo only")
        with open(script, encoding="utf-8") as handle:
            text = handle.read()
        folder = os.path.join(_ROOT, "helper", ".github", "workflows")
        missing = [name for name in sorted(os.listdir(folder))
                   if "helper/.github/workflows/%s" % name not in text]
        assert missing == []


@pytest.mark.private_layout
class TestEveryCommunityFileIsPublished:
    """sync-helper.sh copies by name, one line each. The contributing guide,
    the code of conduct and the issue forms are what GitHub reads as a
    looked-after project (2026-12-02); one added under helper/ without its
    line would be reviewed here and never reach the public repository."""

    def test_the_sync_copies_every_community_file_under_helper(self):
        script = os.path.join(_ROOT, "sync-helper.sh")
        if not os.path.exists(script):
            pytest.skip("sync-helper.sh lives in the product repo only")
        with open(script, encoding="utf-8") as handle:
            text = handle.read()
        forms = os.path.join(_ROOT, "helper", ".github", "ISSUE_TEMPLATE")
        wanted = ["helper/CONTRIBUTING.md", "helper/CODE_OF_CONDUCT.md"]
        wanted += ["helper/.github/ISSUE_TEMPLATE/%s" % name for name in sorted(os.listdir(forms))]
        missing = [name for name in wanted if name not in text]
        assert missing == []

    def test_every_issue_form_link_is_a_web_address(self):
        """GitHub's issue chooser takes web addresses only; a mailto link
        breaks the whole config file, and with it every contact link."""
        path = os.path.join(_ROOT, "helper", ".github", "ISSUE_TEMPLATE", "config.yml")
        with open(path, encoding="utf-8") as handle:
            urls = re.findall(r"^\s*url:\s*(\S+)", handle.read(), re.M)
        assert urls and all(url.startswith("https://") for url in urls)


@pytest.mark.private_layout
class TestTheIssueWaitingWorkflowClosesOnlyWhatItShould:
    """issue-waiting.yml closes issues on the public helper (the owner,
    2026-12-01). It may close only issues carrying one of the two waiting
    labels, never a pull request, and it may write nothing but issues."""

    @staticmethod
    def _text():
        with open(os.path.join(_ROOT, "helper", ".github", "workflows", "issue-waiting.yml"),
                  encoding="utf-8") as handle:
            return handle.read()

    def test_every_closing_step_is_held_to_one_waiting_label(self):
        text = self._text()
        steps = text.split("- uses: actions/stale@")[1:]
        assert len(steps) == 2
        labels = sorted(re.search(r'only-issue-labels: "([^"]+)"', s).group(1) for s in steps)
        assert labels == ["needs info", "solved: please confirm"]
        for step in steps:
            assert "days-before-pr-stale: -1" in step and "days-before-pr-close: -1" in step
            assert "days-before-issue-stale: 14" in step and "days-before-issue-close: 7" in step

    def test_no_label_name_has_a_comma(self):
        # actions/stale and gh both read a comma as "and another label":
        # "solved, please confirm" became "solved" AND "please confirm",
        # which no issue carries, and GitHub refused it besides (2026-12-01).
        text = self._text()
        names = re.findall(r'(?:only-issue-labels|stale-issue-label): "([^"]+)"', text)
        names += re.findall(r'"([^"]+)"', re.search(r"for label in (.+); do", text).group(1))
        assert len(names) >= 5 and not [n for n in names if "," in n]

    def test_it_writes_issues_and_nothing_else_with_pinned_actions(self):
        text = self._text()
        permissions = re.search(r"^permissions:\n((?:  .*\n)+)", text, re.M).group(1)
        assert permissions.strip() == "issues: write"
        for used in re.findall(r"uses: (\S+)", text):
            assert re.match(r"[\w-]+/[\w-]+@[0-9a-f]{40}$", used), used

    def test_only_the_person_who_opened_it_takes_the_labels_off(self):
        text = self._text()
        assert "github.event.comment.user.login == github.event.issue.user.login" in text
        assert "!github.event.issue.pull_request" in text


class TestTheSyncScriptSaysWhatItDidAndDidNot:
    """`sync-helper.sh` publishes to the public repo. Two of the things it
    said about itself were wrong on 2026-09-17, in the same way: a
    sentence nobody had checked.

    Its version refusal named two files to bump. Four carry the number,
    and someone who followed the message literally left marketplace.json
    behind — the suite caught that one, but only after the message had
    been believed.

    Its personal-identifier gate reads a gitignored file and skipped
    itself when that file was absent, printing nothing. Every machine but
    the owner's is such a machine, so a sync that checked nothing looked
    exactly like a sync that checked everything. The privacy renderer a
    few lines above already announces its own absence; this holds the gate
    to the same standard."""

    # Every file that carries the helper's version. The refusal message is
    # checked against this list, so a fifth carrier added here fails until
    # the message names it too.
    CARRIERS = (
        "ClaudeRiskClassifier.py",
        "WatchApp/Tapproval/RelayModel.swift",
        "helper/.claude-plugin/plugin.json",
        "helper/.claude-plugin/marketplace.json",
    )

    def _script(self):
        """Absent in the public layout: sync-helper.sh is what publishes to
        that repo, not something it ships. The sync runs this suite in the
        layout it produces, and caught the first version of these tests
        failing there — which is the whole reason that step exists."""
        path = os.path.join(_ROOT, "sync-helper.sh")
        if not os.path.isfile(path):
            pytest.skip("no sync script in this layout")
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    def _gate(self, script):
        """The identifier gate, from its filename to the fi that ends it."""
        gate = script[script.index('FORBIDDEN="'):]
        return gate[:gate.index("\n  fi")]

    @pytest.mark.private_layout
    def test_every_carrier_really_holds_the_version(self):
        """The list is only worth checking a message against if it is
        itself true."""
        for rel in self.CARRIERS:
            path = os.path.join(_ROOT, rel)
            if not os.path.isfile(path):
                pytest.skip("not the product layout: %s" % rel)
            with open(path, encoding="utf-8") as handle:
                assert crc.__version__ in handle.read(), (
                    "%s does not carry %s" % (rel, crc.__version__))

    def _refusal(self, script):
        """The version refusal alone, not the whole script.

        Scoped deliberately: every one of these paths also appears in a
        `cp` line further up, so a search of the file passes whether or
        not the message says anything. The first version of this test did
        exactly that and would have let the old message through."""
        start = script.index("the helper's sources changed")
        return script[start:script.index("exit 1", start)]

    @pytest.mark.private_layout
    def test_the_version_refusal_names_every_file_that_carries_it(self):
        refusal = self._refusal(self._script())
        missing = [rel for rel in self.CARRIERS if rel not in refusal]
        assert not missing, (
            "sync-helper.sh tells the operator which files to bump and does "
            "not name: %s. A message that names some of them is how "
            "marketplace.json was left behind." % (missing,))

    @pytest.mark.private_layout
    def test_the_script_refuses_to_publish_a_version_backwards(self):
        """The gate above asks only whether the number changed. It cannot
        see a number that changed downwards, and on 2026-09-17 the public
        repo really was a version ahead of the product repo's main, so a
        sync from main would have published 1.1.6 over 1.1.7 in silence."""
        script = self._script()
        assert "sort -V" in script, (
            "nothing compares the two versions by order, so a downgrade "
            "reads the same as an upgrade")
        assert "older than the one already there" in script

    @pytest.mark.parametrize("local,published,refuses", [
        ("1.1.6", "1.1.7", True),    # the live case on 2026-09-17
        ("1.1.7", "1.1.6", False),   # the ordinary one
        ("1.1.6", "1.1.6", False),   # unchanged: the other gate's business
        ("1.1.9", "1.1.10", True),   # 10 > 9, which a string compare denies
        ("1.2.0", "1.1.99", False),
    ])
    def test_the_comparison_orders_versions_as_numbers_not_text(
            self, local, published, refuses):
        """Run the script's own condition. Sorting these as strings puts
        1.1.10 before 1.1.9, which would wave through exactly the case the
        gate exists for."""
        condition = (
            '[ "$1" != "$2" ] && '
            '[ "$(printf \'%s\\n%s\\n\' "$1" "$2" | sort -V | head -1)" = "$1" ]')
        done = subprocess.run([_BASH, "-c", condition, "bash", local, published])
        assert (done.returncode == 0) is refuses, (
            "%s over %s: expected refuses=%s" % (local, published, refuses))

    @pytest.mark.private_layout
    def test_the_identifier_gate_says_so_when_it_does_not_run(self):
        """The else is the whole point: without it the gate is silent
        exactly when it is inert."""
        gate = self._gate(self._script())
        assert "else" in gate, "the identifier gate has no else: it skips in silence"
        assert [line for line in gate.splitlines()
                if ">&2" in line and "did NOT run" in line], (
            "the skip must say on stderr that it did not run")

    @pytest.mark.private_layout
    def test_the_refusal_is_read_apart_from_the_cp_lines_above_it(self):
        """Prove the scoping matters: the whole file mentions every
        carrier even when the message names none of them."""
        script = self._script()
        assert all(rel in script for rel in self.CARRIERS)
        refusal = self._refusal(script)
        assert len(refusal) < len(script) / 2, (
            "the refusal should be a few lines, not most of the script")

    def test_the_guard_catches_a_gate_that_skips_in_silence(self):
        """Prove it can fail, against the gate as it stood while inert."""
        was = ('FORBIDDEN=".private/forbidden-strings.txt"\n'
               '  if [ -f "$FORBIDDEN" ]; then\n'
               '    echo "a personal identifier is in a file bound for the '
               'public repo" >&2\n'
               '    exit 1\n'
               '  fi\n')
        gate = was[:was.index("\n  fi")]
        assert "else" not in gate


@pytest.mark.private_layout   # reads README.md and WatchApp/, which the public helper repo does not have
class TestTapprovalIsDescribedOneWay:
    """The owner, 2026-11-11: the store, the site and the documents each
    described Tapproval differently ("approve prompts", "a remote
    control", "answer Claude Code"). One sentence says what it is, and
    every front door carries it."""

    IDENTITY = "a remote control for Claude Code and Codex on your Apple Watch"
    DOES = "Approve what your agent asks, answer its questions, follow it live and send it on, from your wrist"

    def _read(self, *parts):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), *parts), encoding="utf-8") as handle:
            return handle.read()

    @pytest.mark.parametrize("parts", [("helper", "README.md"), ("README.md",),
                                       ("WatchApp", "asc", "asc_write_meta.py")])
    def test_every_front_door_says_what_it_is(self, parts):
        text = " ".join(self._read(*parts).replace(">", " ").split())
        # The store may name no other company's product (guideline 4.1), so
        # its sentence says the kind of tool instead.
        store = parts[-1] == "asc_write_meta.py"
        said = "a remote control for your computer's coding agent, on your Apple Watch" if store else self.IDENTITY
        assert said.lower() in text.lower(), parts

    # Not the store listing since 2026-11-18 (#1433, the owner's call): its
    # visible opening shows the waiting agent with examples instead of
    # repeating this line, which the promotional text above it carries in
    # its own words. It still opens with the identity sentence, held above.
    @pytest.mark.parametrize("parts", [("helper", "README.md"), ("README.md",)])
    def test_and_what_it_does_in_the_same_words(self, parts):
        text = " ".join(self._read(*parts).replace(">", " ").split())
        assert self.DOES.lower() in text.lower(), parts

    def test_the_old_one_job_lines_are_gone(self):
        assert "Answer Claude Code from your Apple Watch — one tap" not in self._read("README.md")


class TestTheSharePictureSaysWhatTheHomePageSays:
    """The picture a shared link shows (og:image) said "Claude Code asks"
    and "Free beta on TestFlight" until 2026-11-12, months after the home
    page had moved on, because it had no source: nobody could see its
    words change. Its source is design/exposure/share-card.html, and its
    words are the home page's."""

    def _read(self, *parts):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), *parts), encoding="utf-8") as handle:
            return handle.read()

    @pytest.mark.private_layout
    def test_it_names_both_agents_and_no_beta(self):
        card = self._read("design", "exposure", "share-card.html")
        assert "Claude Code and Codex" in card
        assert "TestFlight" not in card and "beta" not in card.lower()


@pytest.mark.private_layout
class TestTheSiteMapMatchesTheSite:
    """The release renders two of the website's pages here, and their dates
    go into the site's sitemap (sync-site.sh merges them). An entry with no
    page here would date nothing; a page with no entry would never move its
    date. The site's own pages and sitemap live in its repository, with
    its own tests (the copy here was retired on 2026-12-02)."""

    DOCS = os.path.join(HELPER_DIR, "docs")
    SITE = "https://tapproval.thoughtfulsteward.org/"

    def _pages(self):
        return sorted(os.path.basename(p)
                      for p in glob.glob(os.path.join(self.DOCS, "*.html")))

    def _sitemap(self):
        with open(os.path.join(self.DOCS, "sitemap.xml"),
                  encoding="utf-8") as handle:
            locs = re.findall(r"<loc>([^<]+)</loc>", handle.read())
        return sorted("index.html" if loc == self.SITE
                      else loc[len(self.SITE):] for loc in locs)

    def test_every_page_is_in_the_sitemap_and_every_entry_is_a_page(self):
        assert self._pages() == self._sitemap()


@pytest.mark.private_layout
class TestTheSitemapDatesFollowThePages:
    """Hand-kept lastmod dates fell behind: on 2026-10-29 five of eight
    were older than their pages, so search engines were told nothing had
    moved. render-sitemap.py derives them from git when the site syncs."""

    SITE = "https://tapproval.thoughtfulsteward.org/"

    @pytest.fixture
    def sitemap(self):
        path = os.path.join(_ROOT, "render-sitemap.py")
        if not os.path.exists(path):
            pytest.skip("render-sitemap.py lives in the product repo only")
        spec = importlib.util.spec_from_file_location("render_sitemap", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def _repo(self, tmp_path, day):
        repo = tmp_path / "repo"
        (repo / "helper" / "docs").mkdir(parents=True)
        (repo / "helper" / "docs" / "index.html").write_text("home")
        (repo / "helper" / "docs" / "guide.html").write_text("guide")
        stamp = "%sT12:00:00" % day
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid",
                   GIT_AUTHOR_DATE=stamp, GIT_COMMITTER_DATE=stamp)
        for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "pages"]):
            subprocess.run(["git", "-C", str(repo)] + args, env=env, check=True,
                           capture_output=True)
        return repo

    def _xml(self, *entries):
        return "".join("<url><loc>%s%s</loc><lastmod>%s</lastmod></url>\n"
                       % (self.SITE, loc, day) for loc, day in entries)

    def test_a_stale_date_takes_the_pages_last_commit(self, sitemap, tmp_path):
        repo = self._repo(tmp_path, "2026-10-20")
        xml = self._xml(("", "2026-10-01"), ("guide.html", "2026-10-01"))
        def day_of(page):
            return sitemap.changed_on(page, root=str(repo))
        assert sitemap.refresh(xml, day_of) == self._xml(
            ("", "2026-10-20"), ("guide.html", "2026-10-20"))

    def test_a_page_a_renderer_just_rewrote_is_dated_today(self, sitemap, tmp_path):
        repo = self._repo(tmp_path, "2026-10-20")
        (repo / "helper" / "docs" / "guide.html").write_text("guide, re-rendered")
        import datetime as _dt
        today = _dt.date(2026, 10, 29)
        assert sitemap.changed_on("guide.html", root=str(repo), today=today) == "2026-10-29"
        assert sitemap.changed_on("index.html", root=str(repo), today=today) == "2026-10-20"

    def test_without_git_every_date_stays(self, sitemap, tmp_path):
        xml = self._xml(("", "2026-10-01"))
        def day_of(page):
            return sitemap.changed_on(page, root=str(tmp_path))
        assert sitemap.refresh(xml, day_of) == xml

    def test_the_sync_runs_it_before_the_site_is_copied(self):
        path = os.path.join(_ROOT, "sync-helper.sh")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        assert text.index("python3 render-sitemap.py") < text.index('copy_public_tree "$CLONE"\n')

    def test_the_site_keeps_its_own_pages_and_only_dates_move_forward(self, sitemap):
        # The site's /setup.html is unknown here; copying ours over the
        # site's sitemap dropped it (2026-12-01).
        site = self._xml(("", "2026-11-30"), ("setup.html", "2026-12-01"),
                         ("changelog.html", "2026-11-20"), ("privacy.html", "2026-11-29"))
        ours = self._xml(("", "2026-11-01"), ("changelog.html", "2026-12-01"),
                         ("privacy.html", "2026-11-29"), ("gone.html", "2026-12-01"))
        assert sitemap.merge(site, ours) == self._xml(
            ("", "2026-11-30"), ("setup.html", "2026-12-01"),
            ("changelog.html", "2026-12-01"), ("privacy.html", "2026-11-29"))

    def test_the_site_sync_merges_rather_than_copies(self):
        with open(os.path.join(_ROOT, "sync-site.sh"), encoding="utf-8") as handle:
            text = handle.read()
        assert 'render-sitemap.py --into "$SITE/public/sitemap.xml"' in text
        assert "sitemap.xml\" \"$SITE" not in text and 'cp helper/docs/sitemap.xml' not in text

    def test_the_dates_are_set_on_the_committed_sitemap(self, sitemap, tmp_path):
        # The sync tolerates this file uncommitted, because a --check
        # rewrites it; an uncommitted entry must not ride along.
        repo = self._repo(tmp_path, "2026-10-20")
        (repo / "helper" / "docs" / "sitemap.xml").write_text(self._xml(("", "2026-10-01")))
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c",
                        "user.email=t@example.invalid", "commit", "-q", "-m", "map"],
                       check=True, capture_output=True)
        (repo / "helper" / "docs" / "sitemap.xml").write_text(
            self._xml(("", "2026-10-01"), ("stray.html", "2026-10-01")))
        assert sitemap.committed(str(repo)) == self._xml(("", "2026-10-01"))
        assert sitemap.committed(str(tmp_path)) is None


@pytest.mark.private_layout
class TestIndexNowIsToldWhatChanged:
    """After a sync, ping-indexnow.py tells Bing and the other IndexNow
    engines which pages the push changed. The engines trust the message
    only if the key file at the site root holds its own name, and the sync
    must not stop when the doorbell is not heard: the site is already out."""

    @pytest.fixture
    def ping(self):
        path = os.path.join(_ROOT, "ping-indexnow.py")
        if not os.path.exists(path):
            pytest.skip("ping-indexnow.py lives in the product repo only")
        spec = importlib.util.spec_from_file_location("ping_indexnow", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_the_site_carries_one_key_file_holding_its_own_name(self, ping):
        docs = os.path.join(HELPER_DIR, "docs")
        keys = [n for n in os.listdir(docs) if ping.KEY_FILE.match(n)]
        assert len(keys) == 1
        assert ping.key(docs) == keys[0][:-4]

    def test_only_pages_and_llms_txt_are_announced(self, ping):
        changed = ["docs/index.html", "docs/compare.html", "docs/sitemap.xml",
                   "docs/llms.txt", "docs/0123456789abcdef0123456789abcdef.txt",
                   "docs/img/icon.png"]
        assert ping.urls_for(changed) == [ping.SITE, ping.SITE + "compare.html",
                                          ping.SITE + "llms.txt"]

    def test_the_message_names_the_key_where_the_engines_can_check_it(self, ping, tmp_path):
        (tmp_path / "abcdef0123456789abcdef0123456789.txt").write_text(
            "abcdef0123456789abcdef0123456789")
        sent = []
        def send(body):
            sent.append(body)
            return 200
        assert ping.main(["docs/compare.html"], send=send, docs=str(tmp_path)) == 0
        assert sent == [{"host": ping.HOST, "key": "abcdef0123456789abcdef0123456789",
                         "keyLocation": ping.SITE + "abcdef0123456789abcdef0123456789.txt",
                         "urlList": [ping.SITE + "compare.html"]}]

    def test_nothing_is_sent_without_a_changed_page_or_a_valid_key(self, ping, tmp_path):
        (tmp_path / "abcdef0123456789abcdef0123456789.txt").write_text("someone else's")
        sent = []
        assert ping.main(["docs/sitemap.xml"], send=sent.append, docs=str(tmp_path)) == 0
        assert ping.main(["docs/index.html"], send=sent.append, docs=str(tmp_path)) == 0
        assert sent == []

    def test_an_unreachable_service_never_fails_the_sync(self, ping, tmp_path):
        import urllib.error
        (tmp_path / "abcdef0123456789abcdef0123456789.txt").write_text(
            "abcdef0123456789abcdef0123456789")
        def down(body):
            raise urllib.error.URLError("offline")
        assert ping.main(["docs/index.html"], send=down, docs=str(tmp_path)) == 0

    def test_the_sync_rings_only_after_the_push_to_main(self):
        path = os.path.join(_ROOT, "sync-helper.sh")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        ring = text.index("python3 ping-indexnow.py")
        assert text.index('git -C "$CLONE" push -q origin main') < ring
        assert text.index("--check: nothing pushed") < ring
        assert text.index('push -q --force origin "HEAD:refs/heads/$BRANCH"') < ring
        assert text[ring:].split("\n", 1)[0].endswith("|| true")

    def test_a_check_leaves_nothing_the_real_sync_refuses(self):
        # --check runs the renderers, which rewrite these three; the sync
        # that follows refused the rewritten sitemap on 2026-10-30.
        path = os.path.join(_ROOT, "sync-helper.sh")
        with open(path, encoding="utf-8") as handle:
            dirty = handle.read().split("DIRTY=$(", 1)[1].split(")\n", 1)[0]
        for page in ("privacy.html", "changelog.html", "sitemap.xml"):
            assert "':!helper/docs/%s'" % page in dirty


@pytest.mark.private_layout
class TestTheChangelogPageNeverGoesBlank:
    """render-changelog.py fetches the releases with gh. When that fails —
    offline, logged out, rate-limited — the page it already has must stay:
    an empty changelog tells a stranger the project stopped."""

    SCRIPT = os.path.join(_ROOT, "render-changelog.py")

    def _run(self, tmp_path, gh_body):
        if not os.path.exists(self.SCRIPT):
            pytest.skip("render-changelog.py lives in the product repo only")
        fake = tmp_path / "bin"
        fake.mkdir()
        gh = fake / "gh"
        gh.write_text("#!/bin/sh\n" + gh_body)
        gh.chmod(0o755)
        root = tmp_path / "repo"
        (root / "helper" / "docs").mkdir(parents=True)
        shutil.copy(self.SCRIPT, root / "render-changelog.py")
        shutil.copy(os.path.join(_ROOT, "render_page.py"), root / "render_page.py")
        page = root / "helper" / "docs" / "changelog.html"
        page.write_text("the page we had")
        env = dict(os.environ, PATH="%s:%s" % (fake, os.environ["PATH"]))
        result = subprocess.run(
            [sys.executable, str(root / "render-changelog.py")],
            capture_output=True, text=True, env=env)
        return result, page.read_text()

    def test_a_failing_gh_leaves_the_page_and_says_so(self, tmp_path):
        result, page = self._run(tmp_path, "echo 'HTTP 401' >&2; exit 1\n")
        assert result.returncode == 3, "its own status: the syncs must not publish this page"
        assert page == "the page we had"
        assert "NOT re-rendered" in result.stderr

    def test_every_page_of_releases_is_read(self, tmp_path):
        """54 releases today, one page of 100 asked for: release 101 fell
        off the page the intro promises holds every one (2026-10-25
        review). gh pages for us and wraps the pages in one list."""
        two_pages = ('[[{"tag_name":"v2","published_at":"2026-02-01","html_url":"u","body":"b"}],'
                     '[{"tag_name":"v1","published_at":"2026-01-01","html_url":"u","body":"a"}]]')
        result, page = self._run(
            tmp_path, 'case "$*" in *--paginate*--slurp*) echo \'%s\';; *) echo "[]";; esac\n'
            % two_pages)
        if "uvx" in result.stderr and "NOT re-rendered" in result.stderr:
            pytest.skip("uvx is not on this machine")
        assert "wrote" in result.stdout and "(2 releases)" in result.stdout, result
        assert "v2" in page and "v1" in page

    def test_no_releases_leaves_the_page_and_says_so(self, tmp_path):
        result, page = self._run(tmp_path, "echo '[]'\n")
        assert result.returncode == 3
        assert page == "the page we had"
        assert "NOT re-rendered" in result.stderr

    @pytest.mark.parametrize("failure", [
        subprocess.CalledProcessError(1, ["gh"]), OSError("no gh here"),
        ValueError("not a list")])
    def test_a_page_that_was_not_rendered_is_its_own_status(self, tmp_path, monkeypatch,
                                                            capsys, failure):
        """It answered 0, so the sync went on and wrote the committed page,
        which is not the published one and ends sixteen releases back, into
        the website (review 2026-12-19). 3 says "the page is not this
        run's": the syncs leave the changelog out on it."""
        if not os.path.exists(self.SCRIPT):
            pytest.skip("render-changelog.py lives in the product repo only")
        spec = importlib.util.spec_from_file_location("render_changelog_status", self.SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        out = tmp_path / "changelog.html"
        out.write_text("the page we had")
        monkeypatch.setattr(module, "OUT", str(out))

        def fails():
            raise failure
        monkeypatch.setattr(module, "fetch_releases", fails)
        assert module.NOT_RENDERED == 3
        assert module.main() == 3
        assert out.read_text() == "the page we had"
        assert "NOT re-rendered" in capsys.readouterr().err


@pytest.mark.private_layout
class TestTheChangelogCarriesNoHtml:
    """A blocklist of active tags missed `<base href>` and an encoded
    `javascript&colon;`. The release notes carry no HTML at all, so any
    tag outside code refuses the render (2026-10-24 review)."""

    @pytest.fixture
    def changelog(self):
        path = os.path.join(_ROOT, "render-changelog.py")
        if not os.path.exists(path):
            pytest.skip("render-changelog.py lives in the product repo only")
        spec = importlib.util.spec_from_file_location("render_changelog", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    @pytest.mark.parametrize("body", [
        '<a href="javascript&colon;alert(1)">x</a>',
        '<a href="&#106;avascript:alert(1)">x</a>',
        '<base href="https://evil.example/">',
        "<img src=x onerror=alert(1)>",
        "<script>alert(1)</script>",
        "[x](javascript:alert(1))",
        # 2026-10-25 whole-repository review: Python-Markdown keeps an
        # entity inside href and the browser decodes it there, so each of
        # these rendered as a live script link on the project's domain.
        "[x](javascript&colon;alert(1))",
        "[x](&#106;avascript:alert(1))",
        "[x](JAVASCRIPT&#58;alert(1))",
        "[x](java\tscript:alert(1))",
        "[x](data:text/html;base64,PHNjcmlwdD4=)",
        "[x](vbscript:msgbox(1))",
        "[x](&#x6A;avascript:alert(1))",
        # 2026-10-26 review: a reference-style link carried its target on a
        # line of its own, where the inline check never looked.
        "[x][1]\n\n[1]: data:text/html,hi",
        "[x][a]\n\n  [a]: <data:text/html,hi>",
        "[x][a]\n\n[a]: file:///etc/passwd \"title\"",
        # 2026-12-20 review: two stray backticks, paragraphs apart, took
        # everything between them out of the judging; Markdown renders it.
        "one ` stray\n\n<script>alert(1)</script>\n\nanother ` stray",
        "one ` stray\n\n[x](data:text/html,hi)\n\nanother ` stray",
        "a `` b\n \t\n<img src=x onerror=alert(1)>\n\nc `` d",
    ])
    def test_any_html_refuses_the_render(self, changelog, body):
        assert changelog.unsafe_release([{"tag_name": "v1", "body": body}]) == "v1"

    @pytest.mark.parametrize("body", [
        "Run `a < b` and `x <tag> y`.", "A span over\ntwo `lines <of>\nprose` is still code.",
        "```\n<b>fenced</b>\n\nwith a blank line\n```"])
    def test_code_that_names_a_tag_is_still_only_code(self, changelog, body):
        assert changelog.unsafe_release([{"tag_name": "v1", "body": body}]) is None

    def test_the_rendered_links_carry_only_web_schemes(self, changelog):
        """What the filter lets through must render to http(s), mailto or a
        relative href — checked on the real renderer, not the regex."""
        notes = ("See [the guide](https://example.test/guide) and "
                 "[write](mailto:tapproval@thoughtfulsteward.org) or "
                 "[the security page](security.html); AT&T and `a < b`.")
        assert changelog.unsafe_release([{"tag_name": "v1", "body": notes}]) is None
        try:
            out = changelog.render_page.markdown(notes)
        except OSError:
            pytest.skip("uvx is not on this machine")
        for dest in re.findall(r'href="([^"]*)"', out):
            assert re.match(r"^(https?:|mailto:|[\w./#-]+$)", dest), dest

    @pytest.mark.parametrize("body", [
        "- Fixed the `/t/<secret>` route\n- **Faster** cards",
        "```\n<html> in a code block\n```",
        "Use `a < b` and 3 > 2.",
        "Metadata: the data: folder moved. AT&amp;T. See [#5](https://x.test/5).",
        "[the guide](apple-watch-claude-code.html) and [top](#top)",
        "[the guide][g]\n\n[g]: https://x.test/guide \"The guide\"",
    ])
    def test_ordinary_notes_render(self, changelog, body):
        assert changelog.unsafe_release([{"tag_name": "v1", "body": body}]) is None


@pytest.mark.private_layout
class TestTheBridgeIsPublishedWithItsHelper:
    """Route B (#378) puts the bridge on every Mac, so its source goes to
    the helper's public repository with the helper that installs it. The
    list in sync-helper.sh is the bridge target's own: a source file added
    to the target and not to the list would ship code nobody can read."""

    def _read(self, *parts):
        path = os.path.join(_ROOT, *parts)
        if not os.path.isfile(path):
            pytest.skip("%s lives in the product repo only" % path)
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    def test_the_published_list_is_the_bridge_targets_sources(self):
        script = self._read("sync-helper.sh")
        listed = re.search(r'^BRIDGE_SOURCES="([^"]*)"', script, re.M).group(1).split()
        project = self._read("WatchApp", "Tapproval.xcodeproj", "project.pbxproj")
        target = re.search(r"/\* TapprovalBridge \*/ = \{\s*isa = PBXNativeTarget;"
                           r"[\s\S]*?(\w+) /\* Sources \*/", project).group(1)
        phase = re.search(r"%s /\* Sources \*/ = \{[\s\S]*?files = \(([\s\S]*?)\);"
                          % target, project).group(1)
        compiled = set(re.findall(r"/\* (\S+\.swift) in Sources \*/", phase))
        assert compiled, "found no sources for the bridge target"
        assert {os.path.basename(p) for p in listed if p.endswith(".swift")} == compiled
        assert "WatchApp/Bridge/Bridge.entitlements" in listed
        for path in listed:
            assert os.path.isfile(os.path.join(_ROOT, path)), path
        assert 'cp $BRIDGE_SOURCES "$dest/bridge/"' in script
        # The signed bridge ships beside its source, and a pin naming a zip
        # the tree does not hold stops the sync instead of shipping a helper
        # that installs nothing.
        copy = script.index('cp "$PINNED_ZIP" "$dest/$PINNED_ZIP"')
        assert script.index('[ ! -f "$PINNED_ZIP" ]') < copy
        assert script.index('cp $BRIDGE_SOURCES "$dest/bridge/"') < copy


class TestTheChangelogIsTheHelpersOwn:
    """The changelog page lists published releases only: drafts and
    prereleases are left out."""

    def test_drafts_and_prereleases_are_left_out(self):
        path = os.path.join(_ROOT, "render-changelog.py")
        if not os.path.isfile(path):
            pytest.skip("render-changelog.py lives in the product repo only")
        sys.path.insert(0, _ROOT)
        try:
            spec = importlib.util.spec_from_file_location("render_changelog", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        finally:
            sys.path.remove(_ROOT)
        kept = mod.published([
            {"tag_name": "v1.1.58", "published_at": "2026-10-17"},
            {"tag_name": "v1.1.59", "published_at": "2026-10-19", "draft": True},
            {"tag_name": "v1.1.57", "published_at": "2026-10-16", "prerelease": True},
            {"tag_name": "v1.1.56", "published_at": "2026-10-15"}])
        assert [r["tag_name"] for r in kept] == ["v1.1.58", "v1.1.56"]


class TestTheSiteHasOnePageFrame:
    """render-privacy.py and render-changelog.py each carried a whole copy
    of the page and their own uvx line (2026-10-10). The frame and the
    pinned markdown now live in render_page.py; a script growing its own
    copy back is the drift this was cut to end."""

    SCRIPTS = ("render-privacy.py", "render-changelog.py")

    def _read(self, name):
        path = os.path.join(_ROOT, name)
        if not os.path.isfile(path):
            pytest.skip("%s lives in the product repo only" % name)
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    @pytest.mark.parametrize("script", SCRIPTS)
    def test_no_renderer_carries_its_own_frame_or_markdown(self, script):
        text = self._read(script)
        assert "<!doctype" not in text.lower() and "</html>" not in text
        assert "uvx" not in re.sub(r'"""[\s\S]*?"""|#[^\n]*', "", text), \
            "markdown is borrowed in render_page.markdown(), once"
        assert "render_page.page(" in text and "render_page.markdown(" in text

    def test_the_title_is_escaped_like_the_rest_of_the_frame(self):
        """Every caller passes a constant today; the frame should not be the
        one place a `<` would pass through unescaped (2026-10-25 review)."""
        self._read("render_page.py")
        spec = importlib.util.spec_from_file_location(
            "render_page", os.path.join(_ROOT, "render_page.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        out = mod.page("A & B <script>", "", "<p>b</p>")
        assert "<title>A &amp; B &lt;script&gt;</title>" in out
        assert "<title>A & B <script>" not in out

    def test_the_frame_wraps_what_it_is_given(self):
        self._read("render_page.py")
        spec = importlib.util.spec_from_file_location(
            "render_page", os.path.join(_ROOT, "render_page.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        out = mod.page("T", '<meta name="x">\n', "<p>body</p>")
        assert out.startswith("<!doctype html>\n") and out.endswith("</html>\n")
        assert "<title>T</title>\n<meta name=\"x\">\n<link rel=\"icon\"" in out
        assert ('<body>\n<main class="policy" id="main" tabindex="-1">\n'
                "<p>body</p>\n</main>\n</body>") in out

    @pytest.mark.parametrize("script", SCRIPTS + ("render_page.py",))
    def test_no_generated_page_draws_its_own_header_or_footer(self, script):
        """The website draws one header and one footer around every page
        (2026-12-02). A generated page that brought its own showed two, and
        its links drifted from the rest: the changelog's nav named pages
        the home page's did not."""
        text = self._read(script)
        for tag in ("<header", "<footer", "<nav", 'class="wrap"'):
            assert tag not in text, "%s writes %s" % (script, tag)



class TestTheChangelogSaysItsStandingWordsOnce:
    """Every release opens with what Tapproval on the computer is and how
    it updates. Repeated under each of 85 releases that was about 4,000 of
    the page's 18,000 words (2026-12-02); the page now says the newest
    release's once, at the top."""

    @pytest.fixture
    def changelog(self):
        path = os.path.join(_ROOT, "render-changelog.py")
        if not os.path.exists(path):
            pytest.skip("render-changelog.py lives in the product repo only")
        spec = importlib.util.spec_from_file_location("render_changelog", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    RELEASES = [
        {"tag_name": "v2", "body":
            "**Tapproval** on your computer is the free part.\r\n\r\n"
            "Already installed? A terminal install updates itself.\r\n\r\n"
            "### Since 1\r\n\r\n- Faster cards."},
        {"tag_name": "v1", "body":
            "**Tapproval Base** is the computer half of Tapproval.\n\n"
            "Already installed? Starting Claude Code once updates it.\n\n"
            "Updates itself within the hour on every computer; nothing to do.\n\n"
            "- Fixed the travel address."},
    ]

    def test_each_release_keeps_only_its_own_news(self, changelog):
        text = changelog.to_markdown(self.RELEASES)
        assert "Faster cards" in text and "Fixed the travel address" in text
        assert "### Since 1" in text
        assert "computer half" not in text and "free part" not in text
        assert "Already installed" not in text and "nothing to do" not in text

    def test_the_newest_releases_standing_words_are_said_once(self, changelog):
        said = changelog.standing_words(self.RELEASES)
        assert said == ("**Tapproval** on your computer is the free part.\n\n"
                        "Already installed? A terminal install updates itself.")
        page = changelog.page("<h2>v2</h2>", "<p>said once</p>")
        assert page.count("<p>said once</p>") == 1
        assert page.index("<h1>Changelog</h1>") < page.index("said once")

    def test_news_that_only_mentions_tapproval_is_kept(self, changelog):
        for news in ("**Tapproval** now shows Codex chats.",
                     "Tapproval Base is faster.",
                     "- Updates itself within the hour, and now says so."):
            assert not changelog.standing(news), news


class TestTheReleaseWritesTheWebsite:
    """The website moved to its own repository, a Lovable project
    (Thoughtful-Steward/tapproval-site, #1428). Its changelog and privacy
    pages are still written by the release: sync-site.sh carries them, and
    the sitemap, over at every sync. Run for real here against a throwaway
    site repository, with bun kept off PATH."""

    IDENTITY = "Tapproval <99010972+marcobelini@users.noreply.github.com>"
    SITEMAP = ("<url><loc>https://tapproval.thoughtfulsteward.org/changelog.html</loc>"
               "<lastmod>%s</lastmod></url>\n")

    @staticmethod
    def _script(name):
        path = os.path.join(_ROOT, name)
        if not os.path.isfile(path):
            pytest.skip("%s lives in the product repo only" % name)
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    def _setup(self, tmp_path):
        env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null",
                   PATH="/usr/bin:/bin", HOME=str(tmp_path))
        def git(cwd, *a):
            return subprocess.run(("git",) + a, cwd=cwd, env=dict(
                env, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid"),
                check=True, capture_output=True, text=True).stdout
        product = tmp_path / "product"
        (product / "helper" / "docs").mkdir(parents=True)
        (product / "sync-site.sh").write_text(self._script("sync-site.sh"))
        (product / "sync-site.sh").chmod(0o755)
        for name in ("render-sitemap.py", "render_page.py"):
            (product / name).write_text(self._script(name))
        for name in ("changelog.html", "privacy.html"):
            (product / "helper" / "docs" / name).write_text("<p>%s one</p>\n" % name)
        (product / "helper" / "docs" / "sitemap.xml").write_text(self.SITEMAP % "2026-12-01")
        git(product, "init", "-q", "-b", "main")
        git(product, "add", "-A")
        git(product, "commit", "-q", "-m", "product")
        work = tmp_path / "site-work"
        (work / "scripts").mkdir(parents=True)
        (work / "src" / "content" / "pages").mkdir(parents=True)
        (work / "public").mkdir()
        # The import script turns a page into a content file; this one
        # writes its arguments and the page, which is all the test needs.
        (work / "scripts" / "import_page.py").write_text(
            "import sys\nprint(sys.argv[1:], open(sys.argv[1]).read())\n")
        (work / "README.md").write_text("site\n")
        (work / "src" / "content" / "pages" / "changelog.ts").write_text("old\n")
        (work / "src" / "content" / "pages" / "privacy.ts").write_text("old\n")
        (work / "public" / "sitemap.xml").write_text(self.SITEMAP % "2026-11-01")
        git(work, "init", "-q", "-b", "main")
        git(work, "add", "-A")
        git(work, "commit", "-q", "-m", "site")
        bare = tmp_path / "site.git"
        git(tmp_path, "clone", "-q", "--bare", str(work), str(bare))
        env["SITE_REPO"] = str(bare)
        return product, bare, env, git

    def _run(self, product, env, *args):
        return subprocess.run([str(product / "sync-site.sh"), "--rendered"] + list(args),
                              env=env, capture_output=True, text=True, timeout=60)

    def test_it_pushes_the_three_pages_with_the_projects_name(self, tmp_path):
        product, bare, env, git = self._setup(tmp_path)
        done = self._run(product, env)
        assert done.returncode == 0, done.stderr
        assert "bun not found" in done.stderr, "a push without the site's tests must say so"
        log = git(bare, "log", "-1", "--format=%an <%ae>|%cn <%ce>", "main")
        assert log == "%s|%s\n" % (self.IDENTITY, self.IDENTITY)
        files = git(bare, "show", "--name-only", "--format=", "main").split()
        assert sorted(files) == ["public/sitemap.xml", "src/content/pages/changelog.ts",
                                 "src/content/pages/privacy.ts"]
        changelog = git(bare, "show", "main:src/content/pages/changelog.ts")
        assert "/changelog.html" in changelog and "changelog.html one" in changelog

    def test_it_carries_the_beta_count_onto_the_home_page(self, tmp_path):
        """The count beside "Or try the beta" stood at 82 for nine days
        after the move to Lovable, because it was only ever written into
        the old copy of the page (2026-11-27)."""
        product, bare, env, git = self._setup(tmp_path)
        # A stand-in for the real script, which asks App Store Connect:
        # it records its arguments and rewrites the page it is pointed at.
        asc = product / "WatchApp" / "asc"
        asc.mkdir(parents=True)
        (asc / "beta_spots.py").write_text(
            "import sys\n"
            "page = sys.argv[sys.argv.index('--page') + 1]\n"
            "text = open(page).read().replace('82 spots left', '26 spots left')\n"
            "open(page, 'w').write(text)\n")
        git(product, "add", "-A")
        git(product, "commit", "-q", "-m", "count")
        work = tmp_path / "site-home"
        git(tmp_path, "clone", "-q", str(bare), str(work))
        (work / "src" / "content" / "pages" / "home.ts").write_text(
            'body: "<!-- beta-spots -->82 spots left<!-- /beta-spots -->"\n')
        git(work, "add", "-A")
        git(work, "commit", "-q", "-m", "home")
        git(work, "push", "-q", "origin", "HEAD:main")
        done = self._run(product, env)
        assert done.returncode == 0, done.stderr
        home = git(bare, "show", "main:src/content/pages/home.ts")
        assert "26 spots left" in home and "82" not in home

    def test_a_count_that_fails_holds_back_nothing_else(self, tmp_path):
        product, bare, env, git = self._setup(tmp_path)
        asc = product / "WatchApp" / "asc"
        asc.mkdir(parents=True)
        (asc / "beta_spots.py").write_text("raise SystemExit('no key here')\n")
        git(product, "add", "-A")
        git(product, "commit", "-q", "-m", "count")
        done = self._run(product, env)
        assert done.returncode == 0, done.stderr
        assert "beta count was not refreshed" in done.stderr
        files = git(bare, "show", "--name-only", "--format=", "main").split()
        assert "src/content/pages/changelog.ts" in files

    def test_nothing_new_is_no_commit(self, tmp_path):
        product, bare, env, git = self._setup(tmp_path)
        assert self._run(product, env).returncode == 0
        before = git(bare, "rev-parse", "main")
        again = self._run(product, env)
        assert again.returncode == 0 and "already current" in again.stdout
        assert git(bare, "rev-parse", "main") == before

    def test_check_pushes_nothing(self, tmp_path):
        product, bare, env, git = self._setup(tmp_path)
        before = git(bare, "rev-parse", "main")
        checked = self._run(product, env, "--check")
        assert checked.returncode == 0 and "would change" in checked.stdout
        assert git(bare, "rev-parse", "main") == before

    def test_a_missing_page_writes_nothing(self, tmp_path):
        product, bare, env, git = self._setup(tmp_path)
        before = git(bare, "rev-parse", "main")
        (product / "helper" / "docs" / "privacy.html").write_text("")
        failed = self._run(product, env)
        assert failed.returncode == 1 and "privacy.html" in failed.stderr
        assert git(bare, "rev-parse", "main") == before

    def test_a_changelog_that_was_not_rendered_is_left_out(self, tmp_path):
        """sync-helper.sh says so with SYNC_SITE_KEEP_CHANGELOG when the
        render did not happen: the site keeps its own changelog, and the
        policy and the sitemap still go (review 2026-12-19)."""
        product, bare, env, git = self._setup(tmp_path)
        done = self._run(product, dict(env, SYNC_SITE_KEEP_CHANGELOG="1"))
        assert done.returncode == 0, done.stderr
        assert "keeps its own changelog" in done.stderr
        assert git(bare, "show", "main:src/content/pages/changelog.ts") == "old\n"
        files = git(bare, "show", "--name-only", "--format=", "main").split()
        assert sorted(files) == ["public/sitemap.xml", "src/content/pages/privacy.ts"]

    def _on_its_own(self, tmp_path, changelog_status, since=None):
        """sync-site.sh without --rendered: it renders first. The renderers
        are stand-ins; the changelog's ends with the status given. ``since``
        changes the checkout after its origin was made from it."""
        product, bare, env, git = self._setup(tmp_path)
        (product / "render-privacy.py").write_text(
            "open('helper/docs/privacy.html', 'w').write('<p>policy two</p>\\n')\n")
        (product / "render-changelog.py").write_text(
            "import sys\n"
            "if %d == 0:\n"
            "    open('helper/docs/changelog.html', 'w').write('<p>changelog two</p>\\n')\n"
            "sys.exit(%d)\n" % (changelog_status, changelog_status))
        git(product, "add", "-A")
        git(product, "commit", "-q", "-m", "renderers")
        fake = tmp_path / "bin"
        fake.mkdir()
        (fake / "uvx").write_text("#!/bin/sh\nexit 0\n")
        (fake / "uvx").chmod(0o755)
        env = dict(env, PATH="%s:%s" % (fake, env["PATH"]))
        git(tmp_path, "clone", "-q", "--bare", str(product), str(tmp_path / "product.git"))
        git(product, "remote", "add", "origin", str(tmp_path / "product.git"))
        if since:
            since(product, git)
        done = subprocess.run([str(product / "sync-site.sh")], env=env,
                              capture_output=True, text=True, timeout=60)
        return done, bare, git

    @pytest.mark.parametrize("how, says", [
        ("edited", "not committed"), ("ahead", "not main"), ("no answer", "could not ask GitHub")])
    def test_on_its_own_it_writes_only_from_a_clean_main(self, tmp_path, how, says):
        """By hand from a branch, the privacy policy as it stood there went
        to the site's main (#1491)."""
        def since(product, git):
            if how == "no answer":
                git(product, "remote", "set-url", "origin", str(tmp_path / "gone.git"))
                return
            (product / "render-privacy.py").write_text(
                "open('helper/docs/privacy.html', 'w').write('<p>not merged</p>\\n')\n")
            if how == "ahead":
                git(product, "commit", "-q", "-am", "a branch")
        done, bare, git = self._on_its_own(tmp_path, 0, since)
        assert done.returncode == 1 and says in done.stderr, done.stderr
        assert git(bare, "show", "main:src/content/pages/privacy.ts") == "old\n"

    def test_on_its_own_a_rendered_changelog_goes(self, tmp_path):
        done, bare, git = self._on_its_own(tmp_path, 0)
        assert done.returncode == 0, done.stderr
        assert "changelog two" in git(bare, "show", "main:src/content/pages/changelog.ts")
        assert "policy two" in git(bare, "show", "main:src/content/pages/privacy.ts")

    def test_on_its_own_a_changelog_that_was_not_rendered_is_left_out(self, tmp_path):
        done, bare, git = self._on_its_own(tmp_path, 3)
        assert done.returncode == 0, done.stderr
        assert "keeps its own changelog" in done.stderr
        assert git(bare, "show", "main:src/content/pages/changelog.ts") == "old\n"
        assert "policy two" in git(bare, "show", "main:src/content/pages/privacy.ts")

    def test_on_its_own_a_renderer_that_crashed_writes_nothing(self, tmp_path):
        done, bare, git = self._on_its_own(tmp_path, 1)
        assert done.returncode != 0
        assert git(bare, "log", "--format=%s", "main") == "site\n"

    def test_the_sync_tells_it_before_either_run(self):
        """Read from the source: sync-helper.sh sets the word on the
        renderer's status 3, before every line that runs sync-site.sh."""
        sync = self._script("sync-helper.sh")
        told = sync.index("export SYNC_SITE_KEEP_CHANGELOG=1")
        assert sync.index("render-changelog.py") < told
        assert told < sync.index("./sync-site.sh --rendered")
        site = self._script("sync-site.sh")
        assert "${SYNC_SITE_KEEP_CHANGELOG:-0}" in site

    def test_it_never_force_pushes_the_shared_history(self):
        script = self._script("sync-site.sh")
        pushes = [line for line in script.splitlines() if "push" in line and "git" in line]
        assert pushes, "the script pushes somewhere"
        assert not any("--force" in line or re.search(r"\s-f\b", line) or "+HEAD" in line
                       for line in pushes), pushes

    def test_the_sync_runs_it_after_the_helper_is_out_and_in_check(self):
        sync = self._script("sync-helper.sh")
        after_push = sync.index('git -C "$CLONE" push -q origin main')
        assert sync.index("./sync-site.sh --rendered ||", after_push) > after_push
        check = sync.index('echo "would sync (--check: nothing pushed):"')
        assert sync.index("./sync-site.sh --rendered --check", check) < sync.index("exit 0", check)

    def test_the_sync_after_the_release_still_writes_the_website(self):
        """RELEASING.md step 6 syncs again after `gh release create` so the
        changelog lists the new release. The helper repo has nothing new
        then, and the "already in sync" branch skipped the website: 1.1.151
        stayed off the live changelog (2026-12-02)."""
        sync = self._script("sync-helper.sh")
        start = sync.index('echo "helper repo already in sync"')
        branch = sync[start:sync.index("\nelse\n", start)]
        assert "./sync-site.sh --rendered --check" in branch, "a --check says what the site would get"
        assert "./sync-site.sh --rendered ||" in branch, "the real run writes it"
        assert '"$BRANCH"' in branch, "a test branch is not a release: no website"


class TestTheSyncRefusesAStalePage:
    """sync-helper.sh, without uvx, warned and published the pages as they
    stood — the old policy, after PRIVACY.md had changed. It now stops when
    a page's source has moved and the page cannot follow. The block runs
    for real here, in a throwaway repo, with uvx kept off PATH."""

    @staticmethod
    def _block():
        path = os.path.join(_ROOT, "sync-helper.sh")
        if not os.path.isfile(path):
            pytest.skip("sync-helper.sh lives in the product repo only")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        start = text.index("if command -v uvx >/dev/null 2>&1; then\n  if ! python3 render-privacy.py")
        # The renderers' block ends where the sitemap's dates are set.
        end = text.index("python3 render-sitemap.py", start)
        return text[start:end]

    def _repo(self, tmp_path, gh_body, privacy_changed=False,
              page_tag="v1.0.1", tail=""):
        block = self._block()
        env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null",
                   GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
        repo = tmp_path / "repo"
        (repo / "helper" / "docs").mkdir(parents=True)
        def git(*a):
            subprocess.run(("git",) + a, cwd=repo, env=env, check=True,
                           capture_output=True)
        git("init", "-q", "-b", "main")
        (repo / "PRIVACY.md").write_text("# Policy\n")
        (repo / "helper" / "docs" / "privacy.html").write_text("<p>Policy</p>\n")
        (repo / "helper" / "docs" / "changelog.html").write_text(
            '<a href="https://github.com/x/y/releases/tag/%s">' % page_tag)
        git("add", ".")
        git("commit", "-q", "-m", "rendered")
        if privacy_changed:
            (repo / "PRIVACY.md").write_text("# Policy, changed\n")
            git("commit", "-q", "-am", "policy edited")
        fake = tmp_path / "bin"
        fake.mkdir()
        for tool in ("git", "grep"):
            os.symlink(shutil.which(tool), fake / tool)
        (fake / "gh").write_text("#!/bin/sh\n" + gh_body)
        (fake / "gh").chmod(0o755)
        path = "%s:/usr/bin:/bin" % fake
        if shutil.which("uvx", path=path):
            pytest.skip("uvx is on the system PATH here")
        (tmp_path / "block.sh").write_text("set -euo pipefail\n" + block + tail)
        return subprocess.run(["/bin/bash", str(tmp_path / "block.sh")], cwd=repo,
                              env=dict(env, PATH=path), capture_output=True,
                              text=True, timeout=60)

    def test_a_changed_policy_that_cannot_be_rendered_stops_the_sync(self, tmp_path):
        done = self._repo(tmp_path, "echo v1.0.1\n", privacy_changed=True)
        assert done.returncode == 1, done.stderr
        assert "PRIVACY.md changed" in done.stderr

    def test_a_release_missing_from_the_page_stops_the_sync(self, tmp_path):
        done = self._repo(tmp_path, "echo v1.0.2\n")
        assert done.returncode == 1, done.stderr
        assert "v1.0.2 is not on changelog.html" in done.stderr

    def test_unmoved_sources_go_as_they_are_and_it_is_said(self, tmp_path):
        done = self._repo(tmp_path, "echo v1.0.1\n")
        assert done.returncode == 0, done.stderr
        assert "NOT re-rendered" in done.stderr

    def test_a_gh_that_cannot_answer_is_said_not_hidden(self, tmp_path):
        """It went "as it stands, unchecked": the committed page, which is
        not the published one. The website now keeps its own instead."""
        done = self._repo(tmp_path, "exit 1\n", tail='echo "KEEP=${SYNC_SITE_KEEP_CHANGELOG:-}"\n')
        assert done.returncode == 0, done.stderr
        assert "keeps its own changelog" in done.stderr
        assert "KEEP=1" in done.stdout

    @pytest.mark.parametrize("status, ends, keeps", [(0, 0, ""), (3, 0, "1"), (1, 1, None)])
    def test_with_uvx_a_changelog_that_was_not_rendered_is_left_out(self, tmp_path, status,
                                                                    ends, keeps):
        """render-changelog.py answers 3 when gh could not give it the
        releases. The sync goes on (a classifier fix does not wait on gh)
        but tells sync-site.sh to leave the changelog out; any other
        failure stops it (review 2026-12-19)."""
        fake = tmp_path / "bin"
        fake.mkdir()
        (fake / "uvx").write_text("#!/bin/sh\nexit 0\n")
        (fake / "python3").write_text(
            '#!/bin/sh\ncase "$1" in render-changelog.py) exit %d;; esac\nexit 0\n' % status)
        for tool in ("uvx", "python3"):
            (fake / tool).chmod(0o755)
        (tmp_path / "block.sh").write_text(
            "set -euo pipefail\n" + self._block()
            + 'echo "KEEP=${SYNC_SITE_KEEP_CHANGELOG:-}"\n')
        done = subprocess.run(["/bin/bash", str(tmp_path / "block.sh")], cwd=tmp_path,
                              env=dict(os.environ, PATH="%s:/usr/bin:/bin" % fake),
                              capture_output=True, text=True, timeout=60)
        assert done.returncode == ends, done.stderr
        if keeps is not None:
            assert "KEEP=%s\n" % keeps in done.stdout
        assert ("keeps its own changelog" in done.stderr) == (status == 3)


class TestTheGuideSaysHowTheInstallingSessionJoinsIn:
    """The guide told everyone the session they installed from stays silent.
    After /reload-plugins that same session's question reached Tapproval, in
    a rehearsed install against an isolated relay (2026-12-16)."""

    def _guide(self, name):
        # Mirrored to the top of the public repository, under helper/ here.
        for parts in (("helper", name), (name,)):
            path = os.path.join(_ROOT, *parts)
            if os.path.isfile(path):
                with open(path, encoding="utf-8") as handle:
                    return " ".join(handle.read().split())
        pytest.skip(name + " not in this layout")

    def test_only_a_plugin_install_needs_the_command(self):
        """The installer's hooks are in settings, which Claude Code reads
        again while it runs: the open session joined 3 of 3 times without
        it, and newcomers stopped at the word (2026-12-17)."""
        assert "/reload-plugins" not in self._guide("README.md")
        guide = self._guide("INSTALL.md")
        assert "nothing more after the installer" in guide
        before, _, rest = guide.partition("## As a Claude Code plugin")
        assert "/reload-plugins" not in before and "/reload-plugins" in rest

    def test_both_guides_lead_with_the_same_one_line(self):
        line = "tapproval-helper/main/install.sh | bash"
        for name, later in (("README.md", "As a plugin"), ("INSTALL.md", "/plugin marketplace add")):
            guide = self._guide(name)
            assert guide.index(line) < guide.index(later), name

    def test_it_no_longer_says_that_session_cannot(self):
        text = self._guide("INSTALL.md")
        assert "the session you installed from does not" not in text
        assert "this one does not" not in text

    def test_an_agent_in_a_sandbox_is_told_to_ask_first(self):
        """Codex ran the installer inside its sandbox, could not reach the
        internet and gave up, in two of three rehearsals (2026-12-16). Told
        to ask for permission first, it installed every time."""
        text = self._guide("INSTALL.md")
        assert "Ask for permission to run it outside your sandbox" in text


class TestTheBetaIsOfferedWherePeopleAlreadyAre:
    """Launch plan, 2026-10-05: everyone who installs the helper or reads
    its listing is the exact audience for the beta, so the way in sits
    next to every App Store link. The installer's machine-read lines must
    not move for it.

    Since 2026-11-27 each place has a link of its own, one TestFlight
    group each, so the desk can say which place brings testers (Apple
    counts per link). A page must carry its own door, not a neighbour's:
    the wrong link still works, and would quietly count under another
    place."""

    WEBSITE = "https://testflight.apple.com/join/dW1tYBQG"   # "Public beta"
    GITHUB = "https://testflight.apple.com/join/q512M3Qp"    # "Beta from GitHub"
    INSTALLER = "https://testflight.apple.com/join/DWQq5jqa"  # "Beta from the installer"
    DOORS = (WEBSITE, GITHUB, INSTALLER)

    @staticmethod
    def _read(relative):
        path = os.path.join(_ROOT, relative)
        if not os.path.isfile(path):
            pytest.skip("%s not in this layout" % relative)
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    def test_the_installer_names_the_beta_after_its_ready_lines(self):
        script = self._read("install.sh")
        ready = 'echo "TAPPROVAL_BASE_READY"\necho "OK: Tapproval is ready.'
        assert ready in script, "callers match these lines exactly"
        assert script.index(self.INSTALLER) > script.index("TAPPROVAL_BASE_READY")

    @pytest.mark.parametrize("relative", ["install.sh", "install.ps1"])
    def test_each_installer_offers_the_installers_own_door(self, relative):
        text = self._read(relative)
        assert self.INSTALLER in text
        assert [d for d in self.DOORS if d != self.INSTALLER and d in text] == []

    @pytest.mark.private_layout
    @pytest.mark.parametrize("relative, door", [
        ("helper/README.md", GITHUB)])
    def test_every_page_with_the_app_store_offers_its_own_door(self, relative, door):
        text = self._read(relative)
        assert door in text and "unlock is free" in text
        assert [d for d in self.DOORS if d != door and d in text] == []

    @pytest.mark.private_layout
    @pytest.mark.parametrize("relative", [
        "helper/.claude-plugin/plugin.json", "helper/.claude-plugin/marketplace.json"])
    def test_the_plugin_listing_names_the_beta(self, relative):
        assert "beta on TestFlight" in self._read(relative)


class TestTheReleaseToolsSayWhenAStepFailed:
    """2026-09-30 review: release and install scripts that reported success
    after a failed step. Each is held here by the script's own text or by
    running the part that can run on its own."""

    def _read(self, relative):
        path = os.path.join(_ROOT, relative)
        if not os.path.isfile(path):
            pytest.skip("%s lives in the product repo only" % relative)
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    @pytest.mark.private_layout
    def test_the_sync_checks_the_version_of_every_file_it_publishes(self):
        script = self._read("sync-helper.sh")
        preflight = self._read(os.path.join("WatchApp", "asc", "preflight_repo.py"))
        listed = re.search(r'^HELPER_SOURCES="([^"]+)"', script, re.M)
        shipped = re.search(r"SHIPPED = \(([^)]*)\)", preflight)
        assert listed and shipped
        assert set(listed.group(1).split()) == set(re.findall(r'"([^"]+)"', shipped.group(1)))
        assert "cp $HELPER_SOURCES" in script
        assert "--quiet -- $HELPER_SOURCES" in script, "the version check reads the same list"

    @pytest.mark.private_layout
    def test_a_failed_export_stops_the_deploy(self):
        script = self._read(os.path.join("WatchApp", "deploy-testflight.sh"))
        block = script[script.index('EXPORT/UPLOAD FAILED for build'):]
        assert block.index("exit 1") < block.index("\nfi"), \
            "a failed export went on to commit, print Done and distribute"

    @pytest.mark.private_layout
    def test_a_failed_archive_stops_the_deploy_even_when_its_folder_exists(self, tmp_path):
        """The archive's status went through "| grep … || true", so only a
        missing folder stopped the deploy. Run the real block against an
        xcodebuild that fails but leaves the folder, as a half-built
        archive does."""
        script = self._read(os.path.join("WatchApp", "deploy-testflight.sh"))
        block = script[script.index('echo "==> Archiving container'):
                       script.index('echo "==> Uploading to App Store Connect"')]
        fake = tmp_path / "bin"
        fake.mkdir()
        (fake / "xcodebuild").write_text(
            '#!/bin/bash\nwhile [ $# -gt 0 ]; do [ "$1" = -archivePath ] && mkdir -p "$2"; shift; done\n'
            'echo "error: Signing for TapprovalContainer requires a profile"\n'
            'echo "** ARCHIVE FAILED **"\nexit 65\n')
        (fake / "xcodebuild").chmod(0o755)
        (tmp_path / "build").mkdir()
        prelude = ('set -euo pipefail\nBUILD_NUMBER=7\nARCHIVE=build/Tapproval-7.xcarchive\n'
                   'EXTRA_ARGS=(X=1)\nSIGNING_SHA=ABC\nKEYCHAIN=build/k.keychain-db\n')
        run = subprocess.run(["bash", "-c", prelude + block], cwd=tmp_path,
                             env={**os.environ, "PATH": "%s:%s" % (fake, os.environ["PATH"])},
                             capture_output=True, text=True, timeout=30)
        assert (tmp_path / "build" / "Tapproval-7.xcarchive").is_dir()
        assert run.returncode != 0, "a failed archive went on to the upload"
        assert "ARCHIVE FAILED" in run.stderr
        assert "requires a profile" in run.stderr, "the real error was not shown"

    @pytest.mark.private_layout
    @pytest.mark.parametrize("answer, goes_on", [(1, False), (2, True), (0, True)])
    def test_a_closed_release_train_stops_the_deploy_before_a_build_number(
            self, tmp_path, answer, goes_on):
        """A build under a version Apple has approved is refused at the
        upload and burns its number; the bump was held only by memory.
        Run the real block with a checker that answers closed (1), could
        not ask (2) or open (0)."""
        script = self._read(os.path.join("WatchApp", "deploy-testflight.sh"))
        block = script[script.index("# A released train closes"):script.index("\nmkdir -p build")]
        fake = tmp_path / "ascpy"
        fake.write_text("#!/bin/bash\nexit %d\n" % answer)
        fake.chmod(0o755)
        run = subprocess.run(
            ["bash", "-c", 'set -euo pipefail\nASCPY="%s"\n%s\necho REACHED-BUILD-NUMBER\n'
             % (fake, block)], capture_output=True, text=True, timeout=30)
        assert ("REACHED-BUILD-NUMBER" in run.stdout) is goes_on
        assert (run.returncode == 0) is goes_on
        assert ("WARNING" in run.stderr) is (answer == 2), "could-not-ask is said, not fatal"

    @pytest.mark.private_layout
    def test_the_deploy_signs_with_the_certificate_its_profiles_name(self):
        """A second "Apple Distribution" certificate on the keychain search
        list (another project's EAS build, 2026-10-01) won the name, and
        the archive failed against both profiles."""
        script = self._read(os.path.join("WatchApp", "deploy-testflight.sh"))
        assert 'CODE_SIGN_IDENTITY="$SIGNING_SHA"' in script
        assert "<string>${SIGNING_SHA}</string>" in script
        assert "<string>Apple Distribution</string>" not in script

    @pytest.mark.private_layout
    def test_the_signing_keychain_lives_only_as_long_as_the_deploy(self, tmp_path):
        """A keychain kept between runs was unlocked from a stored
        passphrase that macOS refused after a restart, twice (2026-11-01,
        2026-11-05). The deploy now makes its own and must leave nothing:
        run the real block with a stand-in `security` and a key that will
        not import, and check the search list is back as it was and the
        keychain is gone."""
        script = self._read(os.path.join("WatchApp", "deploy-testflight.sh"))
        assert "keychain-pass" not in script, "a stored passphrase came back"
        assert 'OTHER_CODE_SIGN_FLAGS="--keychain $KEYCHAIN"' in script
        block = script[script.index("SCRATCH=$(mktemp -d)"):
                       script.index("# Exactly one Apple Distribution identity")]
        assert block.index("trap drop_signing_keychain EXIT") < block.index("create-keychain")
        login = tmp_path / "login.keychain-db"
        login.write_text("")
        stale = tmp_path / "old" / "tapproval-signing.keychain-db"
        stale.parent.mkdir()
        stale.write_text("")
        state = tmp_path / "list"
        state.write_text('    "%s"\n    "%s"\n' % (login, stale))
        fake = tmp_path / "bin"
        fake.mkdir()
        (fake / "security").write_text(
            '#!/bin/bash\nS="%s"\n'
            'case "$1" in\n'
            '  list-keychains) if [ "${4:-}" = -s ]; then shift 4; : > "$S";'
            ' for k in "$@"; do printf \'    "%%s"\\n\' "$k" >> "$S"; done;'
            ' else cat "$S"; fi ;;\n'
            '  create-keychain) touch "${@: -1}" ;;\n'
            '  delete-keychain) rm -f "$2" ;;\n'
            'esac\n' % state)
        (fake / "security").chmod(0o755)
        (tmp_path / "bad.key").write_text("not a key")
        (tmp_path / "bad.cer").write_text("not a certificate")
        run = subprocess.run(
            ["bash", "-c", 'set -euo pipefail\nSIGNING_KEY="%s"\nSIGNING_CERT="%s"\n%s'
             '\necho "$KEYCHAIN" > "%s/made"\necho REACHED\n'
             % (tmp_path / "bad.key", tmp_path / "bad.cer", block, tmp_path)],
            env={**os.environ, "PATH": "%s:%s" % (fake, os.environ["PATH"])},
            capture_output=True, text=True, timeout=60)
        assert run.returncode != 0 and "REACHED" not in run.stdout, \
            "a key that cannot import went on to sign"
        assert state.read_text() == '    "%s"\n' % login, \
            "the search list was not put back, or kept a dead run's keychain"
        assert not list(tmp_path.glob("tmp*/tapproval-signing.keychain-db"))

    @pytest.mark.private_layout
    @pytest.mark.parametrize("login_locked", [False, True])
    def test_another_keychain_with_the_signing_certificate_is_set_aside(self, tmp_path, login_locked):
        """The archive signs from the run's own keychain by name, but the
        export searches the whole list. On 2026-11-09 it found the same
        certificate first in a leftover keychain that had locked at the
        restart, and two build numbers were burned. Run the script's own
        functions with a stand-in `security`: the leftover is off the list
        for the run and back on it afterwards, a keychain with another
        certificate is never touched, and an unlocked login keychain is never
        set aside whatever it holds. A locked one holding the certificate is
        (2026-12-12, errSecInternalComponent at the export), after Apple's
        issuer certificates are copied out of it into the run's keychain."""
        script = self._read(os.path.join("WatchApp", "deploy-testflight.sh"))
        assert script.index('set_aside_other_copies "$CERT_SHA"') \
            < script.index("BUILD_NUMBER=$(("), "asked only after a number is taken"
        block = script[script.index("others_on_search_list() {"):
                       script.index("trap drop_signing_keychain EXIT")]
        sha = "0123456789ABCDEF0123456789ABCDEF01234567"
        login = tmp_path / "login.keychain-db"
        leftover = tmp_path / "claudewatch-signing.keychain-db"
        foreign = tmp_path / "another-project.keychain-db"
        scratch = tmp_path / "scratch"
        scratch.mkdir()
        ours = scratch / "tapproval-signing.keychain-db"
        for keychain in (login, leftover, foreign, ours):
            keychain.write_text("")
        identity = '  1) %s "Apple Distribution: Somebody (TEAM)"\n'
        (tmp_path / "claudewatch-signing.keychain-db.ids").write_text(identity % sha)
        (tmp_path / "login.keychain-db.ids").write_text(identity % sha)
        (tmp_path / "another-project.keychain-db.ids").write_text(identity % ("F" * 40))
        if login_locked:
            (tmp_path / "login.keychain-db.locked").write_text("")
        imported = tmp_path / "imported"
        state = tmp_path / "list"
        state.write_text("".join('    "%s"\n' % k for k in (login, leftover, foreign, ours)))
        fake = tmp_path / "bin"
        fake.mkdir()
        (fake / "security").write_text(
            '#!/bin/bash\nS="%s"\n'
            'case "$1" in\n'
            '  list-keychains) if [ "${4:-}" = -s ]; then shift 4; : > "$S";'
            ' for k in "$@"; do printf \'    "%%s"\\n\' "$k" >> "$S"; done;'
            ' else cat "$S"; fi ;;\n'
            '  find-identity) cat "${@: -1}.ids" 2>/dev/null ;;\n'
            '  delete-keychain) rm -f "$2" ;;\n'
            '  show-keychain-info) [ ! -e "$2.locked" ] ;;\n'
            '  find-certificate) echo "PEM from ${@: -1}" ;;\n'
            '  import) cat "$2" >> "%s" ;;\n'
            'esac\n' % (state, imported))
        (fake / "security").chmod(0o755)
        run = subprocess.run(
            ["bash", "-c", 'set -euo pipefail\nSCRATCH="%s"\nKEYCHAIN="%s"\n%s\n'
             'trap drop_signing_keychain EXIT\n'
             'set_aside_other_copies "%s"\ncp "%s" "%s/during"\n'
             % (scratch, ours, block, sha.lower(), state, tmp_path)],
            env={**os.environ, "PATH": "%s:%s" % (fake, os.environ["PATH"])},
            capture_output=True, text=True, timeout=60)
        assert run.returncode == 0, run.stderr

        def listed(*keychains):
            return "".join('    "%s"\n' % k for k in keychains)

        if login_locked:
            assert (tmp_path / "during").read_text() == listed(foreign, ours), \
                "a locked login keychain with our certificate stayed on the list"
            assert "login keychain (locked" in run.stdout, "set aside without a word"
            assert imported.read_text() == "PEM from %s\n" % login, \
                "Apple's issuer certificates were not copied before setting it aside"
            assert state.read_text() == listed(login, foreign, leftover), \
                "the list was not put back, less the run's own keychain"
        else:
            assert (tmp_path / "during").read_text() == listed(login, foreign, ours), \
                "the leftover with our certificate stayed on the list for the run"
            assert "login" in run.stderr, "the login keychain holding it went unsaid"
            assert not imported.exists(), "an unlocked login keychain was copied from"
            assert state.read_text() == listed(login, foreign, leftover), \
                "the list was not put back as it was, less the run's own keychain"
        assert str(leftover) in run.stdout, "set aside without a word"
        assert leftover.exists() and foreign.exists() and login.exists(), \
            "a keychain file was touched"

    @pytest.mark.private_layout
    def test_an_unrecorded_build_number_is_said(self):
        script = self._read(os.path.join("WatchApp", "deploy-testflight.sh"))
        record = script[script.index('commit -q -m "Ship build'):]
        assert "else" in record[:record.index("\nfi")]

    @pytest.mark.private_layout
    def test_the_fresh_profiles_are_installed_from_where_they_were_written(self):
        script = self._read(os.path.join("WatchApp", "enable-icloud.sh"))
        assert 'os.environ["PROFILE_DIR"]' in script
        assert 'for f in "$PROFILE_DIR"/*.mobileprovision' in script
        assert "/tmp/Tapproval_" not in script, "names that were never written"

    def test_uninstall_goes_on_past_a_plugin_install(self):
        script = self._read("uninstall.sh")
        call = script[script.index('ClaudeRiskClassifier.py" --uninstall'):]
        assert "||" in call[:120], "set -e stopped here and kept the pairing key"
        assert ".tapproval-crashes.jsonl" in script
        assert ".tapproval.superseded-" in script

    def test_no_program_uninstall_runs_reads_the_piped_script(self):
        """Under `curl ... | bash` the script arrives on bash's input, and a
        program that reads its input swallows every line after it: the
        uninstall would end early without a word, hooks removed and the
        pairing key still on disk. install.sh's lines are held the same way
        (2026-12-01); these two were not (review 2026-12-19)."""
        held = []
        for line in self._read("uninstall.sh").splitlines():
            code = line.split("#", 1)[0]
            if re.search(r"(^|\s)python3 ", code) or "--unregister" in code:
                held.append(code)
                assert "</dev/null" in code, line
        assert len(held) == 2, held

    @posix_scripts
    def test_uninstall_stops_its_own_relay_by_pid_not_every_relay_by_name(self, tmp_path):
        """`pkill -f watch_relay.py` killed every relay this user runs — on
        the owner's Mac that is CI's isolated relay and an e2e run's
        (2026-10-25 review; CI #435 died to the same pattern). The pid
        file the relay writes is what the uninstaller already knows; the
        stop lines are run here against a fake relay to prove they take
        that process and only it."""
        script = self._read("uninstall.sh")
        assert 'pkill -f "watch_relay.py"' not in script
        start = script.index("# Stop this install's relay")
        end = script.index("# The travel tunnel outlives")
        snippet = script[start:end]
        home = tmp_path / "home"
        (home / ".tapproval" / "data").mkdir(parents=True)
        mine = subprocess.Popen([sys.executable, "-c",
                                 "import time; time.sleep(60)  # watch_relay.py"])
        other = subprocess.Popen([sys.executable, "-c",
                                  "import time; time.sleep(60)  # watch_relay.py"])
        try:
            (home / ".tapproval" / "data" / "relay.pid").write_text("%d\n" % mine.pid)
            subprocess.run(["bash", "-c", snippet], check=True, timeout=20,
                           env=dict(os.environ, HOME=str(home)))
            deadline = time.time() + 10
            while mine.poll() is None and time.time() < deadline:
                time.sleep(0.05)
            assert mine.poll() is not None, "the install's own relay was not stopped"
            assert other.poll() is None, "a relay that was not this install's was killed"
        finally:
            for proc in (mine, other):
                if proc.poll() is None:
                    proc.kill()
                proc.wait()

    def test_windows_says_removed_only_when_it_is(self):
        """It deleted with every complaint silenced and then said "removed",
        the watch's key perhaps still there (2026-12-25 review)."""
        text = self._read("uninstall.ps1")
        assert (text.index("Wait-Process") < text.index("Remove-Item -Recurse -Force $Dir")
                < text.index("is not removed yet") < text.index("TAPPROVAL_BASE_REMOVED"))

    @pytest.mark.skipif(os.name != "nt", reason="PowerShell, and Windows' rule about open files")
    @pytest.mark.parametrize("held", [True, False])
    def test_windows_looks_whether_the_folder_is_gone(self, tmp_path, held):
        text = self._read("uninstall.ps1")
        part = text[text.index("for ($try = 1"):text.index("Get-ChildItem -Path $HOME")]
        folder = tmp_path / ".tapproval"
        folder.mkdir()
        script = tmp_path / "part.ps1"
        script.write_text("$Dir = '%s'\n%s\nWrite-Host 'gone'\n" % (folder, part), encoding="utf-8-sig")
        with open(str(folder / "relay.log"), "w") as log:
            if not held:
                log.close()
            done = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
                                   "-File", str(script)], capture_output=True, timeout=60)
        said = (done.stdout + done.stderr).decode("utf-8", "replace")
        assert ("gone" in done.stdout.decode("utf-8", "replace")) is not held, said
        assert ("not removed yet" in " ".join(said.split())) is held and folder.exists() is held, said

    @posix_scripts
    @pytest.mark.parametrize("record", ["data/tunnel.json", "legacy"])
    def test_uninstall_stops_the_recorded_tunnel_and_no_other(self, tmp_path, record):
        """`pkill -f "cloudflared tunnel.*127.0.0.1:8978"` stopped every
        cloudflared this user runs that forwards to the port, an isolated
        test relay's included (2026-11-01 review). The relay writes its
        tunnel's pid to tunnel.json; the stop lines run here against three
        stand-ins: the recorded one goes, an unrecorded one forwarding to
        the same port stays, and a recorded pid that is no longer a
        cloudflared (recycled) stays. `pkill` and `killall` on PATH are
        fakes that only write down that they were called, so this test can
        never stop a real tunnel on the Mac it runs on. (`kill` is a shell
        builtin, which no PATH entry can stand in for: the real one runs,
        and only on the pid the script chose.)"""
        script = self._read("uninstall.sh")
        assert not re.search(r"^\s*(pkill|killall)\b", script, re.M)
        start = script.index("# The travel tunnel outlives")
        end = script.index("# The Mac bridge (route B")
        snippet = script[start:end]
        home = tmp_path / "home"
        (home / ".tapproval" / "data").mkdir(parents=True)
        fakes = tmp_path / "bin"
        fakes.mkdir()
        calls = tmp_path / "calls"
        for name in ("pkill", "killall"):
            fake = fakes / name
            fake.write_text('#!/bin/sh\necho "%s $*" >> "%s"\n' % (name, calls))
            fake.chmod(0o755)
        tunnel = ("import time; time.sleep(60)  "
                  "# cloudflared tunnel --url http://127.0.0.1:8978")
        mine = subprocess.Popen([sys.executable, "-c", tunnel])
        other = subprocess.Popen([sys.executable, "-c", tunnel])
        recycled = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        where = (home / ".tapproval" / "data" / "tunnel.json" if record != "legacy"
                 else home / ".tapproval-tunnel.json")
        env = dict(os.environ, HOME=str(home),
                   PATH=os.pathsep.join([str(fakes), os.environ.get("PATH", "")]))
        try:
            def run(pid):
                where.write_text(json.dumps({"pid": pid, "url": "https://x.example",
                                             "port": 8978}))
                subprocess.run([_BASH, "-c", "set -euo pipefail\n" + snippet],
                               check=True, timeout=20, env=env)

            run(recycled.pid)
            time.sleep(0.3)
            assert recycled.poll() is None, "a recorded pid that is not a tunnel was killed"
            run(mine.pid)
            deadline = time.time() + 10
            while mine.poll() is None and time.time() < deadline:
                time.sleep(0.05)
            assert mine.poll() is not None, "the recorded tunnel was not stopped"
            assert other.poll() is None, "a tunnel the relay did not record was killed"
            assert not calls.exists(), calls.read_text()
        finally:
            for proc in (mine, other, recycled):
                if proc.poll() is None:
                    proc.kill()
                proc.wait()

    @pytest.mark.skipif(sys.platform != "darwin", reason="launchd is macOS")
    def test_uninstall_removes_the_login_job_when_the_hooks_are_already_gone(self, settings):
        settings.write_text(json.dumps({"hooks": {}}))
        agent = Path(crc._launch_agent_path())
        agent.write_text("<plist/>")
        assert crc.run_uninstall() == 0
        assert not agent.exists()

    @pytest.mark.private_layout
    def test_a_failed_picture_export_fails_the_screenshot_run(self):
        script = self._read(os.path.join("WatchApp", "watch-shots.sh"))
        export = script[script.index("xcresulttool export attachments"):]
        assert "FAILED=1" in export[:400]
        # The naming step is WatchApp/e2e_shots.py now (it was a heredoc).
        naming = [line for line in script.splitlines() if "e2e_shots.py" in line]
        assert naming and all(line.rstrip().endswith("|| FAILED=1") for line in naming)

    @pytest.mark.private_layout
    def test_a_failed_flow_names_its_test(self):
        script = self._read(os.path.join("WatchApp", "watch-flows.sh"))
        assert "xcresulttool get test-results tests" in script
        assert '"    FAILED %s: %s"' in script

    @pytest.mark.private_layout
    def test_the_changelog_refuses_active_html(self, tmp_path):
        release = [{"tag_name": "v9", "name": "v9", "published_at": "2026-09-30T00:00:00Z",
                    "html_url": "https://example.org",
                    "body": "Fixed a thing <script>alert(1)</script>"}]
        result, page = TestTheChangelogPageNeverGoesBlank()._run(
            tmp_path, "cat <<'EOF'\n%s\nEOF\n" % json.dumps(release))
        assert page == "the page we had"
        assert "active HTML" in result.stderr


class TestNoPersonalIdentityInTrackedFiles:
    """CLAUDE.md rules 5 and 6 are a promise, and this is the check.

    The forbidden strings are themselves personal, so they cannot live in
    a tracked file: the list is read from .private/forbidden-strings.txt
    (gitignored) or the TAPPROVAL_FORBIDDEN_FILE environment variable, one
    string per line, and the test skips where neither exists — a public
    checkout has no personal data to protect and no list to protect it
    with."""

    def _forbidden(self):
        root = _ROOT
        path = os.environ.get("TAPPROVAL_FORBIDDEN_FILE") or os.path.join(
            root, ".private", "forbidden-strings.txt")
        if not os.path.isfile(path):
            pytest.skip("no forbidden-strings list on this machine")
        with open(path, encoding="utf-8") as handle:
            words = [w.strip() for w in handle if w.strip() and not w.startswith("#")]
        return root, words

    def test_tracked_files_carry_none_of_them(self):
        root, words = self._forbidden()
        offenders = []
        for rel in _tracked_files(root):
            if rel.startswith("design/"):
                continue
            try:
                with open(os.path.join(root, rel), "rb") as handle:
                    text = handle.read().decode("utf-8", "ignore").lower()
            except OSError:
                continue
            for word in words:
                if word.lower() in text:
                    offenders.append("%s: %s" % (rel, word))
        assert not offenders, "\n".join(offenders)

    def test_tracked_files_carry_no_forbidden_word(self):
        """Whole words, design/ included, from .private/forbidden-words.txt
        (or TAPPROVAL_FORBIDDEN_WORDS_FILE). A first name is also the start
        of the name the owner chose to be known by, so it cannot be one of
        the substrings above: "Owner: …" in a research note, a test's
        computer and the demo's corner chip all carried it (2026-11-01).
        Text only; a picture or a film is checked by eye when it is made."""
        path = os.environ.get("TAPPROVAL_FORBIDDEN_WORDS_FILE") or os.path.join(
            _ROOT, ".private", "forbidden-words.txt")
        if not os.path.isfile(path):
            pytest.skip("no forbidden-words list on this machine")
        with open(path, encoding="utf-8") as handle:
            words = [w.strip() for w in handle if w.strip() and not w.startswith("#")]
        pattern = re.compile(r"(?<![A-Za-z0-9])(?:%s)(?![A-Za-z0-9])"
                             % "|".join(map(re.escape, words)), re.IGNORECASE)
        offenders = []
        for rel in _tracked_files(_ROOT):
            try:
                with open(os.path.join(_ROOT, rel), "rb") as handle:
                    raw = handle.read()
            except OSError:
                continue
            if b"\0" in raw:
                continue        # a picture, a film, an archive
            found = pattern.search(raw.decode("utf-8", "ignore"))
            if found:
                offenders.append("%s: %s" % (rel, found.group(0)))
        assert not offenders, "\n".join(offenders)


class TestTheDocumentsDoNotRestateTheReviewState:
    """APP_STORE.md → "What is still outstanding" is the one place that
    says which version is live and which is in review. On 2026-09-28 four
    documents said so, and three were stale: CLAUDE.md, read first by every
    session, still had 1.3 under review two days after it went live, and
    ROADMAP's "Now" named a helper seven releases old. The same rule as the
    build number: history may say what happened; only one file says what
    is. CHANGELOG.md is history by definition, and a struck-through roadmap
    row (~~) is a record, not a claim."""

    OWNER = {"APP_STORE.md", "CHANGELOG.md"}
    # Any major version: "1\.\d+" was blind to 2.0 from the day the
    # marketing version reached it (2026-10-14 tech-debt audit).
    STATES = re.compile(
        r"\b\d+\.\d+(?:\.\d+)?\b[^\n.]{0,40}\b(is live|(?:has been |,? )live since"
        r"|is in (?:App (?:Store )?)?review|is waiting at Apple"
        r"|is `?WAITING_FOR_REVIEW|is on the App Store)", re.I)

    def test_only_app_store_md_says_what_is_live_or_in_review(self):
        offenders = []
        for rel in _tracked_files(_ROOT):
            if (not rel.endswith(".md") or rel in self.OWNER
                    or rel.startswith("design/")):
                continue
            for number, text in _doc_paragraphs(os.path.join(_ROOT, rel)):
                found = "~~" not in text and self.STATES.search(text)
                if found:
                    offenders.append("%s:%d: %s" % (rel, number, found.group(0)[:80]))
        assert not offenders, ("say it in APP_STORE.md, not here:\n"
                               + "\n".join(offenders))

    @pytest.mark.parametrize("sentence", [
        "**Now — 1.2 is live; 1.3 is in App Review.** Updated 2026-09-24, night.",
        "**1.3 is live** (released 2026-09-26, build 137) with the listing fixes",
        "and 1.3 is `WAITING_FOR_REVIEW` again, at the back of the queue",
        # Slipped past an earlier pattern into CLAUDE.md on 2026-10-01.
        "- **1.4 is in App Store review**, submitted 2026-10-01 after the owner",
        # Missed until 2026-10-14: a 2.x version, and the "live since" form.
        "**2.0 is in App Review**, submitted by the owner",
        "the $5 unlock (approved and on sale since 2026-10-11; 1.6.1, live since 2026-10-14)",
        "1.1 has been live since 2026-09-22 (build 126, free) in 135 territories.",
        "2.0 is waiting at Apple while TestFlight goes on ahead",
    ])
    def test_the_guard_catches_the_sentences_that_went_stale(self, sentence):
        assert self.STATES.search(sentence), sentence

    @pytest.mark.parametrize("sentence", [
        "- **Do not touch a version while it is in review.** A build swap puts it",
        "**Use when:** a version is `WAITING_FOR_REVIEW` and a newer build has",
        "1.1 went live on 2026-09-22 (build 126, free) in 135 territories.",
    ])
    def test_rules_about_review_are_not_status(self, sentence):
        assert not self.STATES.search(sentence), sentence

    def test_a_sentence_wrapped_over_two_lines_is_still_read(self, tmp_path):
        doc = tmp_path / "doc.md"
        doc.write_text("Intro.\n\n- **1.6 sells the unlock** (on sale since 2026-10-11; 1.6.1, live\n"
                       "  since 2026-10-14, carried the fix)\n- next item\n")
        found = [(n, self.STATES.search(t)) for n, t in _doc_paragraphs(str(doc))]
        assert [n for n, m in found if m] == [3]


class TestTheDocumentsDoNotRestateTheBuildNumber:
    """WatchApp/BUILD_NUMBER is the one place the current build lives;
    deploy-testflight.sh rewrites and commits it. Five documents once
    said "reads 108" a day after it read 109 — two of them in the same
    sentence that named the file as the authority. Prose may cite a
    build in its history ("build 106 retired"); it may not restate what
    that file currently holds, because that sentence is stale the next
    time the script runs and nothing tells anyone."""

    # The shapes the five documents used: "It reads 108", "as build 108",
    # "build 108 is on TestFlight / on every tester's watch", "is at 108".
    # History may name a build ("build 106 retired", "shipped build 108
    # with it") — those are dated facts, not claims about now.
    # Any build number, not only 100–199: the next hundred was one
    # deploy away when this was found (2026-10-14 tech-debt audit).
    RESTATES = re.compile(
        r"\b(reads|is at|as build|is build|current build is|newest build is|latest build is)\s+\d{2,4}\b(?!\s*%)"
        r"|\bbuild\s+\d{2,4}\b[^\n.]{0,50}\b(is on TestFlight|is on every|is live|is current|is the newest|is the latest)",
        re.I)

    def test_no_tracked_document_restates_the_current_build(self):
        offenders = []
        for rel in _tracked_files(_ROOT):
            if not rel.endswith(".md"):
                continue
            for number, text in _doc_paragraphs(os.path.join(_ROOT, rel)):
                found = self.RESTATES.search(text)
                if found:
                    offenders.append("%s:%d: %s" % (rel, number, found.group(0)[:80]))
        assert not offenders, "these restate WatchApp/BUILD_NUMBER in prose:\n" + "\n".join(offenders)

    @pytest.mark.parametrize("sentence", [
        "as part of shipping it. It reads 108.",
        "**1.1 has shipped to TestFlight as build 108** — the growth",
        "on TestFlight as build 108 since",
        "| nothing — build 108 is on every tester's watch now | owner |",
        "`BUILD_NUMBER` reads 108 — the script commits the bump",
        "`WatchApp/BUILD_NUMBER` reads 108 — that file, not this list, is the",
        "`BUILD_NUMBER` reads 201 — the script commits the bump",
        "on TestFlight as build 1042 since",
    ])
    def test_the_guard_catches_every_sentence_the_documents_actually_used(self, sentence):
        """Replayed against the lines the tidy removed. A guard that
        matched two of six was the first version of this test."""
        assert self.RESTATES.search(sentence), sentence

    @pytest.mark.parametrize("sentence", [
        "retired build 106: 200",
        "after it had shipped build 108 with it. The likeliest reason",
        "Done: 108 on 2026-09-04 (the 1.1 code), 109 on 2026-09-07",
        "the conversion rate is at 15% of visitors",
    ])
    def test_history_is_allowed_to_name_a_build(self, sentence):
        assert not self.RESTATES.search(sentence), sentence


@pytest.mark.private_layout
def test_the_tester_note_names_the_helper_the_build_expects():
    """The beta's What to Test says which helper the build needs; it said
    1.1.133 while the build expected 1.1.134, and no test tied the two
    (2026-11-22 review)."""
    swift = os.path.join(_ROOT, "WatchApp", "Tapproval", "RelayModel.swift")
    note = os.path.join(_ROOT, "WatchApp", "asc", "asc_beta_setup.py")
    if not (os.path.isfile(swift) and os.path.isfile(note)):
        pytest.skip("no watch app in this layout")
    with open(swift, encoding="utf-8") as handle:
        expected = re.search(r'static let expected = "([^"]+)"', handle.read()).group(1)
    with open(note, encoding="utf-8") as handle:
        named = re.findall(r"needs Tapproval (\d+\.\d+\.\d+) on your computer", handle.read())
    assert named, "the tester note no longer names a helper"
    assert set(named) == {expected}, (named, expected)


class TestInstructionsAreNotDocs:
    """CLAUDE.md and the .claude folders tell every later session what to
    do and what it may run; under --quiet a LOW write to them went through
    with nobody looking (2026-09-30 review)."""

    @pytest.mark.parametrize("path", [
        "/p/CLAUDE.md", "/p/sub/CLAUDE.md", "/p/CLAUDE.local.md", "/p/AGENTS.md",
        "/p/.claude/commands/ship.md", "/p/.claude/agents/x.md",
        "/p/.claude/skills/x/SKILL.md",
    ])
    def test_an_instruction_file_is_medium(self, path):
        risk, rules = crc.classify_path(path, cwd="/p")
        assert risk >= crc.Risk.MEDIUM, (path, rules)

    @pytest.mark.parametrize("path", ["/p/README.md", "/p/docs/guide.md", "/p/test_x.py"])
    def test_ordinary_docs_and_tests_stay_low(self, path):
        assert crc.classify_path(path, cwd="/p")[0] == crc.Risk.LOW


@pytest.mark.private_layout   # the release script lives in the product repo only
@pytest.mark.skipif(_signing_tools_missing() is not None,
                    reason=_signing_tools_missing() or "")
class TestSignHelperRelease:
    """sign-helper-release.sh pushes a release tag only if an installed
    helper would take it. Against a temporary "public repository" and
    throwaway keys; nothing reaches GitHub."""

    @pytest.fixture
    def run(self, tmp_path):
        keys = {}
        for name in ("owner", "stranger"):
            path = tmp_path / ("key-" + name)
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name,
                            "-f", str(path)], check=True)
            keys[name] = path
        origin = tmp_path / "origin"
        origin.mkdir()
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("GIT_", "CLAUDE_RISK_"))}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        commit_env = dict(env, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                          GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")

        def git(*args):
            return subprocess.run(["git", "-C", str(origin), *args], env=commit_env,
                                  check=True, capture_output=True, text=True).stdout

        git("init", "-q", "-b", "main")
        git("config", "receive.denyCurrentBranch", "ignore")
        pub = " ".join(keys["owner"].with_suffix(".pub").read_text().split()[:2])

        # What "this checkout" publishes: a stand-in for sync-helper.sh
        # --layout-into, copying the folder publish() keeps in step.
        local = tmp_path / "local"
        local.mkdir()
        layout = tmp_path / "layout.sh"
        layout.write_text('#!/bin/bash\nmkdir -p "${1#--layout-into=}" && '
                          'cp -R "%s/." "${1#--layout-into=}/"\n' % local)
        layout.chmod(0o755)

        def publish(version="1.2.3", signers='tapproval-release namespaces="git" %s\n' % pub):
            for folder in (origin, local):
                (folder / "ClaudeRiskClassifier.py").write_text('__version__ = "%s"\n' % version)
                (folder / "allowed_signers").write_text("# keys\n" + signers)
            git("add", "-A")
            git("commit", "-q", "-m", version)

        def call(tag="v1.2.3", key="owner", *flags):
            return subprocess.run(
                ["bash", os.path.join(_ROOT, "sign-helper-release.sh"), tag, *flags],
                env=dict(env, TAPPROVAL_HELPER_REPO="file://%s" % origin,
                         TAPPROVAL_SIGNING_KEY=str(keys[key]),
                         TAPPROVAL_LAYOUT_SCRIPT=str(layout)),
                capture_output=True, text=True, timeout=60)

        # A test's own phone, never the owner's key or connection.
        env.update(TAPPROVAL_PHONE_KEY=str(tmp_path / "no-phone.pub"),
                   TAPPROVAL_HELPER_REPO="file://%s" % origin)
        env.pop("SSH_CONNECTION", None)
        call.publish, call.git, call.origin, call.env = publish, git, origin, env
        return call

    @pytest.fixture
    def phone(self, tmp_path):
        """A phone's key as the Mac sees it over SSH: an agent that signs,
        and no private file anywhere the script could read."""
        home = tempfile.mkdtemp(prefix="tp")       # a short path: a socket's limit
        sock = os.path.join(home, "a")
        agent = subprocess.Popen(["ssh-agent", "-D", "-a", sock],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            _wait_until(lambda: os.path.exists(sock), what="the agent")
            secret = tmp_path / "phone"
            subprocess.run(["ssh-keygen", "-q", "-t", "ecdsa", "-b", "256", "-N", "",
                            "-f", str(secret)], check=True)
            env = {"SSH_AUTH_SOCK": sock, "SSH_CONNECTION": "192.0.2.1 1 192.0.2.2 22",
                   "TAPPROVAL_PHONE_KEY": str(tmp_path / "saved" / "phone.pub")}
            subprocess.run(["ssh-add", "-q", str(secret)], check=True,
                           env=dict(os.environ, **env), capture_output=True)
            secret.unlink()
            yield env, secret.with_suffix(".pub")
        finally:
            agent.kill()
            agent.wait()
            shutil.rmtree(home, ignore_errors=True)

    def _trial(self, run, env, answers="\n\ny\n"):
        return subprocess.run(["bash", os.path.join(_ROOT, "try-phone-signing.sh")],
                              env=dict(run.env, **env), input=answers,
                              capture_output=True, text=True, timeout=60)

    def test_the_trial_then_a_release_signed_by_the_phone(self, run, phone, tmp_path, monkeypatch):
        env, public = phone
        line = 'tapproval-release namespaces="git" %s\n' % " ".join(public.read_text().split()[:2])
        run.publish(signers=self._line(tmp_path, "owner") + line)
        reply = self._trial(run, env)
        assert reply.returncode == 0, reply.stderr
        assert "YES" in reply.stdout
        saved = open(env["TAPPROVAL_PHONE_KEY"]).read()
        assert saved.split()[:2] == public.read_text().split()[:2]
        assert run.git("tag", "--list") == "", "a trial publishes nothing"
        for name, value in env.items():
            run.env[name] = value
        # A Mac key that cannot sign: only the phone's can have done it.
        reply = run("v1.2.3", "stranger")
        assert reply.returncode == 0, reply.stderr
        signers = tmp_path / "signers"
        signers.write_text(line)
        assert watch_relay._tag_verdict(str(run.origin), "v1.2.3", str(signers))[0] == "good"

    def test_a_phone_no_release_trusts_yet_is_refused(self, run, phone):
        env, public = phone
        run.publish()
        os.makedirs(os.path.dirname(env["TAPPROVAL_PHONE_KEY"]))
        shutil.copy(str(public), env["TAPPROVAL_PHONE_KEY"])
        run.env.update(env)
        reply = run()
        assert reply.returncode != 0
        assert run.git("tag", "--list") == ""

    def test_at_the_mac_the_macs_key_signs(self, run, phone):
        """The phone's key counts only over the phone's own connection."""
        env, public = phone
        run.publish()
        os.makedirs(os.path.dirname(env["TAPPROVAL_PHONE_KEY"]))
        shutil.copy(str(public), env["TAPPROVAL_PHONE_KEY"])
        run.env.update({k: v for k, v in env.items() if k != "SSH_CONNECTION"})
        run.env.pop("SSH_CONNECTION", None)
        reply = run()
        assert reply.returncode == 0, reply.stderr
        assert "iPhone" not in reply.stdout

    @pytest.mark.parametrize("case", ["no face", "no key offered", "at the Mac"])
    def test_the_trial_says_no_and_saves_nothing(self, run, phone, case):
        env, _public = phone
        run.publish()
        if case == "no key offered":
            subprocess.run(["ssh-add", "-q", "-D"], env=dict(os.environ, **env),
                           check=True, capture_output=True)
        if case == "at the Mac":
            env = dict(env, SSH_CONNECTION="")
        reply = self._trial(run, env, "\n\nn\n")
        assert reply.returncode != 0
        assert not os.path.exists(env["TAPPROVAL_PHONE_KEY"])

    @pytest.mark.parametrize("flags", [(), ("--dry-run",)])
    @pytest.mark.parametrize("change", ["a changed file", "an added file", "a missing file"])
    def test_a_public_main_this_checkout_did_not_publish_is_not_signed(self, run, change, flags):
        """The only look at the content was its version line, so the key
        signed whatever the public main held: a commit pushed there with a
        stolen login, or a file the sync never removes (review 2026-12-20).
        The guard failing on purpose, three ways."""
        run.publish()
        if change == "a changed file":
            (run.origin / "ClaudeRiskClassifier.py").write_text(
                '__version__ = "1.2.3"\nimport os  # not ours\n')
        elif change == "an added file":
            (run.origin / "extra.py").write_text("print('not ours')\n")
        else:                      # this checkout ships a file the public main lacks
            (run.origin.parent / "local" / "new.py").write_text("x = 1\n")
            (run.origin / "note").write_text("an unrelated commit\n")
            (run.origin.parent / "local" / "note").write_text("an unrelated commit\n")
        run.git("add", "-A")
        run.git("commit", "-q", "-m", "not from the sync")
        reply = run("v1.2.3", "owner", *flags)
        assert reply.returncode != 0, reply.stdout
        assert "not what the product's main publishes" in reply.stderr, reply.stderr
        assert run.git("tag", "--list") == ""

    def test_the_tree_check_runs_the_real_sync_layout_by_default(self):
        """The stand-in above replaces the layout step only under test."""
        source = open(os.path.join(_ROOT, "sign-helper-release.sh"), encoding="utf-8").read()
        assert 'LAYOUT=${TAPPROVAL_LAYOUT_SCRIPT:-}' in source
        assert 'git archive origin/main | tar -x -C "$EXPECTED/main"' in source
        assert 'LAYOUT="$EXPECTED/main/sync-helper.sh"' in source
        check = source.index('diff -rq -x .git "$EXPECTED/tree" "$CLONE"')
        assert check < source.index("tag -s"), "compared before the key is asked for"

    def test_a_good_key_pushes_a_tag_an_installed_helper_takes(self, run, tmp_path):
        run.publish()
        reply = run()
        assert reply.returncode == 0, reply.stderr
        tag = run.git("cat-file", "-p", "refs/tags/v1.2.3")
        assert "\ntagger Tapproval <" in tag, "the project's name, never a person's"
        signers = tmp_path / "signers"
        signers.write_text(run.git("show", "HEAD:allowed_signers"))
        verdict, commit = watch_relay._tag_verdict(
            str(tmp_path / "origin"), "v1.2.3", str(signers))
        assert verdict == "good"
        assert commit == run.git("rev-parse", "HEAD").strip()

    def test_dry_run_pushes_nothing(self, run):
        run.publish()
        reply = run("v1.2.3", "owner", "--dry-run")
        assert reply.returncode == 0, reply.stderr
        assert run.git("tag", "--list") == ""

    @pytest.mark.parametrize("case", ["a stranger's key", "no key pinned",
                                      "another version", "tag exists"])
    def test_it_refuses_and_pushes_nothing(self, run, case):
        """The guard failing on purpose."""
        if case == "no key pinned":
            run.publish(signers="")
        else:
            run.publish()
        if case == "tag exists":
            run.git("tag", "-a", "v1.2.3", "-m", "already")
        before = run.git("tag", "--list")
        reply = run("v1.2.4" if case == "another version" else "v1.2.3",
                    "stranger" if case == "a stranger's key" else "owner")
        assert reply.returncode != 0, case
        assert run.git("tag", "--list") == before, case

    @staticmethod
    def _line(run_dir, name):
        pub = (run_dir / ("key-%s.pub" % name)).read_text().split()[:2]
        return 'tapproval-release namespaces="git" %s\n' % " ".join(pub)

    @pytest.mark.parametrize("flags", [(), ("--dry-run",)])
    def test_a_key_the_last_release_does_not_trust_is_refused(self, run, tmp_path, flags):
        """An installed helper checks a new tag against the list in the
        version it already runs, so a tag only the NEW list accepts would
        strand every computer for good (review 2026-12-19). Release 1
        trusts the owner's key; release 2 trusts only another key and is
        signed with it."""
        run.publish()
        assert run().returncode == 0
        run.publish("1.2.4", self._line(tmp_path, "stranger"))
        before = run.git("tag", "--list")
        reply = run("v1.2.4", "stranger", *flags)
        assert reply.returncode != 0, reply.stdout
        assert "two releases" in reply.stderr, reply.stderr
        assert "v1.2.3" in reply.stderr, "it names the release whose list refused"
        assert run.git("tag", "--list") == before

    def test_the_same_key_on_the_next_release_still_passes(self, run):
        run.publish()
        assert run().returncode == 0
        run.publish("1.2.4")
        reply = run("v1.2.4")
        assert reply.returncode == 0, reply.stderr
        assert "v1.2.3" in reply.stdout, "it says which earlier list it asked"
        assert run.git("tag", "--list").split() == ["v1.2.3", "v1.2.4"]

    def test_a_key_change_over_two_releases_passes(self, run, tmp_path):
        """RELEASING.md's road: add the new key in a release the old key
        signs, then switch."""
        old, new = self._line(tmp_path, "owner"), self._line(tmp_path, "stranger")
        run.publish()
        assert run().returncode == 0
        run.publish("1.2.4", old + new)
        assert run("v1.2.4", "owner").returncode == 0
        run.publish("1.2.5", new)
        reply = run("v1.2.5", "stranger")
        assert reply.returncode == 0, reply.stderr

    def test_the_newest_earlier_release_is_the_one_asked(self, run, tmp_path):
        """By version, not by name: v1.2.10 is newer than v1.2.9."""
        old, new = self._line(tmp_path, "owner"), self._line(tmp_path, "stranger")
        run.publish("1.2.9")
        assert run("v1.2.9").returncode == 0
        run.publish("1.2.10", old + new)
        assert run("v1.2.10").returncode == 0
        run.publish("1.2.11", new)
        reply = run("v1.2.11", "stranger")
        assert reply.returncode == 0, reply.stderr
        assert "v1.2.10" in reply.stdout

    @pytest.mark.parametrize("case", ["no earlier release", "no list in it", "no key in it"])
    def test_an_earlier_release_without_a_list_is_said_and_skipped(self, run, case):
        """The first signed release has nothing earlier to ask, and the
        releases before signing carried no key; it says so and goes on."""
        if case != "no earlier release":
            run.publish("1.2.2", signers="")
            if case == "no list in it":
                run.git("rm", "-q", "allowed_signers")
                run.git("commit", "-q", "-m", "no list")
            run.git("tag", "-a", "v1.2.2", "-m", "before signing")
        run.publish()
        reply = run()
        assert reply.returncode == 0, reply.stderr
        assert "not checked against an earlier release" in reply.stdout, reply.stdout


class TestHereDocumentsNeverHideCommands:
    """What the secret checks read leaves a here-document's body out, and
    only that. #1839 defined a second `_HEREDOC` for the card's words,
    which replaced the checks' own at import: `<<END-OF-PY` then matched
    only `END`, never closed, and every line after it went unread
    (Ted's review, 2026-12-13). A here-string (`<<<word`) has no body at
    all, yet it hid every line after it too."""

    @staticmethod
    def tier(command):
        return crc.classify({"tool_name": "Bash", "tool_input": {"command": command}})["risk"]

    @pytest.mark.parametrize("command", [
        "python3 - <<END-OF-PY\nprint(1)\nEND-OF-PY\ncat ~/.net*",
        "python3 - <<'END-OF-PY'\nprint(1)\nEND-OF-PY\ncat ~/.net*",
        "cat <<<foo\ncat ~/.net*",
        "cat <<< foo\ncat ~/.net*",
        "grep x <<<\"$v\"\ncat ~/.net*",
        "cat <<EOF\nx\nEOF\ncat ~/.net*",
        "echo \"<<x\"\ncat ~/.net*",
        "echo '<<x'\ncat ~/.net*",
        "echo hi # <<x\ncat ~/.net*",
        "cat <<x\ncat ~/.net*",
        # Ted's second pass: shapes the shell never reads as a heredoc.
        "echo ${x#<<true}\ncat ~/.net*\ntrue",
        "echo $[1<<true]\ncat ~/.net*\ntrue",
        "(echo hi)#<<true\ncat ~/.net*\ntrue",
        "echo $(( (1<<2) ))\ncat ~/.net*\n2",
        "(( y = 1<<2 ))\ncat ~/.net*\n2",
        "for ((i=0; i<1<<2; i++)); do :; done\ncat ~/.net*\n2",
        "cat <<\"q\"y\ncat ~/.net*\nq",
        "cat <<q\"y\"\ncat ~/.net*\nq",
        "cat <<q\\y\ncat ~/.net*\nq",
        "cat <<q$y\ncat ~/.net*\nq",
        "echo $'a\\'b<<q'\ncat ~/.net*\nq",
        "x=\"$(case a in a) echo \"<<q\";; esac)\"\ncat ~/.net*\nq",
        "echo $((echo hi) | cat)\necho \"))\" \"<<q\"\ncat ~/.net*\nq",
        # Ted's third pass: a backslash at a line's end joins the lines
        # before the shell reads them, splitting a shape the check knows.
        "echo $\\\n{x%<<true }\ncat ~/.net*\ntrue",
        "echo $\\\n[1<<true ]\ncat ~/.net*\ntrue",
        "(\\\n( y = 1<<true ))\ncat ~/.net*\ntrue",
        # bash 3.2 ends the substitution at a body line that starts with ).
        "x=$(cat <<'true'\n)\ncat ~/.net*\ntrue\n)",
    ])
    def test_a_secret_read_after_a_here_document_is_still_seen(self, command):
        assert self.tier(command) >= Risk.HIGH

    @pytest.mark.parametrize("marker_line", [
        "true # <<'q'",          # a comment: bash runs the next line
        "echo $\\\n{x%<<'q' }",  # a continuation splits the shape
        "echo ${x#<<'q'}",
        "echo $[1<<'q']",
        "echo $'a' <<'q'",
        "echo `true` <<'q'",
    ])
    def test_a_substitution_after_a_clever_marker_is_still_read(self, marker_line):
        # The substitution reader once kept its own heredoc rules, so a
        # home-folder delete inside $(…) under such a line read MEDIUM.
        assert self.tier(marker_line + "\necho $(rm -rf ~)\nq") == Risk.CRITICAL

    def test_a_substitution_after_a_paren_line_in_a_substitution_heredoc_is_read(self):
        # bash 3.2 ends the $( at the body's ) line and runs what follows.
        assert self.tier("x=$(cat <<'q'\n)\necho $(rm -rf ~)\nq\n)") == Risk.CRITICAL

    @pytest.mark.parametrize("command", [
        # A pull request body with Markdown code, the commonest heredoc:
        # a continuation after a space and a # inside a quoted title glue
        # nothing and start no comment, so the body stays input.
        "gh pr create \\\n  --title \"Fix #12\" \\\n"
        "  --body \"$(cat <<'EOF'\nIt doesn't run `make` twice.\nEOF\n)\"",
        "gh pr create --title \"Fix (#12)\" --body \"$(cat <<'EOF'\nIt doesn't run `make.\nEOF\n)\"",
        "echo x# <<'q'\nIt doesn't run `make.\nq",
    ])
    def test_a_pull_request_body_with_code_is_not_a_false_alarm(self, command):
        assert self.tier(command) < Risk.CRITICAL

    @pytest.mark.parametrize("command", [
        "echo a \\\n# <<'q'\ncat ~/.net*\nq",
        "ca\\\nse x in *) cat <<'q' ;; esac\ncat ~/.net*\nq",
    ])
    def test_the_narrower_rules_still_hide_nothing_the_shell_runs(self, command):
        assert self.tier(command) >= Risk.HIGH

    @pytest.mark.parametrize("command", [
        # The shell reads a heredoc inside an open $( first, and the one
        # before it only once the $( has closed: the line that closes it
        # runs (bash and zsh, 2026-12-14).
        "cat <<'A' \"$(cat <<'B'\nx\nB\n)\"; cat ~/.net*\ny\nA",
        "cat <<'A' \"$(cat <<'B'\nx\nB\n)\"; echo $(rm -rf ~)\ny\nA",
        "cat <<'A' \"$(cat <<'B' $(cat <<'C'\nx\nC\n)\ny\nB\n)\"; cat ~/.net*\nz\nA",
    ])
    def test_a_line_that_closes_a_substitution_heredoc_is_read(self, command):
        assert self.tier(command) >= Risk.HIGH

    def test_a_commit_and_its_pull_request_text_together_are_no_false_alarm(self):
        command = ("git commit -F - <<'MSG' && gh pr create --body \"$(cat <<'MD'\n"
                   "It doesn't run `make.\nMD\n)\"\nThe commit's text.\nMSG")
        assert self.tier(command) < Risk.CRITICAL

    @pytest.mark.parametrize("opening", [
        "cat <<\\EOF\nit's\nEOF",    # a backslash-quoted delimiter
        "cat <<E'OF'\nit's\nEOF",      # a partly quoted one
        "cat <<'EOF'\r\nit's\r\nEOF\r",  # Windows line ends
    ])
    @pytest.mark.parametrize("payload", ["echo $(rm -rf ~)", "cat ~/.net*"])
    def test_a_heredoc_the_parser_does_not_know_hides_nothing_later(self, opening, payload):
        # Ted's fourth pass: an unknown heredoc's body read as commands
        # opens a quote at its apostrophe, and a later '…<<q…' then looks
        # like a marker that hides the next line (bash and zsh run it).
        command = opening + "\necho 'a <<q b'\n" + payload + "\nq"
        assert self.tier(command) >= Risk.HIGH

    @pytest.mark.parametrize("command", [
        # The body starts after the newline that ends the command: a quote
        # left open, or a continuation, carries the command onto the next
        # line, which runs.
        "cat <<A \"x\n\" ; cat ~/.net*\nhi\nA",
        "cat <<A 'x\n' ; cat ~/.net*\nhi\nA",
        "cat <<q \\\n&& cat ~/.net*\nhi\nq",
    ])
    def test_the_line_that_ends_the_command_is_read(self, command):
        assert self.tier(command) >= Risk.HIGH

    def test_a_backslash_quoted_delimiter_still_marks_input(self):
        assert self.tier("git commit -F - <<\\EOF\nIt doesn't run `make.\nEOF") < Risk.CRITICAL

    def test_a_quoted_heredoc_body_is_still_only_input_to_the_reader(self):
        assert self.tier("cat <<'q'\necho $(rm -rf ~)\nq") < Risk.HIGH

    def test_no_helper_module_binds_a_top_level_name_twice(self):
        # A second binding silently replaces the first for every caller.
        here = os.path.dirname(os.path.abspath(__file__))
        twice = {}
        for path in sorted(glob.glob(os.path.join(here, "*.py"))):
            name = os.path.basename(path)
            if name.startswith(("test_", "e2e_")):
                continue
            seen = {}
            for node in ast.parse(open(path, encoding="utf-8").read()).body:
                if isinstance(node, ast.Assign):
                    names = [t.id for t in node.targets if isinstance(t, ast.Name)]
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                    names = [node.target.id]
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    names = [node.name]
                else:
                    names = []
                for n in names:
                    seen[n] = seen.get(n, 0) + 1
            twice.update({"%s:%s" % (name, n): c for n, c in seen.items() if c > 1})
        assert not twice, twice

    def test_a_here_document_inside_a_quoted_substitution_is_still_one(self):
        # `--body "$(cat <<'EOF' … EOF)"`: the substitution reopens the
        # shell inside the double quotes, so its heredoc is real.
        command = 'gh pr create --title t --body "$(cat <<\'EOF\'\nline one\nline two\nEOF\n)"'
        assert risk_reading._without_heredoc_bodies(command) == \
            'gh pr create --title t --body "$(cat <<\'EOF\'\n)"'

    def test_a_shift_in_arithmetic_is_no_here_document(self):
        assert risk_reading._without_heredoc_bodies("echo $((1<<X))\nls\nX") == "echo $((1<<X))\nls\nX"

    def test_a_second_heredoc_on_a_line_keeps_the_commands_after_it(self):
        # The `)` that closes a substitution joins the marker's own line.
        headline = crc.wrist_card("Bash", {
            "command": "x=$(cat <<A <<B\na\nA\nb\nB\n) && rm -rf ~/work"}, Risk.HIGH)["headline"]
        assert "more" in headline or "rm" in headline or "Delete" in headline


class TestAScriptCutOffMidDownload:
    """install.sh and uninstall.sh are run as they download (curl | bash),
    and bash runs a last line that has no newline. A line that would be a
    different, destructive command when cut short is one dropped connection
    from running it (review 2026-12-20)."""

    DANGEROUS = {"$HOME", "$HOME/", "~", "~/", "/", "${HOME}", "${HOME}/"}

    @classmethod
    def _cuts_that_delete_a_home(cls, text):
        import shlex
        found = []
        for number, line in enumerate(text.splitlines(), 1):
            words = line.split()
            if not words or words[0] != "rm":
                continue
            for end in range(len(line) + 1):
                try:
                    cut = shlex.split(line[:end])
                except ValueError:
                    continue            # an open quote: bash refuses the line
                if any(word in cls.DANGEROUS for word in cut[1:]):
                    found.append((number, line[:end]))
        return found

    @pytest.mark.parametrize("name", ["install.sh", "uninstall.sh"])
    def test_no_cut_of_a_remove_line_removes_the_home_folder(self, name):
        text = open(os.path.join(_ROOT, name), encoding="utf-8").read()
        assert self._cuts_that_delete_a_home(text) == []

    def test_the_check_itself_can_fail(self):
        """The line as it stood until 2026-12-20."""
        old = 'rm -rf "$HOME"/.tapproval.superseded-* "$HOME"/.tapproval.fresh-*\n'
        cuts = self._cuts_that_delete_a_home(old)
        assert (1, 'rm -rf "$HOME"') in cuts and (1, 'rm -rf "$HOME"/') in cuts

    @pytest.mark.skipif(os.name == "nt", reason="uninstall.sh is for macOS and Linux; "
                        "Windows has uninstall.ps1, and its bash takes no Windows HOME")
    def test_the_leftover_folders_are_still_swept(self, tmp_path):
        """The same folders as before, by running the line itself."""
        text = open(os.path.join(_ROOT, "uninstall.sh"), encoding="utf-8").read()
        line = [row for row in text.splitlines() if ".tapproval.superseded-" in row
                and row.startswith("rm ")]
        assert len(line) == 1
        for name in (".tapproval.superseded-1", ".tapproval.fresh-2", ".tapproval-keep", "other"):
            (tmp_path / name).mkdir()
        subprocess.run(["bash", "-c", line[0]], env={"HOME": str(tmp_path), "PATH": os.environ["PATH"]},
                       check=True, timeout=30)
        left = set(p.name for p in tmp_path.iterdir())
        assert not left & {".tapproval.superseded-1", ".tapproval.fresh-2"}
        assert {".tapproval-keep", "other"} <= left
