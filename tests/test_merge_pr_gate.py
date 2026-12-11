"""`scripts/merge_pr_gate.sh`, run for real against a local stand-in for GitHub.

The gate merges one PR by squash only when three things agree on one head
and CI is green on it, then proves master's tree. Here "GitHub" is a bare
repository next to a throwaway clone: a fake `gh` answers from JSON files
and, on `gh pr merge`, squash-merges the PR head onto that repository's
master the way GitHub does. Real git does the fetching and the tree math,
and the fake answers the script's `--jq` filters with the real `jq`. Nothing
here touches the network or the real repository.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "merge_pr_gate.sh"
# Not this project's: the script must take its repository from --repo alone.
REPO = "example/project"
PR = "7"

pytestmark = pytest.mark.skipif(shutil.which("jq") is None, reason="jq is not installed (the fake gh renders the script's jq filters with it)")

# A fake `gh`. State lives in FAKE_GH_DIR:
#   pr.json          the pull request, as the API returns it
#   check-runs.json  {sha: [check runs]} ; a sha that is not there has none
#   merge-mode       "" | refuse | refuse-sibling | sibling-first
#   pulls-unreadable / checks-unreadable   the endpoint answers with an error
#   readback-fails   the PR cannot be read once it is merged
#   calls.log        every invocation, one line each
# On `gh pr merge` it plays GitHub in FAKE_GIT_DIR, a clone of the bare
# repository: it lands the squash commit on master and updates pr.json.
FAKE_GH = r'''#!/usr/bin/env python3
import json
import os
import re
import subprocess
import sys
from pathlib import Path

state = Path(os.environ["FAKE_GH_DIR"])
gitdir = os.environ["FAKE_GIT_DIR"]
args = sys.argv[1:]
with (state / "calls.log").open("a") as log:
    log.write("gh " + " ".join(args) + "\n")


def git(*argv):
    r = subprocess.run(["git", "-C", gitdir, *argv], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"fake gh: git {argv[0]} failed: {r.stderr}")
    return r.stdout.strip()


def jq(expr, data):
    r = subprocess.run(["jq", "-r", expr], input=json.dumps(data), text=True, capture_output=True)
    sys.stdout.write(r.stdout)
    return r.returncode


if args[0] == "api":
    endpoint = args[1]
    expr = args[args.index("--jq") + 1]
    if re.fullmatch(r"repos/[^/]+/[^/]+/pulls/\d+", endpoint):
        if (state / "pulls-unreadable").exists():
            sys.exit("fake gh: the pulls endpoint is unreadable")
        pr = json.loads((state / "pr.json").read_text())
        if (state / "readback-fails").exists() and pr["merged"]:
            sys.exit("fake gh: the pulls endpoint is unreadable after the merge")
        sys.exit(jq(expr, pr))
    m = re.fullmatch(r"repos/[^/]+/[^/]+/commits/([0-9a-f]{40})/check-runs\?per_page=100(?:&page=(\d+))?", endpoint)
    if m:
        if (state / "checks-unreadable").exists():
            sys.exit("fake gh: the check-runs endpoint is unreadable")
        runs = json.loads((state / "check-runs.json").read_text()).get(m.group(1), [])
        page = int(m.group(2) or 1)
        chunk = runs[(page - 1) * 100 : page * 100]
        sys.exit(jq(expr, {"total_count": len(runs), "check_runs": chunk}))
    sys.exit(f"fake gh: unexpected endpoint {endpoint}")

if args[:2] == ["pr", "merge"]:
    mode_file = state / "merge-mode"
    mode = mode_file.read_text().strip() if mode_file.exists() else ""
    pr = json.loads((state / "pr.json").read_text())
    pinned = args[args.index("--match-head-commit") + 1]
    if pinned != pr["head"]["sha"]:
        sys.exit("fake gh: the pinned head is not the PR's head")
    git("fetch", "-q", "origin", "master", f"refs/pull/{pr['number']}/head")
    git("checkout", "-q", "--detach", "origin/master")
    if mode in ("sibling-first", "refuse-sibling"):
        Path(gitdir, "sibling.txt").write_text("a sibling pull request landed first\n")
        git("add", "sibling.txt")
        git("commit", "-q", "-m", "a sibling pull request")
        git("push", "-q", "origin", "HEAD:master")
    if mode in ("refuse", "refuse-sibling"):
        sys.exit("fake gh: the merge was refused")
    git("merge", "-q", "--squash", pinned)
    git("commit", "-q", "-m", f"#{pr['number']}: squashed")
    git("push", "-q", "origin", "HEAD:master")
    pr.update(state="closed", merged=True, merged_at="2026-12-11T16:00:00Z",
              merge_commit_sha=git("rev-parse", "HEAD"), merged_by={"login": "ghost"})
    (state / "pr.json").write_text(json.dumps(pr))
    sys.exit(0)

sys.exit(f"fake gh: unexpected command {args}")
'''

GREEN = {"name": "test (3.12)", "status": "completed", "conclusion": "success"}


def check(name: str, status: str, conclusion: str | None) -> dict[str, str | None]:
    """One check run as the API shapes it (a running leg has no conclusion)."""
    return {"name": name, "status": status, "conclusion": conclusion}


class GitHub:
    """A bare repository with a master and one open PR, and a checkout for the gate."""

    def __init__(self, root: Path):
        self.root = root
        self.bare = root / "remote.git"
        self.hub = root / "hub"      # the gate's --checkout: it is only fetched in
        self.server = root / "server"  # GitHub's side of it, where the fake gh merges
        self.state = root / "gh"
        self.bin = root / "bin"
        self.env = {
            **{k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")},
            "PATH": f"{self.bin}:{os.environ.get('PATH', '')}",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": "file",  # the remote is a local path; nothing can leave
            "FAKE_GH_DIR": str(self.state),
            "FAKE_GIT_DIR": str(self.server),
        }

    def git(self, *args: str, cwd: Path | None = None) -> str:
        r = subprocess.run(["git", *args], cwd=cwd or self.server, env=self.env, capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, f"git {' '.join(args)}: {r.stderr}"
        return r.stdout.strip()

    def build(self) -> None:
        self.bin.mkdir()
        self.state.mkdir()
        gh = self.bin / "gh"
        gh.write_text(FAKE_GH)
        gh.chmod(0o755)
        self.git("init", "-q", "--bare", "-b", "master", str(self.bare), cwd=self.root)
        for clone in (self.hub, self.server):
            self.git("clone", "-q", str(self.bare), str(clone), cwd=self.root)
            self.git("config", "user.name", "gate tests", cwd=clone)
            self.git("config", "user.email", "gate@example.invalid", cwd=clone)
        (self.server / "README").write_text("master\n")
        self.git("add", "README")
        self.git("commit", "-q", "-m", "the base")
        self.git("push", "-q", "origin", "master")
        # The PR: one commit on top of master, pushed where GitHub serves heads.
        self.git("checkout", "-q", "-b", "pr")
        (self.server / "feature.txt").write_text("from the pull request\n")
        self.git("add", "feature.txt")
        self.git("commit", "-q", "-m", "the change")
        self.head = self.git("rev-parse", "HEAD")
        self.git("push", "-q", "origin", f"pr:refs/pull/{PR}/head")
        self.git("checkout", "-q", "master")
        self.git("fetch", "-q", "origin", cwd=self.hub)
        # what the gate fetches before it asks anything: the PR head's objects
        self.git("fetch", "-q", "origin", f"refs/pull/{PR}/head", cwd=self.hub)
        (self.hub / "scripts").mkdir()
        shutil.copy(SCRIPT, self.hub / "scripts" / SCRIPT.name)
        self.set_pr()

    def set_pr(self, **fields) -> None:
        pr = {"number": int(PR), "state": "open", "merged": False, "head": {"sha": self.head},
              "merged_at": None, "merge_commit_sha": None, "merged_by": None}
        pr.update(fields)
        (self.state / "pr.json").write_text(json.dumps(pr))

    def set_checks(self, runs: list[dict[str, str | None]]) -> None:
        """The check runs of the PR head; any other sha keeps none."""
        (self.state / "check-runs.json").write_text(json.dumps({self.head: runs}))

    def push_to_pr(self, text: str) -> str:
        """A later commit on the PR: the sha the gates ran on is now stale."""
        self.git("checkout", "-q", "pr")
        (self.server / "later.txt").write_text(text)
        self.git("add", "later.txt")
        self.git("commit", "-q", "-m", "a later commit")
        self.git("push", "-q", "-f", "origin", f"pr:refs/pull/{PR}/head")
        self.git("checkout", "-q", "master")
        head = self.git("rev-parse", "pr")
        self.set_pr(head={"sha": head})
        return head

    def land_on_master(self, name: str, text: str) -> None:
        """Another PR lands on master while this one is waiting."""
        self.git("checkout", "-q", "master")
        (self.server / name).write_text(text)
        self.git("add", name)
        self.git("commit", "-q", "-m", f"a sibling lands {name}")
        self.git("push", "-q", "origin", "master")

    def gate(self, *args: str) -> subprocess.CompletedProcess[str]:
        script = self.hub / "scripts" / SCRIPT.name
        assert script.exists(), "the copy in the throwaway checkout, never the real script"
        return subprocess.run(["bash", str(script), *args], cwd=self.hub, env=self.env, capture_output=True, text=True, timeout=120)

    def run(self, *extra: str, head: str | None = None) -> subprocess.CompletedProcess[str]:
        return self.gate("--repo", REPO, "--pr", PR, "--head", head or self.head, "--checkout", str(self.hub), *extra)

    def master(self) -> str:
        return self.git("rev-parse", "master", cwd=self.bare)

    def tree(self) -> str:
        return self.git("rev-parse", "master^{tree}", cwd=self.bare)

    def files_on_master(self) -> list[str]:
        return self.git("ls-tree", "-r", "--name-only", "master", cwd=self.bare).splitlines()

    def pr_state(self) -> dict:
        return json.loads((self.state / "pr.json").read_text())

    def calls(self, needle: str = "") -> list[str]:
        """Every gh invocation containing `needle`, in order."""
        log = self.state / "calls.log"
        return [line for line in log.read_text().splitlines() if needle in line] if log.exists() else []


@pytest.fixture()
def github(tmp_path):
    g = GitHub(tmp_path)
    g.build()
    return g


def assert_nothing_merged(g: GitHub, before: str, r: subprocess.CompletedProcess[str]) -> None:
    """The strongest form of a refusal: the merge was never even requested."""
    assert g.calls("pr merge") == [], g.calls()
    assert g.master() == before
    assert g.pr_state()["merged"] is False
    assert "TREE_" not in r.stdout, r.stdout


NOT_GREEN = [
    check("lint", "completed", "failure"),
    check("lint", "completed", "cancelled"),
    check("lint", "completed", "timed_out"),
    check("lint", "completed", "action_required"),
    check("lint", "in_progress", None),
    check("lint", "queued", None),
]


@pytest.mark.parametrize("run", NOT_GREEN, ids=lambda run: f"{run['status']}/{run['conclusion']}")
def test_refuses_a_head_that_is_not_green(github, run):
    """One green leg is not CI: any other leg failing or still running refuses."""
    g = github
    g.set_checks([GREEN, run])
    before = g.master()
    r = g.run()
    assert r.returncode == 5, r.stdout + r.stderr
    assert "CI not green" in r.stderr and "check-runs=2 not-green=1" in r.stderr
    assert_nothing_merged(g, before, r)


def test_refuses_a_head_with_no_check_runs(github):
    """Zero check-runs is what GitHub answers for a commit it never tested."""
    g = github
    g.set_checks([])
    before = g.master()
    r = g.run()
    assert r.returncode == 5, r.stdout + r.stderr
    assert "check-runs=0 not-green=0" in r.stderr
    assert_nothing_merged(g, before, r)


def test_reads_every_page_of_check_runs(github):
    """A full page is not a tally: the failure on page two must still refuse."""
    g = github
    g.set_checks([check(f"leg {i}", "completed", "success") for i in range(100)] + [check("last leg", "completed", "failure")])
    before = g.master()
    r = g.run()
    assert r.returncode == 5, r.stdout + r.stderr
    assert "check-runs=101 not-green=1" in r.stderr
    pages = [c.split(" --jq")[0] for c in g.calls("check-runs")]
    assert pages == [
        f"gh api repos/{REPO}/commits/{g.head}/check-runs?per_page=100&page=1",
        f"gh api repos/{REPO}/commits/{g.head}/check-runs?per_page=100&page=2",
    ]
    assert_nothing_merged(g, before, r)


def test_refuses_when_the_pr_gained_a_commit_after_the_gates_ran(github):
    """The pinned head is the one the gates ran on. GitHub's head moved: stop."""
    g = github
    stale = g.head
    new = g.push_to_pr("landed after the gates ran\n")
    g.set_checks([GREEN])
    before = g.master()
    r = g.run(head=stale)
    assert r.returncode == 7, r.stdout + r.stderr
    assert f"remote head {new} != {stale}" in r.stderr
    assert g.calls("check-runs") == [], "CI of a head GitHub no longer has is not asked for"
    assert_nothing_merged(g, before, r)


def test_refuses_when_the_local_ref_is_not_the_pinned_head(github):
    """The local ref is the first gate: nothing is asked of GitHub at all."""
    g = github
    g.set_checks([GREEN])
    other = g.master()
    g.git("update-ref", "refs/gated/pr", other, cwd=g.hub)
    before = g.master()
    r = g.run("--local-ref", "refs/gated/pr")
    assert r.returncode == 8, r.stdout + r.stderr
    assert f"local ref refs/gated/pr holds {other}, expected {g.head}" in r.stderr
    assert g.calls() == []
    assert_nothing_merged(g, before, r)


def test_refuses_a_head_that_conflicts_with_master(github):
    """A clean trial merge comes before the real one; a conflict never reaches gh."""
    g = github
    g.set_checks([GREEN])
    g.land_on_master("feature.txt", "the same file, added on master by someone else\n")
    before = g.master()
    r = g.run()
    assert r.returncode == 6, r.stdout + r.stderr
    assert "trial merge conflicts" in r.stderr
    assert_nothing_merged(g, before, r)


def test_merges_a_green_head_and_proves_the_tree(github):
    """The round trip the tool exists for: gated, pinned, merged, and master
    is exactly the merge that was tried before anything was merged."""
    g = github
    # skipped and neutral are green: path-filtered legs skip, and neutral is
    # not a failure.
    g.set_checks([GREEN, check("changes", "completed", "neutral"), check("deploy", "completed", "skipped")])
    expected = g.git("merge-tree", "--write-tree", "master", "pr")
    before = g.master()
    g.git("update-ref", "refs/gated/pr", g.head, cwd=g.hub)
    # No --checkout: the default is the one the script lives in.
    r = g.gate("--repo", REPO, "--pr", PR, "--head", g.head, "--local-ref", "refs/gated/pr")
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"pre: master={before} expected_tree={expected}" in r.stdout
    assert "merge rc=0" in r.stdout
    assert "merged=true" in r.stdout and "state=closed" in r.stdout, "the read-back of the PR"
    assert [line for line in r.stdout.splitlines() if line.startswith("TREE_")] == [
        "TREE_OK: master is exactly the merge of the gated head"
    ]
    assert g.tree() == expected
    assert g.master() != before
    assert g.pr_state()["merged"] is True
    assert g.git("rev-parse", "origin/master", cwd=g.hub) == g.master()
    assert g.calls("pr merge") == [f"gh pr merge {PR} --repo {REPO} --squash --match-head-commit {g.head}"]
    assert [c.split(" --jq")[0] for c in g.calls("check-runs")] == [
        f"gh api repos/{REPO}/commits/{g.head}/check-runs?per_page=100&page=1"
    ]
    assert g.calls()[-1].startswith(f"gh api repos/{REPO}/pulls/{PR} --jq"), g.calls()
    assert all(REPO in c for c in g.calls()), "every gh call names the repository"
    assert g.files_on_master() == ["README", "feature.txt"]


def test_says_tree_moved_when_a_sibling_lands_under_the_merge(github):
    """Two merges in flight: this PR merges, and master is more than it."""
    g = github
    g.set_checks([GREEN])
    (g.state / "merge-mode").write_text("sibling-first\n")
    r = g.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "merged=true" in r.stdout, "the PR itself did merge"
    verdicts = [line for line in r.stdout.splitlines() if line.startswith("TREE_")]
    assert len(verdicts) == 1 and verdicts[0].startswith("TREE_MOVED: a sibling landed under the merge"), r.stdout
    # the trial tree (base + this head) is not what master carries now
    assert g.tree() != g.git("merge-tree", "--write-tree", "pr~1", "pr")
    assert g.pr_state()["merged"] is True
    assert g.files_on_master() == ["README", "feature.txt", "sibling.txt"]


def test_reports_not_merged_when_gh_refuses(github):
    g = github
    g.set_checks([GREEN])
    (g.state / "merge-mode").write_text("refuse\n")
    before = g.master()
    r = g.run()
    assert r.returncode == 1, r.stdout + r.stderr
    assert "merge rc=1" in r.stdout
    assert "NOT_MERGED" in r.stdout and "TREE_" not in r.stdout
    assert g.master() == before
    assert g.pr_state()["merged"] is False


def test_a_refused_merge_is_not_moved_however_master_moved(github):
    """A sibling landing at the same time must not dress a refusal up as a
    merge: the read-back of the PR decides."""
    g = github
    g.set_checks([GREEN])
    (g.state / "merge-mode").write_text("refuse-sibling\n")
    r = g.run()
    assert r.returncode == 1, r.stdout + r.stderr
    assert "NOT_MERGED" in r.stdout
    assert "TREE_" not in r.stdout
    assert "sibling.txt" in g.files_on_master()
    assert "feature.txt" not in g.files_on_master()


def test_fails_closed_when_the_pr_cannot_be_read_back(github):
    """gh said the merge went through, but nobody read the PR: no verdict."""
    g = github
    g.set_checks([GREEN])
    (g.state / "readback-fails").touch()
    r = g.run()
    assert r.returncode == 10, r.stdout + r.stderr
    assert "READBACK_FAILED" in r.stdout
    assert "TREE_" not in r.stdout and "NOT_MERGED" not in r.stdout
    assert "feature.txt" in g.files_on_master(), "the operator is told to look, with the state printed"


@pytest.mark.parametrize("flag, endpoint", [
    ("pulls-unreadable", f"cannot read PR #{PR} from {REPO}"),
    ("checks-unreadable", "cannot read the check-runs"),
], ids=["pulls", "check-runs"])
def test_an_unreadable_api_is_an_error_not_a_verdict(github, flag, endpoint):
    """A failed read is neither green nor a head: it aborts, as itself."""
    g = github
    g.set_checks([GREEN])
    (g.state / flag).touch()
    before = g.master()
    r = g.run()
    assert r.returncode == 9, r.stdout + r.stderr
    assert endpoint in r.stderr
    assert "CI not green" not in r.stderr
    assert_nothing_merged(g, before, r)


@pytest.mark.parametrize("args, message", [
    (["--repo", "example", "--pr", PR, "--head", "0" * 40], "--repo must be OWNER/NAME"),
    (["--repo", REPO, "--pr", "seven", "--head", "0" * 40], "--pr must be a number"),
    (["--repo", REPO, "--pr", PR, "--head", "abc123"], "full 40-hex sha"),
    (["--repo", REPO, "--pr", PR, "--head", "0" * 40, "--squash"], "unknown arg: --squash"),
    (["--repo", REPO, "--pr", PR, "--head"], "--head needs a value"),
    (["--repo", REPO, "--pr", PR, "--head", "0" * 40, "--checkout", "/not/a/checkout"], "not a git checkout"),
], ids=["repo", "pr", "head", "unknown-arg", "missing-value", "checkout"])
def test_rejects_a_bad_invocation_before_any_call(github, args, message):
    r = github.gate(*args)
    assert r.returncode == 2, r.stdout + r.stderr
    assert message in r.stderr
    assert github.calls() == []


def test_the_script_parses():
    assert subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True).returncode == 0
