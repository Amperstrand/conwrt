"""`scripts/push_pr_gate.sh`, run for real against a local stand-in for GitHub.

The gate exists because of conwrt#1116: `pr/nr7101-failover` existed on both
`Amperstrand/conwrt` and `felixfelix-bot/conwrt`, and `git push origin
HEAD:pr/nr7101-failover` succeeded — printing the usual "Create a pull
request" hint — while the PR kept reporting its old head. The push looked
like the whole story; nothing in its output said "this is not the branch the
PR reads".

So the gate proves two things, in this order, and refuses before pushing when
the first is false:

  1. the remote being pushed to IS the PR's head repository (owner/repo), and
  2. after the push, the PR's `.head.sha` IS the sha that was pushed.

Here "GitHub" is a fake `gh` answering from a JSON file with the script's own
`--jq` filter rendered by the real `jq`, and the remotes are local bare
repositories reached through `url.<path>.insteadOf` — so `git` does the real
push, over the real URL the gate reads, without touching the network.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "push_pr_gate.sh"
# Not this project's: the script must take its repository from --repo alone.
REPO = "example/project"
HEAD_REPO = "example/fork"
PR = "7"
BRANCH = "pr/topic"

pytestmark = pytest.mark.skipif(
    shutil.which("jq") is None,
    reason="jq is not installed (the fake gh renders the script's jq filter with it)",
)


FAKE_GH = r'''#!/usr/bin/env python3
"""A fake `gh`: answers `api repos/<owner>/<name>/pulls/<n>` from pr.json."""
import json
import os
import subprocess
import sys
from pathlib import Path

state = Path(os.environ["FAKE_GH_DIR"])
args = sys.argv[1:]
with (state / "calls.log").open("a") as log:
    log.write("gh " + " ".join(args) + "\n")

if not args or args[0] != "api":
    sys.exit("fake gh: only `api` is implemented, got: " + " ".join(args))

path = args[1]
rest = args[2:]
if not path.startswith("repos/"):
    sys.exit("fake gh: only repos/ paths are implemented, got: " + path)

if (state / "pulls-unreadable").exists():
    sys.stderr.write("fake gh: HTTP 502 Bad Gateway\n")
    sys.exit(1)

doc = json.loads((state / "pr.json").read_text())
if (state / "head-stuck").exists():
    # The PR head does not move: exactly the #1116 symptom, where the push
    # went to a remote no PR reads.
    doc["head"]["sha"] = doc["head"]["sha_before_push"]

if "--jq" in rest:
    expr = rest[rest.index("--jq") + 1]
    r = subprocess.run(["jq", "-r", expr], input=json.dumps(doc), text=True,
                       capture_output=True)
    if r.returncode != 0:
        sys.exit("fake gh: jq failed: " + r.stderr)
    sys.stdout.write(r.stdout)
else:
    sys.stdout.write(json.dumps(doc) + "\n")
'''


def _git(*argv, cwd=None):
    r = subprocess.run(["git", *argv], cwd=cwd, capture_output=True, text=True)
    if r.returncode != 0:
        raise AssertionError(f"git {argv} failed: {r.stderr}")
    return r.stdout.strip()


class Rig:
    """A bare 'head repo', a bare 'other repo', and a clone with two remotes.

    The remotes carry GitHub-shaped URLs; `insteadOf` rewrites them to the
    local bare repositories, so the gate reads the URL it would read in
    production and git still pushes locally.
    """

    def __init__(self, tmp_path: Path):
        self.tmp = tmp_path
        self.gh_dir = tmp_path / "gh"
        self.gh_dir.mkdir()
        self.gh_dir.joinpath("calls.log").write_text("")
        gh = self.gh_dir / "gh"
        gh.write_text(FAKE_GH)
        gh.chmod(0o755)

        for name in ("head.git", "other.git", "work"):
            self.tmp.joinpath(name).mkdir()

        self.head_url = f"https://github.com/{HEAD_REPO}.git"
        self.other_url = f"https://github.com/{REPO}.git"
        self.head_bare = (self.tmp / "head.git").resolve()
        self.other_bare = (self.tmp / "other.git").resolve()
        _git("init", "--bare", "-q", "-b", "master", str(self.head_bare))
        _git("init", "--bare", "-q", "-b", "master", str(self.other_bare))

        self.work = self.tmp / "work"
        _git("init", "-q", "-b", BRANCH, cwd=self.work)
        _git("config", "user.email", "gate@example.invalid", cwd=self.work)
        _git("config", "user.name", "gate", cwd=self.work)
        _git("config", f"url.{self.head_bare}.insteadOf", self.head_url, cwd=self.work)
        _git("config", f"url.{self.other_bare}.insteadOf", self.other_url, cwd=self.work)
        _git("remote", "add", "fork", self.head_url, cwd=self.work)
        _git("remote", "add", "origin", self.other_url, cwd=self.work)

        self.work.joinpath("README").write_text("a tree\n")
        _git("add", "README", cwd=self.work)
        _git("commit", "-q", "-m", "one", cwd=self.work)
        # A commit the PR does NOT point at yet: the "stuck head" is the sha a
        # PR still reports after a push that went to a repository it does not
        # read (#1116: four commits sat on the wrong remote).
        self.old_sha = _git("rev-parse", "HEAD", cwd=self.work)
        self.work.joinpath("SECOND").write_text("two\n")
        _git("add", "SECOND", cwd=self.work)
        _git("commit", "-q", "-m", "two", cwd=self.work)
        self.sha = _git("rev-parse", "HEAD", cwd=self.work)

        self.write_pr(head_sha=self.sha, head_repo=HEAD_REPO)

    def write_pr(self, head_sha: str, head_repo: str = HEAD_REPO,
                 state: str = "open", merged: bool = False):
        doc = {
            "number": int(PR),
            "state": state,
            "merged": merged,
            "head": {
                "ref": BRANCH,
                "sha": head_sha,
                "sha_before_push": self.old_sha,
                "repo": {"full_name": head_repo},
            },
            "base": {"repo": {"full_name": REPO}},
        }
        (self.gh_dir / "pr.json").write_text(json.dumps(doc))

    def flag(self, name: str):
        (self.gh_dir / name).touch()

    def run(self, *argv: str):
        env = dict(os.environ)
        env["PATH"] = str(self.gh_dir) + os.pathsep + env.get("PATH", "")
        env["FAKE_GH_DIR"] = str(self.gh_dir)
        return subprocess.run(
            [str(SCRIPT), "--repo", REPO, "--pr", PR, "--checkout", str(self.work), *argv],
            capture_output=True, text=True, env=env,
        )

    def remote_sha(self, bare: Path, ref: str = BRANCH) -> str:
        r = subprocess.run(["git", "-C", str(bare), "rev-parse", "--verify", "-q", f"refs/heads/{ref}"],
                           capture_output=True, text=True)
        return r.stdout.strip()

    def calls(self) -> str:
        return (self.gh_dir / "calls.log").read_text()


@pytest.fixture()
def rig(tmp_path):
    assert SCRIPT.exists(), f"missing gate script: {SCRIPT}"
    return Rig(tmp_path)


def test_matching_remote_pushes_and_reads_the_head_back(rig):
    r = rig.run("--remote", "fork", "--ref", BRANCH)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "PUSH_OK" in r.stdout
    assert rig.remote_sha(rig.head_bare) == rig.sha
    assert "head=" + rig.sha in r.stdout


def test_a_remote_that_is_not_the_pr_head_repo_is_refused_before_the_push(rig):
    """#1116: origin accepts the branch, so there is no permission error.

    The only thing that can catch it is asking which repository owns the PR.
    """
    r = rig.run("--remote", "origin", "--ref", BRANCH)
    assert r.returncode == 7, r.stdout + r.stderr
    assert "REFUSED" in r.stderr
    assert rig.remote_sha(rig.other_bare) == "", "the gate pushed to the wrong repo"
    assert rig.remote_sha(rig.head_bare) == "", "the gate pushed anywhere at all"


def test_a_push_that_does_not_move_the_pr_head_is_red(rig):
    """The push printed success; the PR still reports the old head.

    That is the whole defect: a successful push is not a published commit.
    """
    rig.flag("head-stuck")
    r = rig.run("--remote", "fork", "--ref", BRANCH)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "HEAD_STALE" in r.stdout


def test_an_unreadable_pr_is_not_a_verdict(rig):
    rig.flag("pulls-unreadable")
    r = rig.run("--remote", "fork", "--ref", BRANCH)
    assert r.returncode == 9, r.stdout + r.stderr
    assert rig.remote_sha(rig.head_bare) == "", "the gate pushed after a failed read"


def test_a_closed_pr_is_refused(rig):
    rig.write_pr(head_sha=rig.sha, state="closed", merged=True)
    r = rig.run("--remote", "fork", "--ref", BRANCH)
    assert r.returncode == 4, r.stdout + r.stderr
    assert rig.remote_sha(rig.head_bare) == ""


def test_already_pushed_is_green_not_red(rig):
    """A branch already at the PR head is idempotent, not an error."""
    assert rig.run("--remote", "fork", "--ref", BRANCH).returncode == 0
    again = rig.run("--remote", "fork", "--ref", BRANCH)
    assert again.returncode == 0, again.stdout + again.stderr
    assert "PUSH_OK" in again.stdout


def test_the_gate_refuses_an_unknown_remote(rig):
    r = rig.run("--remote", "nope", "--ref", BRANCH)
    assert r.returncode == 2, r.stdout + r.stderr


def test_dry_run_answers_the_question_without_pushing(rig):
    """An operator wants the identity check alone: no branch, no push."""
    r = rig.run("--remote", "fork", "--ref", BRANCH, "--dry-run")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "DRY_OK" in r.stdout
    assert rig.remote_sha(rig.head_bare) == "", "dry-run pushed"


def test_dry_run_still_refuses_the_wrong_repository(rig):
    r = rig.run("--remote", "origin", "--ref", BRANCH, "--dry-run")
    assert r.returncode == 7, r.stdout + r.stderr
    assert "REFUSED" in r.stderr
