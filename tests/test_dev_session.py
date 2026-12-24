"""`scripts/dev-session.sh`, run for real in a throwaway repository.

The script finds the hub from its own location, so the tests run a COPY of
`scripts/` inside a fresh clone: nothing here touches the real hub, its ledger
or its worktrees. The remote is a bare repository next to the clone, and the
pid dirs of the lanes land under the test's own TMPDIR. A fake `gh` comes first
on the PATH: the real one would be asked about Amperstrand/conwrt (#988).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

import dev_session_ledger as ledger

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


class Lab:
    """A hub clone, its remote, and a way to run the tool against them."""

    def __init__(self, root: Path):
        self.root = root
        self.hub = root / "hub"
        self.ledger = self.hub / "data" / "active-sessions.jsonl"
        self.env = {
            **{
                k: v
                for k, v in os.environ.items()
                if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "CONWRT_CREDENTIALS_FILE")
            },
            "PATH": f"{root / 'bin'}:{os.environ.get('PATH', '')}",
            "TMPDIR": str(root / "tmp"),
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
        }

    def git(self, *args: str, cwd: Path | None = None) -> str:
        r = subprocess.run(["git", *args], cwd=cwd or self.hub, env=self.env, capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, f"git {' '.join(args)}: {r.stderr}"
        return r.stdout.strip()

    def run(self, *args: str, cwd: Path | None = None, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        """The tool as checked out in `cwd` (the hub by default), run from there."""
        script = (cwd or self.hub) / "scripts" / "dev-session.sh"
        assert script.exists(), "the copy in the throwaway repository, never the real script"
        env = {**self.env, **(extra_env or {})}
        return subprocess.run(["bash", str(script), *args], cwd=cwd or self.hub, env=env, capture_output=True, text=True, timeout=60)

    def start(self, name: str, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        r = self.run("start", name, extra_env=extra_env)
        assert r.returncode == 0, r.stdout + r.stderr
        return r

    def lane(self, name: str) -> Path:
        return self.root / f"conwrt-{name}"

    def commit(self, lane: Path, text: str) -> None:
        (lane / text).write_text(text + "\n")
        self.git("add", text, cwd=lane)
        self.git("commit", "-q", "-m", text, cwd=lane)

    def merge(self, name: str) -> None:
        """A merge commit on origin/master, with the lane's tip for an ancestor.
        The hub's HEAD stays where it was: on this host it is never advanced."""
        self.git("checkout", "-q", "-b", "merging")
        self.git("merge", "-q", "--no-ff", "-m", f"merge {name}", f"{name}/feat")
        self.git("push", "-q", "origin", "merging:master")
        self.git("checkout", "-q", "master")
        self.git("branch", "-q", "-D", "merging")
        self.git("fetch", "-q", "origin")

    def land(self, name: str) -> None:
        """What a merged PR leaves behind (#988): the lane pushed its branch with
        an upstream, a merge commit went onto origin/master, and the remote
        branch is gone. `git branch -d` then has nothing but the hub's HEAD to
        ask, and the hub's HEAD is behind. (A branch that still tracks
        origin/master, as `start` leaves it, is deleted either way.)"""
        self.git("push", "-q", "-u", "origin", f"{name}/feat", cwd=self.lane(name))
        self.merge(name)
        self.git("push", "-q", "origin", f":{name}/feat")

    def squash(self, name: str) -> None:
        """What GitHub's squash merge leaves on origin/master: the lane's
        changes as ONE new commit. The lane's own commits are then not
        ancestors of origin/master, and never become them."""
        self.git("checkout", "-q", "-b", "squashing", "origin/master")
        self.git("merge", "-q", "--squash", f"{name}/feat")
        self.git("commit", "-q", "-m", f"squash {name}")
        self.git("push", "-q", "origin", "squashing:master")
        self.git("checkout", "-q", "master")
        self.git("branch", "-q", "-D", "squashing")
        self.git("fetch", "-q", "origin")

    def land_by_squash(self, name: str, keep_remote: bool = False) -> None:
        """`land`, for a pull request merged with the squash button."""
        self.git("push", "-q", "-u", "origin", f"{name}/feat", cwd=self.lane(name))
        self.squash(name)
        if not keep_remote:
            self.git("push", "-q", "origin", f":{name}/feat")

    def hand_made(self, session: str, dirname: str) -> Path:
        """A lane made by hand, the way AGENTS.md says not to (#999): the worktree
        sits where `git worktree add` was told, and the ledger row says so under
        a name the directory does not carry. Merged and landed like the others."""
        lane = self.root / dirname
        self.git("worktree", "add", "-q", str(lane), "-b", f"{session}/feat", "origin/master")
        self.commit(lane, "hand-made work")
        self.git("push", "-q", "-u", "origin", f"{session}/feat", cwd=lane)
        self.merge(session)
        self.git("push", "-q", "origin", f":{session}/feat")
        self.ledger.parent.mkdir(exist_ok=True)
        row = {"session": session, "worktree": str(lane), "ports": "", "started": "by hand"}
        with self.ledger.open("a") as f:
            f.write(json.dumps(row) + "\n")
        return lane

    def checkout_twice(self, name: str) -> Path:
        """The lane's branch, checked out in a second worktree that sweep has to
        protect (it holds uncommitted work). Git then refuses to delete the
        branch, whoever asks."""
        elsewhere = self.root / "elsewhere"
        self.git("worktree", "add", "-q", "--force", str(elsewhere), f"{name}/feat")
        (elsewhere / "loose.txt").write_text("someone else's work\n")
        return elsewhere

    def branches(self) -> list[str]:
        return self.git("for-each-ref", "--format=%(refname:short)", "refs/heads").split()

    def sessions(self) -> dict[str, dict]:
        if not self.ledger.exists():
            return {}
        rows = [json.loads(line) for line in self.ledger.read_text().splitlines() if line.strip()]
        return {row["session"]: row for row in rows}

    def gh_calls(self) -> list[str]:
        log = self.root / "gh.log"
        return log.read_text().splitlines() if log.exists() else []


@pytest.fixture()
def lab(tmp_path):
    (tmp_path / "tmp").mkdir()
    (tmp_path / "bin").mkdir()
    gh = tmp_path / "bin" / "gh"
    gh.write_text(f'#!/bin/sh\necho "gh $*" >> "{tmp_path / "gh.log"}"\necho "[]"\n')
    gh.chmod(0o755)
    lab = Lab(tmp_path)
    lab.git("init", "-q", "--bare", "-b", "master", str(tmp_path / "remote.git"), cwd=tmp_path)
    lab.git("clone", "-q", str(tmp_path / "remote.git"), str(lab.hub), cwd=tmp_path)
    lab.git("config", "user.name", "dev-session tests")
    lab.git("config", "user.email", "dev-session@example.invalid")
    lab.git("symbolic-ref", "HEAD", "refs/heads/master")
    scripts = lab.hub / "scripts"
    scripts.mkdir()
    for name in ("dev-session.sh", "dev_session_ledger.py"):
        if (SCRIPTS / name).exists():
            shutil.copy(SCRIPTS / name, scripts / name)
    (lab.hub / "README").write_text("the hub\n")
    # As in the real .gitignore: `start` writes .cargo/config.toml into every lane,
    # and data/ + scripts/data/ are gitignored, so git will not stop a worktree
    # removal when lane-local credentials or inventory files sit inside them (#1030).
    (lab.hub / ".gitignore").write_text("config.toml\ntarget/\ndata/*\n!data/.gitkeep\nscripts/data/\n")
    lab.git("add", ".")
    lab.git("commit", "-q", "-m", "the hub")
    lab.git("push", "-q", "origin", "master")
    lab.git("fetch", "-q", "origin")
    return lab


def test_start_claims_the_lane_and_stops_releases_it(lab):
    """The round trip the rest of the tests stand on."""
    lab.start("a")
    assert lab.lane("a").is_dir()
    assert lab.sessions()["a"]["worktree"] == str(lab.lane("a"))
    r = lab.run("stop", "a")
    assert r.returncode == 0, r.stdout + r.stderr
    assert not lab.lane("a").exists()
    assert "a" not in lab.sessions()
    assert lab.gh_calls() == []


def test_stop_drops_a_ledger_row_that_came_back_from_a_hand_edit(lab):
    """`start` writes compact rows. One that was edited by hand comes back spaced (#988)."""
    lab.start("x")
    row = lab.sessions()["x"]
    row["pr"] = "996"
    lab.ledger.write_text(json.dumps(row) + "\n")  # Python's default spacing
    assert '"session": "x"' in lab.ledger.read_text()
    r = lab.run("stop", "x")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "x" not in lab.sessions()
    assert "ledger: 1 row dropped for 'x'" in r.stdout


def test_stop_drops_the_row_by_its_name_not_by_its_place_in_the_row(lab):
    lab.start("x")
    row = lab.sessions()["x"]
    lab.ledger.write_text(json.dumps({"worktree": row["worktree"], "ports": "", "session": "x"}) + "\n")
    r = lab.run("stop", "x")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "x" not in lab.sessions()


def test_stop_deletes_a_merged_branch_while_the_hub_head_is_behind(lab):
    """`git branch -d` asks the hub's HEAD once the branch's own upstream is
    gone, and the hub's HEAD is never advanced. The tool's own test is the one
    against origin/master (#988)."""
    lab.start("y")
    lab.commit(lab.lane("y"), "work")
    lab.land("y")
    assert lab.git("rev-parse", "master") != lab.git("rev-parse", "origin/master")
    r = lab.run("stop", "y")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "branch y/feat deleted (merged into origin/master)" in r.stdout
    assert "y/feat" not in lab.branches()
    assert not lab.lane("y").exists()
    assert "y" not in lab.sessions()


def test_stop_keeps_a_branch_that_is_not_merged(lab):
    lab.start("u")
    lab.commit(lab.lane("u"), "work")
    r = lab.run("stop", "u")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "branch u/feat kept (not merged into origin/master)" in r.stdout
    assert "u/feat" in lab.branches()


def test_stop_deletes_a_merged_branch_whose_remote_is_gone(lab):
    """The batch at the end of `stop`: the lane was removed by hand, its branch
    was merged, and the remote branch is gone."""
    lab.start("old")
    lab.commit(lab.lane("old"), "old work")
    lab.git("push", "-q", "-u", "origin", "old/feat", cwd=lab.lane("old"))
    lab.merge("old")
    lab.git("push", "-q", "origin", ":old/feat")
    shutil.rmtree(lab.lane("old"))
    lab.start("q")
    r = lab.run("stop", "q")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "branch old/feat deleted (merged, remote gone)" in r.stdout
    assert "old/feat" not in lab.branches()


def test_stop_deletes_a_branch_merged_by_squash(lab):
    """A squash merge is how a pull request lands: the lane's changes reach
    origin/master as ONE new commit, so the lane's own commits are not its
    ancestors. That test alone read such a lane as unmerged and kept its
    branch (#1017). Its changes are in origin/master all the same."""
    lab.start("s")
    lab.commit(lab.lane("s"), "work")
    lab.land_by_squash("s")
    assert lab.git("rev-list", "--count", "origin/master..s/feat") == "1"
    r = lab.run("stop", "s")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "branch s/feat deleted (its changes are in origin/master)" in r.stdout
    assert "s/feat" not in lab.branches()
    assert not lab.lane("s").exists()
    assert "s" not in lab.sessions()


def test_stop_keeps_a_branch_with_a_commit_its_squash_merge_does_not_carry(lab):
    """A commit made after the pull request merged is in no squash."""
    lab.start("t")
    lab.commit(lab.lane("t"), "work")
    lab.land_by_squash("t")
    lab.commit(lab.lane("t"), "work after the merge")
    r = lab.run("stop", "t")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "branch t/feat kept (not merged into origin/master)" in r.stdout
    assert "t/feat" in lab.branches()


def test_stop_keeps_a_branch_whose_changes_conflict_with_origin_master(lab):
    """Changes that are not in origin/master, and no longer merge into it
    cleanly, are somebody's work: kept."""
    lab.start("k")
    lane = lab.lane("k")
    (lane / "README").write_text("the lane's README\n")
    lab.git("add", "README", cwd=lane)
    lab.git("commit", "-q", "-m", "the lane edits README", cwd=lane)
    lab.git("checkout", "-q", "-b", "other", "origin/master")
    (lab.hub / "README").write_text("someone else's README\n")
    lab.git("add", "README")
    lab.git("commit", "-q", "-m", "someone else edits README")
    lab.git("push", "-q", "origin", "other:master")
    lab.git("checkout", "-q", "master")
    lab.git("branch", "-q", "-D", "other")
    lab.git("fetch", "-q", "origin")
    r = lab.run("stop", "k")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "branch k/feat kept (not merged into origin/master)" in r.stdout
    assert "k/feat" in lab.branches()


def test_stop_deletes_a_squash_merged_branch_whose_remote_is_gone(lab):
    """The batch at the end of `stop`: a lane that landed by squash is as
    merged as one that landed by merge commit."""
    lab.start("old")
    lab.commit(lab.lane("old"), "old work")
    lab.land_by_squash("old")
    shutil.rmtree(lab.lane("old"))
    lab.start("q")
    r = lab.run("stop", "q")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "branch old/feat deleted (its changes are in origin/master, remote gone)" in r.stdout
    assert "old/feat" not in lab.branches()


def test_a_stop_that_refuses_on_leftover_pidfiles_keeps_the_row(lab):
    """The row is the claim on the lane. A stop that refuses leaves both."""
    lab.start("w")
    pids = lab.root / "tmp" / "opencode" / "conwrt-w" / "pids"
    (pids / "recorder.pid").write_text("999999999\n")  # no such process: a stale pidfile
    r = lab.run("stop", "w")
    assert r.returncode == 1 and "leftover pidfiles" in r.stdout
    assert "w" in lab.sessions()
    assert lab.lane("w").exists()


def test_a_stop_names_an_empty_or_malformed_pidfile_and_no_process_for_it(lab):
    """An empty pidfile made /proc/$pid the /proc directory, and the kernel
    boot line was reported as a live process (#1062)."""
    lab.start("e")
    pids = lab.root / "tmp" / "opencode" / "conwrt-e" / "pids"
    (pids / "race.pid").write_text("")
    (pids / "junk.pid").write_text("not a pid\n")
    (pids / "live.pid").write_text(f"{os.getpid()}\n")
    (pids / "stale.pid").write_text("999999999\n")
    r = lab.run("stop", "e")
    assert r.returncode == 1 and "leftover pidfiles" in r.stdout
    assert "race.pid: empty or malformed pidfile" in r.stdout
    assert "junk.pid: empty or malformed pidfile" in r.stdout
    assert f"pid {os.getpid()}: " in r.stdout
    assert "pid 999999999: dead (stale pidfile)" in r.stdout
    assert "pid : " not in r.stdout
    assert "e" in lab.sessions()
    assert lab.lane("e").exists()


def test_a_stop_that_cannot_remove_the_worktree_keeps_the_row(lab):
    lab.start("d")
    (lab.lane("d") / "loose.txt").write_text("not committed\n")
    r = lab.run("stop", "d")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "worktree kept" in r.stdout
    assert "d" in lab.sessions()
    assert lab.lane("d").exists()


def test_sweep_retires_a_merged_lane_whose_branch_the_hub_head_has_not_seen(lab):
    lab.start("z")
    lab.commit(lab.lane("z"), "work")
    lab.land("z")
    r = lab.run("sweep", "--apply")
    assert r.returncode == 0, r.stdout + r.stderr
    line = next(l for l in r.stdout.splitlines() if l.startswith("conwrt-z "))
    assert "MERGED" in line and "RETIRED (worktree removed, branch deleted)" in line, line
    assert not lab.lane("z").exists()
    assert "z/feat" not in lab.branches()
    assert "z" not in lab.sessions()
    # Nothing in these tests may reach GitHub: the fake gh only ever answers `pr list`.
    assert all(call.startswith("gh pr list") for call in lab.gh_calls()), lab.gh_calls()


def test_sweep_retires_a_lane_merged_by_squash(lab):
    """The same test as `stop`, for a lane that landed by squash (#1017)."""
    lab.start("s")
    lab.commit(lab.lane("s"), "work")
    lab.land_by_squash("s")
    r = lab.run("sweep", "--apply")
    assert r.returncode == 0, r.stdout + r.stderr
    line = next(l for l in r.stdout.splitlines() if l.startswith("conwrt-s "))
    assert "MERGED" in line and "RETIRED (worktree removed, branch deleted)" in line, line
    assert not lab.lane("s").exists()
    assert "s/feat" not in lab.branches()
    assert "s" not in lab.sessions()


def test_sweep_retires_a_squash_merged_lane_whose_remote_branch_is_still_there(lab):
    """The remote head is tested the same way as the local one: it carries no
    change that origin/master lacks."""
    lab.start("s")
    lab.commit(lab.lane("s"), "work")
    lab.land_by_squash("s", keep_remote=True)
    r = lab.run("sweep", "--apply")
    assert r.returncode == 0, r.stdout + r.stderr
    line = next(l for l in r.stdout.splitlines() if l.startswith("conwrt-s "))
    assert "MERGED" in line and "RETIRED (worktree removed, branch deleted)" in line, line
    assert not lab.lane("s").exists()


def test_sweep_reports_a_squash_merged_lane_whose_remote_branch_moved_on(lab):
    """The local tip is merged while the remote branch carries more: nothing
    is retired."""
    lab.start("s")
    lab.commit(lab.lane("s"), "work")
    lab.land_by_squash("s", keep_remote=True)
    lab.git("checkout", "-q", "-b", "ahead", "s/feat")
    (lab.hub / "later").write_text("pushed from elsewhere\n")
    lab.git("add", "later")
    lab.git("commit", "-q", "-m", "the remote branch moves on")
    lab.git("push", "-q", "origin", "ahead:s/feat")
    lab.git("checkout", "-q", "master")
    lab.git("branch", "-q", "-D", "ahead")
    lab.git("fetch", "-q", "origin")
    r = lab.run("sweep", "--apply")
    assert r.returncode == 0, r.stdout + r.stderr
    line = next(l for l in r.stdout.splitlines() if l.startswith("conwrt-s "))
    assert "MERGED" in line and "report only (remote branch ahead of merged local tip)" in line, line
    assert lab.lane("s").exists()
    assert "s/feat" in lab.branches()


def test_sweep_reports_a_branch_it_could_not_delete_apart_from_the_worktree(lab):
    """The worktree and the branch are two outcomes (#988): the row follows the
    worktree, and a branch git would not delete is said, not called a failure."""
    lab.start("z")
    lab.commit(lab.lane("z"), "work")
    lab.land("z")
    elsewhere = lab.checkout_twice("z")
    r = lab.run("sweep", "--apply")
    assert r.returncode == 0, r.stdout + r.stderr
    line = next(l for l in r.stdout.splitlines() if l.startswith("conwrt-z "))
    assert "RETIRED (worktree removed; branch kept: git refused)" in line, line
    assert not lab.lane("z").exists()
    assert "z/feat" in lab.branches()
    assert "z" not in lab.sessions()
    assert elsewhere.exists()


def test_stop_reports_a_branch_it_could_not_delete_apart_from_the_worktree(lab):
    lab.start("z")
    lab.commit(lab.lane("z"), "work")
    lab.land("z")
    lab.checkout_twice("z")
    r = lab.run("stop", "z")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "worktree removed" in r.stdout
    assert "branch z/feat kept (git refused: checked out somewhere?)" in r.stdout
    assert "z/feat" in lab.branches()
    assert "z" not in lab.sessions()


def test_stop_follows_the_ledger_row_to_a_lane_that_is_not_at_conwrt_name(lab):
    """The row is the claim and it says where the lane is (#999). `stop` used to
    look at conwrt-<name> only, say "worktree already gone", and drop the row:
    an orphan worktree with its branch, announced as stopped."""
    lane = lab.hand_made("h", "elsewhere")
    r = lab.run("stop", "h")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "worktree removed" in r.stdout
    assert not lane.exists()
    assert "h/feat" not in lab.branches()
    assert "h" not in lab.sessions()

def test_stop_refuses_a_lane_whose_rows_disagree_and_touches_nothing(lab):
    """Two rows for one name, two worktrees: which one is the lane is not the
    tool's to guess. The refusal leaves the lane and both rows (#999)."""
    lab.start("t")
    with lab.ledger.open("a") as f:
        f.write(json.dumps({"session": "t", "worktree": "/elsewhere"}) + "\n")
    r = lab.run("stop", "t")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "2 ledger rows for session 't'" in r.stderr
    assert lab.lane("t").exists()
    assert len(lab.ledger.read_text().splitlines()) == 2

def test_stop_stands_on_the_default_path_where_the_row_names_no_place(lab):
    """A row without a worktree field is still a claim: the lane is where `start`
    puts it (#999)."""
    lab.start("k")
    lab.ledger.write_text(json.dumps({"session": "k", "ports": ""}) + "\n")
    r = lab.run("stop", "k")
    assert r.returncode == 0, r.stdout + r.stderr
    assert not lab.lane("k").exists() and "k" not in lab.sessions()

def test_stop_finds_a_lane_nobody_claimed_at_the_default_path(lab):
    """No row at all (removed by hand): the default path is the only place left."""
    lab.start("k")
    lab.ledger.write_text("")
    r = lab.run("stop", "k")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "ledger: no row for 'k' was there" in r.stdout
    assert not lab.lane("k").exists()

def test_stop_runs_from_inside_the_lane_it_stops(lab):
    """The invocation AGENTS.md documents. Removing the lane took the ledger
    helper with it, the row then stayed behind, and the exit was 1 (#999)."""
    lab.start("s")
    lab.commit(lab.lane("s"), "work")
    lab.land("s")
    r = lab.run("stop", "s", cwd=lab.lane("s"))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "session 's' stopped" in r.stdout
    assert not lab.lane("s").exists()
    assert "s" not in lab.sessions()
    assert "s/feat" not in lab.branches()

def test_sweep_protects_a_lane_at_another_path_through_its_own_pid_dir(lab):
    """The leftover-pidfile protection looked in conwrt-<directory name>/pids.
    For a lane claimed under another name that is the wrong directory, and the
    protection was silently off: a merged lane with processes was retired,
    pidfiles included (#999)."""
    lane = lab.hand_made("h", "elsewhere")
    pids = lab.root / "tmp" / "opencode" / "conwrt-h" / "pids"
    pids.mkdir(parents=True)
    (pids / "vm.pid").write_text("999999999\n")
    r = lab.run("sweep", "--apply")
    assert r.returncode == 0, r.stdout + r.stderr
    line = next(l for l in r.stdout.splitlines() if l.startswith("elsewhere "))
    assert "MERGED" in line and "PROTECTED (leftover pidfiles" in line, line
    assert lane.exists() and "h" in lab.sessions()
    (pids / "vm.pid").unlink()
    r = lab.run("sweep", "--apply")
    assert r.returncode == 0, r.stdout + r.stderr
    line = next(l for l in r.stdout.splitlines() if l.startswith("elsewhere "))
    assert "RETIRED (worktree removed, branch deleted)" in line, line
    assert not lane.exists() and "h" not in lab.sessions()


def _run_as_an_agent_shell_does(lab: Lab, *args: str) -> subprocess.CompletedProcess[str]:
    """The tool with the stdin an agent shell gives it: an open pipe that never
    delivers a byte and never closes."""
    script = lab.hub / "scripts" / "dev-session.sh"
    p = subprocess.Popen(["bash", str(script), *args], cwd=lab.hub, env=lab.env,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True)
    out, err = p.communicate(timeout=60)
    return subprocess.CompletedProcess(p.args, p.returncode, out, err)


def test_network_calls_never_read_the_callers_stdin(lab):
    """#1008. `stop` was run from an agent shell whose stdin was an open pipe.
    `git fetch` inherited it, the ssh transport behind it blocked, and the tool
    hung until the shell's timeout killed it. A `git` wrapper on the PATH
    records what each network call had on its stdin."""
    log = lab.root / "stdin.log"
    real_git = shutil.which("git")
    assert real_git
    wrapper = lab.root / "bin" / "git"
    wrapper.write_text(
        f'#!/bin/sh\ncase " $* " in *" fetch "*) readlink /proc/self/fd/0 >> "{log}" ;; esac\n'
        f'exec "{real_git}" "$@"\n'
    )
    wrapper.chmod(0o755)
    gh = lab.root / "bin" / "gh"
    gh.write_text(
        f'#!/bin/sh\necho "gh $*" >> "{lab.root / "gh.log"}"\n'
        f'echo "gh:$(readlink /proc/self/fd/0)" >> "{log}"\necho "[]"\n'
    )
    gh.chmod(0o755)
    assert _run_as_an_agent_shell_does(lab, "start", "s").returncode == 0
    looked = _run_as_an_agent_shell_does(lab, "claims", "5")
    assert looked.returncode == 0, looked.stdout + looked.stderr
    lab.commit(lab.lane("s"), "work")
    stopped = _run_as_an_agent_shell_does(lab, "stop", "s")
    assert stopped.returncode == 0, stopped.stdout + stopped.stderr
    swept = _run_as_an_agent_shell_does(lab, "sweep", "--apply")
    assert swept.returncode == 0, swept.stdout + swept.stderr
    seen = log.read_text().splitlines()
    # start's fetch, stop's fetch --prune, sweep's fetch, its PR lookup and claims'
    assert len(seen) >= 5 and sum(line.startswith("gh:") for line in seen) >= 2, seen
    assert all(line.rstrip("/").endswith("/dev/null") for line in seen), seen


def test_sweep_drops_the_row_of_a_worktree_that_was_deleted_by_hand(lab):
    lab.start("p")
    shutil.rmtree(lab.lane("p"))
    r = lab.run("sweep", "--apply")
    assert r.returncode == 0, r.stdout + r.stderr
    line = next(l for l in r.stdout.splitlines() if l.startswith("conwrt-p "))
    assert "PRUNABLE" in line, line
    assert "p" not in lab.sessions()


def _git_that_starts_again(lab: Lab, name: str, step: str) -> Path:
    """A `git` first on PATH that does git's job — and once, right after the
    first call whose arguments end with `step` succeeded, starts lane `name`
    again. Sweep is between that step and its ledger drop at exactly then.
    The start's exit status lands in `<marker>.rc`."""
    marker = lab.root / f"{name}-started-again"
    script = lab.hub / "scripts" / "dev-session.sh"
    real_git = shutil.which("git")
    shim = lab.root / "bin" / "git"
    shim.write_text("\n".join([
        "#!/bin/sh",
        f'if [ "$3 $4" = "{step}" ] && [ ! -e "{marker}" ]; then',
        f'    touch "{marker}"',
        f'    "{real_git}" "$@"',
        "    rc=$?",
        '    if [ "$rc" = 0 ]; then',
        f'        bash "{script}" start {name} </dev/null >/dev/null 2>&1',
        f'        echo $? > "{marker}.rc"',
        "    fi",
        '    exit "$rc"',
        "fi",
        f'exec "{real_git}" "$@"',
        "",
    ]))
    shim.chmod(0o755)
    return marker


def test_sweep_keeps_the_row_of_a_lane_that_started_again_while_it_swept(lab):
    """Sweep lists the worktrees, prunes the stale registrations, then drops
    the rows of the ones that are gone. A lane that starts again under that
    name after the prune has its row written by then — and #1372 dropped
    that one by its worktree path: the lane was live, and unclaimed as far
    as every `claims` could see. (Before the prune, git itself refuses the
    start: a missing but registered worktree.)"""
    lab.start("p")
    shutil.rmtree(lab.lane("p"))
    marker = _git_that_starts_again(lab, "p", "worktree prune")
    r = lab.run("sweep", "--apply")
    assert r.returncode == 0, r.stdout + r.stderr
    assert marker.exists() and marker.with_suffix(".rc").read_text().strip() == "0", "the lane never started again"
    assert lab.lane("p").is_dir()
    rows = lab.sessions()
    assert "p" in rows, f"the live lane's row is gone: {rows}"
    assert rows["p"]["worktree"] == str(lab.lane("p"))
    line = next(l for l in r.stdout.splitlines() if l.startswith("conwrt-p "))
    assert "PRUNABLE" in line, line
    assert "ledger row kept — the lane started again while sweeping" in line, line


def test_sweep_retiring_a_merged_lane_keeps_the_row_of_one_that_started_again(lab):
    """The other drop in sweep, after a merged lane's worktree was removed:
    a lane that starts again under that name before the row is dropped
    keeps its fresh row."""
    lab.start("m")
    lab.commit(lab.lane("m"), "work")
    lab.land("m")
    marker = _git_that_starts_again(lab, "m", "worktree remove")
    r = lab.run("sweep", "--apply")
    assert r.returncode == 0, r.stdout + r.stderr
    assert marker.exists() and marker.with_suffix(".rc").read_text().strip() == "0", "the lane never started again"
    assert lab.lane("m").is_dir()
    assert lab.sessions()["m"]["worktree"] == str(lab.lane("m"))
    line = next(l for l in r.stdout.splitlines() if l.startswith("conwrt-m "))
    assert "MERGED" in line, line
    assert "ledger row kept — the lane started again while sweeping" in line, line


def test_sweep_protects_a_fresh_lane_after_master_moved_on(lab):
    """A lane with no commit of its own is NO-COMMITS while origin/master
    stands where the lane was cut — and stays so when master moves on. Its
    tip is an ancestor of origin/master then, which read as MERGED, and the
    next sweep by anyone retired a lane a live session was working in:
    worktree, branch and ledger row (#1376)."""
    lab.start("fresh")
    lab.start("other")
    lab.commit(lab.lane("other"), "work")
    lab.land("other")  # master moves on
    r = lab.run("sweep", "--apply")
    assert r.returncode == 0, r.stdout + r.stderr
    line = next(l for l in r.stdout.splitlines() if l.startswith("conwrt-fresh "))
    assert "NO-COMMITS" in line and "PROTECTED" in line, line
    assert "MERGED" not in line, line
    assert lab.lane("fresh").is_dir()
    assert lab.sessions()["fresh"]["worktree"] == str(lab.lane("fresh"))
    assert lab.git("rev-parse", "--verify", "--quiet", "fresh/feat")  # the branch is still there
    # the merged lane next to it is retired as before
    line = next(l for l in r.stdout.splitlines() if l.startswith("conwrt-other "))
    assert "MERGED" in line and "RETIRED" in line, line
    assert not lab.lane("other").exists()
    assert "other" not in lab.sessions()


def test_sweep_reports_a_lane_that_landed_by_fast_forward_instead_of_retiring_it(lab):
    """The rule that protects a fresh lane is where its tip is: on a commit
    of origin/master's own line. A lane whose commits were fast-forwarded
    onto master are on that line too, and nothing in the repository tells
    the two apart — so it is reported, not retired, and `stop` retires it
    (#1376). This repository merges with merge commits, and a lane merged
    by one is off that line: it is the merge's second parent."""
    lab.start("ff")
    lab.commit(lab.lane("ff"), "work")
    lab.git("push", "-q", "origin", "ff/feat:master", cwd=lab.lane("ff"))
    lab.git("fetch", "-q", "origin")
    assert lab.git("rev-parse", "ff/feat") == lab.git("rev-parse", "origin/master")
    r = lab.run("sweep", "--apply")
    assert r.returncode == 0, r.stdout + r.stderr
    line = next(l for l in r.stdout.splitlines() if l.startswith("conwrt-ff "))
    assert "NO-COMMITS" in line and "PROTECTED" in line, line
    assert lab.lane("ff").is_dir()
    assert lab.git("rev-parse", "--verify", "--quiet", "ff/feat")
    r = lab.run("stop", "ff")
    assert r.returncode == 0, r.stdout + r.stderr
    assert not lab.lane("ff").exists()
    assert "ff" not in lab.sessions()


def test_note_rewrites_the_row_of_one_session(lab):
    """The one way to change a row: a hand edit is how the rows left the form
    the tool used to match (#988)."""
    lab.start("n")
    lab.start("m")
    untouched = lab.sessions()["m"]
    row = lab.sessions()["n"]
    lab.ledger.write_text(json.dumps(row) + "\n" + json.dumps(untouched, indent=None, separators=(",", ": ")))
    r = lab.run("note", "n", "pr=996", "areas=tests scripts")
    assert r.returncode == 0, r.stdout + r.stderr
    row = lab.sessions()["n"]
    assert row["pr"] == "996" and row["areas"] == "tests scripts"
    assert "updated" in row
    assert lab.sessions()["m"] == untouched
    lines = lab.ledger.read_text().splitlines()
    assert lines[0].startswith('{"session":"n",')  # compact again, as `start` writes it
    assert lines[1] == json.dumps(untouched, separators=(",", ": "))  # the other row, byte for byte
    r = lab.run("note", "n", "areas=")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "areas" not in lab.sessions()["n"]


def test_start_says_the_stash_is_not_the_lanes_own(lab):
    """One stash stack serves every worktree (#1047). The rule is where the
    lane begins, next to the pid dir it is told to keep to."""
    r = lab.start("a")
    lines = r.stdout.splitlines()
    first = next(i for i, l in enumerate(lines) if l.startswith("stash:"))
    said = " ".join(l.strip() for l in lines[first:first + 2])
    assert "do NOT git stash" in said and "commit work in progress to the lane branch" in said
    assert "AGENTS.md rule 6" in said
    rules = (SCRIPTS.parent / "AGENTS.md").read_text()
    assert "6. **No `git stash` in a shared checkout set.**" in rules, "the rule the line points at exists"


def test_a_command_can_be_tried_against_a_copy_of_the_ledger(lab):
    """The natural way to check a quoting question is to try it against a
    copy. Until #1046 the copy was never written: the real rows were."""
    lab.start("a")
    real = lab.ledger.read_text()
    copy = lab.root / "copies" / "ledger.jsonl"
    copy.parent.mkdir()
    copy.write_text(real)
    r = lab.run("note", "a", "pr=1046", extra_env={"CONWRT_SESSION_LEDGER": str(copy)})
    assert r.returncode == 0, r.stdout + r.stderr
    rows = [json.loads(line) for line in copy.read_text().splitlines() if line.strip()]
    assert [row["pr"] for row in rows if row["session"] == "a"] == ["1046"]
    assert lab.ledger.read_text() == real, "the real ledger is not touched"
    r = lab.run("list", extra_env={"CONWRT_SESSION_LEDGER": str(copy)})
    assert r.returncode == 0 and "1046" in r.stdout and "1046" not in lab.ledger.read_text()


def test_a_bare_LEDGER_in_the_environment_is_not_read_and_says_so(lab):
    """issue_sweep.sh exports a LEDGER of its own into every unit; a shell may
    carry one from elsewhere. It was ignored in silence (#1046)."""
    lab.start("a")
    elsewhere = lab.root / "elsewhere.jsonl"
    r = lab.run("note", "a", "pr=7", extra_env={"LEDGER": str(elsewhere)})
    assert r.returncode == 0, r.stdout + r.stderr
    assert lab.sessions()["a"]["pr"] == "7", "the row went to the real ledger"
    assert not elsewhere.exists()
    assert "LEDGER is set in the environment and is not read" in r.stderr
    assert "CONWRT_SESSION_LEDGER" in r.stderr


def test_note_refuses_what_it_cannot_do_unambiguously(lab):
    lab.start("n")
    r = lab.run("note", "nobody", "pr=1")
    assert r.returncode == 1 and "0 ledger rows for session 'nobody'" in r.stderr
    r = lab.run("note", "n", "session=other")
    assert r.returncode == 2 and "the session itself" in r.stderr
    r = lab.run("note", "n", "nonsense")
    assert r.returncode == 2
    assert "pr" not in lab.sessions()["n"]  # a refusal writes nothing
    with lab.ledger.open("a") as f:
        f.write(json.dumps({"session": "n", "worktree": "/elsewhere"}) + "\n")
    r = lab.run("note", "n", "pr=2")
    assert r.returncode == 1 and "2 ledger rows for session 'n'" in r.stderr


def test_the_ledger_is_matched_by_content_and_other_lines_are_left_alone(tmp_path):
    path = tmp_path / "active-sessions.jsonl"
    compact = '{"session":"a","worktree":"/p/conwrt-a","ports":"","started":"x"}'
    spaced = json.dumps({"session": "b", "worktree": "/p/conwrt-b", "ports": "", "started": "x"})
    other_order = '{"worktree":"/p/conwrt-c","session":"c"}'
    path.write_text("\n".join([compact, spaced, other_order, "not json", ""]) + "\n")
    assert ledger.drop(path, "worktree", "/p/conwrt-b") == 1
    assert path.read_text() == "\n".join([compact, other_order, "not json", ""]) + "\n"
    assert ledger.drop(path, "session", "c") == 1
    assert ledger.drop(path, "session", "nobody") == 0
    assert path.read_text() == "\n".join([compact, "not json", ""]) + "\n"  # the blank line too
    assert ledger.drop(tmp_path / "no-such-ledger", "session", "a") == 0


def test_drop_absent_drops_only_while_the_directory_is_gone(tmp_path):
    """Sweep's drop: by worktree path, in both recorded forms — and never
    while the directory is back, which is a lane that started again
    (#1372)."""
    path = tmp_path / "active-sessions.jsonl"
    lane = tmp_path / "conwrt-a"
    gone = json.dumps({"session": "a", "worktree": str(lane), "ports": ""}, separators=(",", ":"))
    legacy = '{"session":"old","worktree":"/hub/../conwrt-a"}'
    other = "not json"
    path.write_text("\n".join([gone, legacy, other, ""]) + "\n")
    both = [str(lane), "/hub/../conwrt-a"]
    assert ledger.drop_absent(tmp_path / "no-such-ledger", str(lane), both) == 0
    lane.mkdir()
    assert ledger.drop_absent(path, str(lane), both) == 0
    assert path.read_text() == "\n".join([gone, legacy, other, ""]) + "\n"  # the directory is back
    shutil.rmtree(lane)
    assert ledger.drop_absent(path, str(lane), both) == 2
    assert path.read_text() == "\n".join([other, ""]) + "\n"  # the blank line too


def test_note_leaves_a_line_that_is_not_json_where_it_is(tmp_path):
    path = tmp_path / "active-sessions.jsonl"
    path.write_text("not json\n" + json.dumps({"session": "a"}) + "\n")
    row = ledger.note(path, "a", [("pr", "7")])
    assert row["pr"] == "7" and row["session"] == "a"
    lines = path.read_text().splitlines()
    assert lines[0] == "not json" and json.loads(lines[1]) == row


def test_get_reads_one_field_of_the_one_row(tmp_path):
    """`stop` asks the row where the lane is; `sweep` asks what a lane is called."""
    path = tmp_path / "active-sessions.jsonl"
    compact = '{"session":"a","worktree":"/p/conwrt-a","ports":""}'
    spaced = json.dumps({"session": "b", "worktree": "/p/conwrt-b", "ports": ""})
    path.write_text("\n".join([compact, spaced, "not json", ""]) + "\n")
    assert ledger.get(path, "session", "a", "worktree") == (0, "/p/conwrt-a")
    assert ledger.get(path, "worktree", "/p/conwrt-b", "session") == (0, "b")
    assert ledger.get(path, "session", "a", "pr") == (0, "")  # the row has no such field
    assert ledger.get(path, "session", "nobody", "worktree") == (3, "")
    assert ledger.get(tmp_path / "no-such-ledger", "session", "a", "worktree") == (3, "")
    with pytest.raises(ledger.LedgerError, match="2 ledger rows for ports"):
        ledger.get(path, "ports", "", "session")


def test_get_from_the_command_line_returns_which_of_the_three_it_is(tmp_path):
    """The exit status is what the shell keys on: 0 the row, 3 no row, 2 several."""
    path = tmp_path / "active-sessions.jsonl"

    def get(key: str, value: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPTS / "dev_session_ledger.py"), "get", str(path), key, value, "worktree"],
            capture_output=True,
            text=True,
            timeout=60,
        )

    assert get("session", "a").returncode == 3  # no ledger yet
    path.write_text('{"session":"a","worktree":"/p/conwrt-a"}\n')
    r = get("session", "a")
    assert (r.returncode, r.stdout) == (0, "/p/conwrt-a\n")
    with path.open("a") as f:
        f.write('{"session":"a","worktree":"/p/other"}\n')
    r = get("session", "a")
    assert r.returncode == 2 and "2 ledger rows for session 'a'" in r.stderr


def test_stop_refuses_on_non_empty_lane_credentials_file(lab):
    """data/ is gitignored, so `git worktree remove` deletes lane-local
    credentials silently (#1030). `stop` must refuse, leave everything intact,
    and never print the file's contents."""
    lab.start("c")
    lane = lab.lane("c")
    lab.commit(lane, "work")
    lab.land("c")
    (lane / "target").mkdir()
    (lane / "target" / "artifact").write_text("keep\n")
    creds = lane / "data" / "device-credentials.jsonl"
    creds.parent.mkdir(parents=True)
    sentinel = "placeholder-do-not-echo"
    content = (
        json.dumps({"root_password": sentinel, "source": "test-1"}) + "\n"
        + json.dumps({"root_password": sentinel + "-2", "source": "test-2"}) + "\n"
    )
    creds.write_text(content)
    creds.chmod(0o600)

    r = lab.run("stop", "c")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "lane-local credential/inventory" in r.stderr
    assert str(creds.resolve()) in r.stderr
    assert "2 line(s)" in r.stderr
    assert "NOT stopped" in r.stderr
    assert sentinel not in r.stdout and sentinel not in r.stderr
    assert lane.exists()
    assert creds.read_text() == content
    assert (creds.stat().st_mode & 0o777) == 0o600
    assert (lane / "target" / "artifact").exists()
    assert "c/feat" in lab.branches()
    assert "c" in lab.sessions()


def test_stop_refuses_on_lane_local_config_and_evidence(lab):
    """config.toml, data/cutover, data/bench and data/fingerprints are
    gitignored lane-local state too. `git worktree remove` deleted them
    silently: a merged lane's worktree held the only copy of its config.toml
    and cutover evidence (2026-12-23). An empty directory is not lane data."""
    lab.start("d")
    lane = lab.lane("d")
    lab.commit(lane, "work")
    lab.land("d")
    (lane / "config.toml").write_text("[password]\nmode = 'placeholder-do-not-echo'\n")
    (lane / "data" / "cutover").mkdir(parents=True)
    (lane / "data" / "cutover" / "PLAN.md").write_text("evidence\n")
    (lane / "data" / "bench").mkdir(parents=True)   # empty: not lane data

    r = lab.run("stop", "d")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "lane-local credential/inventory" in r.stderr
    assert str((lane / "config.toml").resolve()) in r.stderr
    assert str((lane / "data" / "cutover").resolve()) in r.stderr
    assert "1 file(s), directory" in r.stderr
    assert str((lane / "data" / "bench").resolve()) not in r.stderr
    assert "placeholder-do-not-echo" not in r.stdout + r.stderr
    assert lane.exists()
    assert (lane / "data" / "cutover" / "PLAN.md").read_text() == "evidence\n"
    assert "d" in lab.sessions()

    # once preserved (here: removed), the directories are empty and stop proceeds
    (lane / "config.toml").unlink()
    (lane / "data" / "cutover" / "PLAN.md").unlink()
    r = lab.run("stop", "d")
    assert r.returncode == 0, r.stdout + r.stderr


def test_stop_refuses_on_lane_inventory_and_proceeds_once_removed_or_empty(lab):
    """Both data/inventory.jsonl and scripts/data/inventory.jsonl are gitignored
    lane-local sinks (#1030). A single line without a trailing newline still
    counts as 1 line; once removed or 0-byte, `stop` proceeds normally."""
    lab.start("inv")
    lane = lab.lane("inv")
    lab.commit(lane, "work")
    lab.land("inv")
    inv1 = lane / "data" / "inventory.jsonl"
    inv1.parent.mkdir(parents=True)
    inv1.write_text('{"model":"test-1"}')  # no trailing newline
    inv2 = lane / "scripts" / "data" / "inventory.jsonl"
    inv2.parent.mkdir(parents=True)
    inv2.write_text('{"model":"test-2"}\n')

    r = lab.run("stop", "inv")
    assert r.returncode == 1, r.stdout + r.stderr
    assert str(inv1.resolve()) in r.stderr and str(inv2.resolve()) in r.stderr
    assert "1 line(s)" in r.stderr
    assert lane.exists() and "inv" in lab.sessions()

    inv1.write_text("")  # 0-byte file does not block
    inv2.unlink()
    r = lab.run("stop", "inv")
    assert r.returncode == 0, r.stdout + r.stderr
    assert not lane.exists()
    assert "inv/feat" not in lab.branches()
    assert "inv" not in lab.sessions()


def test_stop_guards_credentials_env_override_only_inside_the_lane(lab):
    """CONWRT_CREDENTIALS_FILE pointing outside the lane (or in a sibling whose
    directory shares a name prefix) does not block `stop`, and a symlink to the
    hub does not block `stop`; an override inside the lane does (#1030)."""
    hub_creds = lab.hub / "data" / "device-credentials.jsonl"
    hub_creds.parent.mkdir(parents=True, exist_ok=True)
    hub_creds.write_text('{"source":"hub"}\n')

    lab.start("e")
    lab.start("ef")
    sibling_creds = lab.lane("ef") / "data" / "custom.jsonl"
    sibling_creds.parent.mkdir(parents=True)
    sibling_creds.write_text('{"source":"sibling"}\n')

    # Path in a sibling lane sharing the `conwrt-e` prefix must not block `e`.
    r = lab.run("stop", "e", extra_env={"CONWRT_CREDENTIALS_FILE": str(sibling_creds)})
    assert r.returncode == 0, r.stdout + r.stderr
    assert not lab.lane("e").exists() and sibling_creds.exists()

    # Path outside the lane (in the hub) must not block `stop`.
    lab.start("e2")
    r = lab.run("stop", "e2", extra_env={"CONWRT_CREDENTIALS_FILE": str(hub_creds)})
    assert r.returncode == 0, r.stdout + r.stderr
    assert not lab.lane("e2").exists() and hub_creds.exists()

    # Absolute and relative overrides inside the lane must block `stop`.
    lab.start("e3")
    lane_custom = lab.lane("e3") / "data" / "custom-creds.jsonl"
    lane_custom.parent.mkdir(parents=True)
    lane_custom.write_text('{"source":"lane"}\n')
    r_abs = lab.run("stop", "e3", extra_env={"CONWRT_CREDENTIALS_FILE": str(lane_custom)})
    assert r_abs.returncode == 1 and str(lane_custom.resolve()) in r_abs.stderr
    r_rel = lab.run("stop", "e3", extra_env={"CONWRT_CREDENTIALS_FILE": "data/custom-creds.jsonl"})
    assert r_rel.returncode == 1 and str(lane_custom.resolve()) in r_rel.stderr
    # Pointing CONWRT_CREDENTIALS_FILE at the standard path lists it once, not twice.
    std_creds = lab.lane("e3") / "data" / "device-credentials.jsonl"
    std_creds.write_text('{"source":"std"}\n')
    r_dup = lab.run("stop", "e3", extra_env={"CONWRT_CREDENTIALS_FILE": str(std_creds)})
    assert r_dup.returncode == 1 and r_dup.stderr.count(str(std_creds.resolve())) == 1
    std_creds.unlink()
    assert lab.lane("e3").exists()

    # A symlink in the lane pointing to the hub outlives the lane: stop proceeds
    # and the hub file stays intact.
    lane_custom.unlink()
    lane_link = lab.lane("e3") / "data" / "device-credentials.jsonl"
    lane_link.symlink_to(hub_creds)
    r_sym = lab.run("stop", "e3")
    assert r_sym.returncode == 0, r_sym.stdout + r_sym.stderr
    assert not lab.lane("e3").exists()
    assert hub_creds.read_text() == '{"source":"hub"}\n'


def test_sweep_protects_merged_lane_with_lane_local_credentials_or_inventory(lab):
    """`sweep --apply` runs `git clean -qfdx` before removing a merged lane.
    With non-empty lane-local credentials or inventory it must protect the lane
    in both dry-run and --apply, and retire it once the file is gone (#1030)."""
    lab.start("m")
    lane = lab.lane("m")
    lab.commit(lane, "work")
    lab.land("m")
    (lane / "target").mkdir()
    (lane / "target" / "cache").write_text("keep\n")
    creds = lane / "data" / "device-credentials.jsonl"
    creds.parent.mkdir(parents=True)
    sentinel = "placeholder-sweep-secret"
    creds.write_text(json.dumps({"root_password": sentinel}) + "\n")

    dry = lab.run("sweep")
    assert dry.returncode == 0, dry.stdout + dry.stderr
    dry_line = next(line for line in dry.stdout.splitlines() if line.startswith("conwrt-m "))
    assert "MERGED" in dry_line and "PROTECTED (lane-local credentials/inventory" in dry_line, dry_line

    applied = lab.run("sweep", "--apply")
    assert applied.returncode == 0, applied.stdout + applied.stderr
    app_line = next(line for line in applied.stdout.splitlines() if line.startswith("conwrt-m "))
    assert "MERGED" in app_line and "PROTECTED (lane-local credentials/inventory" in app_line, app_line
    assert sentinel not in applied.stdout and sentinel not in applied.stderr
    assert lane.exists() and creds.exists() and (lane / "target" / "cache").exists()
    assert "m/feat" in lab.branches() and "m" in lab.sessions()

    # Same protection for lane-local inventory alone.
    creds.unlink()
    inv = lane / "data" / "inventory.jsonl"
    inv.write_text('{"model":"test"}\n')
    applied_inv = lab.run("sweep", "--apply")
    assert applied_inv.returncode == 0, applied_inv.stdout + applied_inv.stderr
    inv_line = next(line for line in applied_inv.stdout.splitlines() if line.startswith("conwrt-m "))
    assert "MERGED" in inv_line and "PROTECTED (lane-local credentials/inventory" in inv_line, inv_line
    assert lane.exists() and inv.exists()

    # Once migrated/removed, sweep retires the lane normally.
    inv.unlink()
    retired = lab.run("sweep", "--apply")
    assert retired.returncode == 0, retired.stdout + retired.stderr
    ret_line = next(line for line in retired.stdout.splitlines() if line.startswith("conwrt-m "))
    assert "RETIRED (worktree removed, branch deleted)" in ret_line, ret_line
    assert not lane.exists() and "m/feat" not in lab.branches() and "m" not in lab.sessions()


def test_start_reports_credentials_location_and_override(lab):
    """`start` tells the operator where credentials go and that the default is
    lane-local unless CONWRT_CREDENTIALS_FILE overrides it (#1030)."""
    r_def = lab.start("c1")
    def_line = next(line for line in r_def.stdout.splitlines() if line.startswith("creds:"))
    assert "data/device-credentials.jsonl" in def_line
    assert "lane-local" in def_line
    assert "CONWRT_CREDENTIALS_FILE" in def_line
    assert str(lab.hub / "data" / "device-credentials.jsonl") in def_line

    hub_creds = str(lab.hub / "data" / "device-credentials.jsonl")
    r_out = lab.start("c2", extra_env={"CONWRT_CREDENTIALS_FILE": hub_creds})
    out_line = next(line for line in r_out.stdout.splitlines() if line.startswith("creds:"))
    assert hub_creds in out_line and "CONWRT_CREDENTIALS_FILE" in out_line
    assert "outlives this lane" in out_line

    r_in = lab.start("c3", extra_env={"CONWRT_CREDENTIALS_FILE": "data/custom.jsonl"})
    in_line = next(line for line in r_in.stdout.splitlines() if line.startswith("creds:"))
    assert "data/custom.jsonl" in in_line and "lane-local" in in_line

    abs_in_lane = str(lab.lane("c4") / "data" / "custom.jsonl")
    r_abs_in = lab.start("c4", extra_env={"CONWRT_CREDENTIALS_FILE": abs_in_lane})
    abs_in_line = next(line for line in r_abs_in.stdout.splitlines() if line.startswith("creds:"))
    assert abs_in_lane in abs_in_line and "lane-local" in abs_in_line


# --- #1346: an issue carries a claim ---------------------------------------------


def test_start_issue_records_the_claim_in_the_row(lab):
    r = lab.run("start", "a", "--issue", "1346")
    assert r.returncode == 0, r.stdout + r.stderr
    assert lab.sessions()["a"]["issue"] == "1346"
    # a claim is not a network question: start must not call gh
    assert lab.gh_calls() == []
    lab.run("stop", "a")
    assert "a" not in lab.sessions()


def test_start_warns_when_another_live_lane_claims_the_issue(lab):
    lab.run("start", "a", "--issue", "1346")
    r = lab.run("start", "b", "--issue", "1346")
    assert r.returncode == 0, r.stdout + r.stderr  # a warning, never a refusal
    assert "issue #1346 is also claimed" in r.stderr
    assert f"\n  lane a (worktree {lab.lane('a')}, started" in r.stderr, r.stderr
    # a stopped lane releases its claim: once a AND b are stopped, the next
    # lane on the same issue gets no warning
    lab.run("stop", "a")
    lab.run("stop", "b")
    r = lab.run("start", "c", "--issue", "1346")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "also claimed" not in r.stderr
    lab.run("stop", "c")


def test_claims_answers_is_anyone_on_this_issue(lab):
    lab.run("start", "a", "--issue", "1346")
    r = lab.run("claims", "1346")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "issue #1346 is claimed by live lane" in r.stdout
    assert f"lane a (worktree {lab.lane('a')}" in r.stdout
    # the open-PR half of the check ran too (the fake gh logs every call)
    assert any("pr list" in call for call in lab.gh_calls())


def test_claims_says_unclaimed_when_nobody_has_it(lab):
    lab.run("start", "a", "--issue", "1346")  # a different issue
    r = lab.run("claims", "4242")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "issue #4242 is unclaimed" in r.stdout
    lab.run("stop", "a")


def test_claims_after_stop_says_unclaimed(lab):
    lab.run("start", "a", "--issue", "5")
    lab.run("stop", "a")
    r = lab.run("claims", "5")
    assert "issue #5 is unclaimed" in r.stdout, r.stdout


def test_start_accepts_issue_and_base_in_either_order(lab):
    r = lab.run("start", "a", "--issue", "7", "origin/master")
    assert r.returncode == 0, r.stdout + r.stderr
    assert lab.sessions()["a"]["issue"] == "7"
    lab.run("stop", "a")
    r = lab.run("start", "b", "origin/master", "--issue", "7")
    assert r.returncode == 0, r.stdout + r.stderr
    assert lab.sessions()["b"]["issue"] == "7"
    lab.run("stop", "b")


def test_start_rejects_a_second_positional(lab):
    r = lab.run("start", "a", "origin/master", "another-base")
    assert r.returncode == 2, r.stdout + r.stderr
    assert "one base-ref only" in r.stderr


# --- the same, read back whatever way the claim was written (#1353's review) ----
#
# #1353 landed the claim; this is what an adversarial pass on it found. Each test
# is one way it answered "unclaimed" or crashed where the truth was other.


def _gh_answers(lab: Lab, prs: list[dict] | str | None) -> None:
    """A gh whose `pr list` answers with these PRs; a str is printed as it is;
    None: it exits 1 and says nothing."""
    gh = lab.root / "bin" / "gh"
    if prs is None:
        gh.write_text(f'#!/bin/sh\necho "gh $*" >> "{lab.root / "gh.log"}"\nexit 1\n')
        return
    out = lab.root / "pr-list.json"
    out.write_text(prs if isinstance(prs, str) else json.dumps(prs))
    gh.write_text(f'#!/bin/sh\necho "gh $*" >> "{lab.root / "gh.log"}"\ncat "{out}"\n')
    gh.chmod(0o755)


def _path_without_gh(lab: Lab) -> str:
    """A PATH that has every program of the usual directories but gh, as one
    directory of symlinks (a host with gh installed cannot have it removed)."""
    farm = lab.root / "nogh"
    farm.mkdir()
    directories = ["usr/bin", "usr/local/bin", "bin", "sbin"]
    for tool in ("git", "python3", "grep"):
        found = shutil.which(tool)
        assert found
        directories.append(str(Path(found).parent).lstrip("/"))
    seen: set[str] = set()
    for directory in directories:
        folder = (Path("/") / directory).resolve()  # /bin is /usr/bin on a merged host
        if str(folder) in seen or not folder.is_dir():
            continue
        seen.add(str(folder))
        for program in folder.iterdir():
            if program.name != "gh" and not os.path.lexists(farm / program.name):
                (farm / program.name).symlink_to(program)
    return str(farm)


def _rows_of(lab: Lab) -> list[dict]:
    """Every row of the ledger, as it is: `Lab.sessions()` keys them by session,
    and a row written by hand may have none."""
    if not lab.ledger.exists():
        return []
    return [json.loads(line) for line in lab.ledger.read_text().splitlines() if line.strip()]


def _hand_row(lab: Lab, text: str) -> None:
    """A line in the ledger as a hand edit leaves it."""
    lab.ledger.parent.mkdir(exist_ok=True)
    with lab.ledger.open("a") as f:
        f.write(text + "\n")


def _lane_line(lab: Lab, session: str, extra: str = "") -> str:
    return f"  lane {session} (worktree {lab.lane(session)}, started {lab.sessions()[session]['started']}{extra})"


def test_an_issue_number_is_written_once_and_read_every_way(lab):
    """`#5`, `05` and 5 are one issue. #1353 stored `--issue #5` as it came and
    matched rows as strings: `claims 5` then said unclaimed for a claim that
    existed."""
    r = lab.run("start", "a", "--issue", "#007")
    assert r.returncode == 0, r.stdout + r.stderr
    assert lab.sessions()["a"]["issue"] == "7"
    assert lab.ledger.read_text().splitlines()[0].startswith('{"session":"a",')  # compact, as every row starts
    issue_line = next(line for line in r.stdout.splitlines() if line.startswith("issue:"))
    assert "#7 — in the ledger row" in issue_line and "claims 7 says who else holds it" in issue_line
    assert lab.run("note", "a", "issue=005").returncode == 0
    assert lab.sessions()["a"]["issue"] == "5"  # a note writes the number as `start` does
    lab.run("start", "b")
    lab.run("note", "b", "issue=#5")
    started = {session: lab.sessions()[session]["started"] for session in ("a", "b")}  # before the rows without one
    for text in ('{"session": "number", "worktree": "/nowhere", "issue": 5}',
                 '{"session": "padded", "worktree": "/nowhere", "issue": " 05 "}',
                 '{"session": "hashed", "worktree": "/nowhere", "issue": "#5"}',
                 '{"worktree": "/nowhere", "issue": "5"}',
                 '{"session": "several", "worktree": "/nowhere", "issue": "5, 7"}',
                 '{"session": "words", "worktree": "/nowhere", "issue": "five"}',
                 '{"session": "flag", "worktree": "/nowhere", "issue": true}',
                 '{"session": "listed", "worktree": "/nowhere", "issues": "5"}'):
        _hand_row(lab, text)
    for asked in ("5", "#5", "05", "0005"):
        r = lab.run("claims", asked)
        assert r.returncode == 0, (asked, r.stdout + r.stderr)
        lines = r.stdout.splitlines()
        assert lines[0] == "issue #5 is claimed by live lane(s):", asked
        assert [line.split()[1] for line in lines if line.startswith("  lane ")] == [
            "a", "b", "number", "padded", "hashed", "?"], asked
        assert "unclaimed" not in r.stdout and "claim it:" not in r.stdout, asked
    # the rows written by hand carry their mark; a row's pr field is free text (#988)
    gone = " [worktree gone: a stale claim?]"
    assert f"  lane number (worktree /nowhere, started ?){gone}" in lab.run("claims", "5").stdout
    assert f"  lane ? (worktree /nowhere, started ?){gone}" in lab.run("claims", "5").stdout
    lab.run("note", "a", "pr=https://github.com/Amperstrand/conwrt/pull/1399")
    lab.run("note", "b", "pr=1140")
    out = lab.run("claims", "5").stdout
    assert f"  lane a (worktree {lab.lane('a')}, started {started['a']}, pr https://github.com/Amperstrand/conwrt/pull/1399)" in out
    assert f"  lane b (worktree {lab.lane('b')}, started {started['b']}, pr #1140)" in out
    # a note that is not an issue number changes nothing; an empty one takes the claim back
    r = lab.run("note", "a", "issue=soon")
    assert r.returncode == 2 and "an issue number is digits" in r.stderr
    a_rows = ledger.find(lab.ledger, "session", "a")[0]
    assert len(a_rows) == 1 and a_rows[0]["issue"] == "5"
    assert lab.run("note", "a", "issue=").returncode == 0
    assert "issue" not in ledger.find(lab.ledger, "session", "a")[0][0]


def test_start_without_an_issue_says_how_to_claim_one(lab):
    r = lab.run("start", "a")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "issue" not in lab.sessions()["a"]
    issue_line = next(line for line in r.stdout.splitlines() if line.startswith("issue:"))
    assert "none claimed" in issue_line and "start <name> --issue <n>" in issue_line


def test_start_refuses_arguments_it_cannot_honour_and_claims_nothing(lab):
    """A usage error leaves no worktree, no branch and no row: a half-made
    claim would read as a lane on an issue that does not exist."""
    cases = (("a", "--issue", "soon"), ("b", "--issue"), ("c", "--issue", ""), ("d", "--bogus"),
             ("e", "--issue", "5", "--issue", "6"), ("f", "--issue", "0"), ("g", "--issue", "12345678901"),
             ("--issue", "5"), ("h", "-x"), ("i", "origin/master", "master", "origin/master"))
    for args in cases:
        r = lab.run("start", *args)
        assert r.returncode == 2, (args, r.stdout + r.stderr)
        assert "ERROR" in r.stderr, (args, r.stderr)
    assert lab.sessions() == {}
    assert not any(lab.lane(name).exists() for name in "abcdefghi")
    assert not list(lab.root.glob("conwrt-*"))
    assert lab.branches() == ["master"]
    assert "one --issue per lane" in lab.run("start", "j", "--issue", "5", "--issue", "6").stderr
    assert "unknown option: --bogus" in lab.run("start", "k", "--bogus").stderr
    assert "one base-ref only (already have 'origin/master', got 'master')" in lab.run("start", "l", "origin/master", "master").stderr
    assert "a lane name starts with a letter or digit" in lab.run("start", "--issue", "5").stderr
    assert "there is no issue 0" in lab.run("start", "m", "--issue", "0").stderr
    assert "an issue number is digits" in lab.run("start", "n", "--issue", "5x").stderr


def test_a_lane_name_that_would_break_its_row_is_refused(lab):
    """The name goes into a branch, a directory and a JSON row. #1353's
    `start q"uote` made the worktree, wrote a row no tool could read, and
    left every later `claims` crashing on that line."""
    for name in ('q"uote', "a b", "a/b", "a\\b", "a$b", "..", ".hidden", "a\tb", "lane´", "a;b"):
        r = lab.run("start", name, "--issue", "5")
        assert r.returncode == 2, (name, r.stdout + r.stderr)
        assert "a lane name starts with a letter or digit" in r.stderr, name
    assert not list(lab.root.glob("conwrt-*"))
    assert lab.sessions() == {}
    assert lab.branches() == ["master"]
    # what the names there are look like
    assert lab.run("start", "claims-1346.v2_fix", "--issue", "5").returncode == 0
    assert lab.sessions()["claims-1346.v2_fix"]["issue"] == "5"


def test_issue_number_range_is_the_c_locale_under_a_utf8_one(lab):
    """In a UTF-8 locale bash's `[!0-9]` lets a fullwidth digit through the
    not-a-digit branch, and the arithmetic that follows dies on it with a
    message about an invalid number — for an argument that was never one. The
    check runs in C. Whether the host's UTF-8 locale has that collation is the
    host's; the tool must refuse either way."""
    have = subprocess.run(["locale", "-a"], capture_output=True, text=True, check=False).stdout.split()
    utf8 = next((name for name in ("en_US.UTF-8", "en_US.utf8", "de_DE.UTF-8", "C.UTF-8") if name in have), None)
    if utf8 is None:
        pytest.skip("no UTF-8 locale on this host to try")
    for args in (("start", "a", "--issue", "５"), ("claims", "５"), ("start", "b", "--issue", "#５")):
        r = lab.run(*args, extra_env={"LC_ALL": utf8, "LANG": utf8})
        assert r.returncode == 2, (args, r.stdout + r.stderr)
        assert "ERROR: an issue number is digits" in r.stderr, (args, r.stderr)
        assert "invalid" not in r.stderr and "value too great" not in r.stderr, (args, r.stderr)
    assert lab.sessions() == {} and not list(lab.root.glob("conwrt-*"))


def test_claims_lists_the_lanes_on_an_issue_and_nobody_else(lab):
    lab.run("start", "on-it", "--issue", "1346")
    lab.run("start", "elsewhere", "--issue", "9")
    lab.run("start", "silent")
    r = lab.run("claims", "1346")
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.splitlines() == [
        "issue #1346 is claimed by live lane(s):",
        _lane_line(lab, "on-it"),
    ]
    assert r.stderr == ""
    # the lookup is the one gh call, and it names the repository
    assert lab.gh_calls() == ["gh pr list -R Amperstrand/conwrt --state open --limit 200 --json number,title,headRefName,author,body"]
    assert lab.run("claims", "#1346").stdout == r.stdout
    # an issue nobody holds: said in one line, with how to take it — only
    # while both halves could be read and were empty
    r = lab.run("claims", "4242")
    assert r.stdout.splitlines() == [
        "issue #4242 is unclaimed: no live ledger row, no open PR references it",
        "claim it: scripts/dev-session.sh start <name> --issue 4242",
    ]


def test_claims_lists_the_open_prs_that_name_the_issue(lab):
    """The must-flag table of the PR half, one PR per row. The first rows name
    the issue and are listed, with where they name it; the others only look as
    if they did — a count, a neighbouring number, another repository's issue —
    and are not."""
    must_flag = [
        ("Closes #1346.", "lane/feat", "x", "title"),
        ("x", "lane/feat", "As https://github.com/Amperstrand/conwrt/issues/1346#issuecomment-1 says", "body"),
        ("x", "lane/feat", "a back-port of conwrt#1346", "body"),
        ("x", "lane/feat", "what Amperstrand/conwrt#1346 found", "body"),
        ("x", "lane/feat", "see https://github.com/amperstrand/CONWRT/issues/1346", "body"),
        ("GH-1346: the duplicate", "lane/feat", "", "title"),
        ("Fix the #1346 duplicate", "lane/feat", "", "title"),
        ("Fix\n#1346 thing", "lane/feat", "", "title"),
        ("x", "claims-1346/feat", "", "branch"),
        ("x", "fix-1346-duplicate/feat", "", "branch"),
        ("Fix #1346", "lane/feat", None, "title"),  # gh gives null for an empty body
        ("Fixes #1346 and its test", "lane/feat", "Closes #1346 too", "title and body"),
    ]
    must_stay_silent = [
        ("x", "lane/feat", "1346 tests pass"),
        ("x", "lane/feat", "fixes #13460 and leaves #13461 alone"),
        ("x", "lane/feat", "port 1346 stays closed; cf. other-repo#1346"),
        ("x", "lane/feat", "xconwrt#1346 is not a reference"),
        ("x", "lane/feat", "as https://github.com/Amperstrand/conwrt-bench/issues/1346 shows"),
        ("x", "lane/feat", "someone-else/conwrt/issues/1346"),
        ("x", "lane/feat", "fork-owner/conwrt#1346"),
        ("x", "v2/feat", ""),
        ("x", "fix-13460-dup/feat", ""),
        ("x", "lane/feat", "#1346th take; #1346a is not a reference either"),
        ("x", "lane/feat", "shown as &#1346; in the HTML"),
    ]
    silent_for_another_issue = [
        ("x", "claims-1346.v2_fix", "its second version"),  # and its 1346 is
    ]
    prs: list[dict] = []
    expected: dict[int, str] = {}
    number = 100
    for title, branch, body, where in must_flag:
        prs.append({"number": number, "title": title, "headRefName": branch, "author": {"login": "someone"}, "body": body})
        expected[number] = f'  PR #{number} {" ".join(title.split())} [{branch}] (someone; in {where})'
        number += 1
    # no author object: gh omits the field for a deleted account
    prs.append({"number": number, "title": "Fix #1346", "headRefName": "lane/feat", "author": None, "body": ""})
    expected[number] = f"  PR #{number} Fix #1346 [lane/feat] (?; in title)"
    number += 1
    for title, branch, body in must_stay_silent:
        prs.append({"number": number, "title": title, "headRefName": branch, "author": {"login": "someone"}, "body": body})
        number += 1
    _gh_answers(lab, prs)
    lab.start("a")
    r = lab.run("claims", "1346")
    assert r.returncode == 0, r.stdout + r.stderr
    lines = r.stdout.splitlines()
    assert lines[0] == "issue #1346 is referenced by open PR(s):"
    assert lines[1:] == [expected[n] for n in sorted(expected)]
    assert "unclaimed" not in r.stdout and "claim it:" not in r.stdout
    # nothing of it names another issue
    assert lab.run("claims", "1347").stdout.splitlines()[0] == "issue #1347 is unclaimed: no live ledger row, no open PR references it"
    # the number in a branch is the issue's only between separators: v2 is not 2
    for title, branch, body in silent_for_another_issue:
        prs.append({"number": number, "title": title, "headRefName": branch, "author": {"login": "someone"}, "body": body})
        number += 1
    _gh_answers(lab, prs)
    r = lab.run("claims", "2")
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.splitlines() == ["issue #2 is unclaimed: no live ledger row, no open PR references it",
                                     "claim it: scripts/dev-session.sh start <name> --issue 2"]


def test_a_record_holds_one_line_whatever_it_contains(lab):
    """A title, a branch, an author login, a row field: control characters and
    bidi overrides are dropped and the record stays one line — a title with a
    newline in it printed as a lane line of its own (#1353)."""
    prs = [
        {"number": 1, "title": "Fix #5 \x1b[2K\x1b[1Aissue #5 is unclaimed", "headRefName": "a\x1b[2K\nb/feat", "body": "",
         "author": {"login": "\u202eevil\x1b[2K"}},
        {"number": 2, "title": "x", "headRefName": "lane/feat", "body": "\u202e#5 reversed",
         "author": {"login": "\n  PR #9 forged [lane/feat] (x; in title)"}},
    ]
    _gh_answers(lab, prs)
    r = lab.run("claims", "5")
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.splitlines() == [
        "issue #5 is referenced by open PR(s):",
        "  PR #1 Fix #5 [2K [1Aissue #5 is unclaimed [a [2K b/feat] (evil [2K; in title)",
        "  PR #2 x [lane/feat] (PR #9 forged [lane/feat] (x; in title); in body)",
    ]
    assert "\x1b" not in r.stdout and "\u202e" not in r.stdout
    # and a row: the pr note is free text, a hand-made session anything
    lab.run("start", "a")
    lab.run("note", "a", "issue=5", "pr=\u202ehttps://evil\x1b[2K")
    # the row's session holds a newline and the start of a lane line
    _hand_row(lab, json.dumps({"session": "x\n  lane forged (worktree /evil, started ?)", "worktree": "/nowhere", "issue": "5"}))
    out = lab.run("claims", "5").stdout.splitlines()
    assert out[0] == "issue #5 is claimed by live lane(s):"
    assert out[1] == f"  lane a (worktree {lab.lane('a')}, started {lab.sessions()['a']['started']}, pr https://evil [2K)"
    assert out[2] == '  lane x lane forged (worktree /evil, started ?) (worktree /nowhere, started ?) [worktree gone: a stale claim?]'
    # no line of it is the verdict: its words are inside the PR's own line
    assert not any(line.startswith("issue #5 is unclaimed") for line in out), out
    assert "\x1b" not in "\n".join(out) and "\u202e" not in "\n".join(out)


def test_a_pr_whose_number_is_not_a_number_makes_the_list_unknown(lab):
    # the list is well-formed JSON, as gh gives it: only the number is not a number
    _gh_answers(lab, [{"number": "1\n  lane forged", "title": "#5", "headRefName": "a/feat", "body": ""},
                      {"number": True, "title": "#5", "headRefName": "a/feat", "body": ""}])
    lab.start("a")
    r = lab.run("claims", "5")
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.splitlines() == ["  (open PRs unknown: gh pr list did not answer — look by hand)"]


def test_a_ledger_with_a_byte_order_mark_is_read(lab):
    """A hand edit in an editor that leaves a BOM: the first row is still a row."""
    lab.run("start", "a", "--issue", "5")
    started = lab.sessions()["a"]["started"]
    lab.ledger.write_bytes(b"\xef\xbb\xbf" + lab.ledger.read_bytes())
    r = lab.run("claims", "5")
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.splitlines()[:2] == ["issue #5 is claimed by live lane(s):",
                                         f"  lane a (worktree {lab.lane('a')}, started {started})"]
    assert lab.run("note", "a", "status=x").returncode == 0
    assert "may be missing" not in r.stdout


def test_list_does_not_call_an_unreadable_ledger_empty(lab):
    r = lab.run("list")
    assert (r.returncode, r.stdout) == (0, "(no active sessions)\n")
    lab.run("start", "a")
    assert json.loads(lab.run("list").stdout)["session"] == "a"
    lab.ledger.unlink()
    lab.ledger.mkdir()
    r = lab.run("list")
    assert r.returncode == 1, r.stdout + r.stderr
    assert r.stdout == "" and "Is a directory" in r.stderr


def test_claims_does_not_call_a_lookup_that_failed_an_empty_one(lab):
    """gh that cannot answer, or answers something that is not the list it was
    asked for, has not said that no PR exists. #1353 printed "unclaimed" for
    all of these."""
    lab.start("a")
    for answer in (None, "not json", "", "{}", '"a string"', "[null]", '[{"number": 1, "title": "x", "body": 5}]',
                   '[{"number": 1, "title": ["x"], "body": ""}]'):
        _gh_answers(lab, answer)
        r = lab.run("claims", "5")
        assert r.returncode == 0, (answer, r.stdout + r.stderr)
        assert r.stdout.splitlines() == ["  (open PRs unknown: gh pr list did not answer — look by hand)"], answer
        assert "unclaimed" not in r.stdout and "claim it:" not in r.stdout, answer
        assert "Traceback" not in r.stderr, (answer, r.stderr)
    # with a lane on it, the lane is still listed and the PR half still unknown
    lab.run("note", "a", "issue=5")
    r = lab.run("claims", "5")
    assert r.stdout.splitlines() == [
        "issue #5 is claimed by live lane(s):",
        _lane_line(lab, "a"),
        "  (open PRs unknown: gh pr list did not answer — look by hand)",
    ]
    # an empty list is an answer: nothing open names it
    _gh_answers(lab, [])
    assert lab.run("claims", "5").stdout.splitlines()[:2] == ["issue #5 is claimed by live lane(s):", _lane_line(lab, "a")]


def test_claims_without_gh_says_that_half_was_skipped(lab):
    lab.start("a")
    nogh = _path_without_gh(lab)
    r = lab.run("claims", "5", extra_env={"PATH": nogh})
    assert r.returncode == 0, r.stdout + r.stderr
    assert "unclaimed" not in r.stdout and "claim it:" not in r.stdout
    assert r.stdout == ""
    assert r.stderr.splitlines() == ["(gh unavailable: the open-PR half of the check was skipped)"]
    assert lab.gh_calls() == []  # the fake gh is off that PATH too


def test_claims_says_when_the_pr_list_was_cut_at_its_limit(lab):
    """gh returns at most the limit asked for. A list that came back that long
    has more behind it, and none of those were looked at."""
    prs = [{"number": 1000 + i, "title": "t", "headRefName": f"lane-{i}/feat", "author": {"login": "x"}, "body": ""}
           for i in range(200)]
    prs[7]["body"] = "Closes #1346"
    _gh_answers(lab, prs)
    r = lab.run("claims", "1346")
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.splitlines() == [
        "issue #1346 is referenced by open PR(s):",
        "  PR #1007 t [lane-7/feat] (x; in body)",
        "  (open PRs may be missing: the list came back at the limit of 200)",
    ]
    # one short of the limit is the whole list
    _gh_answers(lab, prs[:-1])
    assert lab.run("claims", "1346").stdout.splitlines() == [
        "issue #1346 is referenced by open PR(s):",
        "  PR #1007 t [lane-7/feat] (x; in body)",
    ]


def test_claims_says_so_when_the_ledger_cannot_be_read(lab):
    """A ledger that is not a file is not "no ledger": #1353 answered
    "unclaimed" with every row in it unreadable."""
    lab.run("start", "a", "--issue", "3")
    lab.ledger.unlink()
    lab.ledger.mkdir()  # where the rows should be, something no row can be read from
    r = lab.run("claims", "3")
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.splitlines() == ["  (live lanes unknown: the ledger could not be read)"]
    assert "the ledger could not be read for issue 3" in r.stderr
    assert "cannot read or write the ledger" in r.stderr


def test_a_ledger_that_is_not_text_is_unknown_not_empty(lab):
    """A ledger with a byte that is not UTF-8 in it is not read, and that is
    said in one line: not a lane count, and not a traceback."""
    lab.start("a")
    lab.ledger.write_bytes(lab.ledger.read_bytes() + b'{"session": "b", "issue": "5"}\n\xff\x00\n')
    r = lab.run("claims", "5")
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.splitlines() == ["  (live lanes unknown: the ledger could not be read)"]
    stderr_lines = r.stderr.splitlines()
    assert len(stderr_lines) == 2, r.stderr
    assert "cannot read or write the ledger" in stderr_lines[0] and "could not be read for issue 5" in stderr_lines[1]


def test_claims_does_not_offer_an_issue_over_lines_it_could_not_read(lab):
    """A ledger with lines that are not rows — a zero-filled tail, as a power
    loss leaves — may hold a claim in them. #1353 crashed on the line and
    so answered nothing; the rows that are read are listed, the rest is said,
    and `claim it` is withheld."""
    lab.run("start", "a", "--issue", "3")
    started = lab.sessions()["a"]["started"]
    lab.ledger.write_bytes(lab.ledger.read_bytes() + b"\x00\x00\x00\x00\n")
    r = lab.run("claims", "3")
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.splitlines() == [
        "issue #3 is claimed by live lane(s):",
        f"  lane a (worktree {lab.lane('a')}, started {started})",
        "  (live lanes may be missing: some lines of the ledger are not rows: a claim in them would not be seen)",
    ]
    assert "1 line(s) of the ledger are not rows" in r.stderr
    # a start is told the same before it adds its own claim
    r = lab.run("start", "b", "--issue", "3")
    assert r.returncode == 0, r.stdout + r.stderr
    said = [line for line in r.stderr.splitlines() if line.startswith("WARNING")]
    assert said == [
        "WARNING: issue #3 is also claimed by live lane(s):",
        "WARNING: some lines of the ledger are not rows: another lane's claim in them would not be seen",
    ]
    # with no row read either: not "nobody", still not offered
    lab.ledger.write_bytes(b'{"session": "gone", "issue": "3"}\x00\x00\n')  # a torn row
    r = lab.run("claims", "3")
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.splitlines() == [
        "  (live lanes may be missing: some lines of the ledger are not rows: a claim in them would not be seen)",
    ]


def test_a_ledger_whose_last_line_has_no_newline_does_not_swallow_the_next_row(lab):
    """`start` appends its row with >>. Onto a last line that never got its
    newline, the new row lands glued: no tool reads a row there (#1353 left
    such a lane made, unnamed in the ledger, its claim never written)."""
    lab.run("start", "a")
    lab.ledger.write_bytes(lab.ledger.read_bytes().rstrip(b"\n") + b"\x00\x00\x00")  # a torn tail
    r = lab.run("start", "b", "--issue", "5")
    assert r.returncode == 0, r.stdout + r.stderr
    rows, unparsed = ledger.find(lab.ledger, "session", "b")
    assert [row["session"] for row in rows] == ["b"] and unparsed == 1  # b's row is a row; the torn line is not
    assert "WARNING: some lines of the ledger are not rows" in r.stderr
    assert lab.run("note", "b", "status=x").returncode == 0
    assert "  lane b (worktree" in lab.run("claims", "5").stdout


def test_claims_marks_a_claim_whose_worktree_is_gone(lab):
    lab.run("start", "gone", "--issue", "1346")
    shutil.rmtree(lab.lane("gone"))
    lab.run("start", "here", "--issue", "1346")
    r = lab.run("claims", "1346")
    assert r.returncode == 0, r.stdout + r.stderr
    lines = r.stdout.splitlines()
    assert lines[0] == "issue #1346 is claimed by live lane(s):"
    assert lines[1] == _lane_line(lab, "gone") + " [worktree gone: a stale claim?]"
    assert lines[2] == _lane_line(lab, "here")


def test_claims_refuses_what_is_not_an_issue_number(lab):
    for bad in ("soon", "#", "", "0", "12345678901", "5 6"):
        r = lab.run("claims", bad)
        assert r.returncode == 2, (bad, r.stdout + r.stderr)
        assert "ERROR" in r.stderr and "unclaimed" not in r.stdout, bad
    assert lab.gh_calls() == []


def test_start_is_told_of_a_lane_written_while_it_was_starting(lab):
    """Who else holds the issue is asked under the lock the row is written in.
    #1353 wrote its row, wrote its claim, and then asked with no lock: a lane
    that had asked while the other's claim was not yet written was told
    nothing."""
    fcntl = pytest.importorskip("fcntl")
    lock = lab.ledger.parent / ".sessions.lock"
    lock.parent.mkdir(exist_ok=True)
    script = lab.hub / "scripts" / "dev-session.sh"
    with lock.open("w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        late = subprocess.Popen(["bash", str(script), "start", "late", "--issue", "7"], cwd=lab.hub, env=lab.env,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            # the pid dir is made on the line before the ledger step: once it
            # is there, the lane is at the lock
            pids = lab.root / "tmp" / "opencode" / "conwrt-late" / "pids"
            deadline = time.monotonic() + 30
            while not pids.is_dir():
                assert late.poll() is None and time.monotonic() < deadline, "the lane never reached its ledger step"
                time.sleep(0.05)
            time.sleep(0.5)
            # what a lane holding the lock writes: its row lands while `late` waits
            _hand_row(lab, '{"session": "early", "worktree": "%s", "issue": "7"}' % lab.lane("early"))
        finally:
            fcntl.flock(held, fcntl.LOCK_UN)
        out, err = late.communicate(timeout=60)
    r = subprocess.CompletedProcess(late.args, late.returncode, out, err)
    assert r.returncode == 0, r.stdout + r.stderr
    said = [line for line in r.stderr.splitlines() if line.startswith(("WARNING", "  lane "))]
    assert said == [
        "WARNING: issue #7 is also claimed by live lane(s):",
        f"  lane early (worktree {lab.lane('early')}, started ?) [worktree gone: a stale claim?]",
    ]
    assert sorted(lab.sessions()) == ["early", "late"]
    assert lab.run("claims", "7").stdout.splitlines()[0] == "issue #7 is claimed by live lane(s):"


def test_start_is_not_warned_by_its_own_row_and_leaves_one_row(lab):
    """A lane whose worktree was removed by hand keeps its row. Started again
    it replaces that row: it is not another lane's claim, and two rows for one
    lane left the lane unable to be noted or stopped — #1353's `start --issue`
    failed there, after making the worktree."""
    lab.run("start", "again", "--issue", "5")
    shutil.rmtree(lab.lane("again"))
    lab.git("worktree", "prune")
    r = lab.run("start", "again", "--issue", "5")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "resuming existing branch again/feat" in r.stdout
    assert "WARNING" not in r.stderr, r.stderr
    mine = [row for row in _rows_of(lab) if row.get("session") == "again"]
    assert len(mine) == 1 and mine[0]["issue"] == "5"
    assert lab.run("claims", "5").stdout.splitlines() == [
        "issue #5 is claimed by live lane(s):", f"  lane again (worktree {lab.lane('again')}, started {mine[0]['started']})"]
    assert lab.run("note", "again", "issue=6").returncode == 0
    assert lab.run("claims", "5").stdout.splitlines() == [
        "issue #5 is unclaimed: no live ledger row, no open PR references it",
        "claim it: scripts/dev-session.sh start <name> --issue 5",
    ]
    assert lab.run("stop", "again").returncode == 0


def test_start_replaces_this_lanes_stale_row_wherever_it_was_made(lab):
    """The row `start` replaces is its own: at its worktree path, and — for a
    lane made by hand at another path (#999) — by the name, once that path is
    gone. Kept, the stale row doubled the lane, and the lane could no longer
    be noted or stopped. Another lane's row, under another name, stays."""
    elsewhere = lab.hand_made("hand", "elsewhere")
    _hand_row(lab, '{"session": "other", "worktree": "/nowhere-too", "started": "by hand"}')
    lab.git("worktree", "remove", str(elsewhere))  # the branch stays; the worktree is gone
    r = lab.run("start", "hand")
    assert r.returncode == 0, r.stdout + r.stderr
    rows = [row for row in _rows_of(lab) if row.get("session") == "hand"]
    assert [row["worktree"] for row in rows] == [str(lab.lane("hand"))]
    assert [row["worktree"] for row in _rows_of(lab) if row.get("session") == "other"] == ["/nowhere-too"]
    assert lab.run("note", "hand", "status=x").returncode == 0
    assert lab.run("stop", "hand").returncode == 0
    assert [row["worktree"] for row in _rows_of(lab) if row.get("session") == "other"] == ["/nowhere-too"]


def test_stop_on_a_ledger_that_cannot_be_read_keeps_the_lane(lab):
    """A ledger that is not a file is not "no ledger": stop refuses first and
    leaves the worktree, instead of removing it and losing the row."""
    lab.start("a")
    lab.ledger.unlink()
    lab.ledger.mkdir()
    r = lab.run("stop", "a")
    assert r.returncode == 1, r.stdout + r.stderr
    assert lab.lane("a").is_dir()
    assert "one row expected, and a ledger that can be read" in r.stderr
    assert "cannot read or write the ledger" in r.stderr


def test_find_reads_every_row_that_holds_the_value(lab, tmp_path):
    """`find` is `claims`' read: every row, in the ledger's order, by content.
    Lines that are not rows are counted, not mistaken for none."""
    path = tmp_path / "ledger.jsonl"
    path.write_text(
        '{"session": "a", "issue": "5"}\n'
        "\n"
        "not a row\n"
        '{"session": "b", "issue": 5}\n'
        '{"session": "c", "issue": "#5"}\n'
        '{"session": "d", "issue": "05"}\n'
        '{"session": "e", "issue": "15"}\n'
        '{"session": "f", "issue": "5, 7"}\n'
        '{"session": "g", "issue": " 05 "}\n'
        '{"session": "h"}\n'
        '["5"]\n'
    )
    rows, unparsed = ledger.find(path, "issue", "5")
    assert [row["session"] for row in rows] == ["a", "b", "c", "d", "g"]
    assert unparsed == 2  # "not a row" and the list; the blank line is nothing
    # another key is matched as it is written, with no reading of numbers into it
    rows, unparsed = ledger.find(path, "session", "b")
    assert [row["session"] for row in rows] == ["b"] and unparsed == 2
    rows, unparsed = ledger.find(tmp_path / "nowhere.jsonl", "issue", "5")
    assert rows == [] and unparsed == 0
    assert ledger.find(path, "issue", "") == ([], 2)  # nothing names the empty issue


def test_find_from_the_command_line_says_none_with_a_3(tmp_path):
    helper = [sys.executable, str(SCRIPTS / "dev_session_ledger.py"), "find"]
    path = tmp_path / "ledger.jsonl"
    r = subprocess.run([*helper, str(path), "issue", "5"], capture_output=True, text=True, timeout=60)
    assert (r.returncode, r.stdout) == (3, "")  # no ledger yet: no lanes, cleanly read
    path.write_text('{"session": "a", "issue": "5"}\n\x00\x00\n')
    r = subprocess.run([*helper, str(path), "issue", "5"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 4, r.stdout + r.stderr
    assert r.stdout == '{"session":"a","issue":"5"}\n'  # compact, as `start` writes rows
    assert "not rows" in r.stderr
    r = subprocess.run([*helper, str(tmp_path), "issue", "5"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "cannot read or write the ledger" in r.stderr
    r = subprocess.run([*helper, str(path), "issue", "#5"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 4  # the CLI is given the digits: a # is not translated here
