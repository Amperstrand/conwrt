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
    lab.commit(lab.lane("s"), "work")
    stopped = _run_as_an_agent_shell_does(lab, "stop", "s")
    assert stopped.returncode == 0, stopped.stdout + stopped.stderr
    swept = _run_as_an_agent_shell_does(lab, "sweep", "--apply")
    assert swept.returncode == 0, swept.stdout + swept.stderr
    seen = log.read_text().splitlines()
    # start's fetch, stop's fetch --prune, sweep's fetch and its PR lookup
    assert len(seen) >= 4 and any(line.startswith("gh:") for line in seen), seen
    assert all(line.rstrip("/").endswith("/dev/null") for line in seen), seen


def test_sweep_drops_the_row_of_a_worktree_that_was_deleted_by_hand(lab):
    lab.start("p")
    shutil.rmtree(lab.lane("p"))
    r = lab.run("sweep", "--apply")
    assert r.returncode == 0, r.stdout + r.stderr
    line = next(l for l in r.stdout.splitlines() if l.startswith("conwrt-p "))
    assert "PRUNABLE" in line, line
    assert "p" not in lab.sessions()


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
    assert "\n  a" in r.stderr, r.stderr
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
