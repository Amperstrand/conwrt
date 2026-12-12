"""`scripts/issue_sweep.sh`, run for real against a throwaway repository.

The sweep cuts a worktree per issue, stages the issue and its thread in
`_issue/`, hands ONE agent unit the rendered prompt on stdin and records
its last `RESULT` line in a ledger. An issue already in the ledger is
skipped, so an interrupted sweep resumes where it stopped.

Here the repository is a clone of a bare remote next to it, a fake `gh`
answers from JSON files (the real `jq` renders the script's filters), a
fake `sleep` logs instead of waiting, and a fake agent keeps what it was
given instead of thinking. The ledger, the logs and the worktrees land
under the test's own SWEEP_ROOT. Nothing here touches the network, the
real repository or a real agent.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
SCRIPT = SCRIPTS / "issue_sweep.sh"
TEMPLATE = ROOT / "prompts" / "issue-sweep-unit.md"
# Not this project's: the sweep must take its repository from ISSUE_REPO.
REPO = "example/project"

pytestmark = pytest.mark.skipif(shutil.which("jq") is None, reason="jq is not installed (the fake gh renders the script's jq filters with it)")

# A fake `gh`: the issues and comment threads in FAKE_GH_DIR/issues.json and
# comments.json, each answer rendered by the real jq. A file `failing` holds
# the issue numbers the API refuses. Every invocation is logged.
FAKE_GH = r'''#!/usr/bin/env python3
import json
import os
import re
import subprocess
import sys
from pathlib import Path

state = Path(os.environ["FAKE_GH_DIR"])
args = sys.argv[1:]
with (state / "calls.log").open("a") as log:
    log.write("gh " + " ".join(args) + "\n")

if args[0] != "api":
    sys.exit(f"fake gh: unexpected command {args}")
endpoint = args[1]
expr = args[args.index("--jq") + 1]
m = re.fullmatch(r"repos/[^/]+/[^/]+/issues/(\d+)(/comments)?", endpoint)
if not m:
    sys.exit(f"fake gh: unexpected endpoint {endpoint}")
number, thread = m.group(1), m.group(2)
failing = state / "failing"
if failing.exists() and number in failing.read_text().split():
    sys.exit(f"fake gh: API error on issue {number}")
issues = json.loads((state / "issues.json").read_text())
if number not in issues:
    sys.exit(f"fake gh: issue {number} was not found")
data = json.loads((state / "comments.json").read_text()).get(number, []) if thread else issues[number]
r = subprocess.run(["jq", "-r", expr], input=json.dumps(data), text=True)
sys.exit(r.returncode)
'''

# A fake agent: it keeps what it was given (stdin, the whole `_issue/`
# directory, its own working directory) and answers from a file instead of
# thinking. `$SWEEP_REPLIES/N.out` is printed, `N.hang` makes it run until
# the sweep's timeout, `N.rc` is its exit status.
FAKE_AGENT = r'''#!/usr/bin/env bash
set -u
ARGV="$*"
N=''
while [ $# -gt 0 ]; do
    [ "$1" = --title ] && N="${2#sweep-}"
    shift
done
echo "call title=sweep-$N cwd=$PWD argv=$ARGV" >> "$SWEEP_AGENT_LOG"
mkdir -p "$SWEEP_CAPTURE/iss-$N"
cat > "$SWEEP_CAPTURE/iss-$N/stdin.md"
[ -d _issue ] && cp -r _issue "$SWEEP_CAPTURE/iss-$N/"
[ -e "$SWEEP_REPLIES/$N.hang" ] && command -p sleep 60
[ -e "$SWEEP_REPLIES/$N.delay" ] && command -p sleep "$(cat "$SWEEP_REPLIES/$N.delay")"
if [ -e "$SWEEP_REPLIES/$N.out" ]; then
    cat "$SWEEP_REPLIES/$N.out"
else
    echo "RESULT issue=$N verdict=UNDETERMINED action=none closed=no"
fi
[ -e "$SWEEP_REPLIES/$N.rc" ] && exit "$(cat "$SWEEP_REPLIES/$N.rc")"
exit 0
'''

ISSUES = {
    "7": {
        "number": 7, "title": "Wizard forgets the DNS setting after a reboot",
        "user": {"login": "someone"}, "created_at": "2026-10-02T10:00:00Z", "labels": [{"name": "bug"}],
        "body": "Steps:\n1. run the wizard\n2. reboot\n\nThe upstream DNS is back to the provider default.",
    },
    "8": {
        # A deleted account: the API gives no user for it.
        "number": 8, "title": "Signal graph is empty on the status page",
        "user": None, "created_at": "2026-10-09T09:30:00Z", "labels": [],
        "body": "The page loads, the graph stays empty.",
    },
    "9": {"number": 9, "title": "Third", "user": {"login": "whoever"}, "created_at": "2026-11-01T00:00:00Z",
          "labels": [], "body": "Body of the third."},
    "10": {"number": 10, "title": "Fourth", "user": {"login": "whoever"}, "created_at": "2026-11-02T00:00:00Z",
           "labels": [], "body": "Body of the fourth."},
}
COMMENTS = {
    "7": [{"user": {"login": "someone-else"}, "created_at": "2026-10-03T08:00:00Z", "body": "Still the case on the current build."}],
    "8": [],
}


class Sweep:
    """A throwaway repository with the tool in it, a fake GitHub, and a fake agent."""

    def __init__(self, root: Path):
        self.root = root
        self.bare = root / "remote.git"
        self.hub = root / "hub"
        self.state = root / "gh"
        self.bin = root / "bin"
        self.sweep_root = root / "sweep"
        self.ledger_path = self.sweep_root / "sweep-ledger.jsonl"
        self.replies = root / "replies"
        self.env = {
            **{k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")},
            "PATH": f"{self.bin}:{os.environ.get('PATH', '')}",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": "file",  # the remote is a local path; nothing can leave
            "SWEEP_ROOT": str(self.sweep_root),
            "OPENCODE": str(self.bin / "opencode"),
            "ISSUE_REPO": REPO,
            "SWEEP_RATE_LIMIT_SLEEP": "7",
            "FAKE_GH_DIR": str(self.state),
            "SWEEP_AGENT_LOG": str(root / "agent.log"),
            "SWEEP_CAPTURE": str(root / "captured"),
            "SWEEP_REPLIES": str(self.replies),
            "SWEEP_SLEEP_LOG": str(root / "sleep.log"),
        }

    def git(self, *args: str, cwd: Path | None = None) -> str:
        r = subprocess.run(["git", *args], cwd=cwd or self.hub, env=self.env, capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, f"git {' '.join(args)}: {r.stderr}"
        return r.stdout.strip()

    def build(self) -> None:
        self.bin.mkdir()
        self.state.mkdir()
        self.replies.mkdir()
        for name, text in (("gh", FAKE_GH), ("opencode", FAKE_AGENT)):
            fake = self.bin / name
            fake.write_text(text)
            fake.chmod(0o755)
        sleep = self.bin / "sleep"
        sleep.write_text('#!/usr/bin/env bash\necho "sleep $*" >> "$SWEEP_SLEEP_LOG"\n')
        sleep.chmod(0o755)
        (self.state / "issues.json").write_text(json.dumps(ISSUES))
        (self.state / "comments.json").write_text(json.dumps(COMMENTS))
        self.git("init", "-q", "--bare", "-b", "master", str(self.bare), cwd=self.root)
        self.git("clone", "-q", str(self.bare), str(self.hub), cwd=self.root)
        self.git("config", "user.name", "sweep tests")
        self.git("config", "user.email", "sweep@example.invalid")
        # The tool as the worktrees will see it: the script and its prompt, on master.
        (self.hub / "scripts").mkdir()
        shutil.copy(SCRIPT, self.hub / "scripts" / SCRIPT.name)
        (self.hub / "prompts").mkdir()
        shutil.copy(TEMPLATE, self.hub / "prompts" / TEMPLATE.name)
        (self.hub / "README").write_text("the repository\n")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "the repository, with the sweep in it")
        self.git("push", "-q", "origin", "master")

    def run(self, issues: list[int] | None, conc: str = "1", max_units: int | None = None, **overrides) -> subprocess.CompletedProcess[str]:
        """The sweep over a list file of `issues` (None: no list file at all)."""
        args: list[str] = []
        if issues is not None:
            lst = self.root / "list.txt"
            lst.write_text("".join(f"{n}\n" for n in issues))
            args.append(str(lst))
        else:
            args.append(str(self.root / "no-such-list"))
        args.append(conc)
        if max_units is not None:
            args.append(str(max_units))
        env = {k: v for k, v in {**self.env, **overrides}.items() if v is not None}
        script = self.hub / "scripts" / SCRIPT.name
        assert script.exists(), "the copy in the throwaway repository, never the real script"
        return subprocess.run(["bash", str(script), *args], cwd=self.hub, env=env, capture_output=True, text=True, timeout=120)

    def reply(self, n: int, text: str) -> None:
        (self.replies / f"{n}.out").write_text(text)

    def hang(self, n: int) -> None:
        (self.replies / f"{n}.hang").write_text("")

    def ledger(self) -> list[dict]:
        """Every row, parsed: a row that is not JSON fails the test here."""
        if not self.ledger_path.exists():
            return []
        return [json.loads(line) for line in self.ledger_path.read_text().splitlines() if line.strip()]

    def diagnostics(self, r: subprocess.CompletedProcess[str] | None = None) -> str:
        """Everything a failing CI run needs: command output, ledger rows and unit logs."""
        parts: list[str] = []
        if r is not None:
            parts.append(f"rc={r.returncode}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}")
        ledger = self.ledger_path.read_text(errors="replace") if self.ledger_path.exists() else "<missing>"
        parts.append(f"ledger:\n{ledger}")
        logs_dir = self.sweep_root / "logs"
        logs = sorted(p for p in logs_dir.iterdir() if p.is_file()) if logs_dir.is_dir() else []
        if logs:
            for log in logs:
                parts.append(f"log {log.name}:\n{log.read_text(errors='replace')}")
        else:
            parts.append("logs: <none>")
        return "\n".join(parts)

    def row(self, n: int) -> dict:
        rows = [row for row in self.ledger() if row.get("issue") == n]
        assert len(rows) == 1, f"exactly one ledger row for {n}, got {rows}\n{self.diagnostics()}"
        return rows[0]

    def titles(self) -> list[str]:
        """The units that ran, in the order they started."""
        log = self.root / "agent.log"
        calls = re.findall(r"call title=(\S+) cwd=(\S+)", log.read_text()) if log.exists() else []
        for title, cwd in calls:
            assert cwd == str(self.sweep_root / "worktrees" / f"issue-{title.removeprefix('sweep-')}"), calls
        return [title for title, _ in calls]

    def gh_calls(self, pattern: str) -> list[str]:
        log = self.state / "calls.log"
        return [line for line in log.read_text().splitlines() if re.search(pattern, line)] if log.exists() else []

    def captured(self, n: int) -> dict[str, str]:
        folder = self.root / "captured" / f"iss-{n}"
        return {str(p.relative_to(folder)): p.read_text() for p in folder.rglob("*") if p.is_file()}

    def git_worktrees(self) -> list[str]:
        return [l.removeprefix("worktree ") for l in self.git("worktree", "list", "--porcelain").splitlines() if l.startswith("worktree ")]

    def assert_no_worktree_left(self) -> None:
        parent = self.sweep_root / "worktrees"
        leftover = [p.name for p in parent.iterdir() if p.name != ".worktree.lock"]
        assert leftover == [], f"every per-issue worktree is removed, left: {leftover}\n{self.diagnostics()}"
        assert self.git_worktrees() == [str(self.hub)], f"git knows none either\n{self.diagnostics()}"


def _install_slow_worktree_git(s: Sweep, delay: float = 0.05) -> Path:
    """Wrap `git` so every `worktree add` and `worktree remove` takes a little
    time and logs any sibling worktree add/remove in flight alongside it."""
    real_git = shutil.which("git")
    assert real_git
    active = s.root / "wt-active"
    active.mkdir(exist_ok=True)
    trace = s.root / "wt.trace"
    wrapper = s.bin / "git"
    wrapper.write_text(
        f"""#!/usr/bin/env python3
import json, os, subprocess, sys, time
from pathlib import Path

args = sys.argv[1:]
if len(args) >= 4 and args[2] == "worktree" and args[3] in ("add", "remove"):
    op = args[3]
    active = Path({str(active)!r})
    mine = active / f"{{os.getpid()}}.{{op}}"
    mine.write_text(op)
    seen: set[str] = set()
    def snap() -> None:
        for p in active.iterdir():
            if p.name != mine.name:
                seen.add(p.name)
    snap()
    time.sleep({delay!r})
    snap()
    r = subprocess.run([{real_git!r}, *args])
    time.sleep({delay!r})
    snap()
    mine.unlink(missing_ok=True)
    line = json.dumps({{"pid": os.getpid(), "op": op, "rc": r.returncode, "siblings": sorted(seen)}}) + "\\n"
    fd = os.open({str(trace)!r}, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        os.write(fd, line.encode())
    finally:
        os.close(fd)
    sys.exit(r.returncode)
os.execv({real_git!r}, [{real_git!r}, *args])
"""
    )
    wrapper.chmod(0o755)
    return trace


@pytest.fixture()
def sweep(tmp_path):
    s = Sweep(tmp_path)
    s.build()
    return s


def test_runs_one_unit_per_issue_with_the_prompt_rendered_for_it(sweep):
    """The round trip the rest of the tests stand on, two issues at a time."""
    s = sweep
    result7 = "RESULT issue=7 verdict=OPEN-WITH-NEXT-STEP action=none closed=no"
    s.reply(7, f"Read the thread and the wizard code.\n{result7}\n")
    # A first verdict that the unit revised: the last RESULT line is the one.
    s.reply(8, "A first verdict, revised below.\nRESULT issue=8 verdict=UNDETERMINED action=none closed=no\n"
               "  RESULT issue=8 verdict=LANDED action=none closed=yes\n")
    r = s.run([7, 8], conc="2")
    assert r.returncode == 0, s.diagnostics(r)
    assert "SWEEP_DONE" in r.stdout and "2 ledger lines" in r.stdout, s.diagnostics(r)
    assert re.search(r"^\s+1 LANDED$", r.stdout, re.M) and re.search(r"^\s+1 OPEN-WITH-NEXT-STEP$", r.stdout, re.M), s.diagnostics(r)
    assert sorted(s.titles()) == ["sweep-7", "sweep-8"], s.diagnostics(r)

    assert s.row(7) == {"ts": s.row(7)["ts"], "issue": 7, "verdict": "OPEN-WITH-NEXT-STEP", "raw": result7}, s.diagnostics(r)
    assert s.row(8) == {"ts": s.row(8)["ts"], "issue": 8, "verdict": "LANDED",
                        "raw": "RESULT issue=8 verdict=LANDED action=none closed=yes"}, s.diagnostics(r)

    # What the unit of issue 7 was given, inside its worktree.
    got = s.captured(7)
    assert got["stdin.md"] == TEMPLATE.read_text().replace("__ISSUE__", "7").replace("__REPO__", REPO), s.diagnostics(r)
    assert "__ISSUE__" not in got["stdin.md"] and "__REPO__" not in got["stdin.md"], s.diagnostics(r)
    issue = ISSUES["7"]
    assert got["_issue/prompt.md"] == got["stdin.md"], s.diagnostics(r)
    assert got["_issue/body.md"] == (
        f"# #7: {issue['title']}\n\n"
        f"author: someone | created: {issue['created_at']} | labels: bug\n\n"
        f"{issue['body']}\n"
    ), s.diagnostics(r)
    assert got["_issue/comments.md"] == f"---\ncomment by someone-else at 2026-10-03T08:00:00Z:\n{COMMENTS['7'][0]['body']}\n\n", s.diagnostics(r)
    # An issue whose author is gone is staged with a name, not lost.
    assert "author: unknown" in s.captured(8)["_issue/body.md"], s.diagnostics(r)

    # What was asked of GitHub: the repository from ISSUE_REPO, the issue
    # before its thread, and nothing else.
    for n in (7, 8):
        assert [c.split(" --jq")[0] for c in s.gh_calls(rf"/issues/{n}(/comments)?( |$)")] == [
            f"gh api repos/{REPO}/issues/{n}",
            f"gh api repos/{REPO}/issues/{n}/comments --paginate",
        ], s.diagnostics(r)
    assert len(s.gh_calls("")) == 4, s.diagnostics(r)
    assert all(f"repos/{REPO}/" in c for c in s.gh_calls("")), s.diagnostics(r)

    log = (s.sweep_root / "logs" / "iss-7.log").read_text()
    assert result7 in log and log.rstrip().endswith("LANE_EXIT=0"), s.diagnostics(r)
    assert (s.hub / ".git" / "info" / "exclude").read_text().splitlines()[-1] == "_issue/", s.diagnostics(r)
    s.assert_no_worktree_left()


def test_skips_an_issue_the_ledger_already_has(sweep):
    """Resume is the ledger: an issue with a row is neither staged nor run,
    and its row is left as it was (here in the older shape, verdict in raw)."""
    s = sweep
    old = '{"ts":"2026-12-11T13:41:23Z", "issue": 7, "raw": "RESULT issue=7 verdict=NEEDS-OWNER action=none closed=no"}\n'
    s.ledger_path.parent.mkdir()
    s.ledger_path.write_text(old)
    r = s.run([7, 8])
    assert r.returncode == 0, r.stdout + r.stderr
    assert s.titles() == ["sweep-8"]
    assert s.gh_calls(r"/issues/7(/comments)?( |$)") == []
    assert s.ledger_path.read_text().startswith(old)
    assert [row["issue"] for row in s.ledger()] == [7, 8]
    s.assert_no_worktree_left()


def test_records_failed_when_the_unit_prints_no_result_line(sweep):
    """A unit that worked but never said RESULT is a FAILED row with why,
    not silence and not a guess."""
    s = sweep
    s.reply(7, "I looked at the issue and at the wizard code.\n")
    r = s.run([7])
    assert r.returncode == 0, r.stdout + r.stderr
    assert s.row(7) == {"ts": s.row(7)["ts"], "issue": 7, "verdict": "FAILED", "why": "no RESULT line", "lane_exit": "LANE_EXIT=0"}
    assert re.search(r"^\s+1 FAILED$", r.stdout, re.M)
    s.assert_no_worktree_left()


def test_a_result_line_with_quotes_stays_one_valid_json_row(sweep):
    """An agent may put anything on its RESULT line. The ledger is JSONL:
    the row must still parse, quotes and backslashes cost it their shape."""
    s = sweep
    s.reply(7, 'RESULT issue=7 verdict=NEEDS-OWNER action=none closed=no "which rig? \\\n')
    r = s.run([7])
    assert r.returncode == 0, r.stdout + r.stderr
    assert s.row(7) == {
        "ts": s.row(7)["ts"], "issue": 7, "verdict": "NEEDS-OWNER",
        "raw": "RESULT issue=7 verdict=NEEDS-OWNER action=none closed=no 'which rig? /",
    }
    assert len(s.ledger_path.read_text().splitlines()) == 1
    s.assert_no_worktree_left()


def test_a_result_line_is_found_after_a_control_byte(sweep):
    """An agent's log can carry NUL and escape bytes: a terminal UI writes
    them. Paid for on 2026-12-11: a unit that finished, posted its verdict
    and CLOSED an issue was ledgered FAILED 'no RESULT line', so the closure
    was invisible to the closure audit. The log is read as text."""
    s = sweep
    s.reply(7, "\x1b[1mworking\x1b[0m\x00still here\nRESULT issue=7 verdict=SUPERSEDED action=none closed=yes\n")
    r = s.run([7])
    assert r.returncode == 0, r.stdout + r.stderr
    assert s.row(7)["verdict"] == "SUPERSEDED" and "closed=yes" in s.row(7)["raw"]
    assert re.search(r"^\s+1 SUPERSEDED$", r.stdout, re.M)


def test_a_malformed_result_line_is_not_passed_off_as_a_verdict(sweep):
    """RESULT without a verdict word is recorded as UNKNOWN, next to the raw
    line, where the closing tally shows it."""
    s = sweep
    s.reply(7, "RESULT issue=7 done, probably\n")
    r = s.run([7])
    assert r.returncode == 0, r.stdout + r.stderr
    assert s.row(7)["verdict"] == "UNKNOWN" and s.row(7)["raw"] == "RESULT issue=7 done, probably"
    assert re.search(r"^\s+1 UNKNOWN$", r.stdout, re.M)


def test_removes_the_worktree_when_the_unit_times_out(sweep):
    s = sweep
    s.hang(7)
    r = s.run([7], SWEEP_UNIT_TIMEOUT="1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert s.row(7)["verdict"] == "FAILED"
    assert s.row(7)["lane_exit"] == "LANE_EXIT=124"
    assert (s.sweep_root / "logs" / "iss-7.log").read_text().rstrip().endswith("LANE_EXIT=124")
    s.assert_no_worktree_left()


def test_removes_the_worktree_when_the_unit_crashes(sweep):
    s = sweep
    (s.replies / "7.rc").write_text("3")
    r = s.run([7])
    assert r.returncode == 0, r.stdout + r.stderr
    assert s.row(7)["verdict"] == "UNDETERMINED", "a RESULT line is recorded even after a bad exit"
    assert "raw" in s.row(7)
    s.assert_no_worktree_left()


def test_stops_the_sweep_on_a_usage_limit(sweep):
    """A usage limit ends the sweep: the units still queued never start, and
    the same command resumes later from the ledger."""
    s = sweep
    s.reply(7, "Usage limit reached. Wait for the quota.\n")
    r = s.run([7, 8, 9])
    assert r.returncode == 99, r.stdout + r.stderr
    assert "SWEEP_STOPPED" in r.stdout and "SWEEP_DONE" not in r.stdout
    assert "SWEEP_USAGE_LIMIT after #7" in r.stdout
    assert s.titles() == ["sweep-7"]
    assert [row["issue"] for row in s.ledger()] == [7]
    assert s.row(7)["verdict"] == "FAILED" and s.row(7)["why"] == "Usage limit reached"
    assert not (s.sweep_root / "stop").exists()
    s.assert_no_worktree_left()


def test_backs_off_after_a_rate_limit_and_goes_on(sweep):
    s = sweep
    s.reply(7, "Rate limit reached for requests. Waiting.\nRESULT issue=7 verdict=UNDETERMINED action=none closed=no\n")
    r = s.run([7, 8])
    assert r.returncode == 0, r.stdout + r.stderr
    assert "SWEEP_BACKOFF after #7: rate limit, sleeping 7s" in r.stdout
    assert (s.root / "sleep.log").read_text().splitlines() == ["sleep 7"]
    assert s.row(7)["verdict"] == "UNDETERMINED", "the RESULT line it did print is the record"
    assert s.titles() == ["sweep-7", "sweep-8"]


def test_no_unit_runs_blind_when_the_issue_cannot_be_read(sweep):
    """gh refusing the issue is a FAILED row. An agent told to triage an
    empty page might close anything."""
    s = sweep
    (s.state / "failing").write_text("8\n")
    r = s.run([7, 8])
    assert r.returncode == 0, r.stdout + r.stderr
    assert s.row(8) == {"ts": s.row(8)["ts"], "issue": 8, "verdict": "FAILED", "why": "stage: gh api failed"}
    assert s.titles() == ["sweep-7"]
    assert s.gh_calls(r"/issues/8/comments") == []
    s.assert_no_worktree_left()


def test_a_leftover_directory_of_a_killed_unit_does_not_block_the_retry(sweep):
    """A unit cut off mid-run leaves its worktree directory behind, unknown to
    git. `git worktree add` refuses a path that exists, so every retry of the
    issue stopped at `stage: no worktree` until someone deleted it by hand
    (#1146)."""
    s = sweep
    leftover = s.sweep_root / "worktrees" / "issue-7"
    leftover.mkdir(parents=True)
    (leftover / "_issue").mkdir()
    (leftover / "_issue" / "half-written.md").write_text("cut off mid-wri")
    r = s.run([7])
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"removed leftover worktree directory of an earlier unit: {leftover}" in r.stderr
    assert s.titles() == ["sweep-7"], "the unit ran in the worktree cut where the leftover was"
    assert s.row(7)["verdict"] == "UNDETERMINED"
    assert not (leftover / "_issue" / "half-written.md").exists(), "the old staging is not what the unit read"
    s.assert_no_worktree_left()


def test_a_worktree_git_refuses_to_add_names_git_reason_in_the_row(sweep):
    """`git worktree add` wrote its reason to /dev/null, so a unit that could
    not stage was ledgered FAILED "stage: no worktree" and nothing else
    (#1172: two units staging at once produced that row, and the reason was
    lost). A `git` wrapper refuses one path and says why."""
    s = sweep
    real_git = shutil.which("git")
    assert real_git
    wrapper = s.bin / "git"
    wrapper.write_text(
        f'''#!/usr/bin/env bash
if [ "$3 $4" = "worktree add" ] && [ "$7" = "$SWEEP_WORKTREE_PARENT/issue-7" ]; then
    echo "fatal: injected: a registered worktree already owns this path" >&2
    exit 128
fi
exec "{real_git}" "$@"
'''
    )
    wrapper.chmod(0o755)
    r = s.run([7])
    assert r.returncode == 0, r.stdout + r.stderr
    assert s.titles() == [], "a unit without a worktree never runs"
    assert s.row(7)["verdict"] == "FAILED"
    assert s.row(7)["why"] == "fatal: injected: a registered worktree already owns this path"
    assert "stage: no worktree" not in r.stdout + r.stderr
    s.assert_no_worktree_left()


def test_concurrent_worktree_add_and_remove_are_serialized(sweep):
    """With concurrency 2, one unit's `worktree remove` must never overlap
    another unit's `worktree add` (or any sibling worktree op) on the shared
    repository (#1172)."""
    s = sweep
    issues = dict(ISSUES)
    for n in (11, 12):
        issues[str(n)] = {
            "number": n, "title": f"Issue {n}", "user": {"login": "whoever"},
            "created_at": "2026-11-03T00:00:00Z", "labels": [], "body": f"Body {n}.",
        }
    (s.state / "issues.json").write_text(json.dumps(issues))
    # Stagger unit 8 so slot 2's remove lands inside slot 1's next add when unlocked.
    (s.replies / "8.delay").write_text("0.12")
    trace = _install_slow_worktree_git(s, delay=0.05)

    r = s.run([7, 8, 9, 10, 11, 12], conc="2")
    assert r.returncode == 0, s.diagnostics(r)
    assert set(s.titles()) == {f"sweep-{n}" for n in (7, 8, 9, 10, 11, 12)}, s.diagnostics(r)
    assert [row for row in s.ledger() if row.get("verdict") == "FAILED"] == [], s.diagnostics(r)

    events = [json.loads(line) for line in trace.read_text().splitlines() if line.strip()]
    assert [e["op"] for e in events].count("add") == 6, events
    assert [e["op"] for e in events].count("remove") == 6, events
    overlaps = [e for e in events if e["siblings"]]
    assert overlaps == [], f"worktree ops overlapped: {overlaps}\n{s.diagnostics(r)}"
    assert (s.sweep_root / "worktrees" / ".worktree.lock").is_file()
    s.assert_no_worktree_left()


def test_stage_leftover_and_gh_failure_removes_share_the_worktree_lock(sweep):
    """Leftover worktree cleanup (#1146) and gh-api-failure cleanup in stage()
    take the same lock as normal add and remove (#1172)."""
    s = sweep
    leftover = s.sweep_root / "worktrees" / "issue-7"
    leftover.parent.mkdir(parents=True)
    s.git("worktree", "add", "-q", "--detach", str(leftover), "origin/master")
    (s.state / "failing").write_text("8\n")
    trace = _install_slow_worktree_git(s, delay=0.05)

    r = s.run([7, 8, 9, 10], conc="2")
    assert r.returncode == 0, s.diagnostics(r)
    assert f"removed the worktree an earlier unit left: {leftover}" in r.stderr, s.diagnostics(r)
    assert s.row(8)["verdict"] == "FAILED" and s.row(8)["why"] == "stage: gh api failed", s.diagnostics(r)
    assert set(s.titles()) == {"sweep-7", "sweep-9", "sweep-10"}, s.diagnostics(r)

    events = [json.loads(line) for line in trace.read_text().splitlines() if line.strip()]
    assert [e["op"] for e in events].count("add") == 4, events
    assert [e["op"] for e in events].count("remove") == 5, events
    overlaps = [e for e in events if e["siblings"]]
    assert overlaps == [], f"worktree ops overlapped: {overlaps}\n{s.diagnostics(r)}"
    s.assert_no_worktree_left()


def test_worktree_lock_is_not_held_while_the_agent_runs(sweep):
    """The lock serializes git worktree add/remove only; two concurrent units
    run their agents at the same time and find the lock free."""
    s = sweep
    sync_dir = s.root / "agent-sync"
    sync_dir.mkdir()
    agent = s.bin / "opencode"
    # Barrier before probing flock: checking before the sibling finishes stage()
    # races its legitimate worktree add, and letting the sibling exit early races
    # its worktree remove. Unit 8 parks inside its agent until unit 7 finishes
    # the flock check, so neither unit is in git worktree when flock -n runs.
    agent.write_text(
        f"""#!/usr/bin/env bash
set -u
N=''
while [ $# -gt 0 ]; do
    [ "$1" = --title ] && N="${{2#sweep-}}"
    shift
done
cat >/dev/null
echo "call title=sweep-$N cwd=$PWD" >> "$SWEEP_AGENT_LOG"
touch "{sync_dir}/started-$N"
if [ "$N" = 7 ]; then
    for _ in $(seq 1 200); do
        [ -e "{sync_dir}/started-8" ] && break
        command -p sleep 0.05
    done
    if [ ! -e "{sync_dir}/started-8" ]; then
        echo "SIBLING_NEVER_ENTERED_AGENT"
        touch "{sync_dir}/done-7"
        exit 1
    fi
    if [ ! -f "$SWEEP_WORKTREE_PARENT/.worktree.lock" ]; then
        echo "LOCK_FILE_MISSING_UNDER_WORKTREE_PARENT"
        touch "{sync_dir}/done-7"
        exit 1
    fi
    if ! flock -n "$SWEEP_WORKTREE_PARENT/.worktree.lock" true; then
        echo "LOCK_WAS_HELD_IN_AGENT"
        touch "{sync_dir}/done-7"
        exit 1
    fi
    touch "{sync_dir}/done-7"
else
    for _ in $(seq 1 200); do
        [ -e "{sync_dir}/done-7" ] && break
        command -p sleep 0.05
    done
    if [ ! -e "{sync_dir}/done-7" ]; then
        echo "SIBLING_NEVER_FINISHED_LOCK_CHECK"
        exit 1
    fi
fi
echo "RESULT issue=$N verdict=LANDED action=none closed=yes"
"""
    )
    agent.chmod(0o755)

    r = s.run([7, 8], conc="2")
    assert r.returncode == 0, s.diagnostics(r)
    assert sorted(s.titles()) == ["sweep-7", "sweep-8"], s.diagnostics(r)
    assert s.row(7)["verdict"] == "LANDED", s.diagnostics(r)
    assert s.row(8)["verdict"] == "LANDED", s.diagnostics(r)
    s.assert_no_worktree_left()


def test_failed_worktree_remove_does_not_fail_a_finished_unit(sweep):
    """A failing `worktree remove` at the end of a unit must not turn a unit
    that ran into a FAILED row or fail the sweep (#1172)."""
    s = sweep
    real_git = shutil.which("git")
    assert real_git
    wrapper = s.bin / "git"
    wrapper.write_text(
        f'''#!/usr/bin/env bash
if [ "${{3:-}} ${{4:-}}" = "worktree remove" ] && [ "${{6:-}}" = "$SWEEP_WORKTREE_PARENT/issue-7" ]; then
    echo "fatal: injected: '$6' is not a working tree" >&2
    exit 128
fi
exec "{real_git}" "$@"
'''
    )
    wrapper.chmod(0o755)
    s.reply(7, "RESULT issue=7 verdict=LANDED action=none closed=yes\n")

    r = s.run([7])
    assert r.returncode == 0, s.diagnostics(r)
    assert s.titles() == ["sweep-7"], s.diagnostics(r)
    assert s.row(7)["verdict"] == "LANDED", s.diagnostics(r)
    assert "FAILED" not in r.stdout, s.diagnostics(r)
    # Positive control: the wrapper actually refused the removal, so git still lists the worktree.
    assert str(s.sweep_root / "worktrees" / "issue-7") in s.git_worktrees(), s.diagnostics(r)


def test_round_trip_failure_names_ledger_rows_and_unit_logs(sweep):
    """When the round-trip test fails, its assertion message includes the
    ledger rows and the unit logs so CI names the cause (#1172)."""
    s = sweep
    real_git = shutil.which("git")
    assert real_git
    wrapper = s.bin / "git"
    wrapper.write_text(
        f'''#!/usr/bin/env bash
if [ "${{3:-}} ${{4:-}}" = "worktree add" ] && [ "${{7:-}}" = "$SWEEP_WORKTREE_PARENT/issue-8" ]; then
    echo "fatal: injected: failed to read .git/worktrees/issue-7/commondir: No such file or directory" >&2
    exit 128
fi
exec "{real_git}" "$@"
'''
    )
    wrapper.chmod(0o755)

    with pytest.raises(AssertionError) as exc:
        test_runs_one_unit_per_issue_with_the_prompt_rendered_for_it(s)
    msg = str(exc.value)
    assert '"issue": 8' in msg and "failed to read .git/worktrees/issue-7/commondir" in msg, msg
    assert '"issue": 7' in msg and "OPEN-WITH-NEXT-STEP" in msg, msg
    assert "log iss-7.log:" in msg and "LANE_EXIT=0" in msg, msg


def test_a_leftover_registered_worktree_is_removed_through_git(sweep):
    """The case the driver already handled, said out loud now: a worktree git
    knows about goes through git (#1146)."""
    s = sweep
    leftover = s.sweep_root / "worktrees" / "issue-7"
    leftover.parent.mkdir(parents=True)
    s.git("worktree", "add", "-q", "--detach", str(leftover), "origin/master")
    assert str(leftover) in s.git_worktrees()
    r = s.run([7])
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"removed the worktree an earlier unit left: {leftover}" in r.stderr
    assert s.titles() == ["sweep-7"]
    s.assert_no_worktree_left()


def test_a_worktree_path_that_cannot_be_removed_is_named_in_the_row(sweep):
    """The retry fails for a reason the operator can act on: the path, and
    what could not be done to it."""
    s = sweep
    leftover = s.sweep_root / "worktrees" / "issue-7"
    leftover.mkdir(parents=True)
    rm = s.bin / "rm"
    rm.write_text('#!/usr/bin/env bash\ncase "$*" in *"/worktrees/issue-7") echo "rm: operation not permitted" >&2; exit 1;; esac\ncommand -p rm "$@"\n')
    rm.chmod(0o755)
    r = s.run([7])
    assert r.returncode == 0, r.stdout + r.stderr
    assert s.row(7)["verdict"] == "FAILED"
    assert s.row(7)["why"] == f"stage: worktree path exists and could not be removed: {leftover}"
    assert s.titles() == [], "no unit runs in a directory it does not own"
    assert leftover.is_dir(), "the fake rm refused, so the directory is still there"
    assert s.git_worktrees() == [str(s.hub)], "and git was never asked to add one"


def test_max_units_bounds_the_list_and_only_digit_lines_count(sweep):
    s = sweep
    lst = s.root / "list.txt"
    lst.write_text("7\n# 8 comes next\n\n8\n9\n10\n")
    r = subprocess.run(["bash", str(s.hub / "scripts" / SCRIPT.name), str(lst), "1", "3"], cwd=s.hub, env=s.env,
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    assert s.titles() == ["sweep-7", "sweep-8", "sweep-9"]
    assert [row["issue"] for row in s.ledger()] == [7, 8, 9]


@pytest.mark.parametrize("args, overrides, message", [
    ([], {}, "SWEEP_ABORT usage:"),
    (["/no/such/list"], {}, "SWEEP_ABORT usage:"),
    (["LIST", "0"], {}, "SWEEP_ABORT concurrency must be a positive number"),
    (["LIST", "1", "x"], {}, "SWEEP_ABORT max-units must be a number"),
    (["LIST"], {"TEMPLATE": "/no/such/template.md"}, "SWEEP_ABORT no template"),
    (["LIST"], {"OPENCODE": "/no/such/agent"}, "SWEEP_ABORT agent not found"),
    (["LIST"], {"REPO_CHECKOUT": "/no/such/checkout"}, "SWEEP_ABORT fetch failed"),
], ids=["no-args", "no-list", "concurrency", "max-units", "template", "agent", "checkout"])
def test_bad_setup_is_refused_before_any_unit_runs(sweep, args, overrides, message):
    s = sweep
    (s.root / "list.txt").write_text("7\n")
    argv = [str(s.root / "list.txt") if a == "LIST" else a for a in args]
    env = {k: v for k, v in {**s.env, **overrides}.items() if v is not None}
    r = subprocess.run(["bash", str(s.hub / "scripts" / SCRIPT.name), *argv], cwd=s.hub, env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 2, r.stdout + r.stderr
    assert message in r.stderr, r.stderr
    assert s.titles() == [] and s.ledger() == []


def test_defaults_hold_no_path_of_one_machine(sweep):
    """The sweep is run from other machines too: no default may name a home
    directory, and the root follows TMPDIR when SWEEP_ROOT is not set."""
    s = sweep
    source = SCRIPT.read_text()
    for path in ("/root", "/home/", "/Users/"):
        assert path not in source, path
    r = s.run([7], SWEEP_ROOT=None, TMPDIR=str(s.root / "tmp"))
    assert r.returncode == 0, r.stdout + r.stderr
    assert (s.root / "tmp" / "conwrt-issue-sweep" / "sweep-ledger.jsonl").is_file()


def test_the_script_parses():
    assert subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True).returncode == 0


# ---- the prompt the units run -------------------------------------------------

VERDICTS = {"LANDED", "SUPERSEDED", "STALE-INVALID", "OPEN-WITH-NEXT-STEP", "NEEDS-OWNER", "UNDETERMINED", "ALREADY-CLOSED"}


def test_prompt_contract_lists_every_verdict_once():
    text = TEMPLATE.read_text()
    contract = [line for line in text.splitlines() if line.startswith("RESULT issue=")]
    assert len(contract) == 1
    offered = re.search(r"verdict=<([^>]+)>", contract[0]).group(1).split("|")
    assert len(offered) == len(VERDICTS) and set(offered) == VERDICTS
    assert re.fullmatch(r"RESULT issue=__ISSUE__ verdict=<[^>]+> action=<[^>]+> closed=<yes\|no>", contract[0])


def test_prompt_is_rendered_per_issue_and_keeps_its_safety_rules():
    text = TEMPLATE.read_text()
    assert re.search(r"Issue\s+number: __ISSUE__", text), "the prompt names the issue it was rendered for"
    assert text.count("__REPO__") >= 5, "every gh call in the prompt names the repository"
    assert "Amperstrand/conwrt" not in text, "the repository is a placeholder, rendered by the sweep"
    for rule in (
        "Never close an issue on its age alone",
        "Never close an issue whose ask you could not",
        "No hardware, no ssh",
        "No IP addresses, MAC addresses",
        "secrets in anything you post",
        "Close only when the read-back prints",
    ):
        assert rule in text, rule


def test_prompt_holds_no_address_or_secret_itself():
    text = TEMPLATE.read_text()
    assert not re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text), "an IPv4 address in the prompt"
    assert not re.search(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b", text), "a MAC address in the prompt"


def test_prompt_is_in_the_index():
    assert "(issue-sweep-unit.md)" in (ROOT / "prompts" / "INDEX.md").read_text()
