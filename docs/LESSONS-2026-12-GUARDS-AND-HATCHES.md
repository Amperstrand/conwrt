# Lessons and footguns — the 2026-12-07 → 12-09 wifi-guard round

PR #1061 added a guard that refuses a bare `wifi` in the shell text the
planners emit, and fixed the two emitters that still had one. From the
first commit to the squash merge it went through one review that found
the guard blind to 8 of the 14 forms it had to catch, one type error that
two green test legs had let through, and a set of tooling frictions that
each cost more time than the guard itself. The same days exercised a
recovery rung that existed only on paper. It failed three ways when it
was finally called.

The rules extracted from this live in AGENTS.md ("Review and Hatch
Lessons"); this is the narrative, with the footgun table at the end.

## Lessons

### 1. A guard is only as good as its must-flag table

The first version of the guard matched `wifi` in command position with
one pattern and passed every test written alongside it. The review wrote
the table first instead: 14 forms that must be flagged, each with the
result it must produce. The pattern caught 6. It was blind to

- a redirection before the command: `wifi 2>/dev/null`,
- a path: `/sbin/wifi`,
- a shell keyword on the same line: `then wifi; fi`, `do wifi`, `exec wifi`.

The final pattern catches all 14 and still ignores 18 legitimate uses.
Controls on exact tree exports: the pre-fix tree gives exactly the two
emitters that were fixed, and nothing else; the branch gives none.

Rule: write the must-flag table and the must-stay-silent table before
the pattern, with the exact expected result per row. Then have an agent
other than the author try to get past it. Green against the examples the
pattern was written from is where review starts.

### 2. A count is a weak control, and an empty control is none

- The guard's result lists were first counted, not de-duplicated: the
  Python count of legitimate `wifi reload` lines read 19 where 14
  distinct lines exist. A total cannot tell a duplicated finding from a
  new one.
- A secrets check over captured device output reported "0 matches"
  because the command meant to fetch the reference values returned
  nothing: `uci show a b` is not two configs on BusyBox. Zero references
  match zero secrets. The check was redone by hash against live values,
  with three known values as the control.

Rule: assert on names and lines with expected values; de-duplicate
before counting; give every negative a positive control in the same run.
"Empty is not success" was lesson 3 of the eSIM campaign. It was paid
for again.

### 3. Read `runs-on` before explaining a pending check

The required checks on the PR sat pending for minutes after each push,
and the ready explanation was "no runner": the bench host's rulebook
says a job waiting for a self-hosted runner is the expected state there.
That rule says nothing about this repository. The `test (3.10)` … `test (3.13)` legs run on GitHub-hosted
`ubuntu-latest` and take about 7 minutes each (hard cap 15, #563).

The same assumption had turned into "CI cannot run, so every leg is run
by hand". Running them by hand was still worth it (next lesson), but as
a check before the push, not as a replacement for CI.

### 4. Run CI's legs by hand before the push

- pyright (`make typecheck`) rejected the new guard: `_is_rust_source`
  ended its `and` chain on a tuple, so for an empty tuple it returned
  the tuple instead of a `bool`. pytest and ruff had both passed it.
- The guard parses every `.py` in the tree, so its result depends on the
  interpreter running it. It was run under 3.10, 3.11, 3.12 and 3.13
  before the push; `uv` installs a missing version in seconds.

### 5. An empty pidfile is not a pid (#1062, fixed in #1063)

Two frictions that stack:

- `a && setsid nohup … & echo $! > pidfile`, sent as one statement,
  keeps the calling tool's pipe open: the call runs into its timeout
  while the job itself runs fine, and the pidfile can be left empty.
- `scripts/dev-session.sh stop` read a leftover pidfile with `cat` and
  tested `/proc/$pid`. An empty pid makes that path `/proc`, which
  exists: the report printed the host's kernel boot line as a live
  process and pointed at a pid that does not exist.

`stop` now takes the first line of the file without whitespace and
reports anything but digits by file name. The rule for launchers: start
a detached job as its own statement, with stdin, stdout and stderr all
redirected, and record its pid in a second step. A pid that was lost is
found by command line (`ps -eo pid,ppid,etimes,args`), never killed by
pattern.

### 6. A negative result belongs to the context that produced it

A lab client run as root answered "No module named …" for a PoE backend,
and the diagnosis "the backend was never installed" went into an issue
comment and a handoff. The backend had been installed all along, in the
user site of the account that runs the lab exporter. What was actually
broken was elsewhere: a stale address in the exporter's configuration,
and a unit that is not powered through the port the ladder named.

Rule: "missing", "no route" and "not installed" are facts about one
interpreter, one account and one path. Before any of them is written down:
which account runs the service, which interpreter does it load, and does
the call work from there. Full lesson (private bench repository):
`conwrt-bench/lessons/L-RECOVER-02-prove-the-power-rung.md`.

### 7. An untested hatch is a rumor, written down or not

Escape-Hatch rule 7 says to exercise hatches before they are needed. The
ladder for this bay listed a PoE power-cycle as a rung and had never
called it. Lesson 6 is two of the three ways it failed on its first
call; the third is that the unit sits on a DC brick, so no port state
could have power-cycled it. And where the call works, `on` from the
backend means the port is enabled, not that power is delivered: a port
searching for a powered device reports `on`.

Rule: before a rung goes into a ladder, call it — the read-only call,
from the account that will use it, in the session that writes the ladder
— and read the switch's own port status for delivery.

### 8. A push that succeeds is not a commit that is published (#1116)

`pr/nr7101-failover` existed on both `Amperstrand/conwrt` and
`felixfelix-bot/conwrt`. `git push origin HEAD:pr/nr7101-failover` exited 0 and
printed the usual `remote: Create a pull request for 'pr/nr7101-failover'`
hint — and updated a branch no PR reads, while the PR went on reporting its
previous head. Four commits sat on the org remote for a day. The only visible
signal was a head that did not move, which reads as CI lag.

For a fork-based PR there is no permission error to catch it: the org repo
accepts the branch. Two facts have to be checked, and neither is in the push
output — that the remote IS the PR's `.head.repo.full_name`, and that
`.head.sha` afterwards IS the sha that was pushed. `scripts/push_pr_gate.sh`
does both (refuses before pushing when the repository disagrees, pushes to the
ref the PR names rather than one named on the command line, then reads the head
back: `PUSH_OK` / `HEAD_STALE` / `READBACK_FAILED`). `--dry-run` answers the
identity question alone — which repository would this remote publish to — and
stops before touching anything.

Rule: publish through the gate. A push you did not read back is a claim, not a
fact — the same standard `scripts/merge_pr_gate.sh` applies to a merge.

## Non-findings, recorded so nobody re-plows them

- **"`stop` cannot see a squash merge" is not the explanation.** After
  #1061 merged, `stop` kept the lane's local branch although the two
  trees were identical; the branch was deleted by hand after the tree
  comparison. Run afterwards on the same two commits, the tool's own test
  (`git merge-tree --write-tree <master> <lane tip>` returns master's
  tree) gives the answer that deletes the branch (#1017's fix). Why the
  real run kept it was not pinned. The next squash merge was handled as
  designed: after #1063, `stop` deleted the lane's branch with "its
  changes are in origin/master". If a branch is kept again, keep the
  `stop` output before touching it.

## Footguns

| Shape | What it looks like | Instead |
|---|---|---|
| A bare `wifi` or `wifi up` in an emitted device script | Every vif destroyed and re-created; on an 802.11s node the mesh netdev is not re-attached and mesh11sd reboots the node about 19 s later | `wifi reload`; `tests/test_no_bare_wifi.py` refuses the bare form |
| One pattern for "a command in command position" | Passes the examples it was written from | A must-flag table (exact expected result per row) and a must-stay-silent table |
| Asserting on a total | Passes for the wrong reason | Assert names and lines; de-duplicate first |
| A control that returns nothing | "0 matches" against 0 reference values | A positive control in the same run |
| A pending required check | Reads as "no runner" | Open the job and read `runs-on`; the `test (3.x)` legs take about 7 minutes |
| pytest and ruff green | Type errors still in the tree | `make typecheck` before the push |
| A test that parses the whole tree | Passes on one Python, fails on another | Run it on every version in CI's matrix |
| `a && setsid nohup … & echo $! > pidfile` | Empty pidfile; the calling tool hangs until its timeout | Launch detached as its own statement, record the pid in a second step |
| `cat` a pidfile into `/proc/$pid` | The kernel boot line printed as a live process | Fixed in #1063: a non-numeric file is named, not looked up |
| `uci show a b` on BusyBox | Not two configs; returns nothing | One config per call; multi-line probes via `sh -s` on stdin |
| BusyBox `pgrep -c`, `pgrep -x <name>` | `-c` does not exist; `-x` matched nothing on one 25.12 image (control: `pgrep -x procd` was empty too) | `pidof`, or `pgrep -f` |
| `gh pr edit` with gh 2.45.0 | Fails on one host (#962) | `gh api -X PATCH repos/<owner>/<repo>/pulls/<n> -F body=@file` |
| `gh pr review` with gh 2.45.0 | The terminal text does not say whether the review was created: an error for one that exists (#938), nothing for one that was (#924). A caller that trusts it retries or reports a review missing that is there (#965) | Read the list back and match on id, state and body length: `gh api repos/<owner>/<repo>/pulls/<n>/reviews --jq '.[] \| [.id, .state, .submitted_at, (.body \| length)] \| @tsv'`. Never retry on the CLI's text alone |
| `gh issue view` with gh 2.45.0 | The same GraphQL query as `gh pr edit` (`repository.issue.projectCards`): exit 1 and nothing on stdout (#1362). A caller that reads empty output as "no such issue" or "no body" goes on with the wrong fact | `gh api repos/<owner>/<repo>/issues/<n> --jq '{title, state, body}'` |
| `grep -c '…' \|\| echo 0` on BusyBox | `grep -c` prints the count and exits 1 when nothing matched, so the fallback prints a second `0`; `int()` raised on `0\n0` and the ERX dnsmasq check could never say HEALTHY (#1036) | `grep -c '…' \|\| true`, and read the answer as one count: what cannot be read is a failed check, never a zero |
| A fake that answers the shape the author expected | The check above was green in its test: the fake answered `"0"` with rc 0 for a command the router answers with `0` and rc 1 (#1036) | Answer with the bytes and the exit status the device gives, measured once, and quote them in the fixture |
| A lab client run as another account than its rig | "No module named" for a backend that exists | Run it as the account that owns the rig |
| A PoE backend answering `on` | Port enabled; nothing delivering | The switch's own port status |
