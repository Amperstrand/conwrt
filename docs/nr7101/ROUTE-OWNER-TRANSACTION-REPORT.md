# Route-owner transaction offline milestone

Status: INCOMPLETE, not deployment proof. No router operations, reboots,
flashes or purchases were performed. Local apply is mechanically blocked.

## Tests and review

- Transaction worker RED: 16 missing-implementation errors, then 19 passed.
- Netifd worker RED: 46 failed / 11 passed, then 57 passed.
- Parent independently ran planner + netifd + transaction: **104 passed**.
  This includes new provisioner wiring and live-backend refusal RED→GREEN tests.
- Broader run: **245 passed, 1 failed** across `test_plan_route_owner.py`,
  `test_route_ownership_check.py`, `test_route_owner_transaction.py`,
  `test_wwand_doctor.py`, `test_nadanada_tools.py`, `test_wwand_window.py`.
- Pristine detached baseline `68913f29` reproduced the same doctor failure:
  planner + route checker + doctor: **83 passed, 1 failed**;
  adding nadanada tools: **125 passed, 1 failed**;
  instead adding wwand window: **136 passed, 1 failed**.
- Full repository suite and coverage were not run; these are scoped results.

The failing doctor assertion assumes BusyBox ash bypasses PATH stubs for `ip`
and `logread`. This host's Ubuntu BusyBox 1.36.1 executes both PATH stubs: an
independent scratch probe printed `PATH_STUB_ip` and `PATH_STUB_logread`.
Consequently simulated healthy status yields zero FAIL lines, not the two
host-applet failures expected at tests/test_wwand_doctor.py:1153. No doctor
source or assertions were weakened. A separate portability fix should explicitly
control applet dispatch rather than assume the host BusyBox build configuration.
Previous 167-pass report was not reproduced by these precise test selections.

Cold fresh-context review returned CHANGES_REQUESTED (model metadata only
`tier/delegation`; cross-family diversity is NOT established):

1. Parent death removes subprocess timeout enforcement, leaving a mutation
   process able to outlive watchdog restoration.
2. Deadline expiry can race synchronous rollback against watchdog rollback.
3. Single immediate netifd sample can reject legitimate asynchronous convergence.

The original milestone did NOT fix these findings. The continuation below
addresses ordinary process-group lifetime, single rollback ownership and bounded
convergence offline. The unconditional LocalBackend refusal remains in place.
Two earlier review/diagnosis workers failed with model output truncation;
no approvals were inferred from those runs.

## Remaining gates

Implement one recovery owner controlling child lifetime, adversarial SIGKILL
and deadline tests, bounded convergence polling, then independent cold review.
Verify actual UCI/ubus staged-state semantics on an isolated OpenWrt environment.
Only after operator authorization: two measured access paths, exclusive writer,
rollback under SSH loss, management recheck, reboot persistence, repeat no-op,
wwand/PDP and competing-process evidence, funded-SIM traffic and QMI/QMAP proof.
Python-on-target availability is an additional deployment prerequisite.

The existing PR head branch is `fix/nr7101-route-owner-1082`. Renaming a GitHub
PR head can close/disrupt its PR; this milestone retains it. Manager must handle
any `pr/` namespace transition without replacing PR #1093.

## Single-owner continuation (offline only)

The detached owner now executes mutation argv itself, kills the entire command
process group on timeout/caller EOF (including descendants ignoring SIGTERM),
reaps the leader and waits until remaining group members are non-running before
restoration. A successful leader cannot leave a delayed-writing descendant.
The same owner holds a config-directory advisory lock through the final rollback
reload. Explicit recovery joins that owner via socket half-close; it never runs
another restoration in the caller. Deadline and EOF share one rollback path.
Netifd proof now polls at 50 ms intervals for at most 10 seconds, capped by the
transaction deadline; exhausted convergence restores both configs.

New real-process sandbox tests exercise caller SIGKILL, timeout, successful
leader/orphan child, ignored TERM, concurrent owner refusal during restoration,
explicit recovery racing deadline recovery, command timeout, transient convergence
and persistent nonconvergence. No hardware, UCI, network or firmware operations
were performed. The live-backend refusal test remains unchanged and passing.

### Limits / next gate

This is NOT live qualification. Children escaping their process group (setsid),
owner SIGKILL, power loss, uninterruptible kernel tasks and daemon-side work after
ubus returns are not contained by this prototype. If a killed group remains
running, recovery deliberately keeps the lock and waits rather than restoring
under a live writer; this pathological path is not a bounded completion promise.
File I/O, socket output capacity and owner death also need independent review.
The advisory lock excludes only this implementation, not outside UCI writers.
The full target transaction remains mechanically refused; real staged-UCI/ubus
semantics and restoration runtime convergence remain unproven. No cross-family
review claim. Next: independent cold review before any manager-authorized isolated
OpenWrt qualification; no live enablement in this milestone.

### Actual commands and output

All commands ran in the existing PR worktree. Full RED and broad output is in
`ROUTE-OWNER-LIFETIME-TEST-OUTPUT.txt` (local usernames/paths normalized).

```text
python3 -m pytest tests/test_route_owner_lifetime.py -q
7 failed in the pre-implementation RED run (see full output).
python3 -m pytest tests/test_route_owner_lifetime.py tests/test_route_owner_transaction.py tests/test_plan_route_owner.py tests/test_route_ownership_check.py -q
........................................................................ [ 64%]
........................................                                 [100%]
112 passed in 17.34s

python3 -m pytest tests/test_route_owner_lifetime.py tests/test_route_owner_transaction.py tests/test_plan_route_owner.py tests/test_route_ownership_check.py tests/test_wwand_doctor.py tests/test_nadanada_tools.py tests/test_wwand_window.py -q
1 failed, 253 passed in 115.75s (0:01:55)
```

The broad run preceded the final recovery-response bookkeeping/comment adjustment;
the focused run above tested the final code. The sole broad failure is the same
inherited BusyBox doctor assertion documented above; that test was not changed.
`git diff --check` exited 0 without output.
`python3 -m ruff check tools/nadanada/route-owner-transaction.py tests/test_route_owner_lifetime.py`
failed: `No module named ruff`; no ruff/uv/pyright executable is on this shell's PATH.
Full repository suite, CI and hardware gates are not claimed.

