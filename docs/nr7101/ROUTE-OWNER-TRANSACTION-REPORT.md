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

These findings are NOT fixed. A tested unconditional LocalBackend refusal
contains them while preserving the prototype for further offline development.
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
