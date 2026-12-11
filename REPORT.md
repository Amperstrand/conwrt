# REPORT: planner UCI-edit qualification (PR #1093 continuation)

Branch `fix/nr7101-route-owner-1082`, worktree
`/home/c08r4d0r/worktrees/nr7101-route-owner-1082`. No merge performed.

## Delivered

- `tests/test_route_owner_uci_qualification.py` — 11 tests, env-gated on
  `CONWRT_UCI_ROOTFS`. Runs the real planner's rendered `uci` lines against
  the shipped uci of an extracted OpenWrt 25.12.6 rootfs, over synthetic
  network/firewall configs in an isolated directory. Skipped cleanly with the
  gate unset (no `sudo`, no rootfs needed for a normal contributor run).
- `docs/nr7101/ROUTE-OWNER-UCI-QUALIFICATION.md` — scope, evidence table,
  the three uci behaviours that shaped the harness, red-run record, and the
  explicit list of what is NOT proven.

## Executed tests

```text
CONWRT_UCI_ROOTFS=<rootfs> python3 -m pytest tests/test_route_owner_uci_qualification.py -q
11 passed in 2.61s                                   exit 0

python3 -m pytest tests/test_route_owner_uci_qualification.py -q
11 skipped in 0.08s                                  exit 0  (gate off by design)

python3 -m pytest tests/test_plan_route_owner.py tests/test_route_ownership_check.py -q
84 passed in 0.63s                                   exit 0  (no regression)
```

Collection is real, not vacuous: with the gate on, all 11 execute against the
chroot (verified by the three red runs that preceded green). No test was
skipped in the qualified run.

## Findings (harness-level, all real uci properties)

1. `-t` changes the SAVE path only; uncommitted state is still READ from the
   global `/tmp/.uci`. Stale debris there merged into the sandbox view. Fixed
   by clearing only `/tmp/.uci/{network,firewall}` per sandbox.
2. `-P` is not an isolation fix: with it, `uci commit` returns 0 but writes
   into the `-P` tree and leaves the config file untouched. Reverted; the
   commit-persistence test is what caught it.
3. `.index`/`.anonymous` are position metadata, so deleting sections
   renumbers survivors and a raw dict comparison reports a false change.
   Content comparison now skips `.`-prefixed keys.

No production code changed. The planner, the transaction, and the live
`LocalBackend` refusal are untouched.

## Constraints observed

No router access, no daemon reload, no mounts, no host network change, no
SIM, no flash, no purchases. Configs live under `/tmp/ro1093/<case>/` inside
the disposable rootfs; `/etc/config` was never written. No delegation.

## Remaining gates

- Independent cold review of this qualification and the transaction
  prototype.
- Operator-authorized live qualification: two access paths, exclusive writer,
  rollback under SSH loss, management recheck, reboot persistence, repeat
  no-op, wwand/PDP + competing-process evidence, funded-SIM traffic,
  QMI/QMAP proof.
- Deployment prerequisite: python3 availability on target (the planner is a
  host-side tool; its output is shell).

None of the above is claimed as done.
