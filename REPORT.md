# NR7101 failover follow-up: recovery savepoint

Status: **DRAFT — findings recovered; no follow-up implementation recovered.**

## Recovery result

The core implementation was merged in #1096 (`13a5a0cd`). This follow-up
starts from `8a18579780f04c10ea31dfb1d9788b38173cfced` on
`pr/nr7101-failover-run9`, targeting `Amperstrand/conwrt:master`.

A bounded local inspection found the three sibling failover worktrees clean.
The original failover branch's role and three targeted test files are identical
to current upstream master. Recent relevant commits and reflog entries led to
the already-merged implementation, not surviving new fixes. Their root reports
were copies of the old pre-merge report, not evidence that these follow-up
findings had been implemented. No existing open PR covered this follow-up;
#1093 is a separate route-owner savepoint and is not being changed.

This document replaces the stale report with a sanitized recovery record.
No code or tests are changed. No claim is made that absent work never existed;
no unshipped implementation was found within the bounded recovery inspection.

## Prior cron evidence — NOT revalidated here

These are reported findings from the prior capped cron, not measurements made
in this recovery and not fixes implemented by this PR:

1. **fw4 dispatch versus child chain:** `srcnat_wan` was reported to contain a
   bare masquerade while its parent dispatch carries `oifname` and a jump to
   `srcnat_wan`. Child-chain-only membership inspection may therefore not
   represent the effective device membership. The earlier report's advice to
   read device membership from the child alone must not be treated as proof.
2. **Dynamic DHCPv6 companion:** `wwan0_6` may re-admit metered `wwand0` despite
   removal of the primary logical interface from the intended zone membership.
   IPv4-only or primary-interface-only assertions do not establish exclusion.
3. **Radio recovery:** the reported recovery path lacks `ifup wwan`; restoring
   the radio alone was not established to restore the logical uplink.

No specimen identifiers, private addresses, SSIDs, configuration dumps, or
credentials from the original observations are reproduced here.

## Implemented versus remaining

Implemented in this PR: sanitized recovery documentation only.

Remaining: reproduce/bound each finding using suitable offline fixtures;
implement and review fixes; establish regression coverage for parent dispatch,
dynamic companion membership, and logical-interface recovery. Existing green
tests below do **not** close those gaps. Any subsequent live verification needs
separate authorization and a surviving management path. Packet-level forwarding,
existing conntrack/offload behavior, and live failover remain unverified.

## Verification performed in this recovery

On the unchanged code at the base above:

```text
python3 -m pytest -q tests/test_nr7101_failover_daemon.py tests/test_nr7101_failover_role.py tests/test_nr7101_failover_zone_guard.py
102 passed in 11.01s
exit code: 0
```

Only local stub-based tests were run. No router/phone operations, deployment,
network configuration changes, purchases, or live measurements were performed.
No merge, force-push, reset, or deletion was performed.

Publication and document privacy-check evidence will be appended after read-back.
