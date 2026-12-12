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

## Publication and privacy checks

During recovery, another publisher added documentation commit `6929dd68` and
opened #1182 on this same branch. That surviving findings document at
`docs/nr7101/N2-FAILOVER-FOLLOWUP.md` was preserved, read, and checked; it contains
no implementation. The existing PR was reused and converted to draft, not
replaced with another PR.

Recovery commit: `3fae5a2df88c891e89a4d220cc39ee7bcf165c87`.
Verified fork remote SHA after that push:
`3fae5a2df88c891e89a4d220cc39ee7bcf165c87`.
PR: https://github.com/Amperstrand/conwrt/pull/1182 (base: `master`).
These hashes identify the recovery payload; the subsequent report-only commit
records this read-back without claiming its own recursive commit hash.

`git diff --check`: exit 0. `gitleaks stdin --redact` on each changed document:
exit 0, no leaks found. A document privacy-pattern check on this report exited
0; manual review of both documents found no specimen identifiers, private
addresses or SSIDs. The commit credential gate also passed.

The initial attempt to create a PR exited 1 because #1182 already existed.
`gh pr ready --undo` successfully converted it to draft. `gh pr edit` encountered
a deprecated Projects API error; metadata update is handled through the REST API.
