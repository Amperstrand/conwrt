# N2 failover follow-up: unresolved validation findings

## Status and provenance

The operator supplied a scheduled-run report describing a failed converge of
`nr7101_failover` on an NR7101 running OpenWrt 25.12.4. This document preserves
that report's findings; it is not a fresh hardware verification or a fix.

The original role was merged in PR #1096 (merge commit
`13a5a0cdcf2f39e277eaf33b3ac5db7bab131fae`). When recovering the reported
`pr/nr7101-failover-run9` branch for publication, its working tree was clean,
with no commits ahead of its recorded origin/master baseline. No saved code
patch was available there to publish. The earlier assertion that a fix was
on disk is therefore not substantiated by that worktree.

## Reported defects requiring reproduction and fixes

### Firewall4 dispatch-chain membership

The report describes a false `FAIL:applied-mismatch`: the guard expects an
interface match inside `srcnat_wan`, but firewall4 can place it in the parent
chain that dispatches to `srcnat_wan`. The child then contains only an IPv4
masquerade rule. A child-only parser can reject valid applied membership.

Acceptance criteria:

- Reproduce the reported parent-dispatch/child-masquerade shape in a regression
  fixture and demonstrate failure against the current guard.
- Account for every interface in an anonymous interface set, not just its first
  member; do not infer membership from a bare masquerade rule.
- Retain negative cases for absent devices, wrong zones and unrelated chains.
- Validate the fix against the real applied firewall4 ruleset and re-run converge.

### Radio recovery leaves the logical interface down

The report says targeted radio down/up recreated the station interface but did
not bring the logical uplink up; an explicit `ifup` of that logical interface
was necessary for association. It reports recovery of an existing configured
uplink and an interface-bound connectivity probe with three replies and no loss.
These are historical reported observations, not current unit status.

Acceptance criteria:

- Reproduce recovery with the logical uplink initially down.
- Make any logical-interface activation explicit and scoped to the configured
  uplink; preserve management and unrelated radios.
- Verify association, address, selected route and interface-bound connectivity.
- Verify repeat-run behavior and recovery/rollback before declaring completion.

### DHCPv6 companion and zone ownership: incomplete evidence

The supplied report starts describing an automatically created DHCPv6 companion
and an unexpected cellular device in the WAN dispatch set, but ends mid-sentence.
The causal analysis and full evidence are unavailable here. Do not treat this as
an established diagnosis or delete a companion interface based on this note.
Recover the full report and inspect logical-interface/device/zone ownership
before proposing a change. Preserve the deployment's IPv6 policy.

## Completion boundary

This PR records findings only. It does not fix convergence, qualify failover,
claim cellular internet entitlement, or authorize new live network changes.
Keep implementation and real-device validation outstanding until their evidence
is published. No credentials, specimen identifiers or operator network addresses
are included here.
