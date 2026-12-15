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

### Firewall4 dispatch-chain membership — FIXED

**Status: initial fix `99989d88`, fail-closed correction `cb31a11a`**, tests `tests/test_nr7101_zone_guard_parent_dispatch.py`.

Measured on the bench unit (OpenWrt 25.12.4, firewall4) on 2026-12-15, the
shape is exactly as reported:

    chain srcnat { oifname { "wan", "phy0-sta0" } jump srcnat_wan ... }
    chain srcnat_wan { meta nfproto ipv4 masquerade ... }

The child matches no device at all, so `zone_chain` returning `srcnat_wan` and
reading only that chain produced `missing:wwan -> phy0-sta0 not in srcnat_wan`
for a unit whose forwarding was correct.

The guard now asks the matching parent (`srcnat` or `forward`) for devices on
rules whose jump target is the zone chain and unions them. The awk program
gains a `jump_target` filter, so the parent read counts only the rule that
actually dispatches into this zone. A leg genuinely absent is still `missing`;
a dropped leg still present is still a `leak`; a bare child masquerade with no
parent dispatch is still a failure.

**Not yet done:** converge has not been re-run against the live unit since the
fix (no uplink at the time of the change). The fix is validated against the
reproduced ruleset shape only.

### Radio recovery leaves the logical interface down — FIXED

The report says targeted radio down/up recreated the station interface but did
not bring the logical uplink up; an explicit `ifup` of that logical interface
was necessary for association. It reports recovery of an existing configured
uplink and an interface-bound connectivity probe with three replies and no loss.
These are historical reported observations, not current unit status.

**Status: initial fix `09946203`, behavioral correction `f48f8e83`**, tests `tests/test_nr7101_failover_radio_ifup.py`.

Recovery now returns early only when the vif is associated AND addressed, runs
`ifup <leg>` scoped to the configured leg (never a bare `ifup` or
`network restart`), and polls until both hold. The two failure modes are
distinguished in its output: `still-down:no-association` vs
`still-down:no-address`.

Still open: association + address + interface-bound connectivity on the live
unit after a forced radio cycle. The fix is validated against the rendered task
body under stubs only.

### DHCPv6 companion and zone ownership: incomplete evidence

The supplied report starts describing an automatically created DHCPv6 companion
and an unexpected cellular device in the WAN dispatch set, but ends mid-sentence.
The causal analysis and full evidence are unavailable here. Do not treat this as
an established diagnosis or delete a companion interface based on this note.
Recover the full report and inspect logical-interface/device/zone ownership
before proposing a change. Preserve the deployment's IPv6 policy.

## Completion boundary

This PR includes offline-tested parser and radio corrections. It does not qualify failover,
claim cellular internet entitlement, or authorize new live network changes.
Keep implementation and real-device validation outstanding until their evidence
is published. No credentials, specimen identifiers or operator network addresses
are included here.
