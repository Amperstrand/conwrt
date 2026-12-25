# The MT3000 SSID gate (retired as a route writer)

Status: **deprecated 2026-12-25, removal pending.** The preset
`mt3000-ssid-gate` still exists in `scripts/use_cases/` until the cleanup
PR (`docs/multiwan/ROADMAP.md`, phase P1) removes its probe and route code.
It is no longer installed on any unit.

## Why it was retired

The preset shipped in #1363 as a small procd daemon that probed each uplink
and raised the default-route metric of an unhealthy one, so netifd would fail
over, and it showed a conditional SSID only while an uplink was healthy. It
worked, and it was a second route writer: the architecture audit of
2026-12-24 (#1297, #100 S2) had recorded "one route/mark writer; do not
create a second WAN health or selection daemon". `conwrt multiwan` is that
writer. For two days both ran on the same unit.

It also carried a P1 for its first two days: it read the default-route
metric back from the route it had demoted itself, so the metric ratcheted on
every poll while an uplink was down and failback restored the ratcheted
value. #1364 fixed it and the harness that had hidden it.

## What replaces what

| the gate did | now |
|---|---|
| probe uplinks and decide health | `conwrt multiwan` (mwan3 tracking) |
| demote and restore default routes | `conwrt multiwan` (`hot_standby` policy) |
| conditional SSID, management SSID always on | an opt-in consumer of the policy's state (P1); today applied by hand, see `docs/multiwan/TRAVEL-ROUTER.md` |
| `mt3000-ssid-gate status` | `conwrt multiwan status --json` and `mwan3 status` |
| health state for `tollgate-mode` pricing | the same policy state (P1) |
| a key file for the management SSID | kept: the installer writes an explicit PSK to a 0600 file and the daemon reads it; the default reuses a key already in UCI |

## What is worth keeping from it

- The poll harness technique: the generated daemon is sourced and driven
  against fakes that keep state. The route table fake that would have caught
  the ratchet is the model for the travel profile's tests.
- The flap guard: a link that alternates good and bad never reaches either
  threshold, so "not yet decided" needs a deadline.
- The prior-art comparison that first mapped `nr7101-failover`, `net-roles`,
  `mwan3`, `pbr` and `travelmate` against each other now lives in
  `docs/multiwan/ROADMAP.md` and `docs/multiwan/RESEARCH.md`.

## Removing the unit's copy

If a unit still runs it: back up, then stop and disable the service, remove
`/etc/init.d/mt3000-ssid-gate`, `/usr/bin/mt3000-ssid-gate` and
`/usr/bin/mt3000-ssid-gate-status`, and check for demoted routes left behind
(`ip -4 route show default`; anything with a metric in the demoted range).
A conditional SSID the daemon hid stays hidden until something enables it.

The lessons it left are in `docs/lessons/2026-12-25-mt3000-uplink-gate.md`.
