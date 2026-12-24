# Redundant Conwrt functionality after multi-WAN backend adoption

The `conwrt multiwan` command plus the selected backend replace some existing
Conwrt-side multi-WAN code. This list is the retirement plan: items are only
removed when the regression tests cover them, and historical branches stay
untouched.

## Directly superseded (remove after multiwan lands, with tests)

| Item | Why it is redundant | Replacement |
|---|---|---|
| `scripts/use_cases/mwan3.py` (typed use case) | hard-codes two uplinks, fixed policy names (`wan_policy`), no backup/rollback, no status/diagnostics, wipes `/etc/config/mwan3` without a backup | `conwrt multiwan apply` renders the same backend from the backend-neutral model with: N uplinks, named policies ≤15 chars, managed-section tracking, `.orig`/`.last` backups, rollback, runtime policy switch, status JSON |
| `docs/handoff-conwrt2-2026-10-23.md` mwan3 references (informational) | describe the old renderer | link to `docs/multiwan/` instead |

The new integration does **not** delete `use_cases/mwan3.py` in this branch;
it stays until the parity tests for `conwrt multiwan` (render + apply +
status + rollback) are merged and the stock `mwan3` fixture in
`tests/` switches over.

## Kept, with clarified scope

| Item | Status | Reason |
|---|---|---|
| `scripts/use_cases/net_roles.py` (netifd metric failover) | keep as zero-package fallback | uses only route metrics, no extra package; right answer for tiny-flash devices and as a last-resort policy when the multi-WAN package cannot be installed. `conwrt multiwan` is preferred whenever flash allows. |
| `scripts/use_cases/pbr.py` (pbr package) | keep | pbr is a per-policy router (domain/DSCP rules), not a health-checked multi-WAN load balancer. NR7101-class devices with ~4 MB free overlay still use pbr (see `docs/nr7101/FAILOVER-PBR.md`). |
| `scripts/use_cases/mptcp_bonding.py` | keep, out of scope | future multipath path; documented in `docs/multiwan/FUTURE-MULTIPATH.md`, not touched by this campaign. |
| `docs/MT3000-SSID-GATE.md` | keep | documents a device-specific zero-package failover; `conwrt multiwan` can supersede it on flash-healthy units later. |

## New ownership boundaries

* Conwrt owns: logical uplink/policy/rule model, metered/quota economics,
  runtime policy switch, backups + managed-section manifest, status JSON.
* Backend owns: health tracking, mark allocation, policy routing, per-flow
  stickiness, conntrack flush, route tables.
* netifd owns: interface lifecycle; the backend only reacts to its hotplug
  events.
