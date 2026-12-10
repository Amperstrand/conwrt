# N2 — NR7101 uplink failover (pbr + two-level health probe): recovery report

Date: 2026-12-10 · Branch: `pr/nr7101-failover` · Base: origin/master 47ac916a
Status: offline work in progress; NOT deployed, NOT merged.

## What the interrupted run had already done (verified, not assumed)

Uncommitted in this worktree, 49/49 tests green:

1. **Playbook declares the role statically.** `include_role` resolves at
   runtime, so `--syntax-check` never parsed the role's task arguments and
   reported OK for a role that could not be split. A static `roles:` entry makes
   the gate look at what it claims to check. Verified: `ansible-playbook ...
   --syntax-check` now exits 0 AND parses the role.
2. **Defaults follow the route, not the history** — the cellular leg is
   declared `wwan0` (proto `wwand`, device `wwand0`) instead of the removed
   ECM leftover `cellgw`, per conwrt#1082. STA leg stays `wwan`/`phy0-sta0`.
3. **First-converge defect fixed**: `uci set` on a unit where the role never ran
   dies with `uci: Entry not found`; `/etc/config/nr7101_failover` is now
   created before it is written.
4. A shell comment reworded so the `raw` block cannot read as an open quote.

## Live unit state at recovery (read-only probes only)

| Item | Observed |
|---|---|
| Unit | NR7101, OpenWrt 25.12.4, uptime ~27 h |
| #1082 fix | **live**: `cellgw` gone, `wwan0.defaultroute='1'` |
| cellular route | `default dev wwand0 proto static scope link metric 30` — p2p, **no `via`** |
| netifd `wwan0` nexthop | `0.0.0.0` |
| STA route | `default via 10.2.0.1 dev phy0-sta0 metric 20` |
| STA up | true |
| pbr | **still `cellgw`** in `config.uplink_interface` and `policy.nr7101_lan.interface` |
| `/etc/config/nr7101_failover` | **absent** |
| `nr7101-failover` daemon | binary/init present, **not running** |
| forwarding zone | `wan wan6 wwan wwan0` |
| rollback material | `nr7101-pre-failover.tgz` (pre-change uci set) on the controller |

**No disruptive step was taken.** No reboot, no flash, no modem command, no
network change on the host, no SIM action, no speed test.

## Defect found by this recovery (open)

The daemon derives the REACH probe target from `network.interface.<leg>.route[0].nexthop`.
On this unit that is `0.0.0.0` for `wwan0` because the cellular leg is
point-to-point and installs a scope-link default with no next hop. The daemon
would ping `0.0.0.0` and report `reach=no` — or, worse, treat an unspecified
address as a first hop. Reach is simply *undefined* for a p2p leg. Fix +
regression test in progress; see PROGRESS.md for the commit that lands it.

## Remaining gates before any deploy

1. Land the reach-target fix + test (offline).
2. Docs: FAILOVER-PBR.md must state the p2p case and the N3 stance.
3. Sole-writer + rollback check on the unit (backup tarball verified restorable,
   management channel confirmed after each step).
4. Converge with `nr7101_failover_allow_metered_lan=false` (N3 default) — the
   cellular leg stays out of the LAN policy and out of the forwarding zone.
5. `make failover-verify` needs two healthy legs; today only the STA leg
   carries traffic, so the both-directions gate cannot run.
