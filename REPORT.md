# N2 — NR7101 uplink failover (pbr + two-level health probe)

Branch: `pr/nr7101-failover` · PR: https://github.com/Amperstrand/conwrt/pull/1096
Base: `origin/master` 47ac916a · Head: 0aae5871
Status: **offline work complete; NOT deployed, NOT merged.**

## Commits (all pushed to `fork`, remote verified by `git ls-remote`)

| SHA | Subject |
|---|---|
| f03aa9bb | feat(nr7101): uplink failover with a two-level health probe (salvaged from the interrupted run) |
| a1b61a7a | fix(nr7101): follow the route to wwan0, and make --syntax-check parse the role |
| 0aae5871 | fix(nr7101): reach is undefined on a point-to-point leg, not a ping to 0.0.0.0 |

The remote tip was `5fb404cf` (the pre-rebase twin of f03aa9bb); it was
replaced with `--force-with-lease` because the local branch is that commit
rebased onto the merged #1090/#1092 work. No PR existed before this run.

## Test output (real, this machine)

```
$ python3 -m pytest tests/test_nr7101_failover_role.py \
      tests/test_nr7101_failover_daemon.py -q
52 passed in 2.72s

$ python3 -m pytest tests/ -q -k nr7101
276 passed, 2 skipped, 7592 deselected in 23.06s

$ make failover-check
OK: failover playbook and role parse; nothing was contacted.

$ shellcheck -s sh ansible/roles/nr7101_failover/files/nr7101-failover   # rc 0
$ sh -n  ansible/roles/nr7101_failover/files/nr7101-failover             # rc 0
```

RED proof for the new defect: with the pre-fix daemon restored,
`2 failed, 12 passed`; after the fix, all pass.

## What the interrupted run had already done

1. Playbook declares the role **statically** — `include_role` resolves at
   runtime, so `--syntax-check` reported OK without parsing the role's task
   arguments (an apostrophe in a `raw` comment reads as an open quote).
2. Defaults follow the route: cellular leg is `wwan0` (proto `wwand`, device
   `wwand0`), no longer the `cellgw` section removed by #1082. STA leg stays
   `wwan` / `phy0-sta0`.
3. `/etc/config/nr7101_failover` is created before `uci set` (uci does not
   create config files → `Entry not found` on the first converge).

## What this recovery found and fixed

Live read-only probe of the unit shows the cellular leg is **point-to-point**:

```
default dev wwand0 proto static scope link metric 30      (no `via`)
ubus network.interface.wwan0 -> route[0].nexthop = 0.0.0.0
```

The daemon used that nexthop verbatim as its REACH target, i.e. it would
`ping -I wwand0 0.0.0.0`, and could promote a p2p leg to a degraded `mode=reach`
winner on a probe with no destination. Now an empty/unspecified nexthop means
"no gateway": reach is undefined, the leg is still selectable at **net** level,
and `--status` prints `note=reach-undefined-p2p (… no first hop)`.

## Live unit state (read-only; no disruptive step taken)

| Item | Observed |
|---|---|
| Unit | NR7101, OpenWrt 25.12.4, uptime ~27 h |
| #1082 fix | **live**: `cellgw` gone, `wwan0.defaultroute='1'` |
| STA leg | `wwan`/`phy0-sta0`, up, `default via 10.2.0.1 metric 20` |
| cellular route | `default dev wwand0 … scope link metric 30` (p2p) |
| pbr | **still `cellgw`** in `config.uplink_interface` and `policy.nr7101_lan.interface` |
| `/etc/config/nr7101_failover` | **absent** |
| daemon | binary/init deployed (sha 8ad2a04a = f03aa9bb, the pre-fix version), **not running** |
| forwarding zone | `wan wan6 wwan wwan0` |
| rollback material | controller-side `nr7101-pre-failover.tgz` (pre-change uci set) |

**What the previous run changed live**: only the two staged files under
`/usr/bin` + `/etc/init.d` (17:37Z). The backup tarball proves `cellgw` was
already absent and `wwan0.defaultroute=1` was already set *before* the role
ran — i.e. that is #1082's merged work, not this branch.

No reboot, no flash, no modem command, no host network change, no SIM action,
no speed test.

## Remaining gates before any deploy

1. Deploy the fixed daemon + converge the role (this is a **live** change; the
   pbr policy will move `cellgw` → `wwan0`). Preconditions: sole writer on the
   tree, unit reachable, rollback tarball staged and verified restorable.
2. Run with `nr7101_failover_allow_metered_lan=false` (N3 default): the metered
   leg must stay out of the LAN policy and out of the forwarding zone.
3. `make failover-verify` needs **two healthy legs**; only the STA leg carries
   traffic today (SIM bundle spent), so the both-directions gate cannot run.
   That is a N3/data-plan gate, not a code gate.
4. Post-converge readback: `nr7101-failover --status`, live nft `pbr_*` chains,
   daemon in the process table.
