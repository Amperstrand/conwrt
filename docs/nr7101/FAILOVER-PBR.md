# NR7101 uplink failover — pbr + a health check that is not fooled by link state

Status: implemented as `ansible/roles/nr7101_failover` ·
Decision context: [ADR 0014](../adr/ADR-0014-wwand-cellular-layer.md) ·
Roadmap: [N1b](../roadmap/nr7101-cellular-roadmap.md)

## The problem

The unit has two uplinks and no failover. Worse, the preferred one lies:

```
wwand0   CONNECTED  100.100.223.126/32   default metric 30
         ping -I wwand0 1.1.1.1 -> 100% loss
         (1006.9 MB of a 1000 MB / 7-day plan; bundleActive: false)
phy0-sta0  STA to StarGate, 10.2.229.61/16, default metric 20
         the only leg that carried internet on 2026-12-09
```

`wwand0` is admin-up, holds an address, answers its gateway, and carries
nothing. Any failover that keys off link state picks it and blackholes the unit.
That is the failure this role exists to prevent.

## Why pbr

mwan3 resolves **19.7 MiB in 189 packages** against **~4.3 MB free** overlay on
this unit. pbr is 34 KB (≈1.6 MB with deps) and is nft-native. mwan3 is out of
scope for disk reasons, not preference.

## What pbr does not do

pbr 1.2.2 is a **policy router**. It has no probe and no failover: a policy
names one interface, and the rules are rebuilt on netifd events. A leg that is
up-but-dead stays selected forever.

The role therefore ships `/usr/bin/nr7101-failover`:

- probes **through** each declared leg (`ping -I <device>`), because a probe
  that does not leave by the leg under test proves nothing;
- requires netifd `up` for any selection, and a successful through-leg probe;
- rewrites `pbr.<policy>.interface` **and** `pbr.config.uplink_interface` only
  when the winner changes, then reloads pbr;
- when no eligible leg is healthy, leaves the selection alone and logs it. It
  does not move traffic onto a dead leg to make the service look green.

## Reach is undefined on a point-to-point leg

The two probe levels are not interchangeable, and one of them does not always
exist. `wwand0` (and the ECM `usb0` before it) is a **point-to-point** bearer:
it installs a scope-link default with no `via`, and netifd reports

```
default dev wwand0 proto static scope link metric 30
ubus network.interface.wwan0 -> route[0].nexthop = 0.0.0.0
```

There is no first hop to ask, so **reach is undefined** for that leg. The daemon
treats an empty or unspecified (`0.0.0.0` / `::`) nexthop as "no gateway" and
never probes it — pinging the unspecified address is not a reach test. The leg
can still be selected at the **net** level, and `--status` says why when the
selected leg is in this state:

```
leg=wwan0 device=wwand0 up=yes reach=no healthy=yes
note=reach-undefined-p2p (wwan0: selected leg is up with no first hop)
```

A `mode=reach` selection is therefore only ever recorded when a real first hop
answered. Do not "fix" `reach=no` on a p2p leg by inventing a gateway: the leg
is either carrying packets (net) or it is not.

## The policy

```
config pbr 'config'
    option enabled '1'
    option strict_enforcement '1'
    option resolver_set 'none'
    option uplink_interface 'wwan'

config policy 'nr7101_lan'
    option interface 'wwan'
    option src_addr '@br-lan'
```

`src_addr` is mandatory: pbr refuses a policy that has only an interface
(`errorPolicyNoSrcDest`). `@<device>` matches by ingress device, which is
exactly "traffic arriving from the LAN bridge". `uplink_interface` must name the
same leg, because pbr only accepts a policy interface that it knows as a uplink.

## The N3 guard

The cellular leg is metered. Roadmap N3 makes it a hard gate that a paid uplink
must not be a free tunnel from the LAN, and the unit has already paid for that
lesson: 1000 MB in three days with a LAN client forwarding through it.

`nr7101_failover_allow_metered_lan: false` (default) means the metered leg is

- excluded from the failover leg list (never selected), and
- **removed from the LAN forwarding zone** (no masquerade, no forward).

Turning it on is an explicit operator decision and requires N3's metering work.

## Verification standard

The role's own convergence is not evidence. On the node it asserts:

- a pbr chain exists in the **live** nft ruleset (`pbr_prerouting` /
  `pbr_mark`), not just a committed uci file;
- the daemon is in the process table;
- `nr7101-failover --status` reports leg health and the selected leg.

`nr7101_failover_verify=true` adds the both-directions gate:

1. take the trusted leg down (`ifdown`), require the selection to move;
2. restore it (`ifup`), require the selection to move back.

It refuses to run with fewer than two healthy legs. One leg proves nothing.

## Defects this work pinned

| Defect | Evidence | Pinned by |
|---|---|---|
| pbr has no failover | 1.2.2 policy has `interface` only; no probe code | `test_role_ships_a_health_checking_daemon` |
| pbr rejects a policy with only an interface | `errorPolicyNoSrcDest` in the service | `test_policy_has_a_selector` |
| `apk add` fails with no WAN | `unexpected end of file`, five failed downloads | `test_offline_bundle_is_hash_pinned_before_install` |
| `apk add` aborts on a broken world | `/etc/apk/world` names `tollgate-wrt`, not in any feed | `test_apk_install_survives_the_broken_world` |
| bare `wifi` destroys every vif | conwrt#1061; no interface at all | `test_role_never_calls_bare_wifi` |
| `{"radio0": {}}` is an invalid ubus message | `Invalid argument`; API wants `{"device": "radio0"}` | `test_radio_recovery_uses_the_device_scoped_message` |
| metered leg was in the LAN forwarding zone | live `firewall.@zone[1].network` listed `wwan0` | `test_metered_leg_is_removed_from_the_forwarding_zone` |
| p2p leg probed at `0.0.0.0` as if it were a gateway | live `default dev wwand0 ... scope link`; netifd nexthop `0.0.0.0` | `test_p2p_leg_with_no_first_hop_is_never_probed_at_0_0_0_0` |
| dynamic `include_role` made `--syntax-check` vacuous | `make failover-check` green, first converge died on an unparseable `raw` block | `test_role_task_arguments_actually_parse` |
| `uci set` on a never-converged unit: `Entry not found` | uci does not create `/etc/config/<name>` | `test_playbook_declares_the_role_statically_so_syntax_check_parses_it` |

## Known limits

- IPv4 only: `wwand0` has no IPv6 and the STA leg is IPv4 in this deployment.
- One policy covers forwarded LAN traffic. Router-originated traffic still
  follows the main-table metrics (20/30); that is deliberate and documented.
- The failover daemon does not bond. It selects one leg at a time.
