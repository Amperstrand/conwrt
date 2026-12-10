# nr7101_failover — two uplinks, one policy, a probe that is not fooled by link state

Turns the NR7101 into a router that keeps working when its preferred uplink
stops carrying traffic. Verified shape on the unit (2026-12-09):

| Leg | UCI interface | Device | Metric | Metered |
|---|---|---|---|---|
| StarGate 2.4 GHz STA | `wwan` (proto dhcp) | `phy0-sta0` | 20 | no |
| Cellular (wwand/NCM) | `wwan0` (proto wwand) | `wwand0` | 30 | yes |

The pre-wwand ECM shape (`name: cellular, device: usb0`, proto dhcp) is
supported by the same role — swap the leg list. Do not run two modem managers
at once (ADR 0014 anti-goal).

## Why pbr and not mwan3

`apk add --simulate mwan3` on this image resolves **19.7 MiB in 189 packages**
against **~4.3 MB free** overlay. pbr is 34 KB and pulls five small packages
(libelf1, libbpf1, ip-full, resolveip, pbr). mwan3 is out of scope on this unit
for disk reasons, not taste.

## Why a role and not just a pbr config

pbr 1.2.2 is a **policy router, not a failover engine**. It routes a policy
through a named interface and rebuilds rules on netifd events; it has no probe.
Link state is not evidence of internet on this unit:

- the spent cellular bundle keeps its bearer **CONNECTED**, holds an address,
  answers its gateway, and carries nothing (`ping -I wwand0 1.1.1.1` = 100% loss
  at 830 MB down + 177 MB up against a 1000 MB plan);
- an STA vif can exist with `NO-CARRIER` for hours while the AP is in range.

So the role installs `/usr/bin/nr7101-failover`, a procd-managed daemon that
pings **through** each declared leg (`ping -I <device>`) and rewrites the pbr
policy only when the winner changes. A leg is healthy only when netifd says it
is up **and** packets sent through it come back.

When no eligible leg is healthy the daemon **leaves the selection alone** and
logs it. Falling back to a dead leg would hide an outage behind a green service.

## The N3 guard

The cellular leg is metered, and LAN forwarding through it has already burned a
1000 MB plan in three days. While `nr7101_failover_allow_metered_lan` is false:

- the metered leg is not written into the failover leg list (never selected);
- it is **removed** from the LAN forwarding zone (no masquerade, no forward).

Turning the guard off is an explicit operator decision and requires the N3
metering work first. This is a fail-closed default, not a preference.

## Verification

The role asserts, from the node:

- a pbr chain exists in the **live nft ruleset** (a committed uci file is not a
  running policy);
- the daemon process is running;
- `nr7101-failover --status` reports the leg it selected.

`nr7101_failover_verify=true` adds the both-directions gate: it takes the
trusted leg down, requires the selection to move to the other leg, restores it,
and requires the selection to move back. It refuses to run with fewer than two
healthy legs — one leg proves nothing about failover.

## Never `wifi`

The role never calls bare `wifi` / `wifi up`. That is
`network.wireless down + reload + up` and destroys **every** vif — the measured
damage in conwrt#1061. The optional radio recovery is device-scoped:

```
ubus call network.wireless down '{"device":"radio0"}'
ubus call network.wireless up   '{"device":"radio0"}'
```

The API takes `{"device": "<radio>"}`; `{"radio0": {}}` returns
`Invalid argument` (measured).

## The PSK

Never a repo value. The role preserves `wireless.<sta>.key` from the unit. If it
is absent, pass `-e nr7101_failover_sta_psk=...` from the vault; that task is
`no_log`. `ubus call network.wireless status` echoes the key in plaintext — do
not paste its output into a PR, an issue, or a chat message.

## Install on a unit with no WAN

`apk add pbr` fails with `unexpected end of file` when there is no uplink —
exactly the state of a box whose failover stack is not installed yet. Stage the
five packages and point `nr7101_failover_pkg_dir` at them; the role verifies
sha256 pins before installing and uses `--allow-untrusted` only because the
hashes are pinned.

## Rollback

```
/etc/init.d/nr7101-failover disable
/etc/init.d/nr7101-failover stop
uci -q delete nr7101_failover.main; uci commit nr7101_failover
uci -q delete pbr.nr7101_lan; uci commit pbr
/etc/init.d/pbr reload
```

Removing the daemon leaves plain metric-based routing: the STA (metric 20) wins
while it is up, cellular (metric 30) is used when it is not.
