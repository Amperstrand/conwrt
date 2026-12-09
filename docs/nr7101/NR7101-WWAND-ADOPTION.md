# NR7101 wwand adoption — N1 install record (2026-12-09)

Status: **installed and running; N1 NOT met.** The eSIM line has no data
entitlement, so the traffic half of N1's exit cannot be exercised. This page
records what was installed, what was measured, and the two defects the install
exposed. The decision behind it is [ADR 0014](../adr/ADR-0014-wwand-cellular-layer.md);
the milestone is [N1 in the roadmap](../roadmap/nr7101-cellular-roadmap.md).

## Unit

| | |
|---|---|
| Unit | Zyxel NR7101, `root@192.168.1.1` |
| OpenWrt | 25.12.4, r32933-4ccb782af7, ramips/mt7621, mipsel_24kc |
| Modem | Quectel RG502Q-EA, NCM composition, netdev `wwand0` |
| SIM | ICCID `89353082711112926704`, nadanada (262/03), roaming, LTE B7 |
| STA leg | `phy0-sta0` = 10.2.229.61/16 via 10.2.0.1, metric 20, **0% loss** |
| Cellular leg | `wwand0` = 100.100.223.126/32, metric 30 after the fix below, **no entitlement** |

## The pin — what was installed

`stable`, per ADR 0014 Q1: no `main`-channel fix is required for adoption, so a
unit that must stay up does not take a pre-release. The stable feed is in
`/etc/apk/repositories.d/ddimension.list`
(`https://ddimension.github.io/openwrt-repo/stable/openwrt-25.12/mipsel_24kc/packages.adb`),
so the install is by package name from that channel. The artifacts, fetched
from the unit with `apk fetch` and hashed on 2026-12-09:

| Package | Version | Bytes | sha256 |
|---|---|---|---|
| `wwand` | `1.9.0-r1` | 306,197 | `9aff62b21029f9ac9386d3ee6295db1ab83a8506ab6c0bdbfdff59df9b0849f4` |
| `wwand-ncm` | `1.9.0-r1` | 21,606 | `fc990ae33217bac7adf09738dc361e09bd72da80eb95764262642c4440aec7a3` |
| `wwand-qmi` | `1.9.0-r1` | 42,117 | `b0f4fd5e0b89dce233bf21d794ff37dad25ea98ae610bed1019977f6bba0b30c` |

`ucode` is present (`2026.07.09~b885dd0f-r5`). `wwand-esim` is **not**
installed — that is N2. The daemon reports its backends as `qmi, ncm` and
`datapath auto → cdc_ether`.

Two things a reader should not assume from the package name: the feed's index
is `packages.adb` for apk (the `index.json` next to it is a different,
human-facing index), and `apk fetch` fails until `apk update` has populated
the indexes — the first attempt returned "opening from cache … No such file or
directory" for every feed while the network was healthy.

## Flash reclaim (measured)

| | Used | Available | Use% |
|---|---|---|---|
| Before | 10.2 M of 15.3 M | 4.3 M | 70% |
| After | 7.0 M of 15.3 M | 7.5 M | 49% |

Removed: `/opt/converge-r3` (6.3 M) and `/opt/{pin8,pin8r12,pir12,lpac-r484,r919}`,
plus `/usr/bin/lpac.old`.

Kept, because the ECM fallback needs them: `/usr/lib/lpac` (5.8 M),
`/usr/bin/esim-lpac`, `/usr/bin/lpac`, and the three
`/usr/libexec/nr7101-{ecm,at-query,esim-gates}.sh` scripts. `nr7101-ecm.sh`
resolves lpac through its `/usr/lib/lpac` branch, so removing
`/opt/converge-r3` did not break the fallback.

An earlier revision of the work card listed `/usr/lib/lpac` as reclaim. That
was wrong and was corrected before anything was deleted: `esim-lpac` is a
wrapper around that tree, it is live.

## Boot behaviour

`S19wwand` is installed (`START=19`, before `S20network`; the init script's own
header explains that netifd is a consumer of the daemon). The unit was rebooted
once during the install; that boot came up unattended:

```text
14:40:00  kernel boot (Linux 6.12.87)
14:40:05  wwand[1723]: wwand 1.9.0-r1; backends: qmi, ncm
14:40:05  modem wwmodem_auto: ABSENT -> INIT_TRANSPORT
14:40:06  ... -> SIM_UNLOCK -> CONFIGURING -> REGISTERING -> READY
14:40:07  interface wwan0: IDLE -> ACTIVATING -> CONNECTED
14:40:07  cid 1 already configured — skipping context write
14:40:07  cid 1 already connected, adopting live session
```

No `ifup`, `reload`, `reattach` or `wwandctl` call sits between boot and
`CONNECTED`. No manual step was needed after the reboot.

## N1 exit criteria

| # | Criterion | Status | Evidence |
|---|---|---|---|
| 1 | `wwandctl status` `CONNECTED` with a named SIM | **PASS** | `wwandctl status`: `CONNECTED`, ICCID `89353082711112926704`; `wwandctl sims`: one card, `active` |
| 2 | `ping -I wwand0` → 0% loss | **FAIL — 100% loss** | the line has no entitlement; see below |
| 3 | session survives a cold reboot, no manual steps | **PASS (observed)** | boot trace above; brought up by `S19wwand` |
| 4 | `/overlay` headroom after install | **PASS** | 7.5 M free, 49% |
| 5 | ECM role still installed and documented as fallback | **PASS** | `/usr/lib/lpac`, `esim-lpac`, three `nr7101-*` scripts present; ADR 0014 keeps #1052 as the fallback |

**N1 is not met.** Criterion 2 cannot pass while the SIM has no data
entitlement, and an installed package is not the milestone — the traffic is.

## Why the traffic criterion fails — the line, not the daemon

Fresh reads on 2026-12-09, after the reboot:

```text
AT+QGDCNT?  → +QGDCNT: 176649469,830232483     # 1,006,881,952 B ≈ 1006.9 MB
```

The plan is 1000 MB; the counter is at 1006.9 MB and has not moved. The
nadanada API agrees (`tools/nadanada/nadanada-quota.py --iccid … --json`, rc 3):

```json
{"bundleActive": false, "usedMB": 1000.0, "totalMB": 1000.0,
 "remainingMB": 0.0, "state": ["bundle not active", "quota exhausted"]}
```

On the wire, frames leave and nothing returns: netdev counters moved
`tx +11, rx 0` during a five-packet ping, and at check time stood at
`rx_bytes 1152 / tx_bytes 92,790`. Egress is not firewalled (`fw4` output
policy is accept). The datapath itself is healthy (`cdc_ether`, `proven`,
zero proto/QMI errors). The modem's `wwandctl` counters (830 MB down /
176 MB up) are **modem-lifetime**, not this session — do not read them as a
live data session.

This is exactly the state the work card warned about: "connected" and "no
balance" are indistinguishable. `wwand` is doing its job; the carrier admits
the PDP and forwards nothing.

## Finding 1 — the APN in the card was not the APN carrying the session

The card said context 1 holds APN `data.esim`. It does not:

```text
AT+CGDCONT?   → 1,"IPV4V6","",…        ← empty APN
                2,"IPV4V6","ims",…
                3,"IPV4V6","sos",…
AT+CGACT?     → 1,1                    ← context 1 active
AT+CGCONTRDP  → 1,5,mobile.sky,100.100.237.230,…
```

The session negotiated the network-default APN and the carrier named it
`mobile.sky`, which is what a `262/03` roaming line does with a blank APN. The
UCI stanza that carries `apn='data.esim'` is `network.wwan`, bound to
`device='phy0-sta0'` — a leftover from the ECM recipe, not the modem
interface. It was **not** rewritten: with the balance exhausted, an APN change
is an unmeasurable variable. If traffic still fails after a top-up, the next
probe is one write and one activation:

```sh
wwandctl at 'AT+CGDCONT=1,"IPV4V6","data.esim"'
# then one context activation / ifup wwan0
```

## Finding 2 — a metric-0 default route from a "CONNECTED" but unentitled session blackholes the unit

`network.wwan0` had no metric, so the proto's default route came up at metric
0 and outranked the working STA leg at metric 20 (addresses in the trace are
from before the reload below):

```text
default dev wwand0 scope link                      # metric 0
default via 10.2.0.1 dev phy0-sta0 … metric 20

# ip route get 1.1.1.1
1.1.1.1 dev wwand0 src 100.100.237.230
# ip route get 1.1.1.1 from 10.2.229.61
1.1.1.1 from 10.2.229.61 dev wwand0                ← even the STA's own source
# ping -c 2 1.1.1.1                → 100% loss
# ping -I phy0-sta0 -c 2 1.1.1.1   → 0% loss, 20 ms
```

Consequence: routing from `br-lan` and any unbound router traffic went to a
leg that forwards nothing, while a healthy uplink sat unused. DNS answered from
cache; `apk` and HTTPS did not work. This is the same failure shape as the
1 GB-in-3-days leak N3 exists to prevent — the paid leg becoming the default
LAN path without an entitlement check.

**Mitigation applied** (reversible, one knob):

```sh
uci set network.wwan0.metric='30'
uci commit network
ubus call network reload
ubus call network.interface.wwan0 up
```

After: `ping 1.1.1.1` 0% loss at 18 ms, DNS resolves, HTTPS 200 — through
`phy0-sta0`. `wwandctl status` still `CONNECTED`; `ping -I wwand0` still 100%
loss. The cellular leg is now the **backup**, not the default. That is a
policy choice, not a fix: a top-up alone will not make cellular primary, and a
carrier that grants a PDP without forwarding still has no health check to fail
over on. Both are tracked in
[#1068](https://github.com/Amperstrand/conwrt/issues/1068); the reload
behaviour met on the way is [#1069](https://github.com/Amperstrand/conwrt/issues/1069).

Note what `ubus call network reload` did on this unit: `ifstatus wwan0` went
`up: false` while its old metric-0 default route stayed in the kernel, and
`ifup wwan0` returned 0 without bringing it up. Only
`ubus call network.interface.wwan0 up` recovered it (new metric, a newly
adopted `/32`). Do not script a metric change and assume the reload applied it.

## What finishes N1

1. Top up ICCID `89353082711112926704` (the line is `esimc_1GB_7D_DE_V2`;
   expiry 2026-12-12T13:52Z, so the bundle window matters).
2. `ping -I wwand0 -c 3 1.1.1.1` → 0% loss, and DNS/TLS through the leg.
   A ping alone is not enough for N1; the exit says real traffic.
3. If and only if that fails on an entitled line, probe the APN above — one
   variable, one activation.
4. Decide the primary/backup policy: metric 30 keeps the STA primary; making
   cellular primary needs the health check in #1068 first, otherwise a spent
   plan takes the whole unit offline again.
5. Re-read this table, update the roadmap, and only then mark N1 done.

## Reproduce

```sh
# on the unit, with the stable feed present
apk update
apk add wwand wwand-ncm wwand-qmi
wwandctl status && wwandctl sims
uci set network.wwan0.metric='30' && uci commit network
ubus call network reload && ubus call network.interface.wwan0 up
ping -c 2 1.1.1.1                        # STA leg
ping -I wwand0 -c 2 1.1.1.1              # the line's entitlement
wwandctl at 'AT+QGDCNT?'                # bytes up,down — the line's meter
```
