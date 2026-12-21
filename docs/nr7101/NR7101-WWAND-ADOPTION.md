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
| SIM | ICCID `89••••••••••••••••••••`, nadanada (262/03), roaming, LTE B7 |
| STA leg | `phy0-sta0` = <sta-address>/16 via <sta-gateway>, metric 20, **0% loss** — *as installed 2026-12-09; it was down for a day and is back, 0% loss at 23.8 ms, in the [fifth read](#2026-12-10-fifth-read--both-defects-closed-the-entitlement-is-not-and-a-source-bound-ping-passes-on-the-wrong-path)* |
| Cellular leg | `wwand0` = the PDP's `/32`, metric 30 after the fix below, **no entitlement** (address moved with the session; see the fifth read) |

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
| 1 | `wwandctl status` `CONNECTED` with a named SIM | **PASS** | `wwandctl status`: `CONNECTED`, ICCID `89••••••••••••••••••••`; `wwandctl sims`: one card, `active` |
| 2 | `ping -I wwand0` → 0% loss | **FAIL — 100% loss** | the line has no entitlement; see below. **The test is also invalid as written** — a leftover `cellgw` DHCP client owns the default route on `wwand0`, so this ping would measure the ECM path; see the [third read](#2026-12-10-third-read--the-route-on-wwand0-is-not-wwands) and [#1082](https://github.com/Amperstrand/conwrt/issues/1082) |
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
default via <sta-gateway> dev phy0-sta0 … metric 20

# ip route get 1.1.1.1
1.1.1.1 dev wwand0 src 100.100.237.230
# ip route get 1.1.1.1 from <sta-address>
1.1.1.1 from <sta-address> dev wwand0                ← even the STA's own source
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

1. Top up ICCID `89••••••••••••••••••••` (the line is `esimc_1GB_7D_DE_V2`;
   expiry 2026-12-12T13:52Z, so the bundle window matters).
2. `ping -I wwand0 -c 3 1.1.1.1` → 0% loss, and DNS/TLS through the leg.
   A ping alone is not enough for N1; the exit says real traffic.
3. If and only if that fails on an entitled line, probe the APN above — one
   variable, one activation.
4. Decide the primary/backup policy: metric 30 keeps the STA primary; making
   cellular primary needs the health check in #1068 first, otherwise a spent
   plan takes the whole unit offline again.
5. Re-read this table, update the roadmap, and only then mark N1 done.

A second blocker was measured on 2026-12-10 and sits between 1 and 2: the STA
leg has not associated since the reboot (97 `CONN_FAILED`, AP reporting channel
utilisation 254/255 — [#1078](https://github.com/Amperstrand/conwrt/issues/1078)).
With it down the unit has no uplink at all, so N1's traffic check has to be run
through `wwand0` directly rather than over a general default route. See the
[2026-12-10 re-measurement](#2026-12-10-re-measurement--still-no-traffic-and-now-no-fallback-either).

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
wwandctl at 'AT+QGDCNT?'                # bytes up,down — but only since the modem's last boot
```

`AT+QGDCNT` is **not** the line's lifetime meter and not a spend meter across a
reboot: after the 2026-12-10 boot it read `+QGDCNT: 0,0` on a line the carrier
API still reports at 1000/1000 MB. The counter is per modem boot; the nadanada
API (`tools/nadanada/nadanada-quota.py --iccid … --json`, `rc 3`) is the
authoritative spend figure. A zero counter is not evidence of unspent data.

## 2026-12-10 re-measurement — still no traffic, and now no fallback either

Second read of the same unit, after an unattended reboot. The gate did not
move, and the fallback the 12-09 record relied on is gone.

**The install half still holds** (read-only checks, nothing reinstalled):

| Check | Result |
|---|---|
| `apk info -v` | `wwand-1.9.0-r1`, `wwand-ncm-1.9.0-r1`, `wwand-qmi-1.9.0-r1`, `ucode-mod-struct`, `kmod-rmnet` — the `stable` pin, unchanged |
| daemon | `ucode /usr/sbin/wwand`, pid 1723 (started at boot, `S19wwand`) |
| `wwandctl sims` | `89••••••••••••••••••••  wwmodem_auto  active · imsi 272•••••••••••••` |
| `wwandctl status` | `state CONNECTED`, `datapath auto → cdc_ether`, `data down 0 bytes up 0 bytes` |
| `network.wwan0.metric` | `30` — still the backup, unchanged by the boot |

**The traffic half did not move:**

```text
ping -c 3 -W 3 -I wwand0 1.1.1.1   → 3 transmitted, 0 received, 100% loss
nslookup github.com                → connection timed out; no servers reached
```

and the carrier still refuses entitlement, read host-side on 2026-12-10:

```json
{"iccid":"89••••••••••••••••••••","bundleActive":false,"bundleName":"esimc_1GB_7D_DE_V2",
"usedMB":1000.0,"totalMB":1000.0,"remainingMB":0.0,"usedPct":100,
"expiry":"2026-12-12T13:52:03+00:00","hoursLeft":62.7,
"state":["bundle not active","quota exhausted"],"rc":3}
```

So the bytes are gone with 62.7 h of the window left. Nothing on the router can
change that; only a top-up can.

**The new finding — the STA leg is dead, so there is no fallback at all.**
`phy0-sta0` is DOWN and `wpa_supplicant` has logged **97 `CONN_FAILED`
cycles** (one per 300 s since boot) without a single successful association.
The AP is still there and still the one we authenticate against, but it
reports its channel as full:

```text
BSS b2:36:4a:XX:XX:XX  SSID StarGate  freq 2412  signal -74 dBm
RSN: PSK/CCMP, caps 0x0000 (no PMF)
BSS Load: station count 1, channel utilisation 254/255
```

Three UniFi BSSes on three other SSIDs (all
`a8:63:7d:XX:XX:XX`) sit on the same channel at **-40 dBm** from this unit —
34 dB above StarGate. Every attempt dies at auth (3 tries, then timeout), never
reaching the 4-way handshake, so this is RF/channel, not the PSK.

The sanctioned recovery pair (`ubus call network reload` +
`ubus call network.interface.wwan up`, the form #1061 requires) did **not**
bring it back, `wpa_cli` is **not on the image** so a targeted `reassociate` is
not available, and a bare `wifi`/`wifi up` is the vif-destroying form we must
not run (#1061). The leg is unrecoverable from the router with the tools this
image carries. Filed as [#1078](https://github.com/Amperstrand/conwrt/issues/1078).

Consequence for the milestone: **the unit currently has no working uplink on
either leg.** A cellular top-up is necessary but, on this boot, would not by
itself restore general egress, because the cellular leg is metric 30 by design
(cellular is the backup, per the policy note above). Validating N1 through the
cellular leg alone is still possible with `-I wwand0` once the line is entitled
— that is what criterion 2 measures. The ordered list of what remains is
[What finishes N1](#what-finishes-n1) above.

## 2026-12-10 third read — the route on wwand0 is not wwand's

Third read of the same unit, ~12.4 h uptime. The install half and the
entitlement verdict are unchanged. One new defect was measured, and it changes
what the traffic test is allowed to conclude.

| Check | Result |
|---|---|
| `ping -I wwand0 -c 2 1.1.1.1` | 2 transmitted, **0 received, 100% loss** |
| `ping -I wwand0 -c 2 192.168.225.1` | **2/2, 3.1–3.4 ms** — link and modem fine, only the carrier refuses to forward |
| nadanada API (`tools/nadanada/nadanada-quota.py`) | `bundleActive: false`, 1000.0/1000.0 MB, `remainingMB: 0.0`, `rc 3`, **58.8 h** left on the window |
| `apk info -v \| grep wwand` | `wwand-1.9.0-r1`, `wwand-ncm-1.9.0-r1`, `wwand-qmi-1.9.0-r1` — the `stable` pin, unchanged |
| daemon | ubus `wwand.instance1`: `running`, pid 1723, respawn threshold 3600 |
| `wwandctl sims` | `89••••••••••••••••••••  wwmodem_auto  active · imsi 272•••••••••••••` |
| ECM fallback | `/usr/lib/lpac`, `/usr/bin/esim-lpac`, `/usr/libexec/nr7101-{at-query,ecm,esim-gates}.sh` all present |
| `/overlay` | 7.0 M of 15.3 M used, **7.5 M free, 52%** |

**The new finding: `wwand0`'s default route belongs to a leftover DHCP client,
not to wwand.**

```text
uci get network.wwan0.defaultroute   → 0
uci get network.wwan0.metric         → 30
ip route get 1.1.1.1                 → via 192.168.225.1 dev wwand0 src 192.168.225.51
ubus call network.interface.wwan0 status | .route → []
```

`network.cellgw` (proto `dhcp`, device `wwand0`, metric 30, `defaultroute='1'`,
not disabled) holds `192.168.225.51/24` from the modem's **internal** DHCP
server and installs `0.0.0.0/0 via 192.168.225.1`. The wwand proto is doing
exactly what it was told — `/lib/netifd/proto/wwand.sh:224` skips the default
when `defaultroute = 0` — so the only IPv4 default on the unit is the
ECM-shaped path, and the PDP context carries none. `cellgw` appears nowhere in
this repo: it is hand-made config drift on the unit.

**Consequence for the milestone:** `ping -I wwand0` is **not a valid wwand test
today.** It resolves through the modem's internal gateway and sources the DHCP
address, so on an entitled line it could pass on the ECM path while the wwand
datapath carries nothing — the exact "connected but not carrying" shape N1 is
meant to distinguish. Filed as
[#1082](https://github.com/Amperstrand/conwrt/issues/1082) with the fix and the
corrected test (an explicit `1.1.1.1/32 dev wwand0 src <PDP>` route, since
`defaultroute='0'` means there is no default to lean on). Do not apply that fix
while the plan is spent: there is nothing to prove the change with.

**Also measured, and not a defect:** `wwandctl status` reports `data down 0
bytes up 0 bytes` while `/sys/class/net/wwand0/statistics` has counted
1,268,026 B tx / 442,838 B rx and 18,297 / 5,330 packets since boot. The two
counters answer different questions — the daemon's is the bearer's PDP
accounting, the kernel's is everything handed to the netdev — so `data 0/0`
must not be read as "nothing crossed the link", and neither is a spend meter
(the nadanada API is).

**Still blocked, in order:**

1. Top-up of ICCID `89••••••••••••••••••••` — a purchase, 58.8 h left on the
   current window so a new bundle starts a new window.
2. [#1082](https://github.com/Amperstrand/conwrt/issues/1082) — remove the
   stray `cellgw` manager so the acceptance test measures wwand.
3. Then the traffic verdict: 0% loss **plus** DNS and TLS through the leg.
4. [#1078](https://github.com/Amperstrand/conwrt/issues/1078) — the STA leg is
   still dead (unrelated to N1's cellular criterion, but without either leg the
   unit has no general egress).


## 2026-12-10 fourth read — the gate is unchanged, and the wrong-route shape is now detected

Fourth read of the same unit, ~16.4 h uptime (the third read was at ~12.4 h).
Nothing was installed, restarted or reconfigured; every check below is a read.

| Check | Result |
|---|---|
| `ping -c 2 -W 3 -I wwand0 1.1.1.1` | 2 transmitted, **0 received, 100% loss** |
| `ping -c 2 192.168.225.1` (the modem) | **2/2, 2.4–3.1 ms** — link and modem fine, only the carrier refuses to forward |
| nadanada API (`tools/nadanada/nadanada-quota.py --iccid … --json`) | `bundleActive: false`, 1000.0/1000.0 MB, `remainingMB: 0.0`, `rc 3`, **54.8 h** left on the window |
| `apk info -v \| grep wwand` | `wwand-1.9.0-r1`, `wwand-ncm-1.9.0-r1`, `wwand-qmi-1.9.0-r1` — the `stable` pin, unchanged |
| `wwandctl status` | `MODEM READY`, `INTERFACE wwan0 CONNECTED`, `datapath auto → cdc_ether`, `data down 0 up 0` |
| `wwandctl sims` | `89••••••••••••••••••••  wwmodem_auto  active` — the card is seen |
| `AT+QGDCNT?` | `0,0` — the per-boot counter, not a spend meter (the API is) |
| `/overlay` | 7,680 K of 15,712 K used, **7,188 K free, 52%** |
| `phy0-sta0` | **DOWN**, `iw … link` = `Not connected` ([#1078](https://github.com/Amperstrand/conwrt/issues/1078) unchanged) |
| `ip route get 1.1.1.1` | `via 192.168.225.1 dev wwand0 src 192.168.225.39` — still the leftover client's route |
| `ubus call network.interface.wwan0 status` | `.route` = `[]`, one `mask: 32` address — the PDP owns no route ([#1082](https://github.com/Amperstrand/conwrt/issues/1082) unchanged) |

`netifd wwan0` reports `up` for 1 h 29 m at this read: the interface had been
reloaded since the third read, so both addresses moved (`192.168.225.51/24` →
`192.168.225.39/24`, PDP `100.100.223.126/32` → `100.103.217.246/32`) and the
default route came back from the DHCP client, not from the proto. That is the
#1082 shape reassembling itself after a reload — a reboot will reproduce it the
same way.

**What changed in the tooling, not on the unit:** `tools/nadanada/wwand-doctor.sh`
answered `PASS route: a default route goes through wwand0` and `VERDICT normal`
on this unit, because it only asked whether a default existed through the
device. It now asks who owns it (netifd's own route list for the context's
interface must hold the mask-0 route) and, on the same unit, same run, same
read-only invocation, prints:

```text
[doctor] FAIL    a default route through wwand0 is not the daemon's: netifd holds no default for wwan0, so another manager installed it and a traffic test through wwand0 would measure that path, not the context's
[doctor] VERDICT not normal: 1 failed (failed 1, unknown 2, warnings 0)
```

So N1's traffic criterion is now a check a run can fail, instead of a `ping`
that would pass on the wrong path. The criterion itself is unchanged and still
**not met**.

**Still blocked, in order** (unchanged): the top-up, then #1082, then the
traffic verdict, then #1078 for general egress.

## 2026-12-10 fifth read — both defects closed, the entitlement is not, and a source-bound ping passes on the wrong path

Fifth read, ~28.4 h uptime. Nothing was installed, restarted or reconfigured;
every check below is a read, except the route-forced ping, whose table and rule
were removed in the same session and the removal verified.

| Check | Result |
|---|---|
| `ip -4 addr show usb0` | `Device "usb0" does not exist` — the ECM netdev is gone and `wwand0` owns the PDP address |
| `apk info -v \| grep wwand` | `wwand-1.9.0-r1`, `wwand-ncm-1.9.0-r1`, `wwand-qmi-1.9.0-r1` — the `stable` pin, unchanged |
| `wwandctl status` | `READY`, LTE, 35 °C, apdu `at`, `CONNECTED`, `datapath auto → cdc_ether`, `data down 0 up 0` |
| `wwandctl sims` | one card, `active` |
| `ip -4 addr show wwand0` | one `/32` — the PDP address moved with the session, as a `/32` QMI context does |
| `ip -4 route show default` | `via <sta-gateway> dev phy0-sta0 proto static src … metric 20` and `dev wwand0 proto static scope link metric 30` |
| `ubus call network.interface.wwan0 status` | a mask-32 address and a mask-0 route with `nexthop 0.0.0.0` — **netifd holds the default** |
| `uci show network \| grep -c cellgw` | `0`, and no `192.168.225.x` address — [#1082](https://github.com/Amperstrand/conwrt/issues/1082) closed by [#1092](https://github.com/Amperstrand/conwrt/pull/1092) (`5b97cd06`) |
| `ping -I <sta-address> 1.1.1.1` | 2/2, 23.0–24.5 ms — the STA leg is back; [#1078](https://github.com/Amperstrand/conwrt/issues/1078) closed |
| `wwand-doctor.sh` (no `--probe`) | PASS daemon, port, modem, line, netifd, address, route, DNS, no recovery; 2 UNKNOWN (card/eSIM profile, debug-level log); `VERDICT cannot say` |
| `/overlay` | 7.5 M of 15.3 M used, 7.0 M free, 52% |
| nadanada API | `bundleActive: false`, 1000.0/1000.0 MB, `remainingMB: 0.0`, expires `2026-12-12T13:52Z`, **42.8 h** left, `rc 3` |

**The measurement trap, measured.** With the PDP address on the netdev,
`ping -c 3 -I <context address> 1.1.1.1` returned **3 of 3 replies at 25.1–28.6
ms on an unentitled line**. It did not go over the modem:

```text
ip route get 1.1.1.1 from <context address> → via <sta-gateway> dev phy0-sta0 uid 0
```

The address binds the **source**, not the path: the packet left through the STA,
whose router NATs that CGNAT source like any other, and the reply proves the STA
leg works and nothing about the context. This is the shape an operator reaches
for first now that the netdev carries a `/32` instead of a subnet.

The device-bound forms agree with each other and with the carrier:

```text
ping -c 2 -W 4 -I wwand0 1.1.1.1                    → 0 of 2, 100% loss
ip route add 1.1.1.1/32 dev wwand0 table 4242
ip rule add to 1.1.1.1/32 lookup 4242 priority 100
ping -c 3 -W 4 1.1.1.1                              → 0 of 3, 100% loss
wwand0 tx_bytes +212, rx_bytes +72                  → the modem transmitted; nothing came back
ip rule del …; ip route flush table 4242            → verified empty
```

So `-I <netdev>` is a path test and `-I <context address>` is not. N1's
criterion already names the netdev; the address form is written down here as
**not evidence**, because it is the wrong-path pass this milestone was told to
stop accepting.

The doctor's own `--probe` has the same hole in its resolver leg — the lookup is
routed by the preferred default, so it would have reported a pass-shaped
`WARN … the line carries traffic (the resolver answered)` on this unentitled
line. Filed as [#1097](https://github.com/Amperstrand/conwrt/issues/1097); the
`--probe` verdict is not used for N1 until it is fixed. Since fixed: the lookup
gets its own line, with a `NOTE` when the kernel sends it another way, and a
device-bound `0 of 3` is a `FAIL` whatever the resolver answered.

**Still blocked, in order** (shortened): the top-up, then the traffic verdict
over the context's own route. Both defects the install exposed (#1082, #1078)
are closed, so the plan is the only blocker left.

## 2026-12-11 sixth read — the gate named an interface the image no longer has

Sixth read, ~1 d 8 h uptime. Read-only: nothing installed, restarted or
reconfigured, and the routing table's md5 was identical before and after every
probe (`d4eb670b…`), so no path was switched.

| Check | Result |
|---|---|
| the gate as scheduled: `ping -c 2 -W 3 -I usb0 1.1.1.1` | `ping: bad address 'usb0'` — `usb0` is not a netdev on this image, so this is **not a line verdict** (filed [#1103](https://github.com/Amperstrand/conwrt/issues/1103)) |
| `ip -brief link` | `wwand0` (cellular), `phy0-sta0`, `br-lan`; no `usb0` |
| `ping -c 2 -W 3 -I wwand0 1.1.1.1` | 0 of 2, 100% loss — the real line verdict |
| `ping -c 2 -W 3 -I phy0-sta0 1.1.1.1` | 2/2, 19.5–23.0 ms — the fallback leg is up |
| `wwandctl status` | `READY`, LTE, rsrp -104 dBm / rsrq -17 dB, 31 °C, apdu `at`, `CONNECTED`, `datapath auto → cdc_ether`, `data down 0 up 0` |
| `wwandctl sims` | one card, `active` |
| `apk info -v \| grep -i wwand` | the `stable` trio, `1.9.0-r1` |
| `apk fetch wwand wwand-ncm wwand-qmi` (bare names, `stable` list) | 306,197 / 21,606 / 42,117 B; sha256 `9aff62b2…`, `fc990ae3…`, `b0f4fd5e…` — byte-identical to PINNED-STACK |
| `wwand-doctor.sh` (no `--probe`) | PASS daemon, port, modem, line, netifd, address, route, DNS, no recovery; 2 UNKNOWN (card/eSIM profile, debug-level log); `VERDICT cannot say`, exit 2 |
| netifd `wwan0` | up **3 h 47 m** at read time — the context has held far past the ~5 s failure mode |
| `/overlay` | 7.5 M of 15.3 M used, 7.0 M free, 52% |
| nadanada API | `bundleActive: false`, 1000.0/1000.0 MB, 0.0 remaining, expires `2026-12-12T13:52Z`, **38.8 h** left, `rc 3` |

**A gate can fail for a reason that is not the line.** Busybox `ping` prints
`bad address` for an unresolvable *host* and for an *interface that does not
exist*; both exit 1. An automation gate keying on that exit status records the
same verdict for "the plan is spent" and "this image has no such netdev", and
would keep recording it after a top-up. The adoption gate for this unit is
`ping -I wwand0`; `-I usb0` remains correct only in the ECM fallback
(`make ecm-status`, `scripts/conwrt/esim.py`'s switch-back step), which is why
it is right to keep it there and wrong to reuse it here.

**The pin reproduces from the unit, not just from the host.** A bare
`apk fetch` of the three package names against the `stable` list produced
artifacts byte-identical to PINNED-STACK, on the unit, today. That is also the
only form that works on apk-tools 3.0.5 — the `=version` selector still fails
([#1088](https://github.com/Amperstrand/conwrt/issues/1088)).

**What is still not evidence.** `CONNECTED`, a held netifd session and
`data down 0 up 0` say the daemon owns the context. They do not say the carrier
forwards. N1's traffic criterion is unmet and the plan is the only blocker.

## 2026-12-11 seventh read — the plan is still the only blocker, and the fallback leg went down with a reload

Seventh read, 07:05Z, unit up 1 d 16 h. Read-only: nothing installed,
restarted or reconfigured; every probe below is a read or a ping, and no route
was added.

| Check | Result |
|---|---|
| the gate as scheduled: `ping -c 2 -W 3 -I usb0 1.1.1.1` | `ping: bad address 'usb0'` — not a line verdict, unchanged ([#1103](https://github.com/Amperstrand/conwrt/issues/1103)) |
| `ping -c 2 -W 3 -I wwand0 1.1.1.1` | 0 of 2, **100% loss** — the real line verdict |
| `ping -c 2 -W 3 -I phy0-sta0 1.1.1.1` | 0 of 2, 100% loss; `iw dev phy0-sta0 link` = `Not connected`, netdev `NO-CARRIER` |
| `wwandctl status` | `READY`, LTE, rsrp -105 dBm / rsrq -17 dB, 31 °C, apdu `at`, `CONNECTED`, `datapath auto → cdc_ether`, `data down 0 up 0` |
| `wwandctl sims` | one card, `active` |
| `apk info -v \| grep -i wwand` | the `stable` trio, `1.9.0-r1` |
| `apk fetch wwand wwand-ncm wwand-qmi` (bare names) | **fails**: `wget: Failed to send request: Operation not permitted`, exit 3, zero artifacts — no egress |
| `ip -4 addr show wwand0` | one `/32` — the PDP address, moved with the session |
| `ip -4 route show default` | one line: `dev wwand0 proto static scope link metric 30` |
| `ubus call network.interface.wwan0 status` | up **5 h 47 m**, one mask-32 address, one mask-0 route with `nexthop 0.0.0.0` — netifd owns it |
| `uci show network \| grep -c cellgw` | `0` |
| `/overlay` | 7,688 K of 15,712 K used, **7,180 K free, 52%** |
| `AT+QGDCNT?` | `0,0` — the per-boot counter, not a spend meter |
| `wwand-doctor.sh` (no `--probe`) | PASS daemon, port, modem, line, netifd, address, route, DNS, no recovery; 2 UNKNOWN; `VERDICT cannot say`, exit 2 |
| nadanada API | `bundleActive: false`, 1000.0/1000.0 MB, remaining 0.0, expires `2026-12-12T13:52Z`, **30.8 h** left, `rc 3` |

**The route fix survives a second reload.** The `wwan` interface was disabled
and re-enabled twice at 05:33 and netifd still holds the mask-0 route for
`wwan0`; the doctor's route check passes on the same unit in the same run.
#1092 is repeatable, not a one-boot artifact.

**A run without an uplink can prove the installed version, not the artifact.**
The sixth read's on-unit `apk fetch` reproduced the pin byte-for-byte; today the
same command fails at the network layer (`Operation not permitted`, exit 3, no
files). The installed set is still the `stable` trio and the artifacts were
hashed on 2026-12-10, so this is the no-egress state, not pin drift. Keep the
two claims apart: what is deployed, versus the bytes a fresh install would use.

**New finding — the fallback leg went down at 05:33, in a different shape.** A
session from the bench host opened four short SSH connections at
05:32:40–05:33:01, and the log then shows a wireless reload: `hostapd: Reload
all interfaces`, `wwan` disabled/enabled twice, and `radio0` started twice
(`wifi-scripts: Starting`, `command failed: Not supported (-122)`, then
`Preparing interface: phy0-sta0`). Since that minute `phy0-sta0` is `UP` with
`NO-CARRIER`, `iw … link` is `Not connected`, and the 3 h 11 m log buffer holds
**zero** `CONN_FAILED` — the STA instance never scanned. That is not #1078's
shape (97 auth timeouts); it is the shape of a vif that was rebuilt and left
unassociated — the #1061 class the work card forbids in its `wifi` / `wifi up`
form. The RF verdict cannot be re-measured either: `iw dev phy0-sta0 scan`
returns `command failed: Resource busy (-16)` (exit 240) with zero BSS lines.
Filed as [#1113](https://github.com/Amperstrand/conwrt/issues/1113). Nothing was
done about it in this run: with the cellular leg unentitled there is no uplink
to restore *to*, and the sanctioned recovery pair cannot be validated without
one. The measured sequence is reload → dead leg; that the reload caused it is
not established.

**Exit criterion: NOT met.** The line is 0 of 1000 MB with 30.8 h left on the
window, so the traffic half cannot be exercised; the fallback leg is down as
well, so the unit has no general egress and the on-unit pin check degrades as
above. Still blocked, in order: the top-up, then the traffic verdict over the
context's own route, then [#1113](https://github.com/Amperstrand/conwrt/issues/1113)
for general egress.

## 2026-12-11 eighth read — the fallback leg associates and stalls at DHCP, and the pin is re-checked from the host

Eighth read, 10:02–11:10Z, unit up 1 d 20 h. Read-only: nothing installed,
restarted or reconfigured; every probe below is a read or a ping, and no route
was added.

| Check | Result |
|---|---|
| the gate as scheduled: `ping -c 2 -W 3 -I usb0 1.1.1.1` | `ping: bad address 'usb0'` — not a line verdict, unchanged ([#1103](https://github.com/Amperstrand/conwrt/issues/1103)) |
| `ping -c 2 -W 3 -I wwand0 1.1.1.1` | 0 of 2, **100% loss** — the real line verdict |
| `ping -c 2 -W 3 1.1.1.1` (default route) | 0 of 2 — the one default is the cellular leg at metric 30 |
| `wwandctl status` | `READY`, `CONNECTED`, LTE, rsrp -102 dBm / rsrq -16 dB, 31 °C, apdu `at`, `datapath auto → cdc_ether`, `data down 0 up 0` |
| `wwandctl sims` | one card, `active` |
| `ip -4 addr` | one `/32` on `wwand0` (the PDP address), and **no address on the STA netdev** |
| `ip route show default` | one line: `dev wwand0 proto static scope link metric 30` |
| `wwand-doctor.sh` (no `--probe`) | PASS daemon, port, modem, line, netifd (`wwan0` up 3 h 44 m), address, route, DNS, no recovery; 2 UNKNOWN; `VERDICT cannot say`, exit 2 |
| `apk list -I \| grep wwand` | `wwand`, `wwand-ncm`, `wwand-qmi` — all `1.9.0-r1` |
| `/overlay` | 7,180 K free of 15,712 K, **52%** |
| the `stable` trio fetched **on the host** by exact URL and hashed | `9aff62b2…49f4` / `fc990ae3…aec7a3` / `b0f4fd5e…0b30c` — **byte-identical to PINNED-STACK** |
| nadanada API | `bundleActive: false`, 1000.0/1000.0 MB, remaining 0.0, expires `2026-12-12T13:52Z`, **26.8 h** left, `rc 3` |

**The fallback leg is no longer "down"; it is associated and stuck before the
address.** The kernel and `wpa_supplicant` record `phy0-sta0: associated` at
10:00:06Z, one deauthentication with `Reason: 6` at 10:03:55Z, then
`associated` and `CTRL-EVENT-CONNECTED` at 10:03:57Z. `iw dev phy0-sta0 link`
says `Connected` at 2412 MHz, `carrier` is 1 and `operstate` is `up`. It is not
usable: one hour later `ubus call network.interface.wwan status` is still
`up:false`, `pending:true`, `available:true`, `proto dhcp`, with an empty
`data` block; `ip -4 addr` shows no address on the netdev; `udhcpc` (`-t 0`,
pidfile written at 10:03) has produced no `/tmp/dhcp-*.lease`; and the netdev's
TX counter moves by ~5 packets/min while RX grows by a handful — the client
sends, nothing answers. The seventh read's verdict on this leg is therefore
superseded in shape, not in consequence: it is #1115 now (DHCP stall), still
open beside [#1113](https://github.com/Amperstrand/conwrt/issues/1113)
(association/scan).

Also recorded because it is the only non-SSH activity in that minute: between
11:00:02Z and 11:00:12Z the log holds 11 × `RSN: Group rekeying completed
[GTK=CCMP]` paired with 15 × `Unknown event 37`, at ~1 Hz. DHCP OFFER/ACK to an
unaddressed client are broadcast frames and GTK-encrypted, so this is a
candidate for the missing lease — a candidate, not a finding; nothing was
changed to test it, and testing it needs a capture or the AP's own client
table. It is also an evidence-loss hazard of its own: at 2 lines/s the
1225-line ring buffer is minutes deep.

**A run without egress can still check the artifact, just not on the unit.**
The seventh read recorded the on-unit `apk fetch` failing at the network layer
and left the pin at "hashed 2026-12-10". The host has egress, so this run
re-fetched the three `stable` apks by exact URL (never by package name) and
hashed them: byte-identical to PINNED-STACK. That closes the artifact question
for today. It does not say what is installed — that is `apk list` — and the two
claims stay apart.

**Exit criterion: NOT met.** The line is 0 of 1000 MB with 26.8 h left before
the bundle expires, so the traffic half cannot be exercised. Blocked in order:
the top-up, then the traffic verdict over the context's own route, then
[#1115](https://github.com/Amperstrand/conwrt/issues/1115) for general egress.
