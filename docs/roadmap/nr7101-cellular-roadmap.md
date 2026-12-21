# Roadmap — NR7101 cellular and multi-WAN

Status: active · Decisions: [ADR 0014](../adr/ADR-0014-wwand-cellular-layer.md)
Cellular reference: [NR7101-CELLULAR-GUIDE](NR7101-CELLULAR-GUIDE.md) ·
Pins: [PINNED-STACK](PINNED-STACK.md)

This is the NR7101 track. The Conwrt 2.0 Rust migration lives in
[../roadmap/roadmap.md](../roadmap/roadmap.md) and is a separate programme.

Milestones are dependency-ordered. Each names its exit criterion and its
evidence standard — **a milestone is done when the evidence exists, not when
the code is written.**

```
N0 decision ──► N1 adopt wwand ──► N2 eSIM via wwand ──► N3 metered uplink
                    │                     │
                    │                     └──► N4 bonding prerequisites ──► N5 bond
                    └──► N1b failover (pbr + a through-leg probe)
```

---

## N0 — Decide the cellular layer ✅ COMPLETE (2026-12-09)

ADR 0014 accepted: **wwand, upstream, pinned by artifact.** The hand-rolled
ECM role (conwrt#1052) stays as the documented fallback, not the future.

**Exit:** ADR merged; the guide's "wwand from our fork" contradiction
resolved so §0 and §0.1 agree. ✔

**Evidence:** `Amperstrand/wwand` is `ahead: 0, behind: 9` vs
`ddimension:main` (a pin, not a divergence); the pinned `pre35` artifact
re-downloaded at `e2bc145a…162c`, 340,614 bytes, byte-identical to
PINNED-STACK.

---

## N1 — Adopt wwand on the unit

**Installed 2026-12-09, NOT met.** `wwand 1.9.0-r1` (the `stable` pin), NCM
datapath up as `wwand0`, `CONNECTED` with the named SIM, survives a cold boot,
`/overlay` at 49% after reclaim. `ping -I wwand0` is 100% loss because the line
has no entitlement (1006.9 MB of 1000 MB, `bundleActive: false`) — see
[NR7101-WWAND-ADOPTION](../nr7101/NR7101-WWAND-ADOPTION.md) for the record and
the pin. One defect came out of it: the proto's default route arrived at
metric 0 and blackholed the unit while a healthy STA leg sat at metric 20; the
unit now runs the cellular leg at metric 30 (backup), tracked in
[#1068](https://github.com/Amperstrand/conwrt/issues/1068).

Install from the pinned feed and bring up a cellular data session.

- Reclaim flash first: the hand-built lpac trees (`/opt/converge-r3` 6.3 MB,
  `/usr/lib/lpac` 6.0 MB) are superseded by the packaged `wwand-lpac`. The
  unit has ~4.3 MB free at overlay 70%; wwand needs ~2 MB.
- Install `wwand` + `wwand-qmi` + (or `wwand-ncm`) + `ucode`. **Prefer the
  `stable` channel** (`1.9.0-r1`) unless a specific `main` fix is required —
  see ADR 0014 Q1.
- Bring up a context: context 1's APN is **empty** in NVM and the carrier
  negotiated `mobile.sky` (a `262/03` roaming line with a blank APN reaches the
  network default). The `data.esim` APN the card named is **not** what carries
  the session — measured, see
  [Finding 1](../nr7101/NR7101-WWAND-ADOPTION.md#finding-1--the-apn-in-the-card-was-not-the-apn-carrying-the-session).
  Keep the ECM role installed and documented as the way back.

**Exit:** `wwandctl status` reports `CONNECTED` with a named SIM, **and**
traffic passes over the context's **own** route (`tools/nadanada/wwand-doctor.sh`
says `PASS route: a default route goes through wwand0`, and a ping over that
route is 0% loss), **and** the session survives a cold reboot. One of those
three is not the milestone.

`ping -I wwand0` alone is **not** that test: it resolves through whatever
default the device carries, and on this unit that is a leftover DHCP client's.
The doctor's route check is the discriminator — it fails a unit whose default
through the netdev is not the daemon's ([#1082](https://github.com/Amperstrand/conwrt/issues/1082)).

**Why this matters more than it looks:** the QMI bearer that dropped after
~5 s in the ECM work did so because nothing held the WDS client. wwand *is*
that client. **A session that persists past five minutes is the single
observation that justifies the whole adoption** — and it is cheap to test.

**Blocked by:** SIM balance. The line is at 0/1000 MB with `bundleActive:
false` (measured 2026-12-09), so "connected" and "no balance" are
indistinguishable today. Top up before claiming N1 either way.

**Re-measured 2026-12-10 — still blocked, and the fallback leg is now down
too.** The `stable` trio is still installed and the daemon still comes up
unattended (`wwandctl sims` sees the card; `data down 0 up 0`), and the line is
still `bundleActive: false` at 1000/1000 MB with 62.7 h left on the window. New
since 12-09: `phy0-sta0` has not associated once since the reboot — 97
`CONN_FAILED` cycles, auth timeouts against a StarGate BSS that reports
`channel utilisation 254/255` on ch1 ([#1078](https://github.com/Amperstrand/conwrt/issues/1078)).
So the unit has **no working uplink on either leg**, and the N1 traffic check
must be run with `ping -I wwand0` once the line is entitled. Also recorded
there: `AT+QGDCNT` reads `0,0` after a reboot and is not a spend meter — the
nadanada API is ([NR7101-WWAND-ADOPTION](../nr7101/NR7101-WWAND-ADOPTION.md#2026-12-10-re-measurement--still-no-traffic-and-now-no-fallback-either)).

**Third read, 2026-12-10 — the acceptance test itself does not measure wwand.**
A leftover ECM-era DHCP client (`network.cellgw`, proto `dhcp` on netdev
`wwand0`) still holds `192.168.225.51/24` from the modem's internal DHCP server
and installs the default route that `network.wwan0.defaultroute='0'` was meant
to suppress — the wwand proto owns no route at all
([#1082](https://github.com/Amperstrand/conwrt/issues/1082)). So
`ping -I wwand0` resolves via the modem's internal gateway and sources the DHCP
address: on an entitled line it could pass on the ECM path while wwand carries
nothing. The fix is one `uci set` and a reload, deliberately **not** applied
while the line is unentitled — there is nothing to validate it against. The
entitlement verdict is unchanged (`bundleActive:false`, 1000/1000 MB, 58.8 h
left), and `ping -I wwand0 192.168.225.1` is 2/2 at 3.2 ms while `1.1.1.1` is
100% loss — link and modem work; only the carrier refuses to forward.

**Fourth read, 2026-12-10 — both defects closed, so the plan is the only
blocker left.** [#1082](https://github.com/Amperstrand/conwrt/issues/1082) is
fixed and merged (#1092, `5b97cd06`): `network.cellgw` is gone, no
`192.168.225.x` address exists, `wwand0` carries the PDP's `/32`, and netifd
holds the default (`mask: 0`, `nexthop: 0.0.0.0`) — the doctor now prints
`PASS route: a default route goes through wwand0`.
[#1078](https://github.com/Amperstrand/conwrt/issues/1078) is closed too:
`phy0-sta0` is back (2/2, 23.8 ms) and the STA default sits at metric 20. The
line is still unentitled (`bundleActive: false`, 1000/1000 MB, 42.8 h left,
`rc 3`); `-I wwand0` stays 100% loss and a route-forced ping is 0 of 3 with the
netdev's tx counter moving. **The trap this read added:** `ping -I <context
address>` passes 3 of 3 at ~27 ms because the address binds the *source* and the
STA's router NATs it — only `-I <netdev>` measures the context, and the
doctor's `--probe` resolver leg has the same wrong-path hole
([#1097](https://github.com/Amperstrand/conwrt/issues/1097)). Record in the
[fifth read](../nr7101/NR7101-WWAND-ADOPTION.md#2026-12-10-fifth-read--both-defects-closed-the-entitlement-is-not-and-a-source-bound-ping-passes-on-the-wrong-path).

**Re-read 2026-12-11 — the gate itself was probing an interface that no longer
exists.** The pre-migration form `ping -I usb0` now returns `ping: bad address
'usb0'` (exit 1), the same exit status as a dead line, because #1092 removed
the ECM netdev; the gate for this unit is `ping -I wwand0`. Filed as
[#1103](https://github.com/Amperstrand/conwrt/issues/1103). Over the real
netdev: `ping -I wwand0 1.1.1.1` 0 of 2; the `stable` trio re-fetched by bare
name and byte-identical to PINNED-STACK; the doctor PASS on route with netifd
`wwan0` up **3 h 47 m**; the line still `bundleActive: false` at 1000/1000 MB
with **38.8 h** left. N1's traffic criterion is unmet and the plan is the only
blocker. Record:
[sixth read](../nr7101/NR7101-WWAND-ADOPTION.md#2026-12-11-sixth-read--the-gate-named-an-interface-the-image-no-longer-has).

**Seventh read, 2026-12-11 — unchanged gate, and the fallback leg has a new
failure shape.** `ping -I wwand0` is still 0 of 2 (line at 1000/1000 MB,
**30.8 h** left, `rc 3`) and the `stable` trio is still installed; the on-unit
`apk fetch` pin reproduction no longer runs because the unit has no uplink
(`Operation not permitted`, exit 3). The doctor still PASSes the route with
netifd `wwan0` up 5 h 47 m — the #1092 fix survives another reload. `phy0-sta0`
went down at 05:33 after a host session's wireless reload, with **zero**
`CONN_FAILED` since and `iw scan` returning `Resource busy (-16)` — a different
shape from #1078, filed as [#1113](https://github.com/Amperstrand/conwrt/issues/1113).
Record:
[seventh read](../nr7101/NR7101-WWAND-ADOPTION.md#2026-12-11-seventh-read--the-plan-is-still-the-only-blocker-and-the-fallback-leg-went-down-with-a-reload).

**Eighth read, 2026-12-11 — 0 of 2 again, and the fallback leg's failure shape
moved.** `ping -I wwand0` is still 0 of 2 and the `stable` trio is still
installed, but the pin was re-verified **from the host** by exact URL
(`9aff62b2…`, `fc990ae3…`, `b0f4fd5e…`, byte-identical to PINNED-STACK) — the
check the seventh read had to skip for want of egress. `/overlay` is at 52%
with 7,180 K free; the doctor PASSes the route with netifd `wwan0` up 3 h 44 m.
The fallback leg is no longer `NO-CARRIER`: it associated at 10:00:06Z and has
been `CTRL-EVENT-CONNECTED` since 10:03:57Z, but netifd stays `pending` with an
empty data block, udhcpc has no lease and the netdev has no address — filed as
[#1115](https://github.com/Amperstrand/conwrt/issues/1115). The line is at
1000/1000 MB, `bundleActive: false`, **26.8 h** left. N1's traffic criterion
remains unmet and the top-up remains the first blocker. Record:
[eighth read](../nr7101/NR7101-WWAND-ADOPTION.md#2026-12-11-eighth-read--the-fallback-leg-associates-and-stalls-at-dhcp-and-the-pin-is-re-checked-from-the-host).

---

## N1b — Reliable multi-uplink failover (pbr + a health probe)

The unit has two uplinks and no failover, and the preferred one lies: a leg can
be admin-up, hold an address, answer its own gateway and carry nothing — see
[FAILOVER-PBR](../nr7101/FAILOVER-PBR.md). mwan3 is out of scope here for disk
reasons (19.7 MiB of dependencies against ~4.3 MB free overlay), not preference.
pbr is 34 KB and nft-native, but it is a **policy router with no probe**, so the
probe is ours: `/usr/bin/nr7101-failover` probes *through* each leg
(`ping -I <device>`), requires netifd `up`, and rewrites the policy only when
the winner changes. It ships as `ansible/roles/nr7101_failover`.

**Exit:** with two steerable legs, breaking the selected leg moves forwarded
traffic onto the other leg and restoring it moves the traffic back — measured
from outside the play (a receipt on the other leg, not a PLAY RECAP) — and the
converge is idempotent on a second run.

**Met:** the role and its daemon (merged, `13a5a0cd` plus the follow-up fixes in
#1213, #1220, #1224, #1228, #1230, #1239); the fail-closed backstop that stops
an empty policy table falling through to the metered line; idempotent converge
measured on the unit 2026-12-14..18; and the executed dataplane suite
(`make failover-dataplane`) — five tests on a real kernel in throwaway
namespaces, each with a positive control, two mutations measured red, and since
#1255 pinned to the rule names the role itself emits (#1254).

**Not met:** the both-directions run *on the unit*
([#1232](https://github.com/Amperstrand/conwrt/issues/1232)). Two different
questions are bundled in that, and they are worth separating because only one of
them is a hardware purchase:

- **A fallback that carries internet.** The gate's bar is two legs that are
  **steerable** — netifd says `up=yes` and the kernel would egress the probe
  target out of their device — *not* two legs with internet. That distinction is
  forced by the hardware: on a point-to-point bearer `reach` is undefined, and
  the cellular leg is up with no first hop. With `wwan` and `wwan0` both up the
  bar is met and the gate **runs**; it then fails in the honest place. With the
  STA leg down the policy moves to `wwan0`, `pbr_wwan0` holds the fail-closed
  `unreachable default`, and no client packet can leave by a link-only fallback —
  so the half that cannot be closed in that direction is *internet*, and no
  second leg of any kind closes it while the line is unentitled (N1). The fix is
  a purchase, not another radio.
- **The unit on the bench.** Measured 2026-12-21 00:35 CET: an `nmap -sn` sweep
  of every bench segment and of the house LAN found no NR7101; the two USB NICs
  that are up answer as a GL-MT3000 (`glinet,gl-mt3000`) and a CF-WR632AX
  (`comfast,cf-wr632ax`); the NIC that reached the unit on 2026-12-18 is DOWN
  with `Link detected: no`; the FT232 consoles read silence at 57600.
  `make failover-verify` is in the Makefile and refuses to run without
  `HOST=`; what is missing is a unit to point it at, not a target.

An earlier version of this paragraph said "the bench has one healthy leg at a
time ... so the second direction has nothing to move to", and ended "until a
second steerable leg exists". Both were true of the gate's *previous* bar, which
required `reach=yes` on both legs; that bar was lowered to steerable for exactly
this reason and is pinned by
`test_verify_gate_requires_two_legs_that_prove_an_own_path`. Read the blocker as
**"the fallback has no internet"**, not "there is no second leg" — otherwise the
next reader buys hardware that cannot help.

The hardware-free execution of the same two objects is what stands in for the
missing run; it does not prove either leg has internet, which stays the node
gate's question.

---

## N2 — eSIM through wwand

Replace the bespoke host relay, `at_csim`, hex-case handling and manual
logical-channel work with wwand's APDU chain.

- `wwandctl sims` for the authoritative card↔seat map.
- `wwandctl slot <n>` for the seat switch (the unit is on `+QUIMSLOT: 2`).
- `wwandctl reset` for the modem GPIO reset — the cure for the `sim_transport`
  wedge class that cost us a session.
- eSIM install via `wwand-esim` (APDU transport auto-selected: MBIM UICC →
  QMI UIM → AT → QMI Send APDU).

**Exit:** a profile install performed entirely through `wwandctl`, with the
relay **not** in the path, and the card read back by `wwandctl` rather than by
`lpac`.

**Blocked by:** N1, plus an activation code. Do not spend one to prove the
transport — the free pre-BPP `authenticateClient` proof already exists and
should be run first.

---

## N3 — Metered uplink (required before any bond)

The cellular leg is paid and metered. **A paid uplink that anything on the LAN
can use for free is a leak, and this has already happened once:** `cellular`
was added to the WAN zone for NAT, which forwards from LAN, and 1000 MB was
consumed in 3 days with `mt6000` at `192.168.1.251` forwarding through it.

- Meter per-client with nft counters (upload in `prerouting`, download in
  `postrouting` — the redirect rule is not a meter; NAT chains see only the
  first packet).
- Metered chains **`policy drop`** with an explicit terminal `drop`. An
  accept-policy metered chain makes the meter a free tunnel.
- No default path from LAN to the paid leg without an explicit decision.

**Exit:** a LAN client cannot reach the internet through the cellular uplink
without being accounted, proven by moving a known byte count and reading the
counter back.

**This is a gate for N5, not a nicety.** The bonding programme already
mandates exactly this shape for the same reason.

---

## N4 — Bonding prerequisites (four of them are not met)

Measured on the unit 2026-12-09. **None of these are software tasks:**

| Requirement | Status | Detail |
|---|---|---|
| Second cellular path | ❌ | One modem (`usb0`, RG502Q-EA), one active SIM (`+QUIMSLOT: 2`). One radio cannot give two disjoint paths to the same PLMN. |
| 5 GHz-capable STA radio | ❌ | `mt7603e`, **Band 1 only, zero channels at 24xx MHz** — this is 2.4 GHz-only. `managed` mode is supported, so a 2.4 GHz STA to Stargate is possible. |
| De-aggregation server | ❓ | MPTCP bonding needs a remote server with a public address. Nothing here works without one. |
| LAN steering | ❌ | Only proxiéd TCP is bonded (xray-core with `sockopt.tcpMPTCP`; `mptcpize`/`sing-box` cannot do it — Go static binaries ignore `LD_PRELOAD`). UDP, including QUIC, does not bond. |

**Exit:** each row has a real answer. Two of them are procurement decisions,
not engineering ones.

**Cheap falsifier, do this first:** bring up the 2.4 GHz STA standalone and
measure it. If it is under ~20 Mbit/s it will never help throughput, and the
throughput premise is dead for €0 — before any bond is built on it. A 2.4 GHz
802.11n radio sharing a box with a 5G modem is a **resilience** leg, not a
speed leg. That is a prediction, and it is testable.

---

## N5 — The bond

Only after N3 and N4. Reuse
[`felixfelix-bot/mt6000-mptcp-bonding`] rather than rewriting it:

- `common` (packages, mptcp sysctl limits), `uplinks` (per-source policy
  routing), `bond` (endpoints), `proxy` (xray `tcpMPTCP`), `steering` (TPROXY).
- **Policy routing is mandatory** — without `ip rule from <src> lookup <table>`
  with a default route *and* connected-subnet routes, the MP_JOIN SYN egresses
  the primary uplink and is silently dropped, leaving `subflows_total:1`
  forever.
- **Exclude router-local addresses from tproxy** or SSH dies with
  `kex_exchange_identification: Connection closed`.

**Exit:** `ss -Min` shows `subflows:2` and `MPJoinSynRx` is non-zero. The
independence protocol (`ip route get` differing in BOTH egress interface and
gateway, over all peer addresses) must pass first — two different subnets are
not evidence of independence.

**Expectation management, from the reference implementation's own README:**
~1.17× measured (19.4 vs 16.5 Mbit/s), described there as *"resilient
multi-path with modest aggregation, not 2× the speed."* Plan for resilience,
not doubling.

---

## Anti-goals

- **Do not revive a QMI/`wwand` path in parallel with wwand.** One manager.
- **Do not hand-roll another APDU/relay layer.** N2 exists to delete ours.
- **Do not put the paid leg in a forwarding zone before N3.**
- **Do not claim a bond works from `subflows:2` alone** — non-zero
  `MPJoinSynRx` or it is not carrying traffic.
