# Multi-WAN roadmap: where this is going and why

Written 2026-12-25. This page sits above the backend research
(`RESEARCH.md`, 2026-12-24), the test evidence (`TESTED.md`,
`BENCHMARKS.md`) and the travel-router recipe (`TRAVEL-ROUTER.md`). It says
what the state of the art is, which options exist, what conwrt adds, where
TollGate fits, and the order to build it in. Sources are listed at the end.

## Where we are

- **One logical model, three renderers.** `conwrt multiwan` takes a
  backend-neutral config (uplinks, members, policies, rules) and renders it
  for the official `mwan3`, the nftables port `mwan3-nft`, or `mwan4`. Apply
  is idempotent, backs up, keeps a managed-section manifest, and can be
  rolled back.
- **Two backends qualified** in the QEMU harness (official `mwan3` 2.12.0 and
  `dl12345/mwan3` 3.6.12), one not yet (`mwan4` 0.1.1-r4), and the physical
  matrix run on a GL-MT3000 with a USB-tether cellular uplink.
- **A connectivity-resource layer** (`conwrt-uplink`): the Uplink Resource
  Descriptor (what an uplink is and costs), a byte ledger per uplink and
  class, and a policy engine whose hard constraints (spend ceiling, customer
  use forbidden, automatic use forbidden) outrank preference scores.
- **A travel router by hand** (`TRAVEL-ROUTER.md`): the same MT3000 now
  uplinks over WiFi with the Android tether as standby, behind one
  `hot_standby` policy.
- **One route writer, on the box but not yet in conwrt.** The
  `mt3000-ssid-gate` preset still carries probe and route-demotion code in
  `scripts/use_cases/`. It is retired from the unit; removing it from conwrt
  is P1 below.

## State of the art (as of December 2026)

### OpenWrt backends

| backend | what it is | status |
|---|---|---|
| netifd metrics | passive failover by route metric, no health check | always present; the substrate every other option sits on |
| `mwan3` (feed, 2.12.0) | iptables-based tracker, policies and rules | installed from the official feed; the OpenWrt wiki says it is "no longer recommended" on 25.12 because it is iptables-based |
| `mwan3-nft` (dl12345, 3.6.12) | the nftables port of the same UCI schema | unofficial, not in the feeds until more field feedback; 25.12 and newer only |
| `pbr` | nftables policy routing, no probe of its own | pairs with a separate health daemon (the nr7101 lane's `nr7101-failover`); early integration with `mwan4` |
| `mwan4` | a rewrite in ucode with atomic nft files and an API | early, no stable release; the latest build is v0.1.1-4 (April 2026) |

The backend situation upstream is unsettled. The community discussion in
June and July 2026 (dl12345/mwan3 issue 12) is about the name and the
feed: the `mwan3` maintainer is open to a PR, the nft port's author may
take the `mwan4` name if it goes to the feed, and the original `mwan4`
author has said he has no capacity to maintain it. Our harness agrees with
the wiki: both `mwan3` variants complete the scenarios, `mwan4` 0.1.1 does
not. **This is why the integration contract is deliberately
backend-neutral: a later switch is a renderer change, not a policy
rewrite.** The decision inputs are in `RESEARCH.md`.

### Aggregation

| approach | what it gives | what it costs |
|---|---|---|
| WireGuard dual-tunnel bonding | one session uses both uplinks; no reset when a path fails (endpoint roaming) | a remote endpoint with capacity; measured at 394/432 Mbit/s aggregate in `BONDING.md` |
| Multipath TCP (BondingShouldBeFree, or our own) | kernel-level aggregation; first stable BSBF release May 2026, available on 25.12.5 and later | MPTCP on both ends, so a proxy or VPN endpoint; a September 2026 forum report found netifd's `multipath` UCI options inert on 25.12 (not verified by us) |
| OpenMPTCProuter, Glorytun, MQVPN | established aggregation proxies | documented, not adopted (`FUTURE-MULTIPATH.md`) |

MPTCP is enabled in the OpenWrt kernel for all but small-flash targets. It
is a capability, not a configuration: support on the device says nothing
about whether two uplinks are bonded.

### Products

- **Travel routers.** GL.iNet's stock firmware has a Multi-WAN page with
  failover or load balance, a per-interface priority and a sensitivity
  setting, and a repeater mode that can switch to other saved networks and
  restrict itself to one band. WAVLINK ships the same shape. Teltonika's
  RutOS ranks mobile, wired and WiFi WAN by priority and checks each with
  ping or wget.
- **Bonding as a service.** Peplink's SpeedFusion is the commercial
  reference: packet-level bandwidth bonding, hot failover that keeps sessions
  up, smoothing against loss, and a score for the bonded network. Teltonika
  announced WANplex in November 2026: packet-level bonding over LTE/5G,
  Ethernet and WiFi WAN, managed from their cloud.

None of the travel-router products selects a WiFi uplink by measuring it;
they sort by signal and configuration. That is the gap the picker fills.

## Options

| option | use it when | in conwrt |
|---|---|---|
| netifd metrics only | a constrained box with no room for a backend, or one uplink | `net-roles` |
| `hot_standby` on `mwan3` | the default: a wired, a WiFi and a metered uplink, fail closed | `conwrt multiwan apply` |
| `balanced` | several unmetered uplinks and a desire for capacity | same model, another policy |
| `mwan3-nft` | a 25.12 box where the iptables compat layer is unwanted | `backend = "mwan3-nft"` |
| `pbr` + a probe daemon | policy routing per source or destination | the nr7101 lane; not the travel-router path |
| `mwan4` | when 0.2 ships with the harness green | renderer exists; revisit |
| WireGuard bonding | a remote endpoint exists and single streams must go faster | `conwrt multiwan bond` |
| MPTCP | both ends can speak it | `mptcp-bonding` preset |
| SQM per uplink | the uplink buffers (cellular does) | `conwrt multiwan sqm-autotune` |

The rule that picks between them is the audit gate, not preference: **one
route and mark writer per box.** Entitlement, quota, cost policy, the
management SSID and payments stay out of the dataplane and read its state.

## What conwrt adds

**Apply.** One config, rendered to whichever backend the box can run, with a
backup and a rollback, and a policy switch at runtime. The travel-router
layout is applied the same way once it is a preset (P2). A per-model default
belongs in the model record, never in a second daemon.

**Measure.** This is the part no stock firmware offers.

- *A harness per backend*: 16 scenarios (link down, internet down, flap,
  loss, DNS outage, simultaneous failure, existing sessions) in QEMU and
  the same matrix on a physical box (`conwrt multiwan bench`).
- *Diagnostics*: `conwrt multiwan status --json` collects interface and
  policy state, the nft tables, ip rules and warnings in one document.
- *Per-uplink throughput*: the picker's input, and the same measurement
  `sqm-autotune` uses to fit CAKE rates (203.5 to 55.6 ms load RTT on
  cellular in `SQM-AUTOTUNE.md`).
- *A client's view*: which public address a LAN client leaves by, and for
  how long it has nothing during a switch (32 s to fail over, 75 s back on
  the travel box).

**Decide.** The descriptor makes "metered", "how much is left" and "what
may use it" data. The policy engine's eligibility rules are hard
constraints; `conwrt multiwan policy-auto` picks a policy from that
economics state.

## Where TollGate fits: payments

TollGate is the layer that answers *who may use the connectivity and what it
costs*. A customer pays in ecash (Cashu) for internet time or data; the
gateway enforces it. It is deliberately not a routing or a bonding tool.

| concern | owner |
|---|---|
| which uplink carries a packet, and whether it is healthy | `conwrt multiwan` (the single route writer) |
| how many bytes each uplink carried, per class | `conwrt-uplink` accounting (nft counters, a two-file ledger) |
| whether an uplink may be used automatically, and up to what spend | `conwrt-uplink` policy (metered, spend ceiling, allowance) |
| who has paid, for how much, and cutting them off | TollGate |
| shaping an uplink so it does not buffer | SQM autotune |

The contract between them:

- TollGate **reads** multiwan health and the uplink ledger and **sets**
  policy. It never writes routes or marks of its own on the dataplane; the
  multiwan mark mask is `0x3F00` precisely to stay clear of the
  TollGate/nodogsplash marks (`0x30000`).
- **A paid path fails closed.** A metered uplink is never used silently: if
  the policy's members are all down, traffic is refused, not handed to the
  cellular link. "No silent metered fallback" is an acceptance criterion in
  #1297, and `CustomerUseForbidden`/`AutomaticUseForbidden` are hard
  eligibility outcomes in the policy engine.
- **Do not sell what is not there.** The accounting layer's sellable
  capacity gate exists so a gateway does not issue more connectivity than the
  uplinks can deliver.

What is verified today is the *shape*: a QEMU scenario runs TollGate's
nftables rules next to each backend (`TOLLGATE-COMPATIBILITY.md`). A live
TollGate install on a multiwan box is still open (P4). One known future
hazard is recorded there: `mwan4` installs its chains inside `inet fw4`, as
TollGate's includes do, which is compatible only while chain names stay
distinct.

On a travel router this composes into one box that is a camper's router on
Monday and a paid hotspot at a campsite on Tuesday: the travel profile is
the dataplane, TollGate is the cashier.

## The order to build it in

Each phase ends in a gate: something that can fail.

- **P0, done (2026-12-25).** One route writer on the MT3000; the travel
  layout up by hand and measured. Gate: failover and failback from a
  client's view (`TRAVEL-ROUTER.md`, row in `TESTED.md`).
- **P1, retire the second writer in conwrt.** Remove the probe and
  route-demotion code from `mt3000-ssid-gate`; keep "management SSID always
  on, Internet SSID only with a healthy uplink" as a consumer of the
  policy's state; point the `net-roles` pricing seam at that state too.
  Gate: nothing under `scripts/use_cases/` writes a default route outside
  `multiwan` and `net-roles`; the consumer has a host-side harness.
- **P2, the travel profile.** One preset that performs the recipe's steps
  from `config.toml`, and the picker as a daemon: measure at boot and when
  the active uplink fails, a hold-down so it does not flap, and a margin so
  it switches only for a clearly better candidate. Gate: a power cycle comes
  up unattended on the right uplink; the switch costs a client less than a
  minute.
- **P3, the backend decision.** An ADR from `RESEARCH.md`: the default for
  new units, and the conditions to revisit `mwan4`. Gate: the chosen default
  passes the harness and the physical matrix.
- **P4, economics and payments.** Descriptor-driven policy, `policy-auto`,
  and a live TollGate install on a multiwan box. Gate: a paid session is cut
  off at its quota while the free uplink keeps serving; a metered uplink is
  never used without a paying customer.
- **P5, aggregation.** Bonding as an option, not a default: WireGuard dual
  tunnel where an endpoint exists, MPTCP where both ends can, SQM on every
  uplink that buffers. Gate: one stream faster than its best single path,
  and no session reset when a path fails.

**Needs your hands** (not agent-executable): a power cycle of the travel
box (that is P2's gate), an Ethernet cable for the WAN path, a remote
endpoint for P5, and a second unit if the multiwan bench should not be the
travel router.

## Not in scope

- A second WAN health or selection daemon. The audit gate forbids it and P1
  removes the one that exists.
- A second accounting engine. Counters come from nftables and the ledger
  reads them.
- A new bonding protocol. The existing ones are measured or documented.

## Sources (read 2026-12-25)

- OpenWrt Wiki: `mwan4` (last modified 2026-08-28), `mwan3` (iptables),
  `mwan3-nft` (unofficial), "Multipath TCP and OpenWrt".
- mossdef-org/mwan4 repository and releases (created 2026-02-10, v0.1.1-4).
- dl12345/mwan3 issue 12, "Create Custom Feed for OpenWRT?" (June and July
  2026), and the forum thread "Mwan3 port to nftables".
- OpenWrt forum: "How to setup Multi WAN for OpenWrt 25.12?" (2026-08-13);
  "Snapcast + MPTCP on OpenWrt" (2026-09-06); "BondingShouldBeFree …
  Announcement" (2026-05-18).
- GL.iNet Router Docs 4: "Multi-WAN" and "Connect to the Internet via an
  existing Wi-Fi by Repeater" (2026-10-20).
- Teltonika: "Rugged 5G routers: reliable failover connectivity"
  (2026-12-18), "Teltonika WANplex: an SD-WAN solution for WAN bonding"
  (2026-12-01).
- Peplink: "SpeedFusion Bonding & Failover Technology".
- In this repository: `RESEARCH.md`, `BONDING.md`, `SQM-AUTOTUNE.md`,
  `TESTED.md`, `BENCHMARKS.md`, `TOLLGATE-COMPATIBILITY.md`,
  `PHYSICAL-TEST-PLAN.md`, and `docs/uplink-resource/` (descriptor,
  accounting, prior art).
