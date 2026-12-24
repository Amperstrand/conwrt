# Physical HIL qualification plan (and what is already measured)

Virtual qualification is the primary gate for backend selection; the physical
plan below is the executable follow-up for the selected backend. A first
physical pass has already been run on the bench GL-MT3000 with a wired WAN
primary and a USB-tethered Android secondary (official OpenWrt mwan3 from
the feed, hot-standby default). That pass is summarized at the end.

## Resources

| Resource | Role | Notes |
|---|---|---|
| GL-MT3000 class router | router under test | OpenWrt 25.12.x, kernel 6.12.x; runs the selected backend via the feed package (mwan3) or a pinned release (dl12345) |
| Wired WAN uplink | primary (`wan`) | upstream router on an isolated lab segment |
| Android USB tethering (NCM) | secondary (`usbwan`) | phone in NCM mode, tethering enabled; **cellular data is metered — use request-rate/ping tests only, never bulk downloads** |
| GS1900 bench switch / isolated VLANs | fault injection points | bring the wired uplink down by disabling the port/VLAN instead of unplugging cables |
| ai-legion VM / host service | Internet-equivalent target | HTTP/echo endpoint + controllable blackhole, as in the QEMU harness |

All physical work goes through the bench AGENTS + labgrid conventions:
acquire the place, one owner per DUT, never touch the production household
network or the ER-X.

## Executable scenarios (mirror of the QEMU harness)

1. **Baseline** — both uplinks online; `conwrt multiwan status --json`
   healthy; 20 HTTP probes via each uplink; record p50/p95/max.
2. **Physical link failure** — disable the primary port on the bench switch;
   probe loop at 2–4 Hz; measure detection/convergence/failback and
   transition loss; restore.
3. **Gateway-up / Internet-down** — add an nftables output drop for the
   primary device on the router (same helper as the harness); tracker-driven
   failover; restore.
4. **Flap / loss** — 3× quick port disable/enable cycles; 50 % random drop
   for 10 s; verify recovery and no stale state.
5. **Simultaneous failure** — primary link down + secondary blackhole; expect
   outage + honest status; restore.
6. **Policy matrix** — switch `failover → balanced → unmetered_first →
   <secondary>_only → failover`; verify path distribution and disruption.
7. **Dynamic uplink** — connect the USB tether mid-run; verify the backend
   picks it up without reboot (netifd hotplug → backend hotplug).
8. **TollGate coexistence** — with tollgate-module-basic-go installed on the
   router, run the same paid/unpaid + failover checks as the harness
   `tollgate_sim` scenario, plus a real captive-portal client over Wi-Fi.
9. **Reboot** — `reboot`, wait for SSH, verify service, status, both uplinks,
   policy and accounting state.

Fault injection uses the bench switch (port/VLAN) or in-router nft drop; no
manual cable pulls during measurements.

## Already-measured physical evidence (GL-MT3000 + USB tether, official mwan3 2.12.0)

From the completed bench run (`conwrt-bench` session artifacts,
`/tmp/opencode/mt3000-dual-uplink-test.log` on the operator machine;
aggregate numbers here, unit identifiers stay in the bench registry):

* **Baseline** — both uplinks 5/5 curl OK (~0.21 s), 10/10 pings at 64 B and
  1200 B with 0 % loss (~36 ms RTT).
* **hot_standby soak** — 36/36 curl OK over 6 min; all traffic marked to the
  primary; secondary stayed standby with probe traffic only.
* **hot_standby failover** (`ifdown wan`, 40 s outage) — 28/28 curl+ping OK,
  egress marks moved to the secondary, failback to primary after restore,
  mean RTT 53.6 ms during outage vs 38.1 ms after.
* **balanced** — per-flow ~50/50 marks; 5-minute parallel request load split
  across both uplinks; failover during balanced worked (26/26 OK).
* **Throughput caveat (important)** — per-flow `balanced` did **not**
  aggregate throughput for latency-bound HTTPS: sequential 4.5 req/s vs
  6.3 req/s on the fast path alone, and parallel 16 dropped from 44.8 req/s
  (primary only) to 10.6 req/s (balanced) because ~half the flows rode the
  slower cellular path. `hot_standby` is the safe production default;
  `balanced` is for symmetric or throughput-bound uplinks only.
* **Aggregation soak (3 min)** — 72/72 OK; most rounds 17–25 req/s, four
  rounds degraded to 5–9 req/s then recovered; both paths carried traffic.
* **Direct payload ping** — 20/20 0 % loss on both uplinks at 1200 B,
  ~36 ms RTT.
* **Final state restored** — `hot_standby`, both interfaces online, host
  traffic verified.

## Remaining physical work for the selected backend

* Run scenarios 2–9 above with the selected backend package
  (official mwan3 already covers most; repeat with dl12345/mwan3 once the
  package is staged for the device's arch).
* Add the TollGate live-install pass (scenario 8).
* Record per-backend numbers into the bench results store next to the QEMU
  JSON (`tools/multiwan/results/`), using the same schema.
