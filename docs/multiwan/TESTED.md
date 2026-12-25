# Multi-WAN test status — what is verified, how, and how to reproduce

Reference configs live in [`docs/multiwan/examples/`](examples/) — every
row below names the example it was exercised with. Companion evidence:

* QEMU harness + per-scenario JSON: conwrt-bench
  `tools/multiwan/` (runner + results)
* Physical bench (GL-MT3000 + USB-tether cellular + remote endpoint):
  conwrt-bench `tools/multiwan/results/mt3000-*.json`
* Strategy deep-dive: [`BONDING.md`](BONDING.md)
* Bufferbloat autotune: [`SQM-AUTOTUNE.md`](SQM-AUTOTUNE.md)

## Example → verification matrix

| Example config | Backend(s) | Verified on | Scenarios covered | Evidence |
|---|---|---|---|---|
| `dual-uplink.toml` (as-rendered) | mwan3 2.12.0 (feed) | QEMU OpenWrt 25.12.7 x86_64 | 15/16 scenarios incl. link-down + Internet-down failover, flap, loss, DNS outage, simultaneous failure, existing/new TCP, policy matrix, dynamic 3rd uplink, TollGate-sim, reloads, stop/start, throughput, reboot; `udp_flow` skipped (BusyBox `nc` has no `-u`) | conwrt-bench `results/mwan3-2.12.0.json`, `summary.md` |
| `dual-uplink.toml` (as-rendered) | dl12345/mwan3 3.6.12 (`mwan3-nft`) | same QEMU fixture | identical 15/16 + `udp_flow` skipped | conwrt-bench `results/mwan3-nft-3.6.12.json` |
| `dual-uplink.toml` (as-rendered) | mwan4 0.1.1-r4 | QEMU | **not qualified**: apply rc=0 but no interface status/rules after 90 s (upstream defects; renderer complete) | `results/mwan4-0.1.1-r4.json`, RESEARCH.md |
| `dual-uplink.toml` (physical) | mwan3 2.12.0 | GL-MT3000 + USB-tether cellular, remote endpoint | per-uplink ping/HTTP/iperf caps, policy matrix bursts (marks attribution), failover `hot_standby` + `balanced` with failback distribution, balanced aggregate bulk, live `firewall reload` (104 probes / 0 fail) | `results/mt3000-inr2-bench2.json`, `mt3000-matrix-clean.json`, `mt3000-ping.json` |
| `dual-uplink.toml` (physical, bonding) | mwan3 + WireGuard dual-tunnel | same rig + inr2 endpoint | S3 bonded aggregate 394 down / 432 up Mbit/s; S4 underlay failover via WG endpoint roaming (no session reset); S5 unreachable-stall anti-pattern | `results/mt3000-wgbond.json` + raw failover logs, BONDING.md |
| `dual-uplink.toml` (physical, sqm) | sqm-scripts CAKE on cellular | same rig | load RTT avg 203.5→55.6 ms (p95 436.7→70.2) via `sqm-autotune`; raw capacity 30/80–158 Mbps | `results/mt3000-sqm-autotune.json`, `mt3000-cellular-fullspeed.json`, SQM-AUTOTUNE.md |
| `triple-uplink.toml` (as-rendered) | mwan3 + dl12345 | QEMU (3rd uplink = spare NIC, netifd `ifup` mid-run) | dynamic uplink discovery without reboot: wanc created at runtime, tracked, carried third-tier failover when wan+wanb down | scenario `dynamic_uplink` in both backend result files |
| `triple-uplink.toml` (as-rendered) | mwan4 | QEMU | renderer covered (unit + render determinism); runtime blocked by mwan4 defects above | render tests `tests/test_multiwan.py` |
| travel-router policy (`TRAVEL-ROUTER.md`) | mwan3 2.12.0 | GL-MT3000 + WiFi STA uplink (5 GHz) + USB-tether cellular, Ethernet absent | at rest the WiFi uplink carries 100% and a LAN client gets 298/164 Mbit/s through the box; WiFi uplink removed: policy moves to the USB tether at +32 s (the client leaves by a different public address); restored: back to WiFi at +75 s | `TRAVEL-ROUTER.md`, 2026-12-25 |

## Scenario C — quota exhaustion → policy switch (unit-tested)

`conwrt multiwan policy-auto` reads an uplink state JSON (produced by
`conwrt uplink status --json` or written manually) and picks the best
multi-WAN policy whose member uplinks are all eligible:

* both eligible → active policy (failover) unchanged
* wanb quota-exhausted (held) → switches to `wan_only`
* wan ineligible (fiber down) → switches to `wanb_only`
* all ineligible → keeps `failover` as safe default (no crash)

Unit-tested (`tests/test_multiwan.py::test_policy_auto_selection`);
live QEMU verification pending (needs the harness to produce a matching
uplink-state file, which is straightforward once the accounting collector
is deployed to a bench router).

## Unit-test coverage (`tests/test_multiwan.py`, 33 tests)

Model validation (names, limits, families, masks, collision gate),
deterministic/idempotent rendering for all three backends, runtime policy
switch shape, rollback script shape, status parsing (official mwan3,
dl12345 family-less headings, mwan4), `failback_hold_seconds` math
(effective `up`, render, hold-vs-user-up no-op), IPv6-only config
rendering, sqm rate math + ping parsing, bench bytes-spec parsing.

## Failback hold — verified live (QEMU, 2026-12-25)

* knob verified on the **tracker path** (the one that matters for
  gateway-up/Internet-down failback): with `failback_hold_seconds=60`
  (interval 5 → `up=12`), wanb returned to online **~64 s** after the
  fault cleared (expect ~60 s) vs ~30 s tracker-detect + default up=8.
* netifd `ifup` path bypasses the tracker up-threshold by design
  (hotplug starts mwan3track with a full score) — physical link-plug
  events recover immediately. The hold knob targets Internet-down
  recovery, not cable replug.

## Known untested / limitations (documented, not hidden)

* IPv6-only failure: no v6 uplink in the QEMU fixture; covered at the
  model/render level only.
* `udp_flow`: BusyBox `nc` lacks `-u` in the fixture image.
* mwan4 runtime: blocked upstream (RESEARCH.md); re-run harness at 0.2.x.
* Live TollGate install test: simulated nft-shape test passes on both
  backends; real-install pass is specced in PHYSICAL-TEST-PLAN.md.
* Cellular latency under load *without* SQM: severe (avg 203 ms); with
  CAKE: near-idle. Numbers above.

## Reproduce

```sh
# QEMU comparative runs (both backends, ~10 min each):
cd conwrt-bench
PYTHONPATH=tools python3 tools/multiwan/runner.py --backend mwan3 --install \
  --conwrt-scripts /path/to/conwrt/scripts --output results/mwan3.json
PYTHONPATH=tools python3 tools/multiwan/runner.py --backend mwan3-nft \
  --package mwan3-3.6.12-1_openwrt-25.12_x86_64.apk \
  --conwrt-scripts /path/to/conwrt/scripts --output results/mwan3-nft.json

# physical rig:
conwrt multiwan bench-endpoint --ip <endpoint> --open-firewall
conwrt multiwan bench --ip <router> --remote <endpoint> \
  --uplink wan=eth0 --uplink usbwan=usb0 --output /tmp/bench.json

# bufferbloat autotune:
conwrt multiwan sqm-autotune --ip <router> --iface usb0 --remote <endpoint> \
  --output /tmp/sqm-report.json
```
