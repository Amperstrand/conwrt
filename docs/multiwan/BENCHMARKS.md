# Multi-WAN comparative benchmarks (QEMU, 2026-12-24)

Environment: disposable OpenWrt **25.12.7 x86_64** VM (QEMU/KVM, 2 vCPU,
512 MB), three WAN uplinks via slirp (10.61.1/2/3.0/24, host gateways .2),
Conwrt renderer/CLI applying a dual-uplink config
(`wan` primary weight 3, `wanb` secondary metered weight 1, tracker
`interval=2, down=3, up=3`, `flush_conntrack=["ifdown"]`, sticky HTTPS on).
Fault injection and probes run *inside the guest*; the harness only reads
black-box probe logs, backend status and standard diagnostics. Results JSON
lives in `conwrt-bench` `tools/multiwan/results/`; this file summarizes.

Tracker settings: `interval=2, down=3` means the backend needs ~6 s of
failed probes before declaring an uplink offline (the "fast" end of the
5–10 s target). Physical link-down events converge faster because netifd
hotplug shortcuts the timer.

## Summary

Final authoritative runs (same fixture, same config, same probe settings;
full JSON in `conwrt-bench` `tools/multiwan/results/`):

| metric | official mwan3 2.12.0-r3 (88 KiB) | dl12345/mwan3 3.6.12-1 | mwan4 0.1.1-r4 |
|---|---|---|---|
| apply (renderer + restart) | 16.4 s | 11.9 s | 7.1 s — **did not qualify** |
| baseline probe p50 / p95 | 3.3 / 7.8 ms | 4.6 / 11.8 ms | n/a |
| baseline path | 100 % primary | 100 % primary | n/a |
| processes (RSS total) | 6 (~8.6 MB) | 4 (~6.2 MB) | n/a |
| link-down detection → convergence | 20 ms → 1.34 s | 20 ms → 1.30 s | n/a |
| Internet-down detection → convergence | 0.28 s → 6.75 s | 0.03 s → 6.44 s | n/a |
| probe loss during Internet-down | 15.6 % | 15.6 % | n/a |
| policy switch command | ~5.4–5.7 s | ~5.1–6.2 s | n/a |
| balanced path (3:1 weights) | 80/20 | 70.8/29.2 | n/a |
| `wanb_only` path | 100 % secondary | 100 % secondary | n/a |
| throughput (slirp-bound) | 112.9 / 88.9 Mbps | 108.9 / 55.2 Mbps | n/a |
| firewall / netifd reload | 0 probe loss | 0 probe loss | n/a |
| backend stop / start | 2.79 / 1.65 s | 1.93 / 3.13 s | n/a |
| reboot → service online | 33.4 s, 3 uplinks online | 33.0 s, 3 uplinks online | n/a |
| dynamic 3rd uplink detected | yes (3rd-tier conv 4.03 s) | yes (3rd-tier conv 2.72 s) | n/a |
| TollGate-sim unpaid / paid / during-outage | reject / 200 / 200 | reject / 200 / 200 | n/a |
| TollGate-sim table survives backend restart + fw4 reload | yes | yes | n/a |
| harness verdict | **qualified** | **qualified** | **not qualified** |

The full per-scenario JSON files are authoritative; the table above is
generated from them (regenerate with the command below). `udp_flow` is
recorded as `skipped` with an explicit reason: BusyBox `nc` in this image
has no `-u` applet, so a UDP datagram probe was not possible without adding
a package — noted as a fixture limit, not a backend result.

```sh
python3 tools/multiwan/summarize.py \
  tools/multiwan/results/mwan3-2.12.0.json \
  tools/multiwan/results/mwan3-nft-3.6.12.json \
  tools/multiwan/results/mwan4-0.1.1-r4.json \
  --output tools/multiwan/results/summary.json \
  --markdown tools/multiwan/results/summary.md
```

### What "detection" and "convergence" mean here

* detection = first client-visible probe failure after the fault is
  injected (for Internet-down this is immediate — the packets are dropped —
  while the *backend* declares the uplink offline ~6 s later, visible in the
  recorded `status_events`).
* convergence = first successful probe afterwards, i.e. detection + tracker
  decision + mark/route switch. Both backends land at ~6.4–6.8 s with
  `interval=2, down=3`, inside the 5–10 s target; `interval=5, down=3`
  (~15 s) remains the conservative production example.
* link-down convergence is ~1.3 s for both because netifd hotplug shortcuts
  the tracker timer.

## What the scenarios measure

* `failover_link_down` — physical link loss (`ip link set eth1 down`):
  detection = first probe failure after the fault; convergence = first
  successful probe afterwards (route/mark switch included).
* `failover_internet_down` — gateway up, Internet down (nft postrouting
  drop on the primary device *after NAT*, so a failover that reroutes to
  the backup uplink is not swallowed by the fault rule itself; tracker
  probes bound to the dead device are dropped). This is the tracker-driven
  path and the honest 5–10 s measurement.
* `flap`, `loss`, `dns_failure`, `simultaneous_failure`,
  `existing_tcp_flow`, `udp_flow`, `policy_matrix`, `dynamic_uplink`,
  `tollgate_sim`, `reloads`, `backend_stop_start`, `throughput`, `reboot`
  — see `conwrt-bench/tools/multiwan/runner.py` for the exact scenario
  bodies; each JSON file records the raw probe tail, backend status events
  and warnings.

## Known fixture limits (documented, not hidden)

* No IPv6 uplink is configured on the VM, so the IPv6-only failure path is
  covered at the model/render level (`tests/test_multiwan.py::...ipv6_only`)
  and not exercised at runtime. IPv4-only failure is covered by both
  failover scenarios.
* Router-originated traffic (the probe runs on the router itself) is the
  strictest failover case: mwan3's OUTPUT chain reroutes after the kernel
  has already bound the source address; fw4 masquerade fixes the source on
  the new egress. The harness measures exactly this behavior.
* `throughput` numbers are QEMU/slirp-bound; they are comparable across
  backends on the same fixture but are not internet-grade throughput.
* The first mwan3 run (before the harness fixes: postrouting fault hook,
  conntrack reply-path attribution, scenario-name mapping) is superseded;
  current JSON files are authoritative.

## How to reproduce

```sh
cd conwrt-bench
PYTHONPATH=tools python3 tools/multiwan/runner.py \
  --backend mwan3 --install \
  --conwrt-scripts /path/to/conwrt/scripts \
  --output tools/multiwan/results/mwan3-2.12.0.json
PYTHONPATH=tools python3 tools/multiwan/runner.py \
  --backend mwan3-nft \
  --package /path/to/mwan3-3.6.12-1_openwrt-25.12_x86_64.apk \
  --conwrt-scripts /path/to/conwrt/scripts \
  --output tools/multiwan/results/mwan3-nft-3.6.12.json
```

Requires KVM/QEMU, `sudo losetup` for the one-time image prep and outbound
internet for the OpenWrt image + package downloads.
