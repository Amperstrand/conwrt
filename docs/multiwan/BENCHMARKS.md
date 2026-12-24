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

Backends compared on identical fixtures:

| backend | package | apply | probe p50/p95 | link-down detect/conv | Internet-down detect/conv | processes | RSS |
|---|---|---|---|---|---|---|---|
| official mwan3 | feed 2.12.0-r3 (88 KiB) | see JSON | see JSON | see JSON | see JSON | 6 | ~8.6 MB |
| dl12345/mwan3 | release APK 3.6.12-1 | see JSON | see JSON | see JSON | see JSON | see JSON | see JSON |
| mwan4 0.1.1-r4 | MOSSDeF APK | apply rc=0 but **did not qualify** (no interface rules) | n/a | n/a | n/a | n/a | n/a |

The authoritative numbers are the JSON files; `tools/multiwan/summarize.py`
regenerates the table above from them. They are intentionally not
hand-copied into this file to avoid drift — run:

```sh
python3 tools/multiwan/summarize.py \
  tools/multiwan/results/mwan3-2.12.0.json \
  tools/multiwan/results/mwan3-nft-3.6.12.json \
  --output tools/multiwan/results/summary.json \
  --markdown tools/multiwan/results/summary.md
```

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
