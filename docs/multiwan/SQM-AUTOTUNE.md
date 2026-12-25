# SQM autotune — kill uplink bufferbloat with measured CAKE rates

`conwrt multiwan sqm-autotune` turns the "is my uplink bloated?" question
into numbers and fixes it in one pass:

1. measures **idle RTT** and **RTT under bidirectional load** (1 pps ping
   while 4-stream iperf3 up+down runs against the bench endpoint);
2. probes the uplink's **raw TCP capacity** (iperf3, 4 streams, both
   directions);
3. computes CAKE rates at a conservative fraction (default **80 %**) with
   floors, writes the UCI `sqm` instance for the uplink device, enables
   and starts `sqm-scripts`, and verifies the `cake` qdisc actually took
   over the device;
4. re-measures under load and prints a before/after report (JSON with
   `--json`, written to `--output`).

Every value is read back before the service starts (download/upload via
`uci get`), and the qdisc is verified on the device — the same
commit-gates the rest of conwrt uses.

## Why (measured, MT3000 cellular uplink, 2026-12-24)

Unshaped cellular (USB-tethered phone, USB `usb0`):

| metric | before CAKE | after CAKE (50 M/5.5 M) |
|---|---|---|
| RTT under load, avg | **203.5 ms** | **55.6 ms** |
| RTT under load, p50 | 159.7 ms | 57.0 ms |
| RTT under load, p95 | **436.7 ms** | **70.2 ms** |
| idle RTT | ~45 ms | ~45 ms |

The load latency lands within ~10–25 ms of idle — bufferbloat effectively
gone — while the shaped 4-stream throughput still fills the rates CAKE was
given (≈50 Mbps down / ≈4.8 Mbps up in the verification pass). Raw
capacity of that radio: ~30 Mbit/s up / 80–158 Mbit/s down (single vs
4 streams), so the autotuned 80 % rates sit safely below.

## DSCP-aware CAKE (diffserv presets)

By default CAKE runs in `besteffort` mode — one tin, DSCP marks ignored.
For links that carry mixed traffic (voice/video + bulk), the `--diffserv`
flag switches CAKE into multi-tin mode:

```sh
conwrt multiwan sqm-autotune ... --diffserv diffserv4
```

* `diffserv3` — 3 tins (Bulk / Best Effort / Voice); good for
  general-purpose uplinks.
* `diffserv4` — 4 tins (Bulk / Best Effort / Video / Voice); use when the
  uplink carries recognisable video-conferencing or real-time traffic.
* `off` (default) — `besteffort`; DSCP marks ignored, all traffic in one
  tin.

Implementation: writes `eqdisc_opts='diffservN'` and
`iqdisc_opts='diffservN wash'` into the UCI `sqm` instance. The
`piece_of_cake.qos` script appends these after the hardcoded `besteffort`
keyword; tc's CAKE parser takes the last diffserv-mode keyword, so
`diffservN` wins. Verified live: `tc qdisc show` reports `diffserv4
triple-isolate` after applying with `--diffserv diffserv4`.

## Usage

```sh
# provision the remote endpoint once (iperf3 + probe):
conwrt multiwan bench-endpoint --ip <endpoint-host> --open-firewall

# fit + apply + verify (one command):
conwrt multiwan sqm-autotune \
  --ip <router-ip> --iface usb0 \
  --remote <endpoint-ip> \
  --output /tmp/sqm-report.json
```

Rollback restores the exact pre-autotune `sqm` config (exported to
`/etc/conwrt/sqm-autotune.bak` before the first apply):

```sh
conwrt multiwan sqm-autotune --ip <router-ip> --iface usb0 \
  --remote <endpoint-ip> --rollback
```

Guards:

* if the device is already CAKE-shaped, the command refuses to re-fit
  (probing the shaped rate would compound the cap downward); use
  `--rollback` first, or `--force` if you know what you're doing.
* `sqm-scripts` + `kmod-sched-cake` must be installed on the router
  (`apk add sqm-scripts kmod-sched-cake` on 25.12; the package pulls `tc`).

## What to expect on cellular

* The **uplink** is the usual bloat source; CAKE on the router's egress
  fixes that half completely.
* The **downlink** queue lives in the carrier's radio — the ingress
  shaper (sqm's `download` rate via IFB) absorbs most of it; remaining
  jitter is radio scheduling (band cell utilization), not fixable from
  the router.
* Re-run the autotune after big radio changes (band reselect, congestion);
  rates track measured capacity, not guesses. Don't stack runs: the
  already-shaped guard exists exactly because autotune measures the
  *shaped* rate when CAKE is active.

## Tests

`tests/test_multiwan.py::test_sqm_rates_and_parsing` covers the rate math
(80 % fraction, floors, None capacity) and the ping/timeout parsing.
