# Physical multi-WAN bench tooling (`conwrt multiwan bench-*`)

Two commands turn "the other end" plus a router into a repeatable physical
test:

1. `bench-endpoint` — provisions a dependency-free HTTP(+UDP) test endpoint
   on any Linux host (a VPS works) over SSH: uploads
   `scripts/multiwan/remote_endpoint.py`, runs it detached with a pidfile,
   optionally opens the port with `ufw`, and verifies `/probe`.
2. `bench` — runs the ping / HTTP / throughput / policy-matrix / failover
   matrix **on the router** over SSH, attributing traffic per uplink by
   source-bound requests and conntrack marks, and writes one JSON file.

## 1. Remote endpoint

```sh
conwrt multiwan bench-endpoint \
  --ip <remote-host> --port <ssh-port> --ssh-key <key> \
  --http-port 18080 --udp-port 18081 --open-firewall
```

* `--open-firewall` runs `ufw allow <port>` when ufw exists; on hosts with a
  different firewall, open the port yourself.
* Stop it with `--stop`.

The endpoint serves:

| path | purpose |
|---|---|
| `GET /probe` | fast 200 reply for probe loops and failover timing |
| `GET /bulk?bytes=N` | bulk transfer for throughput tests |
| `GET /slow?chunks=C&interval=S` | slow stream for existing-flow tests |
| UDP `--udp-port` | datagram echo (sequences appended to `/var/log/multiwan-udp.log`) |

## 2. Router benchmark

```sh
conwrt multiwan bench \
  --ip <router-ip> [--port <ssh-port>] [--ssh-key <key>] \
  --backend mwan3 \
  --remote <endpoint-ip> --http-port 18080 \
  --uplink wan=eth0 --uplink wanb=usb0 --primary wan \
  --marks wan=0x100,wanb=0x200 \
  --matrix-policies hot_standby balanced wan_only wanb_only \
  --failover-policies hot_standby balanced \
  --bytes "wan=up:200M+down:200M,wanb=up:8M+down:8M" \
  --ping-count 50 --http-count 20 --parallel 16 --matrix-requests 40 \
  --output /tmp/multiwan-bench.json
```

What it measures, per uplink:

* `ping_64` / `ping_1200` — loss + RTT min/avg/max, source-bound to the
  uplink's own address so the mark/policy layer cannot redirect the probes.
* `http_seq` — sequential new-connection latency (p50/p95/max).
* `http_parallel` — one request per worker in parallel (`--parallel`),
  wall time + per-request times.
* `iperf_up` / `iperf_down` — TCP throughput against the endpoint's iperf3
  server (`--iperf-port`, default 5201). `--bytes` caps the bitrate per
  uplink and direction; **use small caps on metered/cellular uplinks**
  (the defaults cap the secondary at 8 Mbit/s for 4 s ≈ 4 MB per direction).

Then, by policy (`--matrix-policies`):

* a 40-request default-policy burst attributed by conntrack marks
  (`marks_percent` — this is the per-flow distribution, e.g. ~75/25 for
  weights 3:1, ~50/50 for hot-standby-when-degraded, 100/0 for `_only`).

Then, for each policy in `--failover-policies`:

* probe loop (2 Hz) → `ifdown <primary>` → detection/convergence →
  `ifup` → 12 s settle → 20-request burst showing the post-restore
  distribution (failback check).

Finally a `balanced_aggregate` scenario: burst + two parallel bulk streams,
reporting aggregate Mbit/s and the mark split, then the original policy is
restored and both uplinks are verified online.

Output JSON shape:

```json
{
  "started_at": "...", "router": "...", "remote": "...",
  "uplinks": {"wan": {"iface": "eth0", "src_ip": "..."}, ...},
  "marks": {"wan": 256, "wanb": 512},
  "scenarios": {
    "uplink_wan": {"ping_64": {...}, "http_seq": {...}, "iperf_up": {...}, ...},
    "policy_matrix": {"hot_standby": {"burst": {"marks_percent": {...}}}, ...},
    "failover_hot_standby": {"convergence_ms": ..., "failback_burst": {...}},
    "balanced_aggregate": {"bulk_two_streams": {"aggregate_mbps": ...}},
    "restore": {"all_uplinks_online": true}
  },
  "restored_policy": "hot_standby"
}
```

## Safety notes

* The bench **restarts the backend service** on every policy switch
  (~5 s). Verify the management path first; if the router is your own
  uplink, know that `ifdown <primary>` will fail your own traffic over to
  the backup for the outage window.
* The final state is the `--policy` value (default `hot_standby`) with both
  uplinks online; `restore.all_uplinks_online` in the JSON is the check.
* Metered uplinks: keep `--bytes` caps small, use `--iperf-seconds 4`,
  and prefer ping/HTTP for day-to-day checks. `ping` + `/probe` traffic is
  negligible; the bulk scenarios are the only meaningful byte spend.
* Species-level rule: bench results with real unit IPs/MACs belong in the
  private bench repo (`conwrt-bench`), never in this public repo.
