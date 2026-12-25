# Multi-WAN bonding & failover/switch strategies (MT3000 + WireGuard, 2026-12-24)

Owner-directed follow-up to ADR-0016: explore **bonding** (aggregate
capacity across uplinks) and compare **failover/switch strategies**, using
two WireGuard tunnels from the router to one remote host. Numbers were
measured live on the bench (GL-MT3000, fiber WAN + USB-tether cellular;
results JSON in conwrt-bench `tools/multiwan/results/mt3000-wgbond*.json`).
No MPTCP/bonding-daemon software is adopted — this is ordinary WireGuard +
policy routing, i.e. exactly the substrate a future MPTCP layer would sit
on (see `FUTURE-MULTIPATH.md`).

## Topology

```
MT3000 ── wg0 (inner 10.99.100.2/30) ── UDP :51920 ──[fiber wan]──► inr2 10.99.100.1
MT3000 ── wg1 (inner 10.99.100.6/30) ── UDP :51921 ──[cell usbwan]─► inr2 10.99.100.5
```

* Outer-path pinning: mwan3 rules on `dest_ip <server> dest_port 51920/51921
  proto udp` → `wan_only` / `usb_only`. This is the SAME renderer, the same
  `conwrt multiwan` model — the tunnels are just two more consumers of
  policy routing.
* Per-flow bonding on the inner side: `ip rule` per inner source
  (`from 10.99.100.2 lookup 250` → wg0, `from 10.99.100.6 lookup 251` →
  wg1) so applications pin flows per tunnel by binding the inner source;
  the default (unbound) inner route is an ECMP nexthop across both.
* Server: two WireGuard interfaces (51920/51921), two iperf3 servers
  (5301/5302) bound to the inner address. Port choice matters: the box
  already ran WireGuard on 51820/51821 — pick free ports.

## Strategy comparison (measured)

| # | Strategy | Mechanism | Measured behavior |
|---|---|---|---|
| S1 | `hot_standby` direct (ADR-0016 default) | mwan3 metric-ordered policy | 100% fiber until failure; failover 2.1–3.8 s; **existing sessions reset** (conntrack flush on ifdown) |
| S2 | `balanced` direct | mwan3 weighted per-flow | per-flow split (80/20, 70/29 in QEMU; ~60/40 live); p95 degrades because half the flows ride cellular; **no single flow gets faster** |
| S3 | Dual-tunnel **bonded** (this note) | per-flow pinning across wg0+wg1 | download **394 Mbit/s aggregate** (314 fiber-tunnel + 80 cell-tunnel); upload **432 Mbit/s** (399 + 33). Aggregate = fiber + cellular simultaneously |
| S4 | Bonded + **underlay failover** | pin policies with `last_resort=default` + `flush_conntrack=ifdown` on wan | kill fiber underlay mid-download: **inner sessions do not reset**. The wg0 outer flow re-classifies over cellular (main-table default), the server sees WireGuard endpoint roaming (observed peer endpoint move to the cellular CGNAT address), traffic continues at cellular capacity; recovery tails behind the wan tracker's `up` threshold (~40 s at interval=5/up=8 before the policy re-prefers fiber) |
| S5 | Tunnel-only failover (last_resort=unreachable, mwan3 default) | pin policy without `last_resort=default` | outer flow marked unreachable when wan offline → tunnel **stalls** for the outage; NOT suitable for pin policies that should degrade gracefully |

### The two settings that make S4 work (and why)

1. **Pin policies must set `last_resort=default`.** mwan3 treats a policy
   without the option as `unreachable` when its member is offline — the
   default value is not "default table", it is "fail closed". With
   `last_resort=default` the outer flow falls through to the main table
   (the surviving uplink) instead of dying.
2. **`flush_conntrack=ifdown` on the failing uplink.** The outer UDP
   5-tuple carries the old connmark; without the flush, the persistent
   WireGuard socket keeps sending marked packets into the unreachable
   backstop. The flush lets the next outer packet re-classify under the
   post-failure policy set.

WireGuard does the rest: the peer endpoint roams when packets arrive from
the new source, and the inner tuples never change — which is why the
bonded sessions survive.

### ECMP caveat

Kernel ECMP (`ip route replace <inner-host> nexthop dev wg0 weight 1
nexthop dev wg1 weight 1`) hashed L3-only on this router even with
`fib_multipath_hash_policy=1` (all 8 iperf3 flows landed on one tunnel).
The deterministic pattern is per-inner-source `ip rule` tables + source
binding, which is also easier to reason about and mirrors the mwan3
mental model. Keep ECMP only as the unbound-flow fallback.

## CLI: `conwrt multiwan bond`

The recipe below is productised as a subcommand:

```sh
# setup (generates keys on the router if not supplied):
conwrt multiwan bond setup \
  --ip <router-ip> --srv-ip <endpoint-ip> --srv-pub <endpoint-wg-pubkey>

# status (JSON: tunnel state, handshake ages, rx/tx bytes, mwan3 rule presence):
conwrt multiwan bond status --ip <router-ip>

# concurrent iperf3 measure (down + up, per-tunnel breakdown):
conwrt multiwan bond measure --ip <router-ip> --seconds 5 --parallel 4

# teardown (restores ADR-0016 production state):
conwrt multiwan bond teardown --ip <router-ip>
```

`setup` generates WireGuard key pairs on the router if `--wg0-key`/`--wg1-key`
are not supplied; it also writes the mwan3 pin rules, sets
`last_resort=default` on the pin policies, and adds `flush_conntrack=ifdown`
— the two S4 requirements documented below. Every value is read back after
the UCI commit.

`measure` runs two concurrent iperf3 sessions (one per tunnel, bound to the
tunnel's inner source IP) and reports per-tunnel + aggregate Mbit/s. The
remote host needs iperf3 servers on both ports (default 5301/5302) — use
conwrt-bench `tools/multiwan/physical/wgbond-server.sh` to set them up.

## Operational recipe (router side)

```sh
# tunnels (keys: one server pair, one pair per tunnel; server config:
# conwrt-bench tools/multiwan/physical/wgbond-server.sh)
wg set wg0 private-key /tmp/wg0.key peer $SRV_PUB \
    endpoint $SRV_IP:51920 allowed-ips 10.99.100.1/32 persistent-keepalive 15
ip addr add 10.99.100.2/30 dev wg0; ip link set wg0 up
# ... wg1 analog with :51921 / 10.99.100.6/30 ...

# outer-path pinning via the same mwan3 model conwrt already renders:
uci set mwan3.wg_udp_a=rule            # dest_port 51920 proto udp -> wan_only
uci set mwan3.wg_udp_b=rule            # dest_port 51921 proto udp -> usb_only
uci reorder mwan3.wg_udp_a=0; uci reorder mwan3.wg_udp_b=1
uci set mwan3.wan_only.last_resort='default'     # S4, see above
uci add_list mwan3.wan.flush_conntrack='ifdown'  # S4, see above
uci commit mwan3

# per-flow pinning on the inner side
ip rule add from 10.99.100.2 lookup 250 priority 900
ip rule add from 10.99.100.6 lookup 251 priority 901
ip route add 10.99.100.1 dev wg0 table 250
ip route add 10.99.100.1 dev wg1 table 251
```

Teardown is the mirror image (delete the two mwan3 rules, the inner
rules/tables, the tunnel links, and the `last_resort`/`flush_conntrack`
changes). The bench session restored the router to the ADR-0016 production
state (`hot_standby`, both uplinks online) after the experiments.

## Why this matters for Conwrt

* Bonding is a **policy consumer**, not a new subsystem: the tunnel pins
  are ordinary mwan3 rules, renderable by `conwrt multiwan` from the same
  logical model (a `Policy` whose members are the two "uplinks" the outer
  rules select). A future `conwrt multiwan bond` command would generate
  exactly the recipe above plus the WireGuard setup — the campaign's
  backend-neutral design extends to it without a new framework.
* The measured matrix answers the "which strategy when" question:
  S1 for metered-cellular safety, S3 for capacity, S4 for capacity + no
  session loss during single-uplink failures, S5 only when a closed door
  is the intent.
