# Optimization & next steps — research synthesis (2026-12-24)

Sources: OpenWrt wiki pages for mwan3/mwan3-nft/mwan4, the openwrt-devel
mailing-list thread "mwan3, mwan4, and the next steps" (Florian Eckert,
2025-11-17), the dl12345/mwan3 internals documentation (via zread), forum
threads on the nftables port and conntrack-flush practice, plus our own
QEMU + physical measurements. External content is treated as research data;
nothing here has been posted upstream.

## What the upstream ecosystem says

* **The nftables port is now documented upstream.** The OpenWrt wiki has a
  dedicated "mwan3 (nftables unofficial)" page with the same UCI schema
  (defaults: `timeout 4`, `interval 10`, `down 5`, `up 5`, sticky
  `timeout 600`). It states 25.12+ is required — matching our fixture.
  Conwrt's renderer already targets this schema, so the documentation path
  and ours agree.
* **The official maintainer has blessed modernization in this direction.**
  In the Nov 2025 openwrt-devel thread, Florian Eckert (official mwan3
  maintainer) explicitly OKs: a ucode service replacing the rpcd interface,
  state in the service (not files), rtmon/trackers managed by the service,
  and nftables via the fw4 include framework — while keeping the same
  configuration scheme and coordinating on ucode-vs-C. feckert/mwan4 is
  described (by a third party) as a skeleton with only C ping implemented.
  This is exactly the dl12345/mwan3 direction; it strengthens our
  dl12345-first choice and defines the eventual upstream landing path.
* **mwan4 status unchanged:** the wiki still says "very early development,
  no stable release". Our harness verdict (0.1.1-r4 not qualified) stays.
* **Conntrack-flush best practice converged:** the community pattern (and
  dl12345's implementation) is a *selective* flush by mwan3 mark on
  ifdown/disconnected (mwan3ct / `conntrack -D --mark VAL/MASK`), not the
  legacy global `flush_conntrack` write. Our renderer keeps
  `flush_conntrack` backend-validated and the harness exercises the
  behavior; the default we ship (`["ifdown"]`) matches the pattern for the
  feed backend, while dl12345 does the selective flush regardless.
* **fw4 reload interplay is a solved (but sharp) edge:** dl12345 documents
  that `fw4 reload` atomically flushes and rebuilds `inet fw4`, which
  annihilates mwan3 chains, and implements recovery (rebuild iface chains
  for UP interfaces, policies, user rules; dnsmasq SIGHUP). Our QEMU
  `reloads` scenario showed 0 probe loss across `firewall reload` and
  `network reload` for both backends, and the physical MT3000 run measured
  104 probes with 0 failures across a live `firewall reload`.
* **nft-specific gotchas worth remembering** (from the dl12345 porting
  notes): never use `vmap` for sticky lookups; `interval`+`auto-merge` on
  address sets; all dynamic nft ops go through a batch-commit model; the
  ideal connmark update preserves non-mwan3 bits — which is the same
  mask-discipline TollGate compatibility relies on.

## Tuning guidance (validated numbers where we have them)

| Knob | Guidance |
|---|---|
| `interval` / `down` | `2/3` ≈ 6 s Internet-down detection + <1 s routing convergence (validated on both backends). Wiki defaults `10/5` ≈ 50 s — too slow for our use. For flaky cellular, prefer raising `down` (5) over raising `interval`, so detection stays fast but transient blips don't flap. |
| `up` | Failback hysteresis. MT3000 ships `up=8` (~40 s at interval 5) — a good "don't bounce back too fast" default for cellular. Our fast fixtures use `3`. |
| `timeout` | Keep 2–4 s. Cellular RTT spikes to 150–300 ms; 2 s still leaves ample headroom. |
| `sticky timeout` | 600 s default is fine; sticky only affects NEW connections whose connmark is unset — established flows follow connmark. |
| `flush_conntrack` | `["ifdown"]` for the feed backend; dl12345's selective flush makes this moot but harmless. |
| Health probes | Source-bound (SO_BINDTODEVICE) — both backends do this via sockopt wrapper; never probe through the policy layer. |
| Failback delay | To hold cellular for N minutes after wan recovers, raise `up` (or add an mwan3.user script); don't lower `interval`. |

## Physical results that inform the defaults

(Numbers from the MT3000 + inr2 bench, 2026-12-24; full JSON in
conwrt-bench `tools/multiwan/results/`.)

* Per-uplink honesty check: baselines must be measured under the uplink's
  own `_only` policy — source-binding alone does not pin the route when a
  faster default exists (our first run measured the fiber path twice).
* Fiber uplink: ping 36.1 ms avg (64 B), HTTP p50 73 ms, iperf ~500/140+
  Mbps (capped runs). Cellular: ping 41–51 ms avg with 150–300 ms spikes,
  HTTP p50 113 ms, iperf ~20/59 Mbps.
* `hot_standby`: 100 % wan (matrix burst; ~13 % delta is background
  tracker marks), p95 74 ms; failover converges 2.1–3.8 s after
  `ifdown` (netifd hotplug shortcut), failback burst returns ~89–95 % wan.
* `balanced` (50/50): per-flow split 39–61 % across runs (sample noise +
  tracker marks), p50 82–94 ms, p95 139–270 ms — half the flows ride
  cellular and drag the tail. Six concurrent iperf3 flows under balanced
  summed 414 Mbps (marks split ~55/45): per-flow balancing spreads flows;
  it does not make any single flow faster.
* `wan_only` / `usb_only`: clean 100 % attribution, p95 74 ms / 1.25 s
  (cellular retransmit spikes).
* Live `firewall reload` on the physical router: 104 probes, 0 failures.

## Candidate work queue (not yet done)

1. **Bench ergonomics:** `--skip-baselines`, `--matrix-only`, `--sticky`
   toggles; mark-delta baseline subtraction to remove tracker noise
   (documented above); optional markdown summary output.
2. **TollGate live test:** install tollgate-module-basic-go on the bench
   MT3000 and re-run the paid/unpaid + failover matrix for real (the
   simulated nft-shape test already passes on both backends).
3. **Nightly QEMU regression:** wire `tools/multiwan/runner.py` for the two
   qualified backends into a scheduled bench job; alert on scenario
   regressions (failover convergence, TollGate-sim enforcement).
4. **mwan4 watch:** re-run the harness on each new mwan4 release; the
   trigger stays "0.2.x passes the full harness".
5. **Upstream tracking:** watch the openwrt-devel thread for the ucode
   service + fw4-include modernization landing in the official feed; when
   it does, the external dl12345 pin can be dropped and
   `backend = "mwan3"` becomes the same code.
6. **Failback policy knob:** evaluate an explicit `failback_hold` concept in
   Conwrt policy (raise `up` for metered uplinks after recovery) instead of
   ad-hoc `mwan3.user` scripts.
7. **Uplink Resource integration:** wire `conwrt-uplink` accounting into
   `conwrt multiwan policy` so quota/metered economics select the active
   policy automatically (the PR #1408 crate already has the policy engine).
