# ADR 0016: multi-WAN routing backend for Conwrt

Status: proposed
Date: 2026-12-24
Scope: routing mechanics under `conwrt multiwan`; policy/accounting stay in
Conwrt (`scripts/multiwan/`, `crates/conwrt-uplink`).

## Context

Conwrt wants multi-WAN connectivity policy without owning packet routing.
This ADR records the backend choice, the evidence behind it and the
reconsideration triggers. The black-box evidence and per-scenario numbers
live in conwrt-bench (`tools/multiwan/results/`, summarized in
`docs/multiwan/BENCHMARKS.md`); source-level findings are in
`docs/multiwan/RESEARCH.md`.

## Decision

* **Production today:** `dl12345/mwan3` 3.6.12 (`backend = "mwan3-nft"`).
* **Fallback / conservative default:** official OpenWrt feed `mwan3`
  2.12.0-r3 (`backend = "mwan3"`).
* **Long term:** the same `dl12345/mwan3` line (3.7 beta is already the
  continuation), with `mossdef-org/mwan4` as the *watch* candidate once it
  is functionally complete.
* **Not adopted now:** `mwan4` 0.1.1-r4 (fails to install its interface
  rules; see below), feckert/mwan4 (prior art only), custom Conwrt
  nftables routing (duplicates upstream).

The decision criteria and weights were fixed before implementation:
reliability 35 %, maintainability/upstream 25 %, failover/control-plane
performance 20 %, integration/modernity 15 %, footprint 5 %.

## Why (with evidence)

### Reliability and correctness (35 %)

* Only the two mwan3 variants completed the black-box harness end-to-end.
  Official mwan3 and dl12345/mwan3 both passed: apply, baseline, link-down
  failover, gateway-up/Internet-down failover, flap, loss, DNS outage,
  simultaneous failure, existing/new TCP behavior, policy matrix, dynamic
  third uplink, TollGate-sim coexistence, firewall/netifd reloads, backend
  stop/start and reboot (full numbers in `BENCHMARKS.md`).
* `mwan4` 0.1.1-r4 did **not** qualify: `mwan4 status` reports no
  interfaces/strategies and no interface `ip rules` after a successful
  apply; patching the first defect (`foreach_family` callback) exposes a
  second (`delete_iface_rules_family` referenced before declaration), after
  which the strategy chain marks every uplink with the default mask. A
  backend that cannot install its per-interface rules in its own smoke test
  cannot be production.
* Both qualified backends use the same UCI schema, so the failure mode that
  matters most (configuration shape) is shared and already unit-tested in
  `tests/test_multiwan.py`.

### Maintainability and upstream prospects (25 %)

* Official feed: the safest source, maintainer Florian Eckert, but the
  nftables migration that would remove the iptables-nft shim is not in the
  feed (`openwrt/packages#16818` still lists mwan3 as "only via
  iptables-nft"; PR #17940 that merged 2.11 was the compat fix, not the
  nft port).
* dl12345/mwan3: active single-maintainer branch with dated releases
  (3.6.12 on 2026-08-09, 3.7 beta on 2026-08-11), per-release/per-arch
  APKs, a 4k-line internals reference, hardened trackers (3.1.1+ release
  notes: flock against ghost trackers, graceful sockopt errors, event
  ordering) and a clear migration story (`PKG_VERSION` scheme documented to
  shadow the feed version). The cost is that it is not merged upstream yet;
  adopting it means pinning a release artifact until that happens.
* Conwrt deliberately renders *both* backends from one logical model, so
  switching between feed and dl12345 is a config field, not a code change.

### Failover and control-plane performance (20 %)

Measured on the QEMU fixture (`BENCHMARKS.md`):

* link-down failover converges in ~1–2 s for both backends because netifd
  hotplug shortcuts the tracker timer;
* gateway-up/Internet-down failover (tracker-driven) converges well inside
  the 5–10 s target with `interval=2, down=3` (detection ≈ 6 s of lost
  probes, convergence adds <1 s);
* failback after restore is tracker-driven and lands in the same window;
* repeated events (flap, reloads, backend restart, reboot) reconstruct
  state from UCI without stale rules.

### Integration and modernity (15 %)

* dl12345/mwan3: one native `table inet mwan3`, ucode/`ucode-mod-rtnl`
  route monitor (no per-route `ip` subprocess churn), C helpers for
  conntrack flush, atomic non-destructive reload documented in the
  internals guide. This is the modern shape Conwrt wants without forking.
* Official mwan3: iptables-nft compat table (`table ip mangle`), shell
  rtmon; some modernization (sockopt_wrap preload, flush_conntrack
  migration) already merged.
* mwan4: the most modern architecture on paper (ucode + fw4-integrated
  nftables + rpcd) — which is why it stays on the watch list.

### Footprint (5 %)

* Feed mwan3: 88 KiB installed, but drags iptables/ipset/conntrack compat.
* dl12345 APK: comparable size with ip-full + libnetfilter-conntrack +
  kmod-nft-core + nftables-json + ucode modules. Not the binding constraint
  on GL-MT3000-class hardware; pbr remains the low-flash path (NR7101).

## Risks and mitigations

| Risk | Mitigation |
|---|---|
| dl12345 is not in the official feed | pin the release APK in `package-info`; keep `backend = "mwan3"` (feed) as a one-line fallback; revisit when the nft port is upstreamed |
| single maintainer bus factor | the UCI schema is shared with the feed backend; Conwrt's renderer + tests make a switch cheap |
| 5–10 s failover at `interval=2, down=3` costs more probe traffic | the same knobs are the upstream defaults minus interval; `interval=5, down=3` (≈15 s) remains the conservative config and is what the production example ships |
| mwan4 becomes good quickly | harness is backend-neutral; the ADR revisit trigger is "mwan4 ≥0.2 passes the full harness"; renderer for mwan4 already exists |
| TollGate authorization | mark masks are disjoint by construction and verified in the harness; see `TOLLGATE-COMPATIBILITY.md` |

## Reconsideration triggers

* mwan4 ships a release that passes the full harness (including the
  TollGate-sim and reboot scenarios) — switch long-term backend.
* dl12345/mwan3 stops receiving releases or breaks on a new OpenWrt release
  — fall back to the feed backend while evaluating.
* The official feed merges a native nftables mwan3 — prefer the feed
  package and drop the external pin.
* A workload appears that genuinely needs multipath/bonding — that is a
  different backend conversation (`FUTURE-MULTIPATH.md`), not a reason to
  abandon this one.

## Consequences

* `conwrt multiwan` is the only supported way to configure multi-WAN; the
  old typed `mwan3` use case is deprecated (see
  `docs/multiwan/REDUNDANT-FUNCTIONALITY.md`).
* Devices flash the pinned dl12345 APK (or the feed package as fallback);
  package pins live in `scripts/multiwan/cli.py` (`PACKAGE_INFO`) and are
  documented in `docs/multiwan/README.md`.
* The mark mask stays `0x3F00` by default and is documented as reserved;
  TollGate/NDS keeps bits `0x00030000`.
* The harness becomes the acceptance gate for any backend change.

## Alternatives considered

* **Official feed mwan3 only** — safest supply chain, but keeps the
  iptables-nft shim and misses the atomic reload/netlink improvements; kept
  as the fallback backend instead.
* **mwan4 now** — most modern architecture, but 0.1.1-r4 fails to install
  interface rules; revisit after upstream fixes (renderer already exists).
* **Build Conwrt-native nftables routing** — rejected: duplicates upstream,
  adds permanent custom code, worse maintainability.

## Open questions

* Will the dl12345 nft port be merged into the official feed? If yes, the
  pin disappears and `backend = "mwan3"` becomes the same code.
* When does mwan4 ship a functionally complete release? Re-run the harness;
  no code change should be needed beyond bumping the package pin.

## What Conwrt does NOT maintain

No fork of mwan3/mwan4, no custom nftables routing, no custom health
tracking, no custom connmark logic. Conwrt code added: one backend-neutral
model + renderers (`scripts/multiwan/`), one CLI command, tests, docs.
Everything else is upstream.
