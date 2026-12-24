# Prior-art evaluation — uplink resource management

> Mission §3: what exists, what we reuse, what we adapt, what we merely
> document. Evaluated 2026-12-23 against the mission requirements.

## Summary table

| Prior art | Verdict | What we take |
|---|---|---|
| **NetworkManager** metered property (`connection.metered`) | **reuse the concept, document the mapping** | The tri-state (yes/no/unknown) maps directly to our `cost.metered`. NM's autoconnect priorities = our failover ladder. Host-side: we already use it (openwifi tools). |
| **OpenWrt nlbwmon** | **adapt for on-device per-host accounting** (not per-uplink) | nlbwmon tracks per-MAC/per-host via conntrack — good for the customer/router split, but does not model allowance pools or economic properties. We complement, not replace: our accounting reads its own counters; nlbwmon stays available for host-level views. |
| **vnStat** | **documented, not adopted** | Monthly/daily interface totals — a subset of our ledger (we keep interval snapshots + classes). Adding it would be a second persistence layer for the same numbers. |
| **nftables counters** | **reuse directly** | The class discriminator (customer/router/management/exempt) — installed by policy, read by accounting. Per-counter reads are cheap netlink ops. |
| **Linux tc (traffic control)** | **reuse for the virtual harness + on-device shaping** | `tc` implements `capacity.download_bps` (rate-limit enforcement) and the virtual harness's simulated link speeds. |
| **OpenWrt SQM** | **documented as the QoS layer, out of scope** | SQM (cake/fq_codel) is queue management, not accounting. If the operator wants SQM per-uplink, that composes with our rate ceilings. |
| **Android NetworkCapabilities** (`NET_CAPABILITY_NOT_METERED`, `TRUSTED`) | **reuse the concept** | The metered/trusted/suspended triad informed our conservative-unknown defaults. Android's per-network cost hints are the closest production analog of our descriptor. |
| **Windows connection cost** (`GetConnectionCost`, `DataPlanStatus`) | **reuse the concept** | Windows' data-limit + overage + roaming model maps to our allowance group (total/remaining/overage). The clearest prior schema for allowance expiry + reset behavior. |
| **3GPP charging** (online/offline charging, quota grant/re-report) | **documented, not implemented** | The concept of a quota manager granting/reclaiming volume is what our pool + reconcile models. Full 3GPP machinery is heavyweight for a router. |
| **CDK (cashubtc/cdk-go, nutshell)** | **evaluated for the mint** | CDK is the reference Rust/Go mint with custom units — but the Go FFI needs CGO, banned by the tollgate packaging (CGO_ENABLED=0 cross-compile). The sidecar seam exists but adds a second process. **Chosen path: extend the gonuts fork (pure Go, no CGO) with custom-unit keysets** — the documented "path that does not fight the packaging constraint". |
| **Pecan** | **documented** | A lightweight Rust mint; would run as a sidecar on aarch64. Not needed if the gonuts extension works. |
| **Cashu custom units (NUT-02 `unit` field, NUT-04/05 quotes per unit)** | **reuse the wire protocol** | NUT-02 keysets already carry a `unit` string; the protocol is unit-agnostic end-to-end. The gonuts fork's sat-only check is an implementation restriction, not a protocol one — removable. |
| **TollGate Module Basic Go** pricing | **reuse + extend** | #1040 landed unit-aware pricing (`MintConfig.Unit`, refusal on mismatch, `wallet issue`). The enforcement interface (nodogsplash + price_per_step) is the integration point: our policy layer selects the uplink, the descriptor feeds the price. |

## Decisions

1. **No heavy dependency for the descriptor**: TOML in the existing
   conwrt config (`config.toml`) + serde in the Rust workspace. The
   descriptor is ~200 lines of types.
2. **Accounting = our own two-file ledger** (state.json +
   snapshots.jsonl), not nlbwmon/vnStat/sqlite: the mission requires
   class attribution, pool semantics, and reboot-survival that none of
   the existing tools provide together, and the flash budget forbids a
   database.
3. **Mint = gonuts fork extension** (custom-unit keysets, no-CGO):
   the codebase already has the mint, the wallet, the NUT-02 unit
   field, and the tollgate consumer. Extending it is the smallest
   delta to a working MB/minute mint.
4. **Host-side failover = NetworkManager** (the openwifi tools +
   blacklist-mode watcher, already live): autoconnect priorities are
   the failover; our probe/verifier adds the real-traffic gate.
5. **Router-side failover = netifd metrics** (net-roles): the
   existing metric-based uplink ordering IS the selection substrate —
   our policy layer computes the metric order from the descriptor.
