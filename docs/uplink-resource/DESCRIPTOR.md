# Uplink Resource Descriptor — schema v1

> **Status**: design (this document is the normative reference for the
> first implementation). The mission brief (2026-12-23) is the source of
> requirements; §2 "Core architectural realization" verbatim.

## 1. The model

An uplink is a connectivity resource with independently configurable
properties. The schema has FOUR dimension groups; each is independent —
never collapse them into one enumeration:

| Dimension | Question | Values |
|---|---|---|
| **metered** | does consumption have a marginal monetary cost? | `true` / `false` / `"unknown"` |
| **allowance.kind** | is volume subject to a finite allowance? | `"unlimited"` / `"finite"` / `"unknown"` |
| **capacity** | throughput limits | configured bps ceilings (distinct from measured performance) |
| **policy** | who may use it and when | automatic/customer/management/backup-only/priority |

**Do not infer economic properties from bearer type.** Ethernet may be
metered; Wi-Fi may be metered; cellular may be unlimited. The operator
declares what they know; `unknown` is a first-class value that defaults
to conservative behavior (no customer use, no automatic use on metered
dimensions unless `allow_unknown_cost = true`).

Accounting is possible for EVERY uplink, including unlimited ones — the
accounting layer measures bytes/cost/pools uniformly; the descriptor
only decides what the numbers MEAN.

## 2. Units and arithmetic

- **Bytes internally** (u64). External interfaces (CLI, config) accept
  `10GB`/`500MB`/`1073741824` and document the conversion: **decimal SI
  prefixes** (1 GB = 10^9 B), matching the telecom convention (3GPP,
  carriers bill decimal). Binary (GiB) must be written explicitly as
  `GiB`/`MiB` if ever needed.
- **Money in integer minor units** (e.g. cents) with an explicit
  `currency` field. No floats in accounting arithmetic. Cost per byte
  stored as integer minor-units per byte with a separate scale note when
  needed (e.g. `cost_per_byte = 2, currency = "USD-cent"` for PAYG).
- **Rates in bits/sec** (u64), download and upload independent.

## 3. Schema (TOML, conwrt config.toml integration)

```toml
schema_version = 1

[uplink_policy]
# The global mode — see §6.
mode = "economy"                # economy | performance | balanced | backup-only | manual
# Conservative default: refuse to forward over a resource whose cost
# is unknown. If false, unknown-cost uplinks are usable but flagged.
allow_unknown_cost = false
# Allow traffic that triggers paid overage. If false, a finite uplink
# at its limit is treated as exhausted (hard stop), not overage-eligible.
allow_paid_overage = false

# Allowance pools: subscriptions shared by multiple interfaces.
# ONE pool = ONE allowance. Two interfaces referencing the same pool
# count against the same remaining_bytes — never double-counted.
[[uplink_pool]]
id = "phone-monthly"
total_bytes = 10000000000       # 10 GB (decimal) — the plan's allowance
remaining_bytes = 7420000000    # operator-declared remaining (see §5)
# Optional rolling window:
renewal = "monthly"             # monthly | weekly | daily | none (one-shot)
renewal_day = 1                 # day-of-month for monthly
rollover = false                # unused allowance carries over
# What happens when remaining hits zero:
on_exhaustion = "disable"       # disable | throttle | require_approval | overage
throttle_bps = 64000            # used when on_exhaustion = "throttle"

[[uplink]]
# --- identity ---
id = "cable"                    # stable resource identifier (alphanumeric-_)
interface = "wan"               # logical OpenWrt/netifd interface name
bearer = "ethernet"             # ethernet|wifi|cellular|usb_tether|pppoe|tollgate_upstream
label = "House fibre"           # human-readable
pool = ""                       # reference to a [[uplink_pool]] id ("" = none)
# --- provider identifiers (optional) ---
provider = ""
subscription_id = ""

# --- technical properties ---
[uplink.capacity]
# CONFIGURED ceilings (rate-limit shaping / expectations) — distinct
# from MEASURED performance (which accounting tracks separately).
download_bps = 10000000         # 10 Mbps
upload_bps = 2000000            # 2 Mbps
# Optional: what the operator expects (informs selection, not enforcement):
expected_download_bps = 9500000
expected_upload_bps = 1900000
# Radio constraints (wifi/cellular):
radio = ""                      # e.g. "radio0" — shared-radio conflicts
concurrent_ap = false           # STA+AP on same radio (channel-locked)

# --- economic properties ---
[uplink.cost]
metered = false                 # true | false | "unknown"
currency = ""                   # ISO code or "USD-cent" style minor units; "" when unmetered
cost_per_byte = 0               # integer minor-units per byte; 0 when unmetered
# Optional lifecycle costs (informational for cost estimation):
fixed_cost = 0                  # per renewal period
activation_cost = 0
overage_cost_per_byte = 0       # when on_exhaustion = "overage"
# Hard ceiling on automatic spend (minor units per renewal period):
spend_ceiling = 0               # 0 = no ceiling
# Spending above the ceiling REQUIRES manual authorization, even in
# performance mode. A manual `uplink select` cannot silently exceed it.

# --- allowance properties (per-interface; use `pool` for shared) ---
[uplink.allowance]
# When `pool` is set, these are ignored in favour of the pool's.
kind = "unlimited"              # unlimited | finite | unknown
total_bytes = 0                 # finite only
remaining_bytes = 0             # finite only; operator-declared or synced
reserve_bytes = 0               # held back from customer use (see §7)
on_exhaustion = "disable"       # disable | throttle | require_approval | overage
throttle_bps = 0

# --- policy properties ---
[uplink.policy]
priority = 10                   # lower = preferred (netifd-metric aligned)
automatic_use = true            # router/health/probe traffic may use it
customer_use = true             # TollGate paying clients may use it
management_use = true           # management sessions may use it
backup_only = false             # only when preferred uplinks are down
# Traffic classes this uplink permits (qos-marking integration later):
traffic_classes = []            # [] = all classes
```

## 4. Semantics for absent / unknown / unlimited

| Field | Absent (missing key) | `unknown` | `unlimited` |
|---|---|---|---|
| `cost.metered` | treated as `unknown` → conservative | no auto/customer use unless `allow_unknown_cost` | — |
| `allowance.kind` | treated as `unknown` | usage tracked, no hard stop, flagged | usage tracked, no limit |
| `capacity.download_bps` | no ceiling (unshaped) | — | — |
| `allowance.remaining_bytes` | when finite: `total_bytes` (full) | — | — |

**The conservative defaults for unknown-cost**: `automatic_use` forced
false, `customer_use` forced false (the effective values — the
configured values are kept but overridden at plan-render time with a
log warning). `allow_unknown_cost = true` lifts this gate.

## 5. remaining_bytes: declared, not measured

The `remaining_bytes` field is **operator-declared** (or set by an
optional provider reconciliation adapter). It is NOT automatically
derived from local traffic counters, because locally-measured traffic
and provider-billed traffic do not necessarily match (header
compression, zero-rated services, rounding, billing windows). The
accounting layer tracks BOTH:
- `local_consumed_bytes` — from interface/nft counters (ground truth of
  what passed through this router)
- `declared_remaining` — from the descriptor, adjusted by a manual
  `uplink allowance reconcile` command or a provider API adapter.

This separation is the provider-discrepancy handling strategy: never
overwrite one with the other; report the delta.

## 6. Policy modes

The modes score eligible uplinks for selection; hard constraints
(spending ceiling, exhausted allowance with `disable`, backup-only)
ALWAYS outrank the score. One active forwarding uplink at a time
(netifd metric — the existing net-roles machinery).

- **economy** (default): prefer unmetered > unlimited > finite-with-remaining > unknown-cost. Among equals: lowest marginal cost, then highest expected bandwidth.
- **performance**: prefer highest expected/confirmed bandwidth among eligible; cost is a tie-breaker.
- **balanced**: score = normalized(expected_bandwidth) − normalized(marginal cost) − exhaustion-risk weight.
- **backup-only**: only uplinks flagged `backup_only = true` are eligible; others held in reserve.
- **manual**: the operator's `uplink select <id>` is the active uplink. A manual selection still cannot override a hard constraint (an exhausted disabled uplink, a spending ceiling) — the CLI refuses and explains.

## 7. reserve_bytes (the operator's safety margin)

`reserve_bytes` is subtracted from the allowance when evaluating
**sellable capacity** (TollGate offers), not from actual forwarding. A
10 GB pool with 1 GB reserve sells at most 9 GB of tokens. Router
self-traffic and management probes draw from the full allowance but are
accounted; the reserve is an issuance-gate, not a forwarding-gate.

## 8. Multiple interfaces, one subscription

Two uplinks (e.g. phone-USB-tether and phone-hotspot-wifi) referencing
the same pool count against `pool.remaining_bytes` collectively. The
accounting ledger keys consumption by uplink AND pool; pool consumption
is the SUM of member-uplink consumption. When the pool is exhausted,
ALL member uplinks are treated as exhausted (each applies its own
`on_exhaustion`).

## 9. What this schema deliberately does NOT do

- No per-flow load balancing, bonding, or MPTCP (explicitly out of scope).
- No automatic speed tests over metered uplinks (capacity fields are
  configured; measured performance may update them only for unmetered
  uplinks or on explicit operator action).
- No inference from bearer type to economic properties.
- No float money.
- No GB/GiB ambiguity: bytes internally, decimal SI externally.
