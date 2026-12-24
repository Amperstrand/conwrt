# Uplink accounting — design v1

> Companion to DESCRIPTOR.md (the resource schema). This document
> defines the accounting architecture: what is measured, how it is
> stored, and how it survives reboots, crashes, and counter resets.

## 1. The two accounting domains

**Never mix these** (mission §11):

| Domain | Source of truth | Example |
|---|---|---|
| **Upstream consumption** (B) | locally-measured traffic through each uplink interface | 7.4 GB passed through `phone` this month |
| **Token liabilities** (C, D, E) | the mint's issued/spent records | 100 MB token issued; 64 MB redeemed |

Issuing 100 MB of tokens does NOT consume 100 MB from the provider.
Redeeming 100 MB does not mean 100 MB was delivered. The ledger keeps
these in SEPARATE tables with NO cross-deduction. The only bridge is
the **sellable capacity** computation (see §6): what the operator MAY
still issue = allowance − reserve − outstanding tokens − (local
consumption estimate, optional).

## 2. Counter sources (what we measure)

Per uplink interface (and per traffic class where nft makes it cheap):

| Source | What | Cost | Notes |
|---|---|---|---|
| `/sys/class/net/<iface>/statistics/{rx,tx}_{bytes,packets}` | cumulative interface totals since interface creation | free (sysfs read) | resets on interface recreation; wraps at u32 on some drivers (see §4) |
| `nft list counter` (per-uplink, per-class) | cumulative forwarded bytes by traffic class | cheap (netlink read) | survives interface recreation; needs the counter table installed |
| `ip -s link` | same as sysfs | free | alias |

**The design**: interface counters are the PRIMARY byte source (zero
setup). nft counters are the CLASS discriminator (customer vs router
vs management) — installed by the policy layer when the uplink is
active; the accounting layer only READS them.

Classes:
- `customer` — forwarded traffic from paying TollGate clients
  (source IPs in the nodogsplash-authenticated set)
- `router` — the router's own egress (updates, DNS, NTP)
- `management` — SSH/health probes from the management network
- `exempt` — unpaid/exempt traffic (mDNS, captive portal probes)

## 3. The ledger

Two files on persistent storage (the router overlay):

```
/etc/uplink/ledger/snapshots.jsonl   — compact periodic summaries
/etc/uplink/ledger/state.json        — the mutable checkpoint (atomic rename)
```

**state.json** (the checkpoint, rewritten atomically every snapshot
interval, default 60s, only when the delta is non-zero):

```json
{
  "schema_version": 1,
  "boot_id": "b8f2...",
  "last_snapshot": 1794420000,
  "uplinks": {
    "phone": {
      "pool": "phone-monthly",
      "rx_bytes": 4210987654,
      "tx_bytes": 987654321,
      "classes": { "customer": 3900000000, "router": 210987654, "management": 0, "exempt": 91876543 },
      "counter_epoch": 3,
      "last_seen_if": "usbwan"
    }
  },
  "pools": {
    "phone-monthly": {
      "declared_remaining_bytes": 2789000000,
      "local_consumed_bytes": 5198640975,
      "last_reconcile": 1794410000,
      "source": "operator"
    }
  }
}
```

**snapshots.jsonl** (append-only, one line per interval — the audit
trail + time-interval queries):

```json
{"t":1794420000,"boot":"b8f2","uplink":"phone","rx":1048576,"tx":262144,"classes":{"customer":786432,"router":131072,"exempt":131072}}
```

Flash-wear budget (MT3000: 256 MB NAND, UBI wear-levelled): one 150-byte
append per 60s per active uplink = ~6.5 MB/year per uplink of erase
traffic spread across the UBI volume. The checkpoint rewrite is
bounded by the file size (~1 KB × 1440/day = 1.4 MB/day of writes —
acceptable; the write-skip-when-zero-delta rule cuts this to near zero
for idle uplinks).

## 4. The hard cases

| Event | Detection | Handling |
|---|---|---|
| **Reboot** | new boot_id | snapshot deltas computed from the new counters; state.json carries the running totals forward (deltas, not absolutes, are what persist) |
| **Counter reset** (interface down/up) | rx_bytes DECREASES | the old epoch was already accounted up to the last reading: credit the new reading as the new epoch's first delta and record a `reset` event (never re-credit the pre-reset value) |
| **Interface recreation** | same name, new ifindex | same as reset — the counter epoch increments; the epoch is part of the state |
| **u32 wraparound** | huge jump (> 4 GiB in one interval) on a driver known to wrap | clamp the delta to the physical maximum (rate × interval) — log and flag rather than silently credit |
| **Daemon crash** | state.json's last_snapshot is stale | the snapshots.jsonl tail + the current counters reconstruct: recompute the delta from the last snapshot's absolute vs now (with reset detection) |
| **Clock change** | wall time jumps backward | snapshots use monotonic sequence numbers, not just time; queries sort by seq |
| **Subscription renewal** | the operator/adapter runs `allowance reconcile` | a ledger EVENT (not a counter change) records the new declared_remaining; the audit trail shows both |
| **Manual correction** | `allowance reconcile --set` | same event mechanism, with the source recorded (`operator` vs `provider-api`) |

## 5. Cost estimation

For metered uplinks: `estimated_cost = local_consumed_bytes ×
cost_per_byte` (integer minor units). Reported alongside the
declared provider billing when they differ (the discrepancy report —
never auto-adjusted).

## 6. Sellable capacity (the issuance gate)

```
sellable_bytes(pool) = max(0,
    declared_remaining
  − reserve_bytes
  − outstanding_token_bytes      # issued-but-unredeemed (from the mint)
)
```

For UNLIMITED uplinks: `sellable = issuance_ceiling − outstanding`
(the operator's ceiling stands in for the allowance; default ceiling
if unset: none — issuance unlimited, flagged).

**Conservative issuance policy** (mission §11): the mint refuses to
issue tokens beyond sellable capacity for finite pools. This is the
simple rule that prevents over-promising.

## 7. What this deliberately does not do

- No per-packet accounting (per-interface, per-class only).
- No database (two files, atomic rename, append-only journal).
- No automatic provider-API polling (the reconcile adapter is
  operator-invoked or cron-scheduled; basic operation is offline).
- No float arithmetic anywhere.
