//! The accounting ledger (ACCOUNTING.md §3): a mutable checkpoint
//! (state.json, atomic rename) + an append-only audit trail
//! (snapshots.jsonl). Deltas persist across reboots; counter resets
//! and interface recreation are epoch events, not data loss.

use crate::descriptor::{TrafficClass, UplinkDescriptor};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// A counter reading from one uplink interface at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CounterReading {
    /// Cumulative bytes received on the interface since its creation.
    pub rx_bytes: u64,
    /// Cumulative bytes transmitted on the interface since its creation.
    pub tx_bytes: u64,
    /// Monotonic counter epoch (increments on interface recreation/reset).
    pub epoch: u64,
}

/// The classes breakdown for one interval.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassBytes {
    /// Forwarded traffic from paying TollGate clients.
    #[serde(default)]
    pub customer: u64,
    /// The router's own egress (updates, DNS, NTP).
    #[serde(default)]
    pub router: u64,
    /// Management-network traffic (SSH/health probes).
    #[serde(default)]
    pub management: u64,
    /// Unpaid/exempt traffic (mDNS, captive-portal probes).
    #[serde(default)]
    pub exempt: u64,
}

impl ClassBytes {
    /// Sum of all traffic classes.
    pub fn total(&self) -> u64 {
        self.customer
            .saturating_add(self.router)
            .saturating_add(self.management)
            .saturating_add(self.exempt)
    }
    /// Bytes attributed to one traffic class.
    pub fn get(&self, class: TrafficClass) -> u64 {
        match class {
            TrafficClass::Customer => self.customer,
            TrafficClass::Router => self.router,
            TrafficClass::Management => self.management,
            TrafficClass::Exempt => self.exempt,
        }
    }
    /// Add `bytes` to one traffic class (saturating).
    pub fn add(&mut self, class: TrafficClass, bytes: u64) {
        let v = match class {
            TrafficClass::Customer => &mut self.customer,
            TrafficClass::Router => &mut self.router,
            TrafficClass::Management => &mut self.management,
            TrafficClass::Exempt => &mut self.exempt,
        };
        *v = v.saturating_add(bytes);
    }
}

/// Per-uplink accounting state (the checkpoint's per-uplink entry).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UplinkAccounting {
    /// Referenced shared pool id, or empty when the allowance is per-interface.
    #[serde(default)]
    pub pool: String,
    /// Cumulative received bytes credited to this uplink.
    pub rx_bytes: u64,
    /// Cumulative transmitted bytes credited to this uplink.
    pub tx_bytes: u64,
    /// Cumulative per-class byte totals.
    #[serde(default)]
    pub classes: ClassBytes,
    /// Counter epoch of the last reading.
    pub counter_epoch: u64,
    /// The last absolute rx reading (for delta computation + reset detection).
    pub last_rx: u64,
    /// The last absolute tx reading (for delta computation + reset detection).
    pub last_tx: u64,
    /// Issued-but-unredeemed tokens for a per-interface finite allowance
    /// (pools carry this on [`PoolAccounting`] instead).
    #[serde(default)]
    pub outstanding_token_bytes: u64,
}

/// A pool's accounting state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolAccounting {
    /// Operator/adapter-declared remaining (never auto-derived).
    pub declared_remaining_bytes: u64,
    /// Sum of member-uplink local consumption (informational; the
    /// declared value is authoritative for the allowance).
    pub local_consumed_bytes: u64,
    /// Outstanding issued-but-unredeemed tokens (from the mint; the
    /// issuance gate subtracts this from sellable capacity).
    pub outstanding_token_bytes: u64,
}

/// The full mutable checkpoint (state.json).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AccountingState {
    /// Ledger schema version.
    pub schema_version: u32,
    /// Boot identifier of the last saved snapshot.
    #[serde(default)]
    pub boot_id: String,
    /// Unix timestamp of the last saved snapshot.
    pub last_snapshot_unix: u64,
    /// Monotonic sequence (clock-change-safe ordering).
    pub seq: u64,
    /// Per-uplink accounting entries, keyed by uplink id.
    pub uplinks: BTreeMap<String, UplinkAccounting>,
    /// Per-pool accounting entries, keyed by pool id.
    #[serde(default)]
    pub pools: BTreeMap<String, PoolAccounting>,
}

/// One audit-trail line (snapshots.jsonl).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotEvent {
    /// Monotonic event sequence number.
    pub seq: u64,
    /// Wall-clock Unix timestamp when the snapshot was taken.
    pub t: u64,
    /// Boot identifier active when the snapshot was taken.
    #[serde(default)]
    pub boot: String,
    /// Uplink id this event describes.
    pub uplink: String,
    /// Interval rx bytes credited by this event.
    pub rx: u64,
    /// Interval tx bytes credited by this event.
    pub tx: u64,
    /// Interval bytes attributed to each traffic class.
    #[serde(default)]
    pub classes: ClassBytes,
    /// "reset" lines record counter-epoch changes (no traffic).
    #[serde(default)]
    pub kind: SnapshotKind,
}

/// The kind of ledger snapshot event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SnapshotKind {
    /// A normal interval delta.
    #[default]
    Interval,
    /// A counter reset/interface-recreation event.
    Reset,
    /// An operator correction entry.
    Correction,
}

/// A counter delta with reset detection applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delta {
    /// Bytes received during the interval (or in the new epoch on reset).
    pub rx: u64,
    /// Bytes transmitted during the interval (or in the new epoch on reset).
    pub tx: u64,
    /// Whether a counter epoch change/decrease was detected.
    pub reset_detected: bool,
}

/// Compute the delta between two readings, handling resets:
/// an epoch change or a DECREASE means the counter restarted (interface
/// recreation or driver reset). The old epoch was already accounted up to
/// `prev`; `cur` is the traffic accumulated in the new epoch, so credit it
/// now and flag the reset event.
#[must_use]
pub fn delta(prev: CounterReading, cur: CounterReading) -> Delta {
    let reset =
        cur.epoch != prev.epoch || cur.rx_bytes < prev.rx_bytes || cur.tx_bytes < prev.tx_bytes;
    if reset {
        Delta {
            rx: cur.rx_bytes,
            tx: cur.tx_bytes,
            reset_detected: true,
        }
    } else {
        Delta {
            rx: cur.rx_bytes.saturating_sub(prev.rx_bytes),
            tx: cur.tx_bytes.saturating_sub(prev.tx_bytes),
            reset_detected: false,
        }
    }
}

impl AccountingState {
    /// Apply one reading: compute the delta, update the running totals,
    /// and return the snapshot event to append (None when nothing changed).
    pub fn apply_reading(
        &mut self,
        uplink_id: &str,
        reading: CounterReading,
        classes: ClassBytes,
        now_unix: u64,
        boot_id: &str,
    ) -> Option<SnapshotEvent> {
        let entry = self.uplinks.entry(uplink_id.to_string()).or_default();
        let prev = CounterReading {
            rx_bytes: entry.last_rx,
            tx_bytes: entry.last_tx,
            epoch: entry.counter_epoch,
        };
        let d = delta(prev, reading);

        let emit = d.rx != 0 || d.tx != 0 || classes.total() != 0 || d.reset_detected;
        let kind = if d.reset_detected {
            SnapshotKind::Reset
        } else {
            SnapshotKind::Interval
        };
        entry.last_rx = reading.rx_bytes;
        entry.last_tx = reading.tx_bytes;
        entry.counter_epoch = reading.epoch;
        entry.rx_bytes = entry.rx_bytes.saturating_add(d.rx);
        entry.tx_bytes = entry.tx_bytes.saturating_add(d.tx);
        entry.classes.customer = entry.classes.customer.saturating_add(classes.customer);
        entry.classes.router = entry.classes.router.saturating_add(classes.router);
        entry.classes.management = entry.classes.management.saturating_add(classes.management);
        entry.classes.exempt = entry.classes.exempt.saturating_add(classes.exempt);
        // Track pool local consumption.
        if !entry.pool.is_empty() {
            if let Some(p) = self.pools.get_mut(&entry.pool) {
                p.local_consumed_bytes = p
                    .local_consumed_bytes
                    .saturating_add(d.rx)
                    .saturating_add(d.tx);
            }
        }

        if !emit {
            return None; // write-skip: nothing happened
        }
        self.seq += 1;
        self.last_snapshot_unix = now_unix;
        self.boot_id = boot_id.to_string();
        Some(SnapshotEvent {
            seq: self.seq,
            t: now_unix,
            boot: boot_id.to_string(),
            uplink: uplink_id.to_string(),
            rx: d.rx,
            tx: d.tx,
            classes,
            kind,
        })
    }

    /// Load the checkpoint from state.json (tolerates absence = fresh).
    pub fn load(dir: &Path) -> std::io::Result<Self> {
        let p = dir.join("state.json");
        if !p.exists() {
            return Ok(Self::default());
        }
        let s = std::fs::read_to_string(p)?;
        serde_json::from_str(&s)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    /// Persist atomically (write tmp + rename).
    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        let tmp = dir.join("state.json.tmp");
        let s = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        std::fs::write(&tmp, s)?;
        std::fs::rename(&tmp, dir.join("state.json"))
    }

    /// Append a snapshot event to the audit trail.
    pub fn append_event(&self, dir: &Path, ev: &SnapshotEvent) -> std::io::Result<()> {
        use std::io::Write;
        let line = serde_json::to_string(ev)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("snapshots.jsonl"))?;
        writeln!(f, "{line}")
    }
}

/// The sellable capacity computation (ACCOUNTING.md §6) — the issuance
/// gate: what the operator MAY still issue tokens against.
#[must_use]
pub fn sellable_capacity(
    descriptor: &UplinkDescriptor,
    state: &AccountingState,
    uplink_id: &str,
) -> u64 {
    let Some(u) = descriptor.uplinks.iter().find(|u| u.id == uplink_id) else {
        return 0;
    };
    let (remaining, reserve, outstanding) = if !u.pool.is_empty() {
        let remaining = match (
            descriptor.uplink_pools.iter().find(|p| p.id == u.pool),
            state.pools.get(&u.pool),
        ) {
            (Some(_), Some(pa)) => pa.declared_remaining_bytes,
            (Some(p), None) => p.remaining_bytes,
            _ => return 0,
        };
        let outstanding = state
            .pools
            .get(&u.pool)
            .map(|p| p.outstanding_token_bytes)
            .unwrap_or(0);
        (remaining, u.allowance.reserve_bytes, outstanding)
    } else {
        match u.allowance.kind {
            crate::AllowanceKind::Finite => {
                let outstanding = state
                    .uplinks
                    .get(&u.id)
                    .map(|a| a.outstanding_token_bytes)
                    .unwrap_or(0);
                (
                    u.allowance.remaining_bytes,
                    u.allowance.reserve_bytes,
                    outstanding,
                )
            }
            _ => return u64::MAX, // unlimited/unknown: issuance is operator-ceilinged
        }
    };
    remaining
        .saturating_sub(reserve)
        .saturating_sub(outstanding)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_normal() {
        let prev = CounterReading {
            rx_bytes: 1000,
            tx_bytes: 500,
            epoch: 0,
        };
        let cur = CounterReading {
            rx_bytes: 2500,
            tx_bytes: 900,
            epoch: 0,
        };
        let d = delta(prev, cur);
        assert_eq!((d.rx, d.tx, d.reset_detected), (1500, 400, false));
    }

    #[test]
    fn delta_reset_credits_new_epoch_reading() {
        // Counter reset on interface recreation: prev was already counted
        // in the previous interval, so only the new epoch's cur counts.
        let prev = CounterReading {
            rx_bytes: 900_000,
            tx_bytes: 100_000,
            epoch: 0,
        };
        let cur = CounterReading {
            rx_bytes: 5_000,
            tx_bytes: 200,
            epoch: 1,
        };
        let d = delta(prev, cur);
        assert!(d.reset_detected);
        assert_eq!(d.rx, 5_000);
        assert_eq!(d.tx, 200);
    }

    #[test]
    fn delta_decrease_same_epoch_is_reset() {
        let prev = CounterReading {
            rx_bytes: 9_000,
            tx_bytes: 1_000,
            epoch: 0,
        };
        let cur = CounterReading {
            rx_bytes: 500,
            tx_bytes: 100,
            epoch: 0,
        };
        let d = delta(prev, cur);
        assert!(d.reset_detected);
        assert_eq!((d.rx, d.tx), (500, 100));
    }

    #[test]
    fn write_skip_when_idle() {
        let mut s = AccountingState::default();
        let r = CounterReading {
            rx_bytes: 100,
            tx_bytes: 100,
            epoch: 0,
        };
        let ev = s.apply_reading("wan", r, ClassBytes::default(), 1000, "boot1");
        assert!(ev.is_some());
        // Same reading again = nothing changed:
        let ev2 = s.apply_reading("wan", r, ClassBytes::default(), 1060, "boot1");
        assert!(ev2.is_none());
    }

    #[test]
    fn ledger_persistence_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = AccountingState::default();
        s.apply_reading(
            "phone",
            CounterReading {
                rx_bytes: 1_048_576,
                tx_bytes: 262_144,
                epoch: 0,
            },
            ClassBytes {
                customer: 786_432,
                router: 131_072,
                ..Default::default()
            },
            1794420000,
            "b1",
        );
        s.save(dir.path()).unwrap();
        let s2 = AccountingState::load(dir.path()).unwrap();
        assert_eq!(s, s2);
        assert_eq!(s2.uplinks["phone"].rx_bytes, 1_048_576);
        assert_eq!(s2.uplinks["phone"].classes.customer, 786_432);
    }

    #[test]
    fn sellable_respects_reserve_and_outstanding() {
        let d: crate::UplinkDescriptor = toml::from_str(
            r#"
schema_version = 1
[[uplink_pool]]
id = "p"
total_bytes = 10_000_000_000
remaining_bytes = 5_000_000_000
[[uplink]]
id = "u"
interface = "wan"
bearer = "wifi"
pool = "p"
[uplink.capacity]
download_bps = 1
upload_bps = 1
[uplink.cost]
metered = false
[uplink.allowance]
kind = "finite"
reserve_bytes = 1_000_000_000
[uplink.policy]
priority = 1
"#,
        )
        .unwrap();
        let mut s = AccountingState::default();
        s.pools.insert(
            "p".into(),
            PoolAccounting {
                declared_remaining_bytes: 5_000_000_000,
                local_consumed_bytes: 0,
                outstanding_token_bytes: 2_000_000_000,
            },
        );
        // 5G remaining − 1G reserve − 2G outstanding = 2G sellable
        assert_eq!(sellable_capacity(&d, &s, "u"), 2_000_000_000);
    }
}
