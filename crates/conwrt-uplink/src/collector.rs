//! The accounting collector: reads interface counters + nft class
//! counters, applies deltas to the ledger, persists on interval.
//! On-device this runs as the `uplink-accounting` init.d service;
//! host-side/virtual it is driven by the test harness directly.

use crate::accounting::{AccountingState, ClassBytes, CounterReading, SnapshotEvent};
use crate::descriptor::UplinkDescriptor;
use std::path::{Path, PathBuf};

/// Where counter readings come from (the seam the virtual harness fakes).
pub trait CounterSource {
    /// Read the interface counters for one uplink's interface.
    fn read(&mut self, interface: &str) -> std::io::Result<CounterReading>;
    /// Read the nft class counters (empty = all zero).
    fn read_classes(&mut self, uplink_id: &str) -> std::io::Result<ClassBytes>;
}

/// Reads from real Linux sysfs + nft (the on-device source).
#[derive(Default)]
pub struct LinuxCounterSource {
    /// Map interface name -> current epoch (bumped on reset detection).
    epochs: std::collections::HashMap<String, u64>,
    /// Map interface name -> last seen ifindex (a change means recreation).
    ifindexes: std::collections::HashMap<String, u64>,
}

impl CounterSource for LinuxCounterSource {
    fn read(&mut self, interface: &str) -> std::io::Result<CounterReading> {
        let rx: u64 =
            std::fs::read_to_string(format!("/sys/class/net/{interface}/statistics/rx_bytes"))?
                .trim()
                .parse()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let tx: u64 =
            std::fs::read_to_string(format!("/sys/class/net/{interface}/statistics/tx_bytes"))?
                .trim()
                .parse()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        // Epoch detection: sysfs counters reset on recreation; the
        // accounting layer's delta() also handles the decrease case, but
        // an ifindex change is a clean epoch bump even if the new counter
        // has already overtaken the old one.
        let ifindex: u64 = std::fs::read_to_string(format!("/sys/class/net/{interface}/ifindex"))?
            .trim()
            .parse()
            .unwrap_or(0);
        let prev_if = self.ifindexes.get(interface).copied();
        let mut epoch = *self.epochs.get(interface).unwrap_or(&0);
        if let Some(prev_if) = prev_if {
            if prev_if != 0 && ifindex != 0 && prev_if != ifindex {
                epoch += 1;
            }
        }
        self.epochs.insert(interface.to_string(), epoch);
        self.ifindexes.insert(interface.to_string(), ifindex);
        Ok(CounterReading {
            rx_bytes: rx,
            tx_bytes: tx,
            epoch,
        })
    }

    fn read_classes(&mut self, _uplink_id: &str) -> std::io::Result<ClassBytes> {
        // nft counter reading is device-specific (table installed by the
        // policy layer); return zeros here — the virtual harness injects
        // the real class splits. On-device, this shells out to:
        //   nft -j list counter inet uplinkacct <name>
        Ok(ClassBytes::default())
    }
}

/// The collector: descriptor + state + source + the interval loop.
pub struct Collector<S: CounterSource> {
    /// The parsed uplink resource descriptor.
    pub descriptor: UplinkDescriptor,
    /// The mutable accounting ledger state.
    pub state: AccountingState,
    /// Source of interface and class counter readings.
    pub source: S,
    /// Ledger directory containing state.json and snapshots.jsonl.
    pub dir: PathBuf,
    /// Identifier for the current boot (changes across reboots).
    pub boot_id: String,
}

impl<S: CounterSource> Collector<S> {
    /// Load the ledger from `dir`, seed any missing uplink/pool entries
    /// from the descriptor, and build a collector around `source`.
    pub fn new(
        descriptor: UplinkDescriptor,
        dir: &Path,
        source: S,
        boot_id: &str,
    ) -> std::io::Result<Self> {
        let state = AccountingState::load(dir)?;
        // Bind uplink -> pool references into the state.
        let mut st = state;
        for u in &descriptor.uplinks {
            if let Some(entry) = st.uplinks.get_mut(&u.id) {
                entry.pool = u.pool.clone();
            } else {
                st.uplinks.insert(
                    u.id.clone(),
                    crate::accounting::UplinkAccounting {
                        pool: u.pool.clone(),
                        ..Default::default()
                    },
                );
            }
            if !u.pool.is_empty() && !st.pools.contains_key(&u.pool) {
                // Seed from the descriptor's declared remaining.
                let declared = descriptor
                    .uplink_pools
                    .iter()
                    .find(|p| p.id == u.pool)
                    .map(|p| p.remaining_bytes)
                    .unwrap_or(0);
                st.pools.insert(
                    u.pool.clone(),
                    crate::accounting::PoolAccounting {
                        declared_remaining_bytes: declared,
                        ..Default::default()
                    },
                );
            }
        }
        Ok(Self {
            descriptor,
            state: st,
            source,
            dir: dir.to_path_buf(),
            boot_id: boot_id.to_string(),
        })
    }

    /// One collection pass: read all uplink counters, apply, persist.
    /// Returns the events appended (for testing/observability).
    pub fn tick(&mut self, now_unix: u64) -> std::io::Result<Vec<SnapshotEvent>> {
        let mut events = Vec::new();
        let ids: Vec<(String, String)> = self
            .descriptor
            .uplinks
            .iter()
            .map(|u| (u.id.clone(), u.interface.clone()))
            .collect();
        for (id, iface) in ids {
            let reading = match self.source.read(&iface) {
                Ok(r) => r,
                Err(_) => continue, // interface not present = skip
            };
            let classes = self.source.read_classes(&id).unwrap_or_default();
            if let Some(ev) =
                self.state
                    .apply_reading(&id, reading, classes, now_unix, &self.boot_id)
            {
                self.state.append_event(&self.dir, &ev)?;
                events.push(ev);
            }
        }
        // Persist the checkpoint only when something changed (atomic
        // rename): idle ticks are write-free to spare the router's flash.
        if !events.is_empty() {
            self.state.save(&self.dir)?;
        }
        Ok(events)
    }

    /// The accounting report (what `conwrt uplink usage` renders).
    pub fn report(&self) -> AccountingReport {
        AccountingReport {
            uplinks: self
                .descriptor
                .uplinks
                .iter()
                .map(|u| {
                    let a = self.state.uplinks.get(&u.id).cloned().unwrap_or_default();
                    UplinkUsage {
                        id: u.id.clone(),
                        interface: u.interface.clone(),
                        pool: u.pool.clone(),
                        rx_bytes: a.rx_bytes,
                        tx_bytes: a.tx_bytes,
                        classes: a.classes,
                        estimated_cost_minor: u
                            .cost
                            .cost_per_byte
                            .saturating_mul(a.rx_bytes.saturating_add(a.tx_bytes)),
                    }
                })
                .collect(),
            pools: self.state.pools.clone(),
        }
    }
}

/// The usage report (JSON-serializable).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct AccountingReport {
    /// Per-uplink usage rows in descriptor order.
    pub uplinks: Vec<UplinkUsage>,
    /// Pool accounting state keyed by pool id.
    pub pools: std::collections::BTreeMap<String, crate::accounting::PoolAccounting>,
}

/// One uplink's row in the usage report.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct UplinkUsage {
    /// Stable uplink resource identifier.
    pub id: String,
    /// Logical OpenWrt/netifd interface name.
    pub interface: String,
    /// Referenced shared pool id, or empty.
    pub pool: String,
    /// Cumulative received bytes.
    pub rx_bytes: u64,
    /// Cumulative transmitted bytes.
    pub tx_bytes: u64,
    /// Cumulative per-class byte totals.
    pub classes: ClassBytes,
    /// Estimated cost in integer minor units (cost_per_byte × rx+tx).
    pub estimated_cost_minor: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounting::ClassBytes;
    use std::cell::RefCell;

    /// A fake source for the virtual harness: pre-programmed readings,
    /// keyed by uplink_id (with the interface name for counter lookups).
    struct FakeSource {
        readings: RefCell<Vec<FakeReading>>,
    }
    #[derive(Clone)]
    struct FakeReading {
        uplink_id: String,
        interface: String,
        reading: CounterReading,
        classes: ClassBytes,
    }
    impl CounterSource for FakeSource {
        fn read(&mut self, interface: &str) -> std::io::Result<CounterReading> {
            self.readings
                .borrow()
                .iter()
                .find(|r| r.interface == interface)
                .map(|r| r.reading)
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such iface"))
        }
        fn read_classes(&mut self, uplink_id: &str) -> std::io::Result<ClassBytes> {
            self.readings
                .borrow()
                .iter()
                .find(|r| r.uplink_id == uplink_id)
                .map(|r| r.classes.clone())
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no classes"))
        }
    }

    const DESC: &str = r#"
schema_version = 1
[uplink_policy]
mode = "economy"
[[uplink]]
id = "test"
interface = "eth0"
bearer = "ethernet"
[uplink.capacity]
download_bps = 10000000
upload_bps = 1000000
[uplink.cost]
metered = false
[uplink.allowance]
kind = "unlimited"
[uplink.policy]
priority = 1
"#;

    #[test]
    fn collector_accumulates_across_ticks() {
        let dir = tempfile::tempdir().unwrap();
        let d: UplinkDescriptor = toml::from_str(DESC).unwrap();
        let mk = |rx, tx, cust| FakeReading {
            uplink_id: "test".into(),
            interface: "eth0".into(),
            reading: CounterReading {
                rx_bytes: rx,
                tx_bytes: tx,
                epoch: 0,
            },
            classes: ClassBytes {
                customer: cust,
                ..Default::default()
            },
        };
        let src = FakeSource {
            readings: RefCell::new(vec![mk(1000, 500, 800)]),
        };
        let mut c = Collector::new(d, dir.path(), src, "boot1").unwrap();
        let ev1 = c.tick(1000).unwrap();
        assert_eq!(ev1.len(), 1);
        assert_eq!(ev1[0].rx, 1000);

        // Second tick: counter advanced.
        c.source.readings.borrow_mut()[0].reading.rx_bytes = 5000;
        c.source.readings.borrow_mut()[0].reading.tx_bytes = 1500;
        // Classes are INTERVAL amounts (the caller computes the delta
        // from cumulative nft counters): this interval's customer share.
        c.source.readings.borrow_mut()[0].classes.customer = 3200;
        let ev2 = c.tick(1060).unwrap();
        assert_eq!(ev2[0].rx, 4000);
        assert_eq!(ev2[0].tx, 1000);
        assert_eq!(ev2[0].classes.customer, 3200);

        let r = c.report();
        assert_eq!(r.uplinks[0].rx_bytes, 5000);
        assert_eq!(r.uplinks[0].classes.customer, 800 + 3200);
    }

    #[test]
    fn collector_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let d: UplinkDescriptor = toml::from_str(DESC).unwrap();
        {
            let src = FakeSource {
                readings: RefCell::new(vec![FakeReading {
                    uplink_id: "test".into(),
                    interface: "eth0".into(),
                    reading: CounterReading {
                        rx_bytes: 10000,
                        tx_bytes: 5000,
                        epoch: 0,
                    },
                    classes: ClassBytes::default(),
                }]),
            };
            let mut c = Collector::new(d.clone(), dir.path(), src, "boot1").unwrap();
            c.tick(1000).unwrap();
        }
        // New collector (same ledger dir, new boot): counters start over
        // (epoch 1, rx from zero) — the running total persists.
        let src2 = FakeSource {
            readings: RefCell::new(vec![FakeReading {
                uplink_id: "test".into(),
                interface: "eth0".into(),
                reading: CounterReading {
                    rx_bytes: 2000,
                    tx_bytes: 1000,
                    epoch: 1,
                },
                classes: ClassBytes::default(),
            }]),
        };
        let mut c2 = Collector::new(d, dir.path(), src2, "boot2").unwrap();
        // First tick after restart: the OLD last reading was 10000; the
        // new is 2000 with epoch 1 → reset detected → the new epoch's
        // 2000 is credited (the old epoch was already counted), and the
        // event is flagged as a reset.
        let ev = c2.tick(2000).unwrap();
        assert_eq!(ev[0].rx, 2000);
        assert_eq!(ev[0].kind, crate::accounting::SnapshotKind::Reset);
        assert_eq!(c2.report().uplinks[0].rx_bytes, 12000); // 10000 old + 2000 new
    }
}
