// Uplink Resource Descriptor — schema v1 types.
//
// The normative design is docs/uplink-resource/DESCRIPTOR.md; this is
// the machine-readable form. Key invariants:
//   - bytes internally (u64), decimal SI on external interfaces
//   - money in integer minor units, no floats in accounting
//   - unknown is a first-class value, defaulting to conservative
//   - configured capacity is separate from measured performance

use serde::{Deserialize, Serialize};

/// The global policy mode (DESCRIPTOR.md §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PolicyMode {
    /// Prefer unmetered > unlimited > finite; preserve paid resources.
    #[default]
    Economy,
    /// Prefer highest expected bandwidth among eligible.
    Performance,
    /// Score = bandwidth − cost − exhaustion risk.
    Balanced,
    /// Only `backup_only` uplinks are eligible.
    BackupOnly,
    /// The operator's selection is authoritative (hard limits still apply).
    Manual,
}

impl core::fmt::Display for PolicyMode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Economy => "economy",
            Self::Performance => "performance",
            Self::Balanced => "balanced",
            Self::BackupOnly => "backup-only",
            Self::Manual => "manual",
        })
    }
}

impl core::str::FromStr for PolicyMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "economy" => Ok(Self::Economy),
            "performance" => Ok(Self::Performance),
            "balanced" => Ok(Self::Balanced),
            "backup-only" | "backup_only" => Ok(Self::BackupOnly),
            "manual" => Ok(Self::Manual),
            other => Err(format!(
                "invalid policy mode {other:?} (expected economy|performance|balanced|backup-only|manual)"
            )),
        }
    }
}

/// The metered dimension: a tri-state, never inferred from bearer type.
/// Accepts BOTH `false`/`true` (boolean shorthand: unmetered/metered)
/// and `"yes"`/`"no"`/`"unknown"` (explicit strings) — the mission's
/// example config uses booleans; programmatic JSON uses the strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Metered {
    /// Consumption has a marginal monetary cost.
    Yes,
    /// No marginal cost.
    No,
    /// Insufficient information — conservative default applies.
    #[default]
    Unknown,
}

impl Serialize for Metered {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Yes => s.serialize_bool(true),
            Self::No => s.serialize_bool(false),
            Self::Unknown => s.serialize_str("unknown"),
        }
    }
}

impl<'de> Deserialize<'de> for Metered {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = Metered;
            fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                f.write_str("bool or \"yes\"|\"no\"|\"unknown\"")
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(if v { Metered::Yes } else { Metered::No })
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                match v {
                    "yes" | "true" => Ok(Metered::Yes),
                    "no" | "false" => Ok(Metered::No),
                    "unknown" => Ok(Metered::Unknown),
                    other => Err(E::custom(format!("invalid metered value {other:?}"))),
                }
            }
        }
        d.deserialize_any(V)
    }
}

impl core::fmt::Display for Metered {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Yes => "metered",
            Self::No => "unmetered",
            Self::Unknown => "unknown",
        })
    }
}

/// The allowance dimension: whether volume is subject to a finite limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AllowanceKind {
    /// No known volume allowance.
    Unlimited,
    /// A finite allowance (via total_bytes, or the referenced pool).
    Finite,
    /// Cannot establish — tracked, flagged, no hard stop.
    #[default]
    Unknown,
}

impl core::fmt::Display for AllowanceKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Unlimited => "unlimited",
            Self::Finite => "finite",
            Self::Unknown => "unknown",
        })
    }
}

/// Behavior when a finite allowance reaches zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OnExhaustion {
    /// Stop forwarding on this uplink (hard stop).
    #[default]
    Disable,
    /// Shape to `throttle_bps`.
    Throttle,
    /// Keep forwarding but require explicit operator approval first.
    RequireApproval,
    /// Continue at `overage_cost_per_byte` (subject to the spend ceiling).
    Overage,
}

impl core::fmt::Display for OnExhaustion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Disable => "disable",
            Self::Throttle => "throttle",
            Self::RequireApproval => "require_approval",
            Self::Overage => "overage",
        })
    }
}

/// Bearer type — a label for humans and conflict checks; NEVER a basis
/// for economic inference (DESCRIPTOR.md §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Bearer {
    /// Wired ethernet uplink.
    #[default]
    Ethernet,
    /// Wi-Fi client uplink.
    Wifi,
    /// Cellular modem uplink.
    Cellular,
    /// USB-tethered phone uplink.
    UsbTether,
    /// PPPoE uplink.
    Pppoe,
    /// Another TollGate upstream (chained resource).
    TollgateUpstream,
}

impl core::fmt::Display for Bearer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Ethernet => "ethernet",
            Self::Wifi => "wifi",
            Self::Cellular => "cellular",
            Self::UsbTether => "usb_tether",
            Self::Pppoe => "pppoe",
            Self::TollgateUpstream => "tollgate_upstream",
        })
    }
}

/// Traffic classes the accounting layer discriminates (ACCOUNTING.md §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TrafficClass {
    /// Forwarded traffic from paying TollGate clients.
    #[default]
    Customer,
    /// The router's own egress (updates, DNS, NTP).
    Router,
    /// SSH/health probes from the management network.
    Management,
    /// Unpaid/exempt (mDNS, portal probes).
    Exempt,
}

impl core::fmt::Display for TrafficClass {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Customer => "customer",
            Self::Router => "router",
            Self::Management => "management",
            Self::Exempt => "exempt",
        })
    }
}

/// The renewal schedule for a pool or allowance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Renewal {
    /// Never renews (one-shot prepaid).
    #[default]
    None,
    /// Renews monthly (see `renewal_day`).
    Monthly,
    /// Renews weekly.
    Weekly,
    /// Renews daily.
    Daily,
}

impl core::fmt::Display for Renewal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::None => "none",
            Self::Monthly => "monthly",
            Self::Weekly => "weekly",
            Self::Daily => "daily",
        })
    }
}

/// The global uplink policy section (`[uplink_policy]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct UplinkPolicy {
    /// The global selection mode.
    pub mode: PolicyMode,
    /// Refuse forwarding over unknown-cost uplinks (default false = refuse).
    #[serde(default)]
    pub allow_unknown_cost: bool,
    /// Allow traffic that triggers paid overage.
    #[serde(default)]
    pub allow_paid_overage: bool,
}

/// A shared allowance pool (`[[uplink_pool]]`): ONE subscription, ONE
/// allowance, however many interfaces reference it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UplinkPool {
    /// Stable shared-pool identifier.
    pub id: String,
    /// Total allowance in bytes (decimal SI on external interfaces).
    pub total_bytes: u64,
    /// Operator-declared remaining (never auto-derived from local
    /// counters — ACCOUNTING.md §1).
    pub remaining_bytes: u64,
    /// Renewal schedule for the allowance.
    #[serde(default)]
    pub renewal: Renewal,
    /// Day-of-month for monthly renewal.
    #[serde(default)]
    pub renewal_day: u8,
    /// Whether unused allowance rolls over into the next period.
    #[serde(default)]
    pub rollover: bool,
    /// Behavior when the pool is exhausted.
    #[serde(default)]
    pub on_exhaustion: OnExhaustion,
    /// Used when on_exhaustion = throttle.
    #[serde(default)]
    pub throttle_bps: u64,
}

/// Configured throughput ceilings — distinct from measured performance
/// (which the accounting layer tracks separately and never writes here).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Capacity {
    /// Configured download ceiling in bits per second.
    pub download_bps: u64,
    /// Configured upload ceiling in bits per second.
    pub upload_bps: u64,
    /// What the operator expects (informs selection, not enforcement).
    #[serde(default)]
    pub expected_download_bps: u64,
    /// Expected upload rate in bits per second (informs selection).
    #[serde(default)]
    pub expected_upload_bps: u64,
    /// Shared radio (wifi/cellular): radio name for conflict checks.
    #[serde(default)]
    pub radio: String,
    /// STA+AP on the same radio (channel-locked conflict).
    #[serde(default)]
    pub concurrent_ap: bool,
}

/// Economic properties.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Cost {
    /// Whether consumption has a marginal monetary cost.
    /// Absent key defaults to `unknown` (conservative, DESCRIPTOR.md §4).
    #[serde(default)]
    pub metered: Metered,
    /// ISO code or minor-unit form ("USD-cent"); empty when unmetered.
    #[serde(default)]
    pub currency: String,
    /// Integer minor units per byte; 0 when unmetered.
    #[serde(default)]
    pub cost_per_byte: u64,
    /// Per renewal period, minor units (informational).
    #[serde(default)]
    pub fixed_cost: u64,
    /// One-time activation cost in integer minor units.
    #[serde(default)]
    pub activation_cost: u64,
    /// Per-byte overage cost in minor units (when on_exhaustion = overage).
    #[serde(default)]
    pub overage_cost_per_byte: u64,
    /// Hard ceiling on automatic spend per renewal period; 0 = none.
    /// Manual `uplink select` cannot silently exceed this.
    #[serde(default)]
    pub spend_ceiling: u64,
}

/// Per-interface allowance (ignored when a pool is referenced).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Allowance {
    /// Whether the allowance is unlimited, finite, or unknown.
    pub kind: AllowanceKind,
    /// Total allowance in bytes (finite per-interface allowances).
    pub total_bytes: u64,
    /// Operator-declared; see DESCRIPTOR.md §5. When absent on a finite
    /// allowance it defaults to `total_bytes` (the full allowance).
    pub remaining_bytes: u64,
    /// Held back from customer token issuance (not from forwarding).
    pub reserve_bytes: u64,
    /// Behavior when the per-interface allowance is exhausted.
    pub on_exhaustion: OnExhaustion,
    /// Throttle rate in bits per second when on_exhaustion = throttle.
    pub throttle_bps: u64,
}

impl Default for Allowance {
    fn default() -> Self {
        Self {
            kind: AllowanceKind::Unknown,
            total_bytes: 0,
            remaining_bytes: 0,
            reserve_bytes: 0,
            on_exhaustion: OnExhaustion::Disable,
            throttle_bps: 0,
        }
    }
}

impl<'de> Deserialize<'de> for Allowance {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            #[serde(default)]
            kind: Option<AllowanceKind>,
            #[serde(default)]
            total_bytes: Option<u64>,
            #[serde(default)]
            remaining_bytes: Option<u64>,
            #[serde(default)]
            reserve_bytes: Option<u64>,
            #[serde(default)]
            on_exhaustion: Option<OnExhaustion>,
            #[serde(default)]
            throttle_bps: Option<u64>,
        }
        let raw = Raw::deserialize(d)?;
        let kind = raw.kind.unwrap_or_default();
        let total_bytes = raw.total_bytes.unwrap_or(0);
        let remaining_bytes = raw
            .remaining_bytes
            .unwrap_or(if kind == AllowanceKind::Finite {
                total_bytes
            } else {
                0
            });
        Ok(Self {
            kind,
            total_bytes,
            remaining_bytes,
            reserve_bytes: raw.reserve_bytes.unwrap_or(0),
            on_exhaustion: raw.on_exhaustion.unwrap_or_default(),
            throttle_bps: raw.throttle_bps.unwrap_or(0),
        })
    }
}

/// Policy properties.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UplinkPolicyProps {
    /// Lower = preferred (netifd-metric aligned).
    pub priority: u32,
    /// Whether automatic policy modes may select this uplink.
    #[serde(default = "default_true")]
    pub automatic_use: bool,
    /// Whether customer traffic may use this uplink.
    #[serde(default = "default_true")]
    pub customer_use: bool,
    /// Whether management traffic may use this uplink.
    #[serde(default = "default_true")]
    pub management_use: bool,
    /// Whether this uplink is reserved for backup-only mode.
    #[serde(default)]
    pub backup_only: bool,
    /// Traffic classes this uplink permits (empty = all classes).
    #[serde(default)]
    pub traffic_classes: Vec<TrafficClass>,
}

fn default_true() -> bool {
    true
}

/// One uplink resource (`[[uplink]]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Uplink {
    /// Stable resource identifier (alphanumeric, dash, underscore).
    pub id: String,
    /// Logical OpenWrt/netifd interface name.
    pub interface: String,
    /// Physical/logical bearer type (informational; never implies cost).
    pub bearer: Bearer,
    /// Human-readable label.
    #[serde(default)]
    pub label: String,
    /// Reference to a shared pool; empty = none.
    #[serde(default)]
    pub pool: String,
    /// Provider or carrier name (informational).
    #[serde(default)]
    pub provider: String,
    /// Provider-side subscription identifier (informational).
    #[serde(default)]
    pub subscription_id: String,
    /// Configured capacity ceilings and expected rates.
    pub capacity: Capacity,
    /// Economic properties (metered, per-byte cost, ceilings).
    pub cost: Cost,
    /// Per-interface allowance (ignored when `pool` is set).
    #[serde(default)]
    pub allowance: Allowance,
    /// Policy properties (priority, automatic/customer/management use).
    pub policy: UplinkPolicyProps,
}

/// The full descriptor document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct UplinkDescriptor {
    /// Descriptor schema version (currently 1).
    pub schema_version: u32,
    /// Global selection policy section.
    #[serde(default)]
    pub uplink_policy: UplinkPolicy,
    /// Shared allowance pools.
    #[serde(default, rename = "uplink_pool")]
    pub uplink_pools: Vec<UplinkPool>,
    /// Configured uplink resources.
    #[serde(rename = "uplink")]
    pub uplinks: Vec<Uplink>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = r#"
schema_version = 1

[uplink_policy]
mode = "economy"
allow_unknown_cost = false
allow_paid_overage = false

[[uplink_pool]]
id = "phone-monthly"
total_bytes = 10000000000
remaining_bytes = 7420000000
renewal = "monthly"
renewal_day = 1
on_exhaustion = "disable"

[[uplink]]
id = "cable"
interface = "wan"
bearer = "ethernet"
label = "House fibre"
pool = ""

[uplink.capacity]
download_bps = 10000000
upload_bps = 2000000

[uplink.cost]
metered = false

[uplink.allowance]
kind = "unlimited"

[uplink.policy]
priority = 10
automatic_use = true

[[uplink]]
id = "phone"
interface = "usbwan"
bearer = "usb_tether"
label = "Phone tether"
pool = "phone-monthly"

[uplink.capacity]
download_bps = 300000000
upload_bps = 50000000

[uplink.cost]
metered = false

[uplink.allowance]
kind = "finite"

[uplink.policy]
priority = 20
automatic_use = true
"#;

    #[test]
    fn parses_the_example() {
        let d: UplinkDescriptor = toml::from_str(EXAMPLE).expect("parse");
        assert_eq!(d.schema_version, 1);
        assert_eq!(d.uplinks.len(), 2);
        assert_eq!(d.uplink_pools.len(), 1);
        assert_eq!(d.uplinks[0].id, "cable");
        assert_eq!(d.uplinks[0].bearer, Bearer::Ethernet);
        assert!(matches!(d.uplinks[0].cost.metered, Metered::No));
        assert_eq!(d.uplinks[0].allowance.kind, AllowanceKind::Unlimited);
        assert_eq!(d.uplinks[1].pool, "phone-monthly");
        assert_eq!(d.uplink_pools[0].remaining_bytes, 7_420_000_000);
    }

    #[test]
    fn unknown_cost_defaults_conservative() {
        let d: UplinkDescriptor = toml::from_str(
            r#"
schema_version = 1
[[uplink]]
id = "x"
interface = "wan"
bearer = "wifi"
[uplink.capacity]
download_bps = 1
upload_bps = 1
[uplink.cost]
metered = "unknown"
[uplink.policy]
priority = 1
"#,
        )
        .expect("parse");
        assert!(matches!(d.uplinks[0].cost.metered, Metered::Unknown));
        // The DEFAULT policy is conservative (allow_unknown_cost=false):
        assert!(!d.uplink_policy.allow_unknown_cost);
    }

    #[test]
    fn absent_allowance_is_unknown() {
        // Absent [uplink.allowance] entirely: kind = unknown per DESCRIPTOR.md §4.
        let d: UplinkDescriptor = toml::from_str(
            r#"
schema_version = 1
[[uplink]]
id = "y"
interface = "wan"
bearer = "ethernet"
[uplink.capacity]
download_bps = 1
upload_bps = 1
[uplink.cost]
metered = false
[uplink.policy]
priority = 1
"#,
        )
        .expect("parse");
        assert_eq!(d.uplinks[0].allowance.kind, AllowanceKind::Unknown);
        assert_eq!(d.uplinks[0].allowance.total_bytes, 0);
    }

    #[test]
    fn absent_metered_is_unknown_conservative() {
        let d: UplinkDescriptor = toml::from_str(
            r#"
schema_version = 1
[[uplink]]
id = "y"
interface = "wan"
bearer = "ethernet"
[uplink.capacity]
download_bps = 1
upload_bps = 1
[uplink.cost]
[uplink.policy]
priority = 1
"#,
        )
        .expect("parse");
        assert!(matches!(d.uplinks[0].cost.metered, Metered::Unknown));
    }

    #[test]
    fn absent_remaining_on_finite_defaults_to_total() {
        let d: UplinkDescriptor = toml::from_str(
            r#"
schema_version = 1
[[uplink]]
id = "y"
interface = "wan"
bearer = "ethernet"
[uplink.capacity]
download_bps = 1
upload_bps = 1
[uplink.cost]
metered = false
[uplink.allowance]
kind = "finite"
total_bytes = 5000000000
[uplink.policy]
priority = 1
"#,
        )
        .expect("parse");
        assert_eq!(d.uplinks[0].allowance.remaining_bytes, 5_000_000_000);
    }

    #[test]
    fn serialization_roundtrip() {
        let d: UplinkDescriptor = toml::from_str(EXAMPLE).expect("parse");
        let s = toml::to_string(&d).expect("ser");
        let d2: UplinkDescriptor = toml::from_str(&s).expect("de");
        assert_eq!(d, d2);
    }
}
