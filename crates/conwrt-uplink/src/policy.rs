//! Uplink selection policy (DESCRIPTOR.md §6): the five modes and the
//! eligibility/scoring engine. Hard constraints ALWAYS outrank scores;
//! one active forwarding uplink at a time (netifd metrics — the
//! existing net-roles machinery).

use crate::accounting::AccountingState;
use crate::descriptor::{
    AllowanceKind, Metered, PolicyMode, Uplink, UplinkDescriptor, UplinkPolicy,
};

/// Why an uplink is (in)eligible — the CLI surfaces these reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ineligible {
    /// Cost is unknown and the policy does not allow unknown-cost uplinks.
    UnknownCost {
        /// Whether the policy's allow_unknown_cost flag is set.
        allow_unknown: bool,
    },
    /// The finite allowance is exhausted under a hard-stop policy.
    PoolExhausted {
        /// The effective on_exhaustion behavior name.
        on_exhaustion: String,
    },
    /// The uplink's automatic spend ceiling has been exceeded.
    SpendCeilingExceeded,
    /// Backup-only uplink used outside backup-only mode.
    BackupOnlyWhenNotBackupMode,
    /// Policy properties forbid customer traffic on this uplink.
    CustomerUseForbidden,
    /// Automatic policy modes may not select this uplink.
    AutomaticUseForbidden,
    /// Non-backup uplink used in backup-only mode.
    NotBackupEligible,
}

impl core::fmt::Display for Ineligible {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownCost {
                allow_unknown: false,
            } => {
                write!(f, "cost unknown and allow_unknown_cost=false")
            }
            Self::UnknownCost { .. } => write!(f, "cost unknown"),
            Self::PoolExhausted { on_exhaustion } => {
                write!(f, "allowance exhausted ({on_exhaustion})")
            }
            Self::SpendCeilingExceeded => write!(f, "spend ceiling exceeded"),
            Self::BackupOnlyWhenNotBackupMode => {
                write!(f, "backup-only uplink outside backup mode")
            }
            Self::CustomerUseForbidden => write!(f, "customer use forbidden"),
            Self::AutomaticUseForbidden => write!(f, "automatic use forbidden"),
            Self::NotBackupEligible => write!(f, "not backup-eligible"),
        }
    }
}

/// The eligibility verdict for one uplink under the global policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Eligibility {
    /// The uplink passes all hard constraints and may be selected.
    Eligible,
    /// The uplink fails a hard constraint; the reason is attached.
    Ineligible(Ineligible),
    /// Eligible but held back (manual mode without a selection, or
    /// backup_only in a non-backup mode).
    Held,
}

/// The selection result: the winning uplink (if any) with the ordering.
#[derive(Debug, Clone, PartialEq)]
pub struct Selection {
    /// The winning uplink id, or None when no uplink is eligible.
    pub selected: Option<String>,
    /// The full ordering with eligibility annotations (for `uplink status`).
    pub ranked: Vec<(String, Eligibility)>,
}

/// Evaluate hard constraints for one uplink. These are non-negotiable:
/// a manual `select` cannot override them (the CLI refuses instead).
fn hard_constraints(
    descriptor: &UplinkDescriptor,
    u: &Uplink,
    policy: &UplinkPolicy,
    state: &AccountingState,
    mode: PolicyMode,
) -> Eligibility {
    // 1. Unknown cost + conservative default = ineligible.
    if matches!(u.cost.metered, Metered::Unknown) && !policy.allow_unknown_cost {
        return Eligibility::Ineligible(Ineligible::UnknownCost {
            allow_unknown: policy.allow_unknown_cost,
        });
    }
    // 2. Exhausted allowance: hard stop unless throttling or explicitly
    //    allowed paid overage. `require_approval` has no approval channel
    //    here, so it is conservatively a hard stop (operator can reconcile
    //    or raise the allowance).
    let exhausted = effective_allowance_exhausted(descriptor, u, state);
    if exhausted {
        let on = effective_on_exhaustion(descriptor, u);
        let hard_stop = match on {
            "disable" | "require_approval" => true,
            "overage" => !policy.allow_paid_overage,
            "throttle" => false,
            _ => true,
        };
        if hard_stop {
            return Eligibility::Ineligible(Ineligible::PoolExhausted {
                on_exhaustion: on.to_string(),
            });
        }
    }
    // 3. Automatic spend ceiling (minor units per renewal period). A
    //    manual selection cannot silently exceed it either.
    if u.cost.spend_ceiling > 0 {
        let spent = estimated_spend_minor(u, state);
        if spent >= u.cost.spend_ceiling {
            return Eligibility::Ineligible(Ineligible::SpendCeilingExceeded);
        }
    }
    // 4. Backup-only uplinks are ineligible outside backup mode
    //    (and IN backup mode, non-backup uplinks are ineligible).
    if u.policy.backup_only && mode != PolicyMode::BackupOnly {
        return Eligibility::Ineligible(Ineligible::BackupOnlyWhenNotBackupMode);
    }
    if mode == PolicyMode::BackupOnly && !u.policy.backup_only {
        return Eligibility::Ineligible(Ineligible::NotBackupEligible);
    }
    // 5. Policy properties: customer use is always required; automatic
    //    modes only consider automatic_use uplinks (manual may still
    //    select a non-automatic one if all other constraints pass).
    if !u.policy.customer_use {
        return Eligibility::Ineligible(Ineligible::CustomerUseForbidden);
    }
    if mode != PolicyMode::Manual && !u.policy.automatic_use {
        return Eligibility::Ineligible(Ineligible::AutomaticUseForbidden);
    }
    Eligibility::Eligible
}

fn estimated_spend_minor(u: &Uplink, state: &AccountingState) -> u64 {
    let bytes = state
        .uplinks
        .get(&u.id)
        .map(|a| a.rx_bytes.saturating_add(a.tx_bytes))
        .unwrap_or(0);
    bytes.saturating_mul(u.cost.cost_per_byte)
}

fn effective_on_exhaustion(descriptor: &UplinkDescriptor, u: &Uplink) -> &'static str {
    // Pool on_exhaustion takes precedence when a pool is referenced.
    let on = if !u.pool.is_empty() {
        descriptor
            .uplink_pools
            .iter()
            .find(|p| p.id == u.pool)
            .map(|p| p.on_exhaustion)
            .unwrap_or(u.allowance.on_exhaustion)
    } else {
        u.allowance.on_exhaustion
    };
    match on {
        crate::OnExhaustion::Disable => "disable",
        crate::OnExhaustion::Throttle => "throttle",
        crate::OnExhaustion::RequireApproval => "require_approval",
        crate::OnExhaustion::Overage => "overage",
    }
}

fn effective_allowance_exhausted(
    descriptor: &UplinkDescriptor,
    u: &Uplink,
    state: &AccountingState,
) -> bool {
    if !u.pool.is_empty() {
        if let Some(pa) = state.pools.get(&u.pool) {
            // Pool: the DECLARED remaining is authoritative.
            return pa.declared_remaining_bytes == 0;
        }
        if let Some(p) = descriptor.uplink_pools.iter().find(|p| p.id == u.pool) {
            return p.total_bytes > 0 && p.remaining_bytes == 0;
        }
        return false;
    }
    if u.allowance.kind != AllowanceKind::Finite {
        return false;
    }
    u.allowance.remaining_bytes == 0 && u.allowance.total_bytes > 0
}

/// Score an eligible uplink under the mode (higher = more preferred).
fn score(
    descriptor: &UplinkDescriptor,
    u: &Uplink,
    mode: PolicyMode,
    state: &AccountingState,
) -> i64 {
    let expected = u
        .capacity
        .expected_download_bps
        .max(u.capacity.download_bps);
    let bw_score = (expected / 1_000_000).min(i64::MAX as u64) as i64; // Mbps as integer
    let cost = u.cost.cost_per_byte.min(i64::MAX as u64) as i64;
    match mode {
        PolicyMode::Economy => {
            // Prefer unmetered > unlimited > finite-with-remaining > unknown;
            // among equals: lowest cost, then highest bandwidth.
            let tier = match u.cost.metered {
                Metered::No => 1_000_000,
                Metered::Unknown => 0,
                Metered::Yes => 0,
            } + match u.allowance.kind {
                AllowanceKind::Unlimited => 100_000,
                AllowanceKind::Finite => {
                    if crate::accounting::sellable_capacity(descriptor, state, &u.id) > 0 {
                        10_000
                    } else {
                        0
                    }
                }
                AllowanceKind::Unknown => 1_000,
            };
            tier - cost * 10 + bw_score
        }
        PolicyMode::Performance => {
            // Highest bandwidth; cost as tie-breaker.
            bw_score.saturating_mul(1000).saturating_sub(cost)
        }
        PolicyMode::Balanced => {
            // normalized bandwidth − marginal cost − exhaustion risk.
            let risk = if !u.pool.is_empty() {
                let total = descriptor
                    .uplink_pools
                    .iter()
                    .find(|p| p.id == u.pool)
                    .map(|p| p.total_bytes)
                    .unwrap_or(0);
                let sellable = crate::accounting::sellable_capacity(descriptor, state, &u.id);
                let used = total.saturating_sub(sellable).min(total);
                used.checked_mul(100)
                    .and_then(|v| v.checked_div(total))
                    .unwrap_or(0)
            } else if u.allowance.kind == AllowanceKind::Finite && u.allowance.total_bytes > 0 {
                let total = u.allowance.total_bytes;
                let sellable = crate::accounting::sellable_capacity(descriptor, state, &u.id);
                total.saturating_sub(sellable).min(total) * 100 / total
            } else {
                0
            };
            let risk = risk.min(100) as i64;
            bw_score
                .saturating_mul(100)
                .saturating_sub(cost.saturating_mul(50))
                .saturating_sub(risk.saturating_mul(10))
        }
        PolicyMode::BackupOnly | PolicyMode::Manual => {
            // Priority order only (manual/backup modes don't score).
            -(u.policy.priority as i64)
        }
    }
}

/// The full evaluation: eligibility (hard) then ordering (score then
/// priority). A manual selection (the `manual` argument, or the
/// descriptor's `manual` mode with a selected id) is authoritative for
/// WHICH eligible uplink is active, but hard constraints still win.
#[must_use]
pub fn evaluate(
    descriptor: &UplinkDescriptor,
    state: &AccountingState,
    manual: Option<&str>,
) -> Selection {
    let mode = descriptor.uplink_policy.mode;
    let effective_manual = manual;
    let mut eligible: Vec<(&Uplink, i64)> = Vec::new();
    let mut held: Vec<(String, Eligibility)> = Vec::new();

    for u in &descriptor.uplinks {
        let hard = hard_constraints(descriptor, u, &descriptor.uplink_policy, state, mode);
        if let Eligibility::Ineligible(why) = hard {
            held.push((u.id.clone(), Eligibility::Ineligible(why)));
            continue;
        }
        // Manual selection (either explicit override or manual mode):
        // only the selected uplink is active; the rest are held.
        if let Some(sel) = effective_manual {
            if u.id == sel {
                eligible.push((u, 0));
            } else {
                held.push((u.id.clone(), Eligibility::Held));
            }
            continue;
        }
        if mode == PolicyMode::Manual {
            // Manual mode without a selection: nothing is auto-selected.
            held.push((u.id.clone(), Eligibility::Held));
            continue;
        }
        let s = score(descriptor, u, mode, state);
        eligible.push((u, s));
    }

    // Sort: score DESC, then priority ASC (lower priority number = preferred).
    eligible.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then(a.0.policy.priority.cmp(&b.0.policy.priority))
    });
    let selected = eligible.first().map(|(u, _)| u.id.clone());

    let mut ranked: Vec<(String, Eligibility)> = Vec::new();
    if let Some(sel) = &selected {
        ranked.push((sel.clone(), Eligibility::Eligible));
    }
    for (u, _) in &eligible {
        if Some(&u.id) != selected.as_ref() {
            ranked.push((u.id.clone(), Eligibility::Eligible));
        }
    }
    ranked.extend(held);
    Selection { selected, ranked }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desc(toml: &str) -> UplinkDescriptor {
        toml::from_str(toml).unwrap()
    }

    const TWO_UPLINKS: &str = r#"
schema_version = 1
[uplink_policy]
mode = "economy"

[[uplink]]
id = "cable"
interface = "wan"
bearer = "ethernet"
[uplink.capacity]
download_bps = 10000000
upload_bps = 2000000
[uplink.cost]
metered = false
[uplink.allowance]
kind = "unlimited"
[uplink.policy]
priority = 10

[[uplink]]
id = "phone"
interface = "usbwan"
bearer = "usb_tether"
[uplink.capacity]
download_bps = 300000000
upload_bps = 50000000
[uplink.cost]
metered = false
[uplink.allowance]
kind = "finite"
total_bytes = 10000000000
remaining_bytes = 7420000000
[uplink.policy]
priority = 20
"#;

    #[test]
    fn economy_prefers_unlimited_over_finite() {
        let d = desc(TWO_UPLINKS);
        let s = AccountingState::default();
        let sel = evaluate(&d, &s, None);
        assert_eq!(sel.selected.as_deref(), Some("cable"));
    }

    #[test]
    fn performance_prefers_fastest() {
        let d = desc(&TWO_UPLINKS.replace("economy", "performance"));
        let s = AccountingState::default();
        let sel = evaluate(&d, &s, None);
        assert_eq!(sel.selected.as_deref(), Some("phone")); // 300 Mbps > 10 Mbps
    }

    #[test]
    fn unknown_cost_is_ineligible_by_default() {
        let d = desc(
            r#"
schema_version = 1
[[uplink]]
id = "x"
interface = "wan"
bearer = "wifi"
[uplink.capacity]
download_bps = 100000000
upload_bps = 1000000
[uplink.cost]
metered = "unknown"
[uplink.allowance]
kind = "unknown"
[uplink.policy]
priority = 1
"#,
        );
        let s = AccountingState::default();
        let sel = evaluate(&d, &s, None);
        assert!(sel.selected.is_none());
        assert!(matches!(
            sel.ranked[0].1,
            Eligibility::Ineligible(Ineligible::UnknownCost { .. })
        ));
    }

    #[test]
    fn exhausted_disable_is_hard_stop_even_manual() {
        let d = desc(
            r#"
schema_version = 1
[uplink_policy]
mode = "manual"
[[uplink]]
id = "dead"
interface = "wan"
bearer = "cellular"
[uplink.capacity]
download_bps = 100000000
upload_bps = 1000000
[uplink.cost]
metered = true
cost_per_byte = 2
[uplink.allowance]
kind = "finite"
total_bytes = 1000000
remaining_bytes = 0
on_exhaustion = "disable"
[uplink.policy]
priority = 1
"#,
        );
        let s = AccountingState::default();
        // Manual selection of an exhausted uplink: the hard constraint
        // wins — the evaluation refuses (the CLI must explain, not forward).
        let sel = evaluate(&d, &s, Some("dead"));
        assert!(sel.selected.is_none());
        assert!(matches!(
            sel.ranked[0].1,
            Eligibility::Ineligible(Ineligible::PoolExhausted { .. })
        ));
    }
    #[test]
    fn manual_override_selects_eligible_uplink_in_any_mode() {
        let d = desc(TWO_UPLINKS); // economy mode, cable preferred automatically
        let s = AccountingState::default();
        let sel = evaluate(&d, &s, Some("phone"));
        assert_eq!(sel.selected.as_deref(), Some("phone"));
        assert!(matches!(sel.ranked[1].1, Eligibility::Held));
    }

    #[test]
    fn manual_mode_without_selection_selects_nothing() {
        let d = desc(&TWO_UPLINKS.replace("economy", "manual"));
        let s = AccountingState::default();
        let sel = evaluate(&d, &s, None);
        assert!(sel.selected.is_none());
        assert!(
            sel.ranked
                .iter()
                .all(|(_, el)| matches!(el, Eligibility::Held))
        );
    }

    #[test]
    fn spend_ceiling_is_a_hard_stop() {
        let d = desc(
            r#"
schema_version = 1
[[uplink]]
id = "paid"
interface = "wan"
bearer = "cellular"
[uplink.capacity]
download_bps = 100000000
upload_bps = 1000000
[uplink.cost]
metered = true
cost_per_byte = 2
spend_ceiling = 1000
[uplink.allowance]
kind = "unlimited"
[uplink.policy]
priority = 1
"#,
        );
        let mut s = AccountingState::default();
        s.uplinks.insert(
            "paid".into(),
            crate::accounting::UplinkAccounting {
                tx_bytes: 600,
                ..Default::default()
            },
        );
        let sel = evaluate(&d, &s, Some("paid"));
        assert!(sel.selected.is_none());
        assert!(matches!(
            sel.ranked[0].1,
            Eligibility::Ineligible(Ineligible::SpendCeilingExceeded)
        ));
    }

    #[test]
    fn overage_requires_allow_paid_overage() {
        let toml = r#"
schema_version = 1
[uplink_policy]
mode = "economy"
allow_paid_overage = false
[[uplink]]
id = "over"
interface = "wan"
bearer = "cellular"
[uplink.capacity]
download_bps = 100000000
upload_bps = 1000000
[uplink.cost]
metered = true
cost_per_byte = 2
overage_cost_per_byte = 3
[uplink.allowance]
kind = "finite"
total_bytes = 1000
remaining_bytes = 0
on_exhaustion = "overage"
[uplink.policy]
priority = 1
"#;
        let s = AccountingState::default();
        let d = desc(toml);
        assert!(evaluate(&d, &s, None).selected.is_none());
        let d2 = desc(&toml.replace("allow_paid_overage = false", "allow_paid_overage = true"));
        assert_eq!(evaluate(&d2, &s, None).selected.as_deref(), Some("over"));
    }
}
