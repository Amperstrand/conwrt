//! # conwrt-uplink — uplink resource management
//!
//! The connectivity-resource layer for conwrt (mission 2026-12-23):
//!
//! - [`descriptor`] — the Uplink Resource Descriptor schema v1 (TOML):
//!   four independent dimension groups (metered / allowance / capacity /
//!   policy), unknown as a first-class conservative value.
//! - [`accounting`] — the two-file ledger (state checkpoint + append-only
//!   snapshots) with counter-reset/wrap/reboot handling.
//! - [`policy`] — the five policy modes and the eligibility/scoring
//!   engine whose hard constraints outrank all preference scores.
//!
//! Design docs: `docs/uplink-resource/{DESCRIPTOR,ACCOUNTING,PRIOR-ART}.md`.

/// Accounting ledger: counter deltas, reset handling, pool/sellable capacity.
pub mod accounting;
/// Counter collector: sysfs/nft source seam, interval ticks, usage report.
pub mod collector;
/// Uplink Resource Descriptor schema v1 types and parsing.
pub mod descriptor;
/// Selection policy: eligibility constraints, modes, and ranking.
pub mod policy;

pub use descriptor::{AllowanceKind, Bearer, Metered, OnExhaustion, PolicyMode, UplinkDescriptor};
