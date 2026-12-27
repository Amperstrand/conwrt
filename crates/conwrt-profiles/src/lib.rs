//! # conwrt-profiles
//!
//! Declared-state device profiles (ADR-0006): say what a device should
//! look like in a `profile.v1` TOML file, and converge the existing
//! conwrt plan/apply/verify executor onto it.
//!
//! - [`desired`] — the data model and its validator. A profile is a
//!   header, a body of desired state, and any number of inline modules
//!   that may declare conflicts with each other. Composition is checked,
//!   not assumed: every conflict is refused, all of them at once.
//! - [`secrets`] — references to secrets held outside the file, the store
//!   that resolves them, and the digest comparison that keeps their
//!   values off the wire and out of every report. A `secret://kms/…`
//!   reference (a key of the fleet key service) is accepted and resolved by
//!   nothing here: `conwrt configure` resolves it.
//! - [`live`] — the live state of a device, as one read-only collector
//!   run reports it.
//! - [`compile`] — `(profile, live state)` to a redacted delta
//!   [`Plan`](conwrt_core::plan::Plan) and a drift report. An in-sync
//!   device yields a plan with no ops and no checks; every op a delta
//!   does carry is paired with the check that proves it.
//! - [`bssid`] — whether the AP interfaces a profile declares beacon on
//!   addresses nobody else beacons on (#1278): the declared `macaddr`s,
//!   the device's live addresses, and a scan the operator passes in.
//!   Whatever could not be read is "not checked", never "ok".
//! - [`parse`] (feature `toml`) — the file format.
//!
//! Tier-A crate (ADR-0002): `no_std` + `alloc`; the `std` feature adds the
//! host secret stores.
#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![cfg_attr(docsrs, feature(doc_auto_cfg))]

extern crate alloc;

pub mod bssid;
pub mod compile;
pub mod desired;
pub mod live;
#[cfg(feature = "toml")]
pub mod parse;
pub mod secrets;

pub use bssid::{BssidCheck, BssidFinding, DeclaredAp, Neighbours, Scan, ScanBss, ScanError};
pub use compile::{
    CompileError, Compiled, DIGEST_PLACEHOLDER, DriftItem, DriftKind, Shown, carries_placeholders,
    compile, compile_with, staged_the_apply_would_commit,
};
pub use desired::{
    DesiredProfile, Hooks, Module, ProfileError, ProfileHeader, ProfileValue, SCHEMA_VERSION,
    ServiceState, StateBlock, UciAbsent, UciSection,
};
pub use live::{
    InterfaceRead, LiveConfig, LiveInterface, LiveSection, LiveService, LiveState, LiveValue,
    render_collect_script,
};
#[cfg(feature = "toml")]
pub use parse::parse_profile;
#[cfg(feature = "std")]
pub use secrets::HostSecretStore;
pub use secrets::{
    KMS_ID_PATTERN, KMS_PURPOSE_PATTERN, SECRET_SCHEME, Secret, SecretError, SecretRef,
    SecretStore, sha256_hex,
};
