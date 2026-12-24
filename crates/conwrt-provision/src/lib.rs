//! # conwrt-provision
//!
//! Encrypted desired-state delivery (`provision.v1`): the payload layer
//! of ADR-0006's profiles. A host compiles a profile to an instantiated
//! plan, seals it per device, signs it with the fleet key; the device
//! agent verifies, opens, applies and acknowledges. The host's oracle is
//! `conwrt profile check` on its own channel.
//!
//! - [`keys`] — the per-device HKDF key and the fleet Ed25519 keypair.
//! - [`envelope`] — the sealed wire format (encrypt-then-sign).
//! - [`server`] — the HTTP serving store (ciphertext only).
//! - [`agent`] — the device-side client core (verify → open → apply →
//!   checks → ack), transport-agnostic where it can be.
//!
//! Fail-closed everywhere: a bad signature, a wrong device, an AEAD
//! failure and a stale epoch are distinct errors, and nothing is ever
//! applied unsigned. Secrets exist only inside the sealed payload — and
//! after apply, in the device's uci (the profile.v1 model).

pub mod agent;
pub mod artifact;
pub mod envelope;
pub mod keys;
pub mod server;

/// The schema tag carried by every envelope.
pub const SCHEMA: &str = "provision.v1";
/// The HKDF info domain for the per-device envelope key (identity.rs
/// v2 construction, a new domain — HKDF separation keeps it from ever
/// colliding with the fleet password domains).
pub const KEY_DOMAIN: &str = "conwrt-provision-v1:envelope";
