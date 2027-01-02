//! Helpers shared by the `conwrt-cli` integration tests (`tests/*.rs`).
//! Not a test crate of its own: cargo compiles it only through `mod common;`.

/// Lowercase hex SHA-256 of `bytes` — the digest the CLI pins and reports.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}
