//! Per-device and fleet keys.
//!
//! The per-device key follows the canonical identity construction
//! (`conwrt-core` identity v2): RFC 5869 extract-then-expand with
//! `ikm = fleet salt`, `salt = mac12`, and a provision-specific info
//! domain — one derivation, never mixed with the password domains.
//!
//! The fleet key is Ed25519: signing is deterministic (RFC 8032), the
//! public half ships on every device, the seed stays SOPS-encrypted in
//! the private bench store. Nothing secret lives in this repository.

use core::fmt;

use chacha20poly1305::KeyInit;
use ed25519_dalek::{SigningKey, VerifyingKey};
use hkdf::Hkdf;
use sha2::Sha256;

/// Why a key could not be loaded or derived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    /// The MAC is not 12 lowercase hex characters.
    Mac(String),
    /// The fleet salt is not the accepted shape. The VALUE is never
    /// carried (it is secret material — an error that prints it would
    /// leak it into terminal and automation logs).
    Salt,
    /// A key file does not carry the expected 64 hex characters.
    KeyFile(String),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mac(m) => write!(f, "device must be 12 lowercase hex characters, got {m:?}"),
            Self::Salt => write!(
                f,
                "fleet salt must be 8-128 chars of [A-Za-z0-9_-] (single-quote shell-safe)"
            ),
            Self::KeyFile(s) => write!(f, "key material must be 64 hex characters, got {s:?}"),
        }
    }
}

impl std::error::Error for KeyError {}

/// Strip `:` and lowercase a MAC (`AA:BB:…` → `aabb…`).
#[must_use]
pub fn clean_mac(mac: &str) -> String {
    mac.replace([':', '-'], "").to_lowercase()
}

/// Validate a mac12.
#[must_use]
pub fn mac_is_valid(mac12: &str) -> bool {
    mac12.len() == 12 && mac12.chars().all(|c| c.is_ascii_hexdigit())
}

/// Validate a fleet salt (identity v1's rule: shell-safe single-quoted).
#[must_use]
pub fn salt_is_valid(salt: &str) -> bool {
    (8..=128).contains(&salt.len())
        && salt
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

fn checked(mac12: &str, salt: &str) -> Result<(), KeyError> {
    if !mac_is_valid(mac12) {
        return Err(KeyError::Mac(mac12.to_string()));
    }
    if !salt_is_valid(salt) {
        return Err(KeyError::Salt);
    }
    Ok(())
}

/// The per-device AEAD key: 32 bytes of
/// `HKDF-SHA256(ikm = salt, salt = mac12, info = KEY_DOMAIN)`.
pub fn device_key(mac12: &str, fleet_salt: &str) -> Result<[u8; 32], KeyError> {
    checked(mac12, fleet_salt)?;
    let hk = Hkdf::<Sha256>::new(Some(mac12.as_bytes()), fleet_salt.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(crate::KEY_DOMAIN.as_bytes(), &mut okm)
        .expect("32 bytes is a valid HKDF-SHA256 length");
    Ok(okm)
}

/// The AEAD cipher for one device key.
pub fn aead_for(key: &[u8; 32]) -> chacha20poly1305::ChaCha20Poly1305 {
    chacha20poly1305::ChaCha20Poly1305::new(key.into())
}

/// Parse 64 hex characters into 32 bytes.
pub fn parse_key32(hex_text: &str) -> Result<[u8; 32], KeyError> {
    let mut out = [0u8; 32];
    if hex_text.len() != 64 || !hex_text.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(KeyError::KeyFile(format!(
            "{} character(s), expected 64 hex",
            hex_text.len()
        )));
    }
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex_text[i * 2..i * 2 + 2], 16)
            .map_err(|_| KeyError::KeyFile(hex_text.len().to_string()))?;
    }
    Ok(out)
}

/// Hex-encode (lowercase), the identity.rs convention.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use core::fmt::Write as _;
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The fleet signing key from a 32-byte seed.
#[must_use]
pub fn fleet_signing_key(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed)
}

/// The fleet public key of a seed, hex — what gets baked on devices.
#[must_use]
pub fn fleet_public_hex(seed: &[u8; 32]) -> String {
    use ed25519_dalek::VerifyingKey;
    hex(&VerifyingKey::from(&SigningKey::from_bytes(seed)).to_bytes())
}

/// The fleet verifying key from 32 raw bytes.
pub fn fleet_verifying_key(bytes: &[u8; 32]) -> Result<VerifyingKey, KeyError> {
    VerifyingKey::from_bytes(bytes).map_err(|_| KeyError::KeyFile("not a valid point".into()))
}

/// A fresh random 32-byte value (nonce or seed) from the OS.
pub fn random32() -> [u8; 32] {
    let mut out = [0u8; 32];
    getrandom::fill(&mut out).expect("the OS RNG is available on every supported host");
    out
}

/// A fresh random 12-byte AEAD nonce.
pub fn random_nonce() -> [u8; 12] {
    let mut out = [0u8; 12];
    getrandom::fill(&mut out).expect("the OS RNG is available on every supported host");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_and_salt_validation_reject_the_shapes_that_matter() {
        assert!(mac_is_valid("aabbccddeeff"));
        assert!(!mac_is_valid("aabbccddeef")); // 11
        assert!(!mac_is_valid("aabbccddeeffg")); // 13
        assert!(!mac_is_valid("aabbccddeefz")); // not hex
        assert!(salt_is_valid("fleet-salt-1"));
        assert!(!salt_is_valid("short"));
        assert!(!salt_is_valid("has space"));
        assert!(!salt_is_valid("has'quote"));
    }

    #[test]
    fn device_key_is_deterministic_and_mac_separated() {
        let a = device_key("aabbccddeeff", "fleet-salt-1").unwrap();
        let b = device_key("aabbccddeeff", "fleet-salt-1").unwrap();
        let c = device_key("aabbccddeefe", "fleet-salt-1").unwrap();
        let d = device_key("aabbccddeeff", "fleet-salt-2").unwrap();
        assert_eq!(a, b, "same inputs, same key");
        assert_ne!(a, c, "one MAC digit changes the key");
        assert_ne!(a, d, "the salt changes the key");
    }

    #[test]
    fn device_key_goldens_match_an_independent_rfc5869_walk() {
        // Cross-checked against an independent HKDF-SHA256 implementation
        // (python hashlib/hmac, RFC 5869 by hand): the construction is
        // canonical, not incidental.
        let golden: [u8; 32] = [
            0x25, 0xf0, 0x54, 0x98, 0x5e, 0x9d, 0x78, 0x61, 0xe5, 0xca, 0xba, 0xd3, 0xd2, 0x29,
            0x8d, 0xf0, 0x1a, 0x5a, 0x28, 0x36, 0x06, 0x62, 0x1a, 0x0c, 0xd0, 0xa1, 0x9c, 0xbd,
            0x65, 0xa2, 0x8c, 0x83,
        ];
        let key = device_key("aabbccddeeff", "fleet-salt-1").unwrap();
        assert_eq!(key, golden);
    }

    #[test]
    fn hex_and_parse32_round_trip() {
        let key = device_key("aabbccddeeff", "fleet-salt-1").unwrap();
        let text = hex(&key);
        assert_eq!(text.len(), 64);
        assert!(text.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(parse_key32(&text).unwrap(), key);
        assert!(parse_key32("zz").is_err());
        assert!(parse_key32(&text[..63]).is_err());
    }

    #[test]
    fn fleet_keys_round_trip_through_seed_and_pub() {
        use ed25519_dalek::{Signer, Verifier};
        let seed = random32();
        let signing = fleet_signing_key(&seed);
        let pub_bytes = VerifyingKey::from(&signing).to_bytes();
        let verifying = fleet_verifying_key(&pub_bytes).unwrap();
        let message = b"provision";
        let signature = signing.sign(message);
        assert!(verifying.verify(message, &signature).is_ok());
        let tampered = fleet_verifying_key(&pub_bytes).unwrap();
        let mut wrong = *message;
        wrong[0] ^= 1;
        assert!(tampered.verify(&wrong, &signature).is_err());
    }
}
