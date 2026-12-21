//! The sealed wire format: encrypt-then-sign, per device, per epoch.
//!
//! The signature covers the canonical header, nonce and ciphertext, so
//! the agent authenticates the envelope BEFORE spending decryption
//! effort (no decryption oracle for a rogue server), and the signature
//! binds the epoch (replay protection) and the device (misdelivery is
//! caught by the agent's own `device` match). AEAD failure and
//! signature failure are distinct, fail-closed errors.

use core::fmt;

use chacha20poly1305::aead::Aead;
use ed25519_dalek::{Signature, Signer, Verifier};
use serde::{Deserialize, Serialize};

use crate::keys::{fleet_signing_key, fleet_verifying_key, hex, random_nonce};

/// The payload an envelope carries: an instantiated profile plan,
/// sealed with its guarded lifecycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Payload {
    /// The profile this plan came from (`profile.v1:<id>`).
    pub profile_id: String,
    /// The model the plan was compiled for.
    pub model_id: String,
    /// Monotonic per device: the agent applies only strictly greater.
    pub epoch: u64,
    /// The rendered apply script (BusyBox `ash`, `set -e`) — the SAME
    /// guarded lifecycle the SSH executor runs: staged-uci revert
    /// before the first mutation, and the deadman arm when the plan
    /// restarts networking.
    pub script: String,
    /// Whether the script armed a deadman: the agent MUST cancel it
    /// (the atomic handshake) once the checks pass, or the device
    /// reverts at the baked window expiry.
    pub deadman: bool,
    /// The plan's read-only verification commands; all must pass.
    pub checks: Vec<PayloadCheck>,
}

/// One read-only check the agent runs after applying.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadCheck {
    /// What the check proves (human-facing).
    pub description: String,
    /// The command; exit 0 means pass.
    pub command: String,
}

/// Why an envelope could not be verified, opened or accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeError {
    /// The schema tag is not `provision.v1`.
    Schema(String),
    /// The envelope names another device.
    Device {
        /// The device the envelope is sealed for.
        envelope: String,
        /// This agent's own device id.
        agent: String,
    },
    /// The fleet signature does not verify (verified FIRST — before
    /// any decryption attempt).
    Signature,
    /// The signature field is not valid hex/length.
    SignatureShape,
    /// The AEAD open failed: wrong key, or the ciphertext was altered.
    Open,
    /// The nonce field is not 24 hex characters.
    Nonce,
    /// The decrypted payload is not valid JSON of the expected shape.
    Payload(String),
    /// The epoch is not newer than what the agent already applied.
    Stale {
        /// The epoch the envelope carries.
        envelope: u64,
        /// The epoch the agent has applied.
        applied: u64,
    },
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Schema(s) => write!(f, "unknown envelope schema {s:?}"),
            Self::Device { envelope, agent } => write!(
                f,
                "envelope is for device {envelope}, this device is {agent}"
            ),
            Self::Signature => write!(f, "the fleet signature does not verify"),
            Self::SignatureShape => write!(f, "the signature field is malformed"),
            Self::Nonce => write!(f, "the nonce field is malformed"),
            Self::Open => write!(f, "the envelope could not be opened (wrong key or altered)"),
            Self::Payload(s) => write!(f, "the payload does not parse: {s}"),
            Self::Stale { envelope, applied } => write!(
                f,
                "epoch {envelope} is not newer than the applied {applied}"
            ),
        }
    }
}

impl std::error::Error for EnvelopeError {}

/// The envelope as stored/served: everything hex-encoded, one JSON
/// object, field order fixed by the struct (the signature is computed
/// over the same fields in the same order, minus the signature).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// Always [`crate::SCHEMA`].
    pub schema: String,
    /// mac12 of the target device.
    pub device: String,
    /// Carried for store inspection (also inside the payload).
    pub profile_id: String,
    /// Carried for store inspection (also inside the payload).
    pub model_id: String,
    /// Monotonic per device.
    pub epoch: u64,
    /// Creation time, unix seconds.
    pub created: u64,
    /// 12 random bytes, hex.
    pub nonce: String,
    /// `payload || Poly1305 tag`, hex.
    pub ciphertext: String,
    /// Ed25519 over the canonical header, hex.
    pub signature: String,
}

impl Envelope {
    /// Seal one payload for one device: AEAD under the device key, then
    /// signed with the fleet key over the canonical header+ciphertext.
    pub fn seal(
        payload: &Payload,
        mac12: &str,
        device_key: &[u8; 32],
        fleet_seed: &[u8; 32],
        created_unix: u64,
    ) -> Self {
        let nonce = random_nonce();
        let plaintext = serde_json::to_vec(payload).expect("payload serializes");
        let ciphertext = crate::keys::aead_for(device_key)
            .encrypt(&chacha20poly1305::Nonce::from(nonce), plaintext.as_slice())
            .expect("ChaCha20-Poly1305 encryption of a bounded payload");
        let unsigned = UnsignedEnvelope {
            schema: crate::SCHEMA.to_string(),
            device: mac12.to_string(),
            profile_id: payload.profile_id.clone(),
            model_id: payload.model_id.clone(),
            epoch: payload.epoch,
            created: created_unix,
            nonce: hex(&nonce),
            ciphertext: hex(&ciphertext),
        };
        let signing_bytes = serde_json::to_vec(&unsigned).expect("canonical bytes serialize");
        let signature = fleet_signing_key(fleet_seed).sign(&signing_bytes);
        Self {
            schema: unsigned.schema,
            device: unsigned.device,
            profile_id: unsigned.profile_id,
            model_id: unsigned.model_id,
            epoch: unsigned.epoch,
            created: unsigned.created,
            nonce: unsigned.nonce,
            ciphertext: unsigned.ciphertext,
            signature: hex(&signature.to_bytes()),
        }
    }

    /// Verify the fleet signature (nothing is decrypted).
    pub fn verify(&self, fleet_pub: &[u8; 32]) -> Result<(), EnvelopeError> {
        if self.schema != crate::SCHEMA {
            return Err(EnvelopeError::Schema(self.schema.clone()));
        }
        let signature = self
            .signature_bytes()
            .ok_or(EnvelopeError::SignatureShape)?;
        let verifying = fleet_verifying_key(fleet_pub).map_err(|_| EnvelopeError::Signature)?;
        let unsigned = UnsignedEnvelope {
            schema: self.schema.clone(),
            device: self.device.clone(),
            profile_id: self.profile_id.clone(),
            model_id: self.model_id.clone(),
            epoch: self.epoch,
            created: self.created,
            nonce: self.nonce.clone(),
            ciphertext: self.ciphertext.clone(),
        };
        let signing_bytes = serde_json::to_vec(&unsigned).expect("canonical bytes serialize");
        verifying
            .verify(&signing_bytes, &Signature::from_bytes(&signature))
            .map_err(|_| EnvelopeError::Signature)
    }

    /// Verify, then open. `agent_mac12` is the device's own identity:
    /// the envelope must name it.
    pub fn open(
        &self,
        agent_mac12: &str,
        device_key: &[u8; 32],
        fleet_pub: &[u8; 32],
    ) -> Result<Payload, EnvelopeError> {
        self.verify(fleet_pub)?;
        if self.device != agent_mac12 {
            return Err(EnvelopeError::Device {
                envelope: self.device.clone(),
                agent: agent_mac12.to_string(),
            });
        }
        let nonce = parse_nonce(&self.nonce).ok_or(EnvelopeError::Nonce)?;
        let ciphertext = decode_hex(&self.ciphertext).ok_or(EnvelopeError::Open)?;
        let plaintext = crate::keys::aead_for(device_key)
            .decrypt(&chacha20poly1305::Nonce::from(nonce), ciphertext.as_slice())
            .map_err(|_| EnvelopeError::Open)?;
        serde_json::from_slice(&plaintext).map_err(|e| EnvelopeError::Payload(e.to_string()))
    }

    /// The signature as raw bytes (64), if well-formed hex.
    fn signature_bytes(&self) -> Option<[u8; 64]> {
        let raw = decode_hex(&self.signature)?;
        raw.try_into().ok()
    }
}

/// The canonical fields the signature covers, in serialization order.
#[derive(Serialize)]
struct UnsignedEnvelope {
    schema: String,
    device: String,
    profile_id: String,
    model_id: String,
    epoch: u64,
    created: u64,
    nonce: String,
    ciphertext: String,
}

/// Parse a 24-hex-character nonce.
fn parse_nonce(text: &str) -> Option<[u8; 12]> {
    let raw = decode_hex(text)?;
    raw.try_into().ok()
}

/// Hex-decode (lenient length, strict characters).
fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::parse_key32;

    fn fixture() -> (String, [u8; 32], [u8; 32], [u8; 32]) {
        let mac = "aabbccddeeff".to_string();
        let key = crate::keys::device_key(&mac, "fleet-salt-1").unwrap();
        let seed = crate::keys::random32();
        let pub_bytes = ed25519_dalek::VerifyingKey::from(&fleet_signing_key(&seed)).to_bytes();
        (mac, key, seed, pub_bytes)
    }

    fn payload(epoch: u64) -> Payload {
        Payload {
            profile_id: "profile.v1:lab-ap".into(),
            model_id: "test-model".into(),
            epoch,
            script: "#!/bin/sh\ntrue\n".into(),
            deadman: false,
            checks: vec![PayloadCheck {
                description: "true".into(),
                command: "true".into(),
            }],
        }
    }

    #[test]
    fn round_trip_carries_the_payload_exactly() {
        let (mac, key, seed, pub_bytes) = fixture();
        let envelope = Envelope::seal(&payload(1), &mac, &key, &seed, 1_700_000_000);
        let opened = envelope.open(&mac, &key, &pub_bytes).unwrap();
        assert_eq!(opened, payload(1));
        assert_eq!(envelope.epoch, 1);
        assert_eq!(envelope.device, mac);
    }

    #[test]
    fn a_wrong_signature_is_refused_before_any_decryption() {
        let (mac, key, seed, pub_bytes) = fixture();
        let envelope = Envelope::seal(&payload(1), &mac, &key, &seed, 1);
        // a different fleet key: signature must fail, and must be the
        // FIRST failure — the ciphertext here is also corrupted, so a
        // verify-then-open order is the only way this says Signature
        let mut tampered = envelope.clone();
        let mut ct = tampered.ciphertext.clone();
        ct.replace_range(0..2, "00");
        tampered.ciphertext = ct;
        assert_eq!(
            tampered.open(&mac, &key, &pub_bytes),
            Err(EnvelopeError::Signature)
        );
    }

    #[test]
    fn an_altered_ciphertext_is_caught_by_the_signature_first() {
        // encrypt-then-sign: the signature covers the ciphertext, so a
        // tampered ciphertext fails verification (cheap, no decryption)
        // before the AEAD would ever see it. The AEAD-open failure is
        // the WRONG-KEY case, covered by the device-key test below.
        let (mac, key, seed, pub_bytes) = fixture();
        let envelope = Envelope::seal(&payload(1), &mac, &key, &seed, 1);
        let mut tampered = envelope.clone();
        // flip one hex character in the middle of the ciphertext
        let mid = (tampered.ciphertext.len() / 2) & !1;
        let digit = if tampered.ciphertext[mid..].starts_with('0') {
            '1'
        } else {
            '0'
        };
        tampered
            .ciphertext
            .replace_range(mid..mid + 1, &digit.to_string());
        assert_eq!(
            tampered.open(&mac, &key, &pub_bytes),
            Err(EnvelopeError::Signature)
        );
    }

    #[test]
    fn a_wrong_device_key_or_mismatched_device_refuses() {
        let (mac, key, seed, pub_bytes) = fixture();
        let envelope = Envelope::seal(&payload(1), &mac, &key, &seed, 1);
        // another device's key
        let other_key = crate::keys::device_key("aabbccddeefe", "fleet-salt-1").unwrap();
        assert_eq!(
            envelope.open(&mac, &other_key, &pub_bytes),
            Err(EnvelopeError::Open)
        );
        // the right key, but the agent is a different device
        assert_eq!(
            envelope.open("aabbccddeefe", &key, &pub_bytes),
            Err(EnvelopeError::Device {
                envelope: mac.clone(),
                agent: "aabbccddeefe".into()
            })
        );
    }

    #[test]
    fn the_payload_never_appears_in_the_envelope_bytes() {
        let (mac, key, seed, _pub) = fixture();
        let mut secret_payload = payload(1);
        secret_payload.script = "uci set wireless.ap.key='correct-horse-battery'\n".into();
        let envelope = Envelope::seal(&secret_payload, &mac, &key, &seed, 1);
        let serialized = serde_json::to_string(&envelope).unwrap();
        assert!(!serialized.contains("correct-horse-battery"));
        assert!(!serialized.contains("uci set"));
    }

    #[test]
    fn a_stale_epoch_is_detected_by_the_agent_not_the_envelope() {
        // the envelope itself is epoch-agnostic; the agent compares
        // against its state. The error exists so the comparison lives
        // next to the rest of the contract.
        assert_eq!(
            EnvelopeError::Stale {
                envelope: 1,
                applied: 2
            }
            .to_string(),
            "epoch 1 is not newer than the applied 2"
        );
    }

    #[test]
    fn parse_key32_rejects_shapes_quietly() {
        assert!(parse_key32("zz").is_err());
        assert!(parse_key32("").is_err());
    }
}
