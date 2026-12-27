//! Secret references and the store that resolves them.
//!
//! ADR-0006: a secret never lives in the profile file, never enters a
//! stored or printed plan, and travels only inside the script handed to the
//! executor. A profile names a secret with a reference:
//!
//! - `secret://env/NAME` — a process environment variable;
//! - `secret://file/abs/path` — a host file, readable by its owner only;
//! - `secret://kms/<id>/<purpose>` — a key of one device, which the fleet
//!   key service (Amperstrand/BIP85KMS, scheme `conwrt-bip85-v1`) derives
//!   from its master mnemonic, the identifier and the purpose. The planner
//!   accepts the shape wherever the Python plan layer does, so `conwrt plan`
//!   and the Rust apply paths carry it as the reference; none of them
//!   RESOLVES it. That is the Python applier's (`conwrt configure`), and
//!   [`HostSecretStore`] refuses one by name — an apply that needs it stops
//!   before anything is sent.
//!
//! [`Secret`] redacts its `Debug` and `Display`. Drift for a secret-valued
//! option is compared by a SHA-256 digest the device computes, so the live
//! value never crosses the wire either.

use alloc::format;
use alloc::string::{String, ToString};
use core::fmt;

use sha2::{Digest, Sha256};

/// Every secret reference starts with this prefix.
pub const SECRET_SCHEME: &str = "secret://";

/// The identifier of a key service reference, as the service's grammar spells
/// it: `mac:`, twelve lowercase hex digits, then `#` and a number with no
/// leading zero, or nothing.
///
/// This literal is held equal to the Python client's
/// (`scripts/profile/plan.py`, `KMS_ID_PATTERN`) by a test that reads both
/// as text. The crate has no regex: `SecretRef::parse` applies it in code
/// (`is_kms_id`), and `tests/kms_reference.rs` holds that code to a table
/// the Python test reads too.
pub const KMS_ID_PATTERN: &str = r"mac:[0-9a-f]{12}(?:#[1-9][0-9]*)?";

/// The purpose of a key service reference, as the service's grammar spells
/// it: one of its fixed purposes, or `wifi:<net>`. Held to the Python
/// spelling (`KMS_PURPOSE_PATTERN`) the same way; applied by
/// `is_kms_purpose`.
pub const KMS_PURPOSE_PATTERN: &str =
    r"(?:root_pw|ssh_hostkey|wg|wg_psk|nostr|provision_key|age|wifi:[a-z0-9_-]{1,16})";

/// A pointer to a secret held outside the profile file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecretRef {
    /// `secret://env/NAME` — a process environment variable.
    Env(String),
    /// `secret://file/abs/path` — a host file (owner-readable only).
    File(String),
    /// `secret://kms/<id>/<purpose>` — a key of one device, derived by the
    /// fleet key service. Accepted by the planner; resolved by no path here.
    Kms {
        /// The device's identifier, as written.
        id: String,
        /// Which key of that device: a fixed purpose or `wifi:<net>`.
        purpose: String,
    },
}

impl SecretRef {
    /// Parse the URI form. The path of a file reference must be absolute,
    /// with no empty, `.` or `..` components; the identifier and the purpose
    /// of a key service reference must follow the service's grammar.
    ///
    /// # Errors
    ///
    /// A message naming what is wrong with the reference.
    pub fn parse(uri: &str) -> Result<Self, String> {
        let malformed = || {
            format!(
                "malformed secret reference {uri:?}: expected {SECRET_SCHEME}env/NAME, \
                 {SECRET_SCHEME}file/abs/path or {SECRET_SCHEME}kms/<id>/<purpose>"
            )
        };
        let rest = uri
            .strip_prefix(SECRET_SCHEME)
            .ok_or_else(|| format!("not a {SECRET_SCHEME} reference: {uri:?}"))?;
        let (kind, tail) = rest.split_once('/').ok_or_else(malformed)?;
        match kind {
            "env" => {
                if is_env_name(tail) {
                    Ok(Self::Env(tail.to_string()))
                } else {
                    Err(format!(
                        "secret reference {uri:?}: an environment name is [A-Z_][A-Z0-9_]*"
                    ))
                }
            }
            "file" => {
                let path = format!("/{tail}");
                if is_secret_path(&path) {
                    Ok(Self::File(path))
                } else {
                    Err(format!(
                        "secret reference {uri:?}: the path must be absolute, with no empty, \
                         `.` or `..` components"
                    ))
                }
            }
            "kms" => {
                let (id, purpose) = tail.split_once('/').ok_or_else(malformed)?;
                if is_kms_id(id) && is_kms_purpose(purpose) {
                    Ok(Self::Kms {
                        id: id.to_string(),
                        purpose: purpose.to_string(),
                    })
                } else {
                    Err(format!(
                        "secret reference {uri:?}: expected {SECRET_SCHEME}kms/<id>/<purpose> with \
                         <id> = {KMS_ID_PATTERN} and <purpose> = {KMS_PURPOSE_PATTERN}"
                    ))
                }
            }
            _ => Err(malformed()),
        }
    }

    /// The URI form this reference parses back from.
    #[must_use]
    pub fn as_uri(&self) -> String {
        match self {
            Self::Env(name) => format!("{SECRET_SCHEME}env/{name}"),
            Self::File(path) => format!("{SECRET_SCHEME}file{path}"),
            Self::Kms { id, purpose } => format!("{SECRET_SCHEME}kms/{id}/{purpose}"),
        }
    }

    /// The environment name or the file path the reference points at, on
    /// this host. `None` for a key service reference: it names an identifier
    /// and a purpose on a service, not a location here.
    #[must_use]
    pub fn target(&self) -> Option<&str> {
        match self {
            Self::Env(name) | Self::File(name) => Some(name),
            Self::Kms { .. } => None,
        }
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_uri())
    }
}

fn is_env_name(name: &str) -> bool {
    let Some(first) = name.chars().next() else {
        return false;
    };
    (first.is_ascii_uppercase() || first == '_')
        && name
            .chars()
            .skip(1)
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn is_secret_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .skip(1)
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// [`KMS_ID_PATTERN`] as code: `mac:`, twelve lowercase hex digits, then a
/// collision suffix or nothing.
fn is_kms_id(id: &str) -> bool {
    let Some(hex) = id.strip_prefix("mac:") else {
        return false;
    };
    let (hex, bump) = match hex.split_once('#') {
        Some((hex, bump)) => (hex, Some(bump)),
        None => (hex, None),
    };
    hex.len() == 12
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && match bump {
            None => true,
            Some(bump) => is_collision_suffix(bump),
        }
}

/// `#n` with n >= 1 and no leading zero: the suffix a registry records.
fn is_collision_suffix(bump: &str) -> bool {
    let bytes = bump.as_bytes();
    !bytes.is_empty() && bytes[0] != b'0' && bytes.iter().all(u8::is_ascii_digit)
}

/// [`KMS_PURPOSE_PATTERN`] as code: one of the service's fixed purposes, or
/// `wifi:<net>` with `<net>` one to sixteen of `[a-z0-9_-]`.
fn is_kms_purpose(purpose: &str) -> bool {
    const FIXED: [&str; 7] = [
        "root_pw",
        "ssh_hostkey",
        "wg",
        "wg_psk",
        "nostr",
        "provision_key",
        "age",
    ];
    if FIXED.contains(&purpose) {
        return true;
    }
    purpose.strip_prefix("wifi:").is_some_and(|net| {
        (1..=16).contains(&net.len())
            && net
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    })
}

/// Why no store of this crate resolves a key service reference. One
/// message, in the refusal and in the test that looks for it.
#[cfg(feature = "std")]
fn kms_is_not_resolved_here(reference: &SecretRef) -> SecretError {
    SecretError::Refused(format!(
        "{reference} is a key service reference: `conwrt configure` (the Python applier) resolves \
         it at apply time; no Rust apply path does"
    ))
}

/// A resolved secret value. `Debug` and `Display` print a placeholder, so a
/// struct holding one can still derive `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// Wrap a value. Empty values and control characters are refused: the
    /// device compares a secret newline-stripped, so such a value could
    /// never converge.
    ///
    /// # Errors
    ///
    /// [`SecretError::Refused`] for an empty value or a control character.
    pub fn new(value: String) -> Result<Self, SecretError> {
        if value.is_empty() {
            return Err(SecretError::Refused("a secret may not be empty".into()));
        }
        if value.chars().any(char::is_control) {
            return Err(SecretError::Refused(
                "a secret may not contain control characters".into(),
            ));
        }
        Ok(Self(value))
    }

    /// The value itself — only for the script handed to the executor.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Lower-case hex SHA-256 of the value, as the device reports it.
    #[must_use]
    pub fn sha256_hex(&self) -> String {
        sha256_hex(self.0.as_bytes())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted secret>")
    }
}

/// Lower-case hex SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    use core::fmt::Write as _;
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Why a reference could not be resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretError {
    /// The reference points at nothing: an unset variable, a missing or
    /// unreadable file.
    NotFound(String),
    /// The value exists but is refused: permissions, control characters.
    Refused(String),
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(reference) => write!(f, "secret {reference} not found"),
            Self::Refused(why) => write!(f, "secret refused: {why}"),
        }
    }
}

/// Where secret references resolve. The core crate only names the
/// contract; the host stores live behind the `std` feature.
pub trait SecretStore {
    /// Resolve one reference.
    ///
    /// # Errors
    ///
    /// [`SecretError::NotFound`] when the target does not exist or cannot
    /// be read, [`SecretError::Refused`] when it exists but must not be
    /// used.
    fn resolve(&self, reference: &SecretRef) -> Result<Secret, SecretError>;
}

/// The host store: environment variables and owner-only files.
#[cfg(feature = "std")]
#[derive(Debug, Clone, Copy, Default)]
pub struct HostSecretStore;

#[cfg(feature = "std")]
impl SecretStore for HostSecretStore {
    fn resolve(&self, reference: &SecretRef) -> Result<Secret, SecretError> {
        match reference {
            SecretRef::Env(name) => match std::env::var(name) {
                Ok(value) => Secret::new(value),
                Err(std::env::VarError::NotPresent) => {
                    Err(SecretError::NotFound(reference.as_uri()))
                }
                Err(std::env::VarError::NotUnicode(_)) => Err(SecretError::Refused(format!(
                    "environment variable {name} is not valid UTF-8"
                ))),
            },
            SecretRef::File(path) => {
                let metadata = std::fs::metadata(path)
                    .map_err(|_| SecretError::NotFound(reference.as_uri()))?;
                if !metadata.is_file() {
                    return Err(SecretError::Refused(format!(
                        "{path} is not a regular file"
                    )));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = metadata.permissions().mode() & 0o777;
                    if mode & 0o077 != 0 {
                        return Err(SecretError::Refused(format!(
                            "{path} is mode {mode:04o}; a secret file must be readable by its \
                             owner only (0600)"
                        )));
                    }
                }
                let text = std::fs::read_to_string(path)
                    .map_err(|_| SecretError::NotFound(reference.as_uri()))?;
                // One line terminator ends a secret file (`echo`-style);
                // anything else is part of the value.
                let trimmed = text.strip_suffix('\n').unwrap_or(&text);
                let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
                Secret::new(trimmed.to_string())
            }
            // Accepted by the planner, resolved by nothing here: the service
            // is asked over ssh by the Python applier, on the operator's host.
            SecretRef::Kms { .. } => Err(kms_is_not_resolved_here(reference)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references_parse_and_round_trip() {
        let env = SecretRef::parse("secret://env/WIFI_PSK").expect("env reference");
        assert_eq!(env, SecretRef::Env("WIFI_PSK".into()));
        assert_eq!(env.as_uri(), "secret://env/WIFI_PSK");

        let file = SecretRef::parse("secret://file/tmp/conwrt/psk").expect("file reference");
        assert_eq!(file, SecretRef::File("/tmp/conwrt/psk".into()));
        assert_eq!(file.as_uri(), "secret://file/tmp/conwrt/psk");
        assert_eq!(file.target(), Some("/tmp/conwrt/psk"));
    }

    #[test]
    fn a_key_service_reference_parses_and_round_trips() {
        let kms =
            SecretRef::parse("secret://kms/mac:020000000001/wifi:guest").expect("a kms reference");
        assert_eq!(
            kms,
            SecretRef::Kms {
                id: "mac:020000000001".into(),
                purpose: "wifi:guest".into()
            }
        );
        assert_eq!(kms.as_uri(), "secret://kms/mac:020000000001/wifi:guest");
        assert_eq!(kms.to_string(), kms.as_uri());
        // It names an identifier and a purpose on a service, no location here.
        assert_eq!(kms.target(), None);
    }

    #[test]
    fn references_refuse_what_they_cannot_name_safely() {
        for bad in [
            "WIFI_PSK",
            "secret://WIFI_PSK",
            "secret://cmd/psk",
            "secret://env/",
            "secret://env/lowercase",
            "secret://env/9LEADING",
            "secret://file",
            "secret://file//tmp/x",
            "secret://file/tmp/../etc/shadow",
            "secret://file/tmp/./x",
            "secret://file/tmp/x\n",
        ] {
            let err = SecretRef::parse(bad).expect_err(bad);
            assert!(!err.is_empty(), "{bad}: empty message");
        }
    }

    #[test]
    fn secret_never_prints_its_value() {
        let secret = Secret::new("hunter2".into()).expect("value");
        assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
        assert_eq!(format!("{secret}"), "<redacted secret>");
        assert_eq!(secret.expose(), "hunter2");
        // The same digest the device prints for this value
        // (`printf '%s' hunter2 | sha256sum`).
        assert_eq!(
            secret.sha256_hex(),
            "f52fbd32b2b3b86ff88ef6c490628285f482af15ddcb29541f94bcf526a3f6c7"
        );
    }

    #[cfg(feature = "std")]
    #[test]
    fn the_host_store_refuses_a_key_service_reference_by_name() {
        let kms = SecretRef::parse("secret://kms/mac:020000000001/wg").expect("a kms reference");
        assert_eq!(
            HostSecretStore.resolve(&kms),
            Err(kms_is_not_resolved_here(&kms))
        );
    }

    #[test]
    fn secret_refuses_empty_and_control_characters() {
        assert_eq!(
            Secret::new(String::new()).err(),
            Some(SecretError::Refused("a secret may not be empty".into()))
        );
        assert!(Secret::new("two\nlines".into()).is_err());
        assert!(Secret::new("tab\there".into()).is_err());
        assert!(Secret::new("embedded\0nul".into()).is_err());
    }

    #[test]
    fn sha256_hex_matches_known_vectors() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(sha256_hex(b"hunter2").len(), 64);
    }

    #[cfg(feature = "std")]
    #[test]
    fn host_store_resolves_env_and_owner_only_files() {
        use std::io::Write as _;

        let store = HostSecretStore;
        let missing = SecretRef::Env("CONWRT_NO_SUCH_SECRET_7f3a".into());
        assert_eq!(
            store.resolve(&missing),
            Err(SecretError::NotFound(
                "secret://env/CONWRT_NO_SUCH_SECRET_7f3a".into()
            ))
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("psk");
        let mut file = std::fs::File::create(&path).expect("create");
        file.write_all(b"line-terminated\n").expect("write");
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        let file_ref = SecretRef::File(path.to_string_lossy().into_owned());
        let secret = store.resolve(&file_ref).expect("owner-only file resolves");
        assert_eq!(secret.expose(), "line-terminated");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
            assert_eq!(
                store.resolve(&file_ref),
                Err(SecretError::Refused(format!(
                    "{} is mode 0644; a secret file must be readable by its owner only (0600)",
                    path.display()
                )))
            );
        }

        let dir_ref = SecretRef::File(dir.path().to_string_lossy().into_owned());
        assert_eq!(
            store.resolve(&dir_ref),
            Err(SecretError::Refused(format!(
                "{} is not a regular file",
                dir.path().display()
            )))
        );
        let absent = SecretRef::File("/nonexistent/conwrt/secret".into());
        assert_eq!(
            store.resolve(&absent),
            Err(SecretError::NotFound(
                "secret://file/nonexistent/conwrt/secret".into()
            ))
        );
    }
}
