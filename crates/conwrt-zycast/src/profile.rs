//! Device-specific recovery profiles.
//!
//! A profile captures everything the sender and simulator need to know
//! about one Zyxel model: its zycast protocol parameters, the bootloader's
//! hardcoded flash write map, the partition layout, and — critically — how
//! much evidence backs the profile (see [`EvidenceGrade`]).
//!
//! Profiles are plain JSON files (see `models/` in the repository root);
//! the [registry](crate::registry) embeds them at build time. Loading a
//! profile always runs [`Profile::validate`], which enforces the safety
//! invariants listed below.
//!
//! ## Validation invariants
//!
//! * `chunk_size` must be exactly 1024 — the protocol is not tunable;
//!   shorter chunks corrupt the download, longer ones hang the receiver.
//! * The destination must be an IPv4 multicast address (224.0.0.0/4) and
//!   the port non-zero.
//! * `country_code` is exactly two uppercase ASCII characters.
//! * `supported_types` only contains known image types and never
//!   `bootbase` (bootloader flashing is never enabled by a profile).
//! * `default_flags` may only contain `set-debug`; destructive erase flags
//!   are CLI-only and explicit.
//! * Every `write_map` entry parses as `PartitionName@0xOFFSET` (or a bare
//!   partition name, meaning "the whole partition"), the partition exists
//!   in `partitions`, and `max_image_bytes` fits into every target.
//! * `model_id`, when present, is 8 hex digits (4 BCD digits), and
//!   `model_id_order` is `digits` (the default) or `reversed`: the byte order
//!   the model's vendor package stores the four digits in.
//! * `receiver` names where the zycast receiver lives (the bootloader, or a
//!   daemon in the running vendor firmware), how long after power-on it
//!   arms, how long it then waits for a first packet, and what it does
//!   after an accepted transfer. A profile without the block has the
//!   bootloader-level receiver that listens on every boot.
//! * `image_format` names the vendor container generation the receiver
//!   takes; without it the plain `zytrx` (`HDR0`) generation. `hdr2` is the
//!   656-byte little-endian generation, `zip_fota` the NR7302's ZIP archive
//!   of FOTA partitions (see [`crate::zip_fota`]).
//! * `send_hold` is a hold on `send` with its reason: nothing is sent to
//!   that model until `--release-hold` is passed.

use conwrt_protocols::zycast_wire::{CHUNK_SIZE, ImageType};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

/// Where the zycast receiver of a model lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiverClass {
    /// In the bootloader: it listens on every boot, so it works with dead
    /// firmware and is a rescue path (the NR7101).
    Bootloader,
    /// A daemon in the running vendor firmware, started late in boot. It
    /// needs a bootable stock system, so it is an install path and not a
    /// rescue path (the NR7102, the NR7103).
    Userspace,
}

impl ReceiverClass {
    /// The name used in profiles and reports.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bootloader => "bootloader",
            Self::Userspace => "userspace",
        }
    }
}

impl fmt::Display for ReceiverClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What the receiver does after a complete, accepted transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AfterWrite {
    /// Reboots into the new image and listens again on the next boot, so
    /// an unbounded sender is a reflash loop.
    Reboot,
    /// Accepts nothing more until the unit is power-cycled: one accepted
    /// transfer per power cycle.
    Parks,
}

impl AfterWrite {
    /// The name used in profiles and reports.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Reboot => "reboot",
            Self::Parks => "parks",
        }
    }
}

impl fmt::Display for AfterWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The vendor container generation a receiver takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageFormat {
    /// The 380-byte big-endian header (`HDR0`, `0RDH`): `zytrx`.
    Zytrx,
    /// The 656-byte little-endian header (`HDR2`), the EcoNet generation.
    Hdr2,
    /// The NR7302's container: a ZIP archive of FOTA partitions whose boot
    /// image carries an `HDR1` header (`crate::zip_fota`).
    ZipFota,
}

impl ImageFormat {
    /// What builds this generation. A `conwrt` builder where there is one;
    /// the field tooling for the generations conwrt does not build.
    pub fn builder(self) -> &'static str {
        match self {
            Self::Zytrx => "conwrt zytrx build",
            Self::Hdr2 => "conwrt hdr2 build",
            Self::ZipFota => {
                "the field tooling (davidohne/Zyxel_NR7302 firmware/rebuild_firmware.sh)"
            }
        }
    }

    /// Whether a `conwrt` command builds this generation.
    pub fn has_builder(self) -> bool {
        matches!(self, Self::Zytrx | Self::Hdr2)
    }

    /// The generation in words.
    pub fn description(self) -> &'static str {
        match self {
            Self::Zytrx => "the plain generation (380-byte big-endian header)",
            Self::Hdr2 => "the HDR2 generation (656-byte little-endian header)",
            Self::ZipFota => {
                "the NR7302 ZIP-FOTA generation (a ZIP archive of FOTA partitions around \
                 an HDR1 boot image)"
            }
        }
    }

    /// The name used in profiles and reports.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Zytrx => "zytrx",
            Self::Hdr2 => "hdr2",
            Self::ZipFota => "zip_fota",
        }
    }
}

impl fmt::Display for ImageFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The receiver of a model: where it lives and how it behaves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receiver {
    /// Bootloader-level, or a daemon in the vendor firmware.
    pub class: ReceiverClass,
    /// Seconds after power-on before the receiver listens. `None` when it
    /// was not measured.
    #[serde(default)]
    pub arms_after_s: Option<u64>,
    /// Seconds the receiver waits for a first packet once it has armed,
    /// before it gives up until the next boot. `None` when it was not
    /// measured.
    #[serde(default)]
    pub waits_s: Option<u64>,
    /// What it does after a complete, accepted transfer.
    pub after_write: AfterWrite,
}

/// How much evidence backs a profile. Profiles are only as trustworthy as
/// the hardware observations behind them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceGrade {
    /// Flashed successfully over zycast on real hardware, with captured
    /// evidence (serial log, working device afterwards).
    Proven,
    /// Successfully used in the field by third parties with the documented
    /// procedure, but no captured receiver-side evidence.
    FieldTested,
    /// Referenced by authoritative sources (upstream maintainer, device
    /// wiki) as expected-to-work, but not actually exercised over zycast.
    Documented,
    /// Inferred from shared firmware ancestry (same bootloader family,
    /// same image format); not exercised on this model.
    Derived,
    /// No evidence beyond the vendor's generic claims; zycast behaviour
    /// unknown. Cannot be used without an explicit override.
    Unverified,
    /// Known not to work or known to be locked down (e.g. digital
    /// signature check rejects unsigned images; ISP locks multicast).
    Blocked,
}

impl EvidenceGrade {
    /// Short human description of what the grade means.
    pub fn meaning(self) -> &'static str {
        match self {
            Self::Proven => "flashed successfully on real hardware with captured evidence",
            Self::FieldTested => "successfully used in the field by third parties",
            Self::Documented => "authoritative sources say it works, not exercised over zycast",
            Self::Derived => "inferred from shared bootloader/firmware ancestry, not exercised",
            Self::Unverified => "no hardware evidence; requires explicit override",
            Self::Blocked => "known not to work (signature gate, ISP lock or similar)",
        }
    }

    /// Whether a profile with this grade may be used for sending without
    /// an explicit user override.
    pub fn sends_by_default(self) -> bool {
        matches!(self, Self::Proven | Self::FieldTested | Self::Documented)
    }
}

impl fmt::Display for EvidenceGrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Proven => "proven",
            Self::FieldTested => "field-tested",
            Self::Documented => "documented",
            Self::Derived => "derived",
            Self::Unverified => "unverified",
            Self::Blocked => "blocked",
        };
        f.write_str(s)
    }
}

/// One flash partition of the device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Partition {
    /// Partition label as printed by `cat /proc/mtd` on the device.
    pub name: String,
    /// Byte offset in the flash.
    pub offset: u64,
    /// Size in bytes.
    pub size: u64,
    /// Marked read-only in the vendor layout (informational).
    #[serde(default)]
    pub read_only: bool,
}

/// Byte order of the four `modelid` bytes in an image file.
///
/// The model id is four BCD digits, one per byte. Every vendor package read
/// so far stores them in digit order (`07 01 00 01` for the NR7101) except
/// the NR5101's V1.00(ABVC.6)C1, which stores the same four bytes reversed
/// (`01 00 01 05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ModelIdOrder {
    /// Digit order: `07 01 00 01`.
    #[default]
    Digits,
    /// The four digit bytes reversed: `01 00 01 05`.
    Reversed,
}

impl ModelIdOrder {
    /// The model id as the file's four bytes read big-endian.
    pub fn file_value(self, model_id: u32) -> u32 {
        match self {
            Self::Digits => model_id,
            Self::Reversed => model_id.swap_bytes(),
        }
    }
}

impl std::fmt::Display for ModelIdOrder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Digits => "digit",
            Self::Reversed => "reversed",
        })
    }
}

/// `zytrx` (HDR0) image identity for this model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZytrxIdentity {
    /// Board ID string in the image header, e.g. `"NR7101"`.
    pub board_id: String,
    /// Chip ID string, e.g. `"MT7621A"`; `null` when the platform is
    /// unknown (profiles without a zytrx-compatible image tooling entry).
    pub chip_id: Option<String>,
    /// 4-BCD-digit model id (`"0x07010001"` style) if known; `null` when
    /// the vendor tooling has no entry for this model.
    pub model_id: Option<String>,
    /// Byte order of the four `modelid` bytes in an image file:
    /// `"digits"` (the default) or `"reversed"`.
    #[serde(default)]
    pub model_id_order: ModelIdOrder,
}

/// Flash memory description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlashInfo {
    /// `"NAND"` or `"NOR"`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Total size in bytes.
    pub size_bytes: u64,
    /// Erase block size in bytes (0x20000 on the MT7621 NAND family).
    pub erase_block: u64,
}

/// Hardware summary (informational for operators, used by analysis).
///
/// Fields are `Option`s because profiles for devices without public
/// hardware documentation (or without a dissected unit) legitimately do
/// not know them; every unknown is surfaced to the operator instead of
/// being guessed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hardware {
    /// SoC name, if known.
    pub soc: Option<String>,
    /// Instruction-set architecture hint (`mipsel`, `armv7`, `aarch64`).
    pub architecture: Option<String>,
    /// RAM in MB, if known.
    pub ram_mb: Option<u32>,
    /// Flash description, if known. Profiles without flash geometry
    /// cannot run the receiver simulator.
    pub flash: Option<FlashInfo>,
}

/// zycast protocol parameters and receiver behaviour of this model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZycastConfig {
    /// Multicast destination group (must be in 224.0.0.0/4).
    pub destination: String,
    /// UDP destination port.
    pub port: u16,
    /// Sender source port. Binding it exclusively doubles as the host
    /// flash mutex (a second instance fails to bind). 0 = ephemeral.
    pub source_port: u16,
    /// Must be 1024; enforced by [`Profile::validate`].
    pub chunk_size: usize,
    /// Recommended inter-packet delay in milliseconds.
    pub packet_delay_ms: u64,
    /// Image types this device's bootloader accepts over zycast.
    pub supported_types: Vec<String>,
    /// Whether the bootloader flashes a `ras` image to *both* firmware
    /// partitions (observed on the NR7101: Kernel @ 0x140000 and Kernel2 @
    /// 0x2140000 from a single upload).
    pub writes_both_partitions: bool,
    /// The bootloader's hardcoded write targets per image type:
    /// `"ras": ["Kernel@0x140000", "Kernel2@0x2140000"]`. Offsets are
    /// absolute flash offsets — they do NOT come from the partition table.
    pub write_map: BTreeMap<String, Vec<String>>,
    /// Maximum image size the write targets can hold, if known. `null`
    /// means no size cap is known — the size gate reports a warning and
    /// the operator must verify the fit manually.
    pub max_image_bytes: Option<u64>,
    /// Bootloader family fingerprint, e.g. `"zloader-1.30-multiboot"`.
    pub bootloader_family: String,
    /// Whether the bootloader verifies digital signatures on received
    /// images (in which case unsigned zycast images are rejected and the
    /// profile is send-blocked).
    pub signature_gate: bool,
    /// Default post-transfer flags. Only `set-debug` is allowed here.
    pub default_flags: Vec<String>,
    /// Default country code (two uppercase ASCII characters).
    pub country_code: String,
    /// A hold on `send`, with its reason: the receiver of this model is not
    /// to be used until the authorization the text names exists (for
    /// example a row in an owner's decision log). `send` and `validate`
    /// refuse until `--release-hold`; `None` means no hold.
    #[serde(default)]
    pub send_hold: Option<String>,
}

/// Evidence provenance of a profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    /// Evidence grade; see [`EvidenceGrade`].
    pub grade: EvidenceGrade,
    /// URLs of the sources backing this profile.
    pub sources: Vec<String>,
    /// Free-form notes, caveats and negative results.
    pub notes: String,
}

/// A full device profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Model string, e.g. `"NR7101"`.
    pub model: String,
    /// Vendor (always `"Zyxel"` today).
    pub vendor: String,
    /// Alternative names and carrier variants.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Schema version of the profile file.
    pub profile_version: u32,
    /// zytrx image identity.
    pub zytrx: ZytrxIdentity,
    /// Hardware summary.
    pub hardware: Hardware,
    /// zycast protocol parameters.
    pub zycast: ZycastConfig,
    /// Flash partition layout.
    pub partitions: Vec<Partition>,
    /// Evidence provenance.
    pub evidence: Evidence,
    /// The vendor container generation the receiver takes; absent means
    /// the plain `zytrx` (`HDR0`) generation.
    #[serde(default)]
    pub image_format: Option<ImageFormat>,
    /// The zycast receiver of this model; absent means a bootloader-level
    /// receiver that listens on every boot and reboots after a write.
    #[serde(default)]
    pub receiver: Option<Receiver>,
}

/// Validation failures for a [`Profile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    /// A text field failed a structural check.
    Bad(String),
    /// `chunk_size` is not the protocol-fixed 1024.
    BadChunkSize(usize),
    /// The destination is not an IPv4 multicast address.
    BadMulticast(String),
    /// A `write_map` entry could not be parsed.
    BadWriteTarget(String),
    /// A `write_map` entry references an unknown partition.
    UnknownPartition(String),
    /// `max_image_bytes` exceeds a target partition's size.
    ImageTooBigForTarget {
        /// The partition that is too small.
        partition: String,
        /// The advertised maximum image size.
        max: u64,
        /// The partition's actual size.
        size: u64,
    },
    /// An image type name is not known.
    UnknownImageType(String),
    /// `bootbase` must never appear in `supported_types`.
    BootbaseNotAllowed,
    /// A destructive flag appeared in `default_flags`.
    DestructiveDefaultFlag(String),
    /// The model id is not 8 hex digits.
    BadModelId(String),
    /// JSON-level error.
    Serde(String),
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bad(m) => write!(f, "{}", m),
            Self::BadChunkSize(n) => write!(
                f,
                "chunk_size must be exactly {} (protocol-fixed; got {})",
                CHUNK_SIZE, n
            ),
            Self::BadMulticast(s) => {
                write!(f, "destination {} is not an IPv4 multicast address", s)
            }
            Self::BadWriteTarget(s) => write!(f, "cannot parse write target '{}'", s),
            Self::UnknownPartition(s) => {
                write!(f, "write target references unknown partition '{}'", s)
            }
            Self::ImageTooBigForTarget {
                partition,
                max,
                size,
            } => write!(
                f,
                "max_image_bytes {} does not fit into partition '{}' ({} bytes)",
                max, partition, size
            ),
            Self::UnknownImageType(s) => write!(f, "unknown image type '{}'", s),
            Self::BootbaseNotAllowed => {
                write!(f, "bootbase must never be listed in supported_types")
            }
            Self::DestructiveDefaultFlag(s) => {
                write!(f, "destructive flag '{}' must not be a profile default", s)
            }
            Self::BadModelId(s) => write!(f, "model_id '{}' is not 8 hex digits", s),
            Self::Serde(e) => write!(f, "JSON error: {}", e),
        }
    }
}

impl std::error::Error for ProfileError {}

impl Profile {
    /// Parse a profile from JSON text and validate it.
    pub fn from_json(text: &str) -> Result<Self, ProfileError> {
        let p: Profile =
            serde_json::from_str(text).map_err(|e| ProfileError::Serde(e.to_string()))?;
        p.validate()?;
        Ok(p)
    }

    /// Enforce every safety invariant. See the module docs.
    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.profile_version != 1 {
            return Err(ProfileError::Bad(format!(
                "unsupported profile_version {}",
                self.profile_version
            )));
        }
        if self.zycast.chunk_size != CHUNK_SIZE {
            return Err(ProfileError::BadChunkSize(self.zycast.chunk_size));
        }
        let dest = Ipv4Addr::from_str(&self.zycast.destination)
            .map_err(|_| ProfileError::BadMulticast(self.zycast.destination.clone()))?;
        if !dest.is_multicast() {
            return Err(ProfileError::BadMulticast(self.zycast.destination.clone()));
        }
        if self.zycast.port == 0 {
            return Err(ProfileError::Bad("port must be non-zero".into()));
        }
        let cc = self.zycast.country_code.as_bytes();
        if cc.len() != 2 || !cc.iter().all(|b| b.is_ascii_uppercase()) {
            return Err(ProfileError::Bad(format!(
                "country_code must be two uppercase ASCII characters, got {:?}",
                self.zycast.country_code
            )));
        }
        for t in &self.zycast.supported_types {
            let Some(it) = image_type_from_name(t) else {
                return Err(ProfileError::UnknownImageType(t.clone()));
            };
            if it == ImageType::Bootbase {
                return Err(ProfileError::BootbaseNotAllowed);
            }
        }
        for f in &self.zycast.default_flags {
            match f.as_str() {
                "set-debug" => {}
                "erase-rom" | "erase-romd" => {
                    return Err(ProfileError::DestructiveDefaultFlag(f.clone()));
                }
                _ => return Err(ProfileError::Bad(format!("unknown default flag '{}'", f))),
            }
        }
        if let Some(mid) = &self.zytrx.model_id {
            let m = mid.trim_start_matches("0x").trim_start_matches("0X");
            if m.len() != 8 || !m.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(ProfileError::BadModelId(mid.clone()));
            }
        }
        // write map: entries must parse and reference real partitions,
        // and (when a size cap is known) the advertised max image size
        // must fit every target.
        for (ty, targets) in &self.zycast.write_map {
            let Some(_it) = image_type_from_name(ty) else {
                return Err(ProfileError::UnknownImageType(ty.clone()));
            };
            for t in targets {
                let (part, _off) = self.parse_write_target(t)?;
                let Some(p) = self.partition(&part) else {
                    return Err(ProfileError::UnknownPartition(part));
                };
                if let Some(max) = self.zycast.max_image_bytes {
                    if max > p.size {
                        return Err(ProfileError::ImageTooBigForTarget {
                            partition: p.name.clone(),
                            max,
                            size: p.size,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Parse a `write_map` entry: `Partition@0xOFFSET` or bare `Partition`.
    fn parse_write_target(&self, t: &str) -> Result<(String, Option<u64>), ProfileError> {
        let Some((part, off)) = t.split_once('@') else {
            return Ok((t.to_string(), None));
        };
        let off = off.trim();
        let hex = off
            .strip_prefix("0x")
            .or_else(|| off.strip_prefix("0X"))
            .ok_or_else(|| ProfileError::BadWriteTarget(t.to_string()))?;
        let v = u64::from_str_radix(hex, 16)
            .map_err(|_| ProfileError::BadWriteTarget(t.to_string()))?;
        Ok((part.trim().to_string(), Some(v)))
    }

    /// Look up a partition by name.
    pub fn partition(&self, name: &str) -> Option<&Partition> {
        self.partitions.iter().find(|p| p.name == name)
    }

    /// The model id as a raw u32, if known and parseable.
    pub fn model_id(&self) -> Option<u32> {
        self.zytrx.model_id.as_deref().and_then(|s| {
            u32::from_str_radix(s.trim_start_matches("0x").trim_start_matches("0X"), 16).ok()
        })
    }

    /// The model id as an image file stores it for this model: the four
    /// digit bytes in the profile's byte order, read big-endian. `zytrx
    /// build` writes this value, and the send gate compares the file's
    /// value with it.
    pub fn model_id_in_file(&self) -> Option<u32> {
        self.model_id()
            .map(|m| self.zytrx.model_id_order.file_value(m))
    }

    /// Resolve an image type by name against this profile's capabilities.
    pub fn supports(&self, ty: ImageType) -> bool {
        self.zycast
            .supported_types
            .iter()
            .any(|s| image_type_from_name(s) == Some(ty))
    }

    /// The container generation this model's receiver takes.
    pub fn image_format(&self) -> ImageFormat {
        self.image_format.unwrap_or(ImageFormat::Zytrx)
    }

    /// Where the receiver lives: `bootloader` when the profile says nothing.
    pub fn receiver_class(&self) -> ReceiverClass {
        self.receiver
            .as_ref()
            .map(|r| r.class)
            .unwrap_or(ReceiverClass::Bootloader)
    }

    /// What the receiver does after an accepted transfer: `reboot` when
    /// the profile says nothing.
    pub fn after_write(&self) -> AfterWrite {
        self.receiver
            .as_ref()
            .map(|r| r.after_write)
            .unwrap_or(AfterWrite::Reboot)
    }

    /// The partitions a `ras` image is written to, by name, when the
    /// profile's write map names any.
    pub fn ras_targets(&self) -> Vec<&str> {
        self.zycast
            .write_map
            .get("ras")
            .map(|targets| {
                targets
                    .iter()
                    .map(|t| t.split('@').next().unwrap_or(t).trim())
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Map a lowercase protocol name to an [`ImageType`].
pub fn image_type_from_name(name: &str) -> Option<ImageType> {
    match name {
        "bootbase" => Some(ImageType::Bootbase),
        "rom" => Some(ImageType::Rom),
        "ras" => Some(ImageType::Ras),
        "romd" => Some(ImageType::Romd),
        "backup" => Some(ImageType::Backup),
        _ => None,
    }
}

/// Map an [`ImageType`] to its lowercase protocol name.
pub fn image_type_name(ty: ImageType) -> &'static str {
    ty.name()
}

/// One string fingerprint of a bootloader family.
///
/// A fingerprint is a short ASCII/UTF-8 string that appears in a
/// bootloader dump (serial banner, version string, log message). Matches
/// are reported with the family they identify.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fingerprint {
    /// The byte string to search for (case-sensitive).
    pub string: String,
    /// Where this string is typically observed.
    #[serde(default)]
    pub where_: String,
}

/// A bootloader family: what its receivers can and cannot do.
///
/// Sources for capability claims are listed per family; the database lives
/// in `crates/conwrt-zycast/profiles/fingerprints.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootloaderFamily {
    /// Stable family id, referenced by profiles
    /// (`profile.zycast.bootloader_family`).
    pub id: String,
    /// Human-readable description.
    pub description: String,
    /// Known observed banner/version strings of this family.
    pub fingerprints: Vec<Fingerprint>,
    /// Identify this family only when EVERY fingerprint string occurs in the
    /// dump. For layout patterns ("BL2", "FIP"): three bytes mean nothing on
    /// their own and occur by chance in any compressed image.
    #[serde(default)]
    pub match_all: bool,
    /// Whether the multicast (zycast) receiver is present in this family.
    pub multicast_receiver: bool,
    /// Whether received images are verified against a digital signature
    /// (unsigned zycast transfers are then rejected after the transfer).
    pub signature_gate: bool,
    /// Evidence sources backing these claims.
    pub sources: Vec<String>,
    /// Caveats and negative results.
    pub notes: String,
}

/// The fingerprint database, `crates/conwrt-zycast/profiles/fingerprints.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FingerprintDb {
    /// All known bootloader families.
    pub families: Vec<BootloaderFamily>,
}

impl FingerprintDb {
    /// Find the first family whose fingerprint strings occur in `dump`.
    /// A family matches when one of its strings occurs, or all of them when
    /// it is a layout pattern (`match_all`). Returns the family and the
    /// matched string.
    pub fn identify(&self, dump: &[u8]) -> Option<(&BootloaderFamily, &str)> {
        // Cheap substring search without requiring the data to be valid UTF-8.
        let occurs = |string: &str| {
            let needle = string.as_bytes();
            !needle.is_empty() && dump.windows(needle.len()).any(|w| w == needle)
        };
        self.families.iter().find_map(|fam| {
            let hits: Vec<&Fingerprint> = fam
                .fingerprints
                .iter()
                .filter(|fp| occurs(&fp.string))
                .collect();
            let first = hits.first()?;
            if fam.match_all && hits.len() != fam.fingerprints.len() {
                return None;
            }
            Some((fam, first.string.as_str()))
        })
    }

    /// Look up a family by id.
    pub fn family(&self, id: &str) -> Option<&BootloaderFamily> {
        self.families.iter().find(|f| f.id == id)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const MINIMAL: &str = r##"{
        "model": "TEST-1",
        "vendor": "Zyxel",
        "profile_version": 1,
        "zytrx": { "board_id": "TEST-1", "chip_id": "MT7621A", "model_id": "0x01020304" },
        "hardware": { "soc": "MT7621A", "architecture": "mipsel", "ram_mb": 256,
                       "flash": { "type": "NAND", "size_bytes": 134217728, "erase_block": 131072 } },
        "zycast": {
            "destination": "225.0.0.0", "port": 5631, "source_port": 5634,
            "chunk_size": 1024, "packet_delay_ms": 10,
            "supported_types": ["ras", "backup"],
            "writes_both_partitions": true,
            "write_map": { "ras": ["Kernel@0x140000", "Kernel2@0x2140000"] },
            "max_image_bytes": 32243712,
            "bootloader_family": "zloader-1.30-multiboot",
            "signature_gate": false,
            "default_flags": ["set-debug"],
            "country_code": "FF"
        },
        "partitions": [
            { "name": "Bootloader", "offset": 0, "size": 524288, "read_only": true },
            { "name": "Kernel", "offset": 1310720, "size": 32243712 },
            { "name": "Kernel2", "offset": 34865152, "size": 32243712 }
        ],
        "evidence": { "grade": "proven", "sources": ["https://example.com"], "notes": "test" }
    }"##;

    #[test]
    fn minimal_profile_parses_and_validates() {
        let p = Profile::from_json(MINIMAL).expect("valid");
        assert_eq!(p.model, "TEST-1");
        assert_eq!(p.model_id(), Some(0x0102_0304));
        assert!(p.supports(ImageType::Ras));
        assert!(!p.supports(ImageType::Romd));
        assert!(p.supports(ImageType::Backup));
    }

    #[test]
    fn model_id_order_defaults_to_digits() {
        let p = Profile::from_json(MINIMAL).expect("valid");
        assert_eq!(p.zytrx.model_id_order, ModelIdOrder::Digits);
        assert_eq!(p.model_id_in_file(), Some(0x0102_0304));
    }

    #[test]
    fn model_id_order_reversed_swaps_the_bytes() {
        let json = MINIMAL.replace(
            "\"model_id\": \"0x01020304\"",
            "\"model_id\": \"0x05010001\", \"model_id_order\": \"reversed\"",
        );
        let p = Profile::from_json(&json).expect("valid");
        assert_eq!(p.zytrx.model_id_order, ModelIdOrder::Reversed);
        assert_eq!(p.model_id(), Some(0x0501_0001));
        // The four digit bytes of the NR5101's vendor header, read big-endian.
        assert_eq!(p.model_id_in_file(), Some(0x0100_0105));
    }

    #[test]
    fn unknown_model_id_order_is_rejected() {
        let json = MINIMAL.replace(
            "\"model_id\": \"0x01020304\"",
            "\"model_id\": \"0x01020304\", \"model_id_order\": \"little\"",
        );
        assert!(Profile::from_json(&json).is_err());
    }

    #[test]
    fn chunk_size_is_fixed() {
        let bad = MINIMAL.replace("\"chunk_size\": 1024", "\"chunk_size\": 512");
        assert!(matches!(
            Profile::from_json(&bad),
            Err(ProfileError::BadChunkSize(512))
        ));
    }

    #[test]
    fn non_multicast_destination_rejected() {
        let bad = MINIMAL.replace("225.0.0.0", "192.168.1.1");
        assert!(matches!(
            Profile::from_json(&bad),
            Err(ProfileError::BadMulticast(_))
        ));
    }

    #[test]
    fn bootbase_in_types_rejected() {
        let bad = MINIMAL.replace(
            "\"supported_types\": [\"ras\", \"backup\"]",
            "\"supported_types\": [\"ras\", \"bootbase\"]",
        );
        assert_eq!(
            Profile::from_json(&bad).unwrap_err(),
            ProfileError::BootbaseNotAllowed
        );
    }

    #[test]
    fn destructive_default_flag_rejected() {
        let bad = MINIMAL.replace(
            "\"default_flags\": [\"set-debug\"]",
            "\"default_flags\": [\"set-debug\", \"erase-rom\"]",
        );
        assert_eq!(
            Profile::from_json(&bad).unwrap_err(),
            ProfileError::DestructiveDefaultFlag("erase-rom".into())
        );
    }

    #[test]
    fn write_map_must_reference_real_partitions() {
        let bad = MINIMAL.replace("Kernel2@0x2140000", "Nonexistent@0x2140000");
        assert!(matches!(
            Profile::from_json(&bad),
            Err(ProfileError::UnknownPartition(_))
        ));
    }

    #[test]
    fn max_image_must_fit_target() {
        let bad = MINIMAL.replace(
            "\"max_image_bytes\": 32243712",
            "\"max_image_bytes\": 99999999999",
        );
        assert!(matches!(
            Profile::from_json(&bad),
            Err(ProfileError::ImageTooBigForTarget { .. })
        ));
    }

    #[test]
    fn bad_model_id_rejected() {
        let bad = MINIMAL.replace("0x01020304", "0x123");
        assert!(matches!(
            Profile::from_json(&bad),
            Err(ProfileError::BadModelId(_))
        ));
    }

    #[test]
    fn grade_sends_by_default() {
        assert!(EvidenceGrade::Proven.sends_by_default());
        assert!(EvidenceGrade::Documented.sends_by_default());
        assert!(!EvidenceGrade::Derived.sends_by_default());
        assert!(!EvidenceGrade::Unverified.sends_by_default());
        assert!(!EvidenceGrade::Blocked.sends_by_default());
    }

    #[test]
    fn a_profile_without_a_receiver_block_is_the_bootloader_kind() {
        let p = Profile::from_json(MINIMAL).unwrap();
        assert_eq!(p.receiver_class(), ReceiverClass::Bootloader);
        assert_eq!(p.after_write(), AfterWrite::Reboot);
        assert_eq!(p.image_format(), ImageFormat::Zytrx);
        assert!(p.zycast.send_hold.is_none());
    }

    #[test]
    fn a_zip_fota_profile_names_its_generation() {
        // The profile spelling is the snake_case one every generation
        // uses (`"zip_fota"`), not the hyphen the model is named by.
        let text = MINIMAL.replace(
            "\"evidence\": {",
            "\"image_format\": \"zip_fota\",\n  \"evidence\": {",
        );
        let p = Profile::from_json(&text).unwrap();
        assert_eq!(p.image_format(), ImageFormat::ZipFota);
        assert_eq!(p.image_format().name(), "zip_fota");
        assert_eq!(p.image_format().to_string(), "zip_fota");
        assert!(!p.image_format().has_builder());
        assert!(ImageFormat::Zytrx.has_builder() && ImageFormat::Hdr2.has_builder());
        assert_eq!(
            serde_json::to_string(&ImageFormat::ZipFota).unwrap(),
            "\"zip_fota\""
        );
        // the hyphenated spelling is not accepted
        let bad = MINIMAL.replace(
            "\"evidence\": {",
            "\"image_format\": \"zip-fota\", \"evidence\": {",
        );
        assert!(Profile::from_json(&bad).is_err());
    }

    /// `MINIMAL` with the block of a stock-userspace receiver, the plain
    /// generation swapped for `HDR2`, and a hold.
    fn userspace_profile() -> Profile {
        let text = MINIMAL.replace(
            "\"evidence\": {",
            "\"image_format\": \"hdr2\",
            \"receiver\": { \"class\": \"userspace\", \"arms_after_s\": 55, \"waits_s\": 3, \
                          \"after_write\": \"parks\" },
            \"evidence\": {",
        );
        Profile::from_json(&text).unwrap()
    }

    #[test]
    fn the_receiver_contract_parses() {
        let p = userspace_profile();
        let rx = p.receiver.as_ref().expect("receiver block");
        assert_eq!(rx.class, ReceiverClass::Userspace);
        assert_eq!(rx.arms_after_s, Some(55));
        assert_eq!(rx.waits_s, Some(3));
        assert_eq!(rx.after_write, AfterWrite::Parks);
        assert_eq!(p.receiver_class(), ReceiverClass::Userspace);
        assert_eq!(p.after_write(), AfterWrite::Parks);
        assert_eq!(p.image_format(), ImageFormat::Hdr2);
        assert_eq!(p.ras_targets(), ["Kernel", "Kernel2"]);
    }

    #[test]
    fn an_unmeasured_arm_time_stays_unknown() {
        let text = MINIMAL.replace(
            "\"evidence\": {",
            "\"receiver\": { \"class\": \"userspace\", \"waits_s\": 10, \"after_write\": \"parks\" },
            \"evidence\": {",
        );
        let p = Profile::from_json(&text).unwrap();
        assert_eq!(p.receiver.as_ref().unwrap().arms_after_s, None);
        assert_eq!(p.receiver.as_ref().unwrap().waits_s, Some(10));
    }

    #[test]
    fn a_send_hold_and_its_release_are_profile_data() {
        let text = MINIMAL.replace(
            "\"country_code\": \"FF\"",
            "\"country_code\": \"FF\", \"send_hold\": \"a row in the decision log\"",
        );
        let p = Profile::from_json(&text).unwrap();
        assert_eq!(
            p.zycast.send_hold.as_deref(),
            Some("a row in the decision log")
        );
    }

    #[test]
    fn an_unknown_receiver_field_is_refused() {
        let text = MINIMAL.replace(
            "\"evidence\": {",
            "\"receiver\": { \"class\": \"userspace\", \"after_write\": \"parks\", \"window\": 3 },
            \"evidence\": {",
        );
        assert!(matches!(
            Profile::from_json(&text),
            Err(ProfileError::Serde(_))
        ));
    }
}
