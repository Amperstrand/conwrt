//! The NR7302 ZIP-FOTA container: what zycast transmits for the Qualcomm
//! SDX65 ("olympic") family.
//!
//! It is not a bare zytrx file but a ZIP archive. The field tooling
//! (`davidohne/Zyxel_NR7302`, `firmware/rebuild_firmware.sh`; its output
//! file name is the one the repo's zycasting guide flashes) packs these
//! members, most of them copied through unchanged:
//!
//! * `oemapp.ubi`, `sdxlemur-sysfs.ubi`, `NON-HLOS.ubi`, `multifota.bin` —
//!   the partition images,
//! * `fotaconfig.xml` — the manifest
//!   (`<partition><image>…</image><newmd5>…</newmd5></partition>`); the
//!   tooling rewrites each `<newmd5>` over the member it names. What the
//!   receiver does with the list is not published,
//! * `sdxlemur-boot.img` — the boot image, itself carrying an **HDR1**
//!   header ([`conwrt_protocols::zyhdr1`]); the tooling keeps the OEM
//!   header and rewrites only its two CRC-32s.
//!
//! This module reads the ZIP central directory without a decompressor.
//! Members stored without compression are validated deeply — their ZIP
//! CRC-32 and, for the boot image, the full `HDR1` header with both
//! CRC-32s. A stored partition image whose CRC-32 fails refuses the whole
//! container. Deflated members are validated structurally — the archive's
//! layout, which is checked for every member alike: each name held once,
//! each local header where its directory entry says and its own, each
//! data span complete, none running into another member or the central
//! directory — with the
//! deep checks explicitly skipped. The tooling deflates,
//! so a real image takes the structural path: for it, no member's bytes
//! are verified here.
//!
//! The MD5 values of the manifest are not checked on this side (they need
//! the uncompressed bytes of every member). The independent Python
//! implementation of the recipe is `scripts/nr7302_container.py`.
//!
//! Epistemic status: no NR7302 image has been read by this project. The
//! member list, the `HDR1` layout and both CRC offsets are pinned by the
//! field tooling (REPORTED, high confidence); everything here is tested
//! against synthetic images built to exactly that recipe. The record is
//! `docs/zycast/issues/007-nr7302-zip-fota-hdr1.md`.
//!
//! Two limits are known and pinned by the tests of this module and of
//! [`crate::safety`], and one former limit is closed:
//!
//! 1. The end-of-central-directory scan takes the last signature in the
//!    search window, as Python's `zipfile` does. An archive comment that
//!    contains the signature is therefore misread, and such an archive is
//!    refused as a broken ZIP rather than parsed.
//! 2. A stored manifest whose ZIP CRC does not verify is reported like a
//!    deflated one: not deep-checked.
//! 3. (closed, #1307) A manifest that names members missing from the
//!    archive is reported with their names, and the `image-header` gate
//!    fails the image: the tooling writes the manifest from the same
//!    partition list it zips, so a name without a member is never an
//!    image it built, and what the receiver does with one is not known.

use std::fmt;

use conwrt_protocols::zyhdr1::{self, Hdr1Header};
use conwrt_protocols::zyhdr2::{self, Hdr2Header};
use conwrt_protocols::zytrx::{self, ZytrxHeader};

/// The boot-image member: carries the `HDR1` header.
pub const BOOT_IMAGE_MEMBER: &str = "sdxlemur-boot.img";
/// The partition manifest member.
pub const MANIFEST_MEMBER: &str = "fotaconfig.xml";
/// The full member set of the tooling's image (informational; only
/// [`BOOT_IMAGE_MEMBER`] and [`MANIFEST_MEMBER`] are required for a
/// buffer to classify as ZIP-FOTA — a real image may carry more).
pub const EXPECTED_MEMBERS: [&str; 6] = [
    "oemapp.ubi",
    "sdxlemur-sysfs.ubi",
    BOOT_IMAGE_MEMBER,
    "NON-HLOS.ubi",
    "multifota.bin",
    MANIFEST_MEMBER,
];

/// Which container generation the nested boot image carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootGeneration {
    /// The plain generation (`HDR0`).
    Hdr0,
    /// The generation the NR7302 recipe pins.
    Hdr1,
    /// The EcoNet generation (`HDR2`).
    Hdr2,
}

impl fmt::Display for BootGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hdr0 => write!(f, "HDR0"),
            Self::Hdr1 => write!(f, "HDR1"),
            Self::Hdr2 => write!(f, "HDR2"),
        }
    }
}

/// A member entry from the ZIP central directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipMember {
    /// Member name.
    pub name: String,
    /// ZIP compression method (0 = stored, 8 = deflated).
    pub method: u16,
    /// Stored (zlib-form) member checksum.
    pub crc32: u32,
    /// Compressed size in bytes.
    pub compressed_size: u64,
    /// Uncompressed size in bytes.
    pub size: u64,
}

impl ZipMember {
    /// Whether the member is stored without compression.
    pub fn is_stored(&self) -> bool {
        self.method == 0
    }
}

/// The nested `sdxlemur-boot.img` header, copied out of the container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootImage {
    /// Container generation of the boot image (`HDR1` on every image
    /// built to the recipe).
    pub generation: BootGeneration,
    /// Vendor model id (4 BCD digits, e.g. `0x0703_0002` for the NR7302).
    pub model_id: u32,
    /// Board ID string (may be empty — the offset is family-derived).
    pub board_id: String,
    /// Chip ID string (may be empty).
    pub chip_id: String,
    /// Vendor version string.
    pub version: String,
}

/// How deeply the boot image could be validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootImageStatus {
    /// Stored member: ZIP CRC and the full header of its generation (both
    /// CRC-32s) verified. The generation inside is not necessarily the one
    /// the NR7302 takes — [`ZipFota::boot_generation_mismatch`] says.
    Verified(Box<BootImage>),
    /// Stored member, but the ZIP CRC or the header failed.
    Corrupt,
    /// Member is compressed: structural validation only (no decompressor
    /// on purpose — see the module docs).
    Compressed,
}

impl BootImageStatus {
    /// The verified boot image, if deep validation succeeded.
    pub fn verified(&self) -> Option<&BootImage> {
        match self {
            Self::Verified(b) => Some(b),
            _ => None,
        }
    }
}

/// A parsed NR7302 ZIP-FOTA container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipFota {
    /// Every member in the central directory, in stored order.
    pub members: Vec<ZipMember>,
    /// Validation state of the `sdxlemur-boot.img` member.
    pub boot_image: BootImageStatus,
    /// Whether every `<image>` name in the manifest is a member of the
    /// archive. `None` when the manifest was not deep-checked: it is
    /// compressed, or it is stored and its ZIP CRC did not verify.
    pub manifest_ok: Option<bool>,
    /// The `<image>` names in the manifest that are not members of the
    /// archive, in manifest order, each once. Empty when every name is a
    /// member and when the manifest was not deep-checked.
    pub manifest_missing: Vec<String>,
}

impl ZipFota {
    /// The verified boot image when it is of a generation other than the
    /// one the NR7302 recipe pins.
    pub fn boot_generation_mismatch(&self) -> Option<BootGeneration> {
        self.boot_image
            .verified()
            .filter(|b| b.generation != BootGeneration::Hdr1)
            .map(|b| b.generation)
    }
}

/// Why a ZIP buffer is not a ZIP-FOTA container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZipFotaError {
    /// Not a ZIP at all (no local-file signature).
    NotZip,
    /// Structurally broken ZIP (bad end-of-central-directory or central
    /// directory entries).
    BadZip(&'static str),
    /// A ZIP, but missing the members that make it an NR7302 image.
    MissingMembers,
    /// A stored member whose bytes do not match the CRC-32 its directory
    /// entry names: the container is damaged, and the receiver would write
    /// what it holds.
    CorruptMember(String),
}

impl fmt::Display for ZipFotaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotZip => write!(f, "not a ZIP archive"),
            Self::BadZip(why) => write!(f, "broken ZIP archive ({why})"),
            Self::MissingMembers => write!(
                f,
                "a ZIP archive without the {BOOT_IMAGE_MEMBER} and {MANIFEST_MEMBER} members"
            ),
            Self::CorruptMember(name) => {
                write!(
                    f,
                    "damaged ZIP-FOTA container: stored member {name} fails its ZIP CRC-32"
                )
            }
        }
    }
}

/// Local-file-header magic `PK\x03\x04`.
const LOCAL_MAGIC: [u8; 4] = [0x50, 0x4b, 0x03, 0x04];
/// End-of-central-directory magic `PK\x05\x06`.
const EOCD_MAGIC: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
/// Central-directory entry magic `PK\x01\x02`.
const CD_MAGIC: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];
/// Compression method "deflated".
#[cfg(test)]
const METHOD_DEFLATED: u16 = 8;

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// ZIP CRC-32 is the standard (zlib) form: the raw register inverted.
fn zip_crc32(data: &[u8]) -> u32 {
    zytrx::crc32_register(data) ^ 0xFFFF_FFFF
}

/// Whether a buffer starts like a ZIP archive.
pub fn is_zip(data: &[u8]) -> bool {
    data.len() >= 4 && data[..4] == LOCAL_MAGIC
}

/// Locate the end-of-central-directory record: the last signature in the
/// search window (fixed part is 22 bytes; the trailing comment is at most
/// 65 535, and never longer than the file).
fn eocd_at(data: &[u8]) -> Option<usize> {
    let tail_start = data.len().saturating_sub(22 + 65_535);
    let mut i = data.len().saturating_sub(22);
    loop {
        if data[i..].starts_with(&EOCD_MAGIC) {
            return Some(i);
        }
        if i == tail_start || i == 0 {
            return None;
        }
        i -= 1;
    }
}

/// Offset of the first central-directory entry, as the end record names it.
fn central_directory_offset(data: &[u8]) -> Option<usize> {
    Some(le32(data, eocd_at(data)? + 16) as usize)
}

/// A member's data span `[start, end)`: `start` after its local file
/// header's name and extra fields (the local header is authoritative for
/// the span: tooling-produced archives are not streamed), `end` its
/// compressed size later. `None` when the header at `lho` is not this
/// member's — no local signature there, or method or name differ — or the
/// span does not end inside the archive.
fn member_span(data: &[u8], m: &ZipMember, lho: usize) -> Option<std::ops::Range<usize>> {
    let lh = data.get(lho..lho.checked_add(30)?)?;
    if lh[..4] != LOCAL_MAGIC || le16(lh, 8) != m.method {
        return None;
    }
    let name_len = le16(lh, 26) as usize;
    let extra_len = le16(lh, 28) as usize;
    let start = lho
        .checked_add(30)?
        .checked_add(name_len)?
        .checked_add(extra_len)?;
    let name_at = lho.checked_add(30)?;
    if data.get(name_at..name_at.checked_add(name_len)?)? != m.name.as_bytes() {
        return None;
    }
    let end = start.checked_add(usize::try_from(m.compressed_size).ok()?)?;
    (end <= data.len()).then_some(start..end)
}

type Directory = Vec<(ZipMember, usize)>;

/// A member's local header or data span is not where its directory entry
/// says (the layout check).
const LAYOUT_UNSOUND: &str =
    "a member's local header or data span is not where its directory entry says";
/// A member's data span runs into another member or the central
/// directory (the layout check).
const LAYOUT_OVERLAP: &str = "member data runs into another member or the central directory";
/// Two members carry one name: which copy the receiver writes is not
/// known, and the boot image and the manifest are found by name.
const DUPLICATE_NAME: &str = "two members carry the same name";

/// Parse the central directory of a ZIP: members plus each member's
/// local-header offset.
fn parse_directory(data: &[u8]) -> Result<Directory, ZipFotaError> {
    let eocd = eocd_at(data).ok_or(ZipFotaError::BadZip("no end-of-central-directory"))?;
    let entries = le16(data, eocd + 10) as usize;
    let cd_offset = le32(data, eocd + 16) as usize;
    let mut out = Vec::with_capacity(entries.min(1024));
    let mut p = cd_offset;
    for _ in 0..entries {
        let e = data
            .get(p..p + 46)
            .filter(|e| e[..4] == CD_MAGIC)
            .ok_or(ZipFotaError::BadZip("bad central-directory entry"))?;
        let name_len = le16(e, 28) as usize;
        let extra_len = le16(e, 30) as usize;
        let comment_len = le16(e, 32) as usize;
        let raw_name = data
            .get(p + 46..p + 46 + name_len)
            .ok_or(ZipFotaError::BadZip("truncated member name"))?;
        let name = String::from_utf8_lossy(raw_name).into_owned();
        out.push((
            ZipMember {
                name,
                method: le16(e, 10),
                crc32: le32(e, 16),
                compressed_size: le32(e, 20) as u64,
                size: le32(e, 24) as u64,
            },
            le32(e, 42) as usize,
        ));
        p += 46 + name_len + extra_len + comment_len;
    }
    Ok(out)
}

/// A member's stored data, ZIP-CRC-verified against its own directory
/// entry (stored members only: `None` for deflated members, an unsound
/// span and CRC mismatches).
fn stored_bytes_verified<'a>(data: &'a [u8], m: &ZipMember, lho: usize) -> Option<&'a [u8]> {
    if m.method != 0 {
        return None;
    }
    let bytes = data.get(member_span(data, m, lho)?)?;
    (m.crc32 == zip_crc32(bytes)).then_some(bytes)
}

/// The member named `name`, stored and ZIP-CRC-verified. The archive
/// holds each name once (`check_layout`), so the name is the entry.
fn member_bytes_verified<'a>(data: &'a [u8], dir: &Directory, name: &str) -> Option<&'a [u8]> {
    let (m, lho) = dir.iter().find(|(m, _)| m.name == name)?;
    stored_bytes_verified(data, m, *lho)
}

/// The archive's layout must be sound for every member, deflated ones
/// included: each name held once, each local header where its directory
/// entry says and its own, each data span complete, and no span running
/// into the next member or the central directory. A damaged offset or
/// size, a copy that lost bytes, or an archive with a member appended
/// twice is a broken container — not one that merely cannot be
/// deep-checked.
fn check_layout(data: &[u8], dir: &Directory) -> Result<(), ZipFotaError> {
    let mut names: Vec<&str> = dir.iter().map(|(m, _)| m.name.as_str()).collect();
    names.sort_unstable();
    if names.windows(2).any(|w| w[0] == w[1]) {
        return Err(ZipFotaError::BadZip(DUPLICATE_NAME));
    }
    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(dir.len());
    for (m, lho) in dir {
        let span = member_span(data, m, *lho).ok_or(ZipFotaError::BadZip(LAYOUT_UNSOUND))?;
        spans.push((*lho, span.end));
    }
    spans.sort_unstable();
    let overlaps = spans.windows(2).any(|w| w[0].1 > w[1].0)
        || spans
            .last()
            .zip(central_directory_offset(data))
            .is_some_and(|((_, end), cd)| *end > cd);
    if overlaps {
        return Err(ZipFotaError::BadZip(LAYOUT_OVERLAP));
    }
    Ok(())
}

/// Validate a stored boot image: the header of whichever generation it
/// carries. An image of another generation with valid CRCs comes back as
/// verified with that generation named, so the send gate can refuse it by
/// name instead of calling it corrupt.
fn boot_status(bytes: &[u8]) -> BootImageStatus {
    if zyhdr1::is_hdr1(bytes) {
        return match Hdr1Header::parse(bytes) {
            Ok(h) => BootImageStatus::Verified(Box::new(BootImage {
                generation: BootGeneration::Hdr1,
                model_id: h.modelid,
                board_id: h.boardid.unwrap_or_default().to_string(),
                chip_id: h.chipid.unwrap_or_default().to_string(),
                version: h.sw_version_int.unwrap_or_default().to_string(),
            })),
            Err(_) => BootImageStatus::Corrupt,
        };
    }
    if zytrx::is_zytrx(bytes) {
        return match ZytrxHeader::parse(bytes) {
            Ok(h) => BootImageStatus::Verified(Box::new(BootImage {
                generation: BootGeneration::Hdr0,
                model_id: h.modelid,
                board_id: h.boardid.unwrap_or_default().to_string(),
                chip_id: h.chipid.unwrap_or_default().to_string(),
                version: h.sw_version_int.unwrap_or_default().to_string(),
            })),
            Err(_) => BootImageStatus::Corrupt,
        };
    }
    if zyhdr2::is_hdr2(bytes) {
        return match Hdr2Header::parse(bytes) {
            Ok(h) => BootImageStatus::Verified(Box::new(BootImage {
                generation: BootGeneration::Hdr2,
                model_id: h.modelid,
                board_id: h.boardid.unwrap_or_default().to_string(),
                chip_id: h.chipid.unwrap_or_default().to_string(),
                version: h.sw_version_int.unwrap_or_default().to_string(),
            })),
            Err(_) => BootImageStatus::Corrupt,
        };
    }
    BootImageStatus::Corrupt
}

/// Parse an NR7302 ZIP-FOTA container. `Ok` requires the boot image and
/// the manifest members, a sound layout for every member and the bytes
/// of every other stored member matching their CRC-32; the rest is
/// reported, not enforced here (a stored manifest that names members
/// the archive does not hold is reported with their names, and the
/// `image-header` gate fails the image for it).
pub fn parse(data: &[u8]) -> Result<ZipFota, ZipFotaError> {
    if !is_zip(data) {
        return Err(ZipFotaError::NotZip);
    }
    let dir = parse_directory(data)?;
    check_layout(data, &dir)?;

    let boot = dir
        .iter()
        .find(|(m, _)| m.name == BOOT_IMAGE_MEMBER)
        .ok_or(ZipFotaError::MissingMembers)?;
    if !dir.iter().any(|(m, _)| m.name == MANIFEST_MEMBER) {
        return Err(ZipFotaError::MissingMembers);
    }

    // Boot image: stored members are deep-verified — the ZIP member
    // CRC and the header CRCs must both hold.
    let boot_image = if boot.0.method == 0 {
        match member_bytes_verified(data, &dir, BOOT_IMAGE_MEMBER) {
            Some(bytes) => boot_status(bytes),
            None => BootImageStatus::Corrupt,
        }
    } else {
        BootImageStatus::Compressed
    };

    // Manifest: when stored and its ZIP CRC verifies, every
    // `<image>…</image>` name must be a member (the tooling's own
    // validator reports a listed image that is not in the archive).
    let mut manifest_ok = None;
    let mut manifest_missing = Vec::new();
    if let Some(bytes) = member_bytes_verified(data, &dir, MANIFEST_MEMBER) {
        manifest_missing = manifest_missing_names(bytes, &dir);
        manifest_ok = Some(manifest_missing.is_empty());
    }

    // Every other stored member is a partition image, and the receiver
    // writes what it holds. Its bytes must match the CRC-32 its own
    // directory entry names, or the container is refused: a verified boot
    // image in front of a damaged partition is a damaged image. Deflated
    // members stay structural-only, like a deflated boot image.
    for (m, lho) in &dir {
        if m.method == 0
            && m.name != BOOT_IMAGE_MEMBER
            && m.name != MANIFEST_MEMBER
            && stored_bytes_verified(data, m, *lho).is_none()
        {
            return Err(ZipFotaError::CorruptMember(m.name.clone()));
        }
    }

    Ok(ZipFota {
        members: dir.iter().map(|(m, _)| m.clone()).collect(),
        boot_image,
        manifest_ok,
        manifest_missing,
    })
}

/// Heuristic manifest check (no XML dependency): every `<image>X` value
/// must name a member. The manifest's MD5 values need the uncompressed
/// bytes of every member, so they stay in the Python cross-check.
fn manifest_missing_names(bytes: &[u8], dir: &Directory) -> Vec<String> {
    let mut missing: Vec<String> = Vec::new();
    let mut p = 0;
    while let Some(start) = find_sub(bytes, b"<image>", p) {
        let s = start + b"<image>".len();
        let Some(e) = find_sub(bytes, b"</image>", s) else {
            // an element that never closes: nothing after it can be read
            missing.push(String::from_utf8_lossy(&bytes[s..]).into_owned());
            break;
        };
        let name = String::from_utf8_lossy(&bytes[s..e]).into_owned();
        if !dir.iter().any(|(m, _)| m.name == name) && !missing.contains(&name) {
            missing.push(name);
        }
        p = e;
    }
    missing
}

fn find_sub(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from >= haystack.len() || needle.len() > haystack.len() - from {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| i + from)
}

/// The identity a synthetic boot image carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootIdentity<'a> {
    /// Model id, 4 BCD digits in digit order.
    pub model_id: u32,
    /// Board ID string.
    pub board_id: &'a str,
    /// Chip ID string.
    pub chip_id: &'a str,
    /// Version string (`swVersionInt`).
    pub version: &'a str,
}

impl<'a> BootIdentity<'a> {
    /// A stand-in identity for the NR7302, for the tests: the profile's
    /// board id for the board, the platform's name for the chip.
    ///
    /// Neither string is evidence. No NR7302 boot image has been read by
    /// this project, and the field tooling keeps the OEM header instead
    /// of writing one, so what a real image carries in those fields is
    /// not known.
    pub const fn nr7302(model_id: u32, version: &'a str) -> Self {
        Self {
            model_id,
            board_id: "NR7302",
            chip_id: "SDX65",
            version,
        }
    }
}

/// A synthetic ZIP-FOTA container built to the field recipe, for the
/// receiver simulator and the tests.
///
/// Every member is stored, the boot image is an `HDR1` image of
/// `boot_payload_len` payload bytes carrying `id`, and the manifest lists
/// the five partition images. Every member except the boot image is filler
/// and the manifest's MD5 values are placeholders: **this is not a
/// flashable image.**
pub fn synthetic(id: BootIdentity<'_>, boot_payload_len: usize) -> Vec<u8> {
    let boot = synthetic_boot_image(id, boot_payload_len);
    let partition_images: [&[u8]; 5] = [
        b"oemapp.ubi",
        b"sdxlemur-sysfs.ubi",
        BOOT_IMAGE_MEMBER.as_bytes(),
        b"NON-HLOS.ubi",
        b"multifota.bin",
    ];
    let mut manifest = Vec::new();
    manifest.extend_from_slice(b"<?xml version=\"1.0\" encoding=\"utf-8\"?><fota>");
    for name in partition_images {
        manifest.extend_from_slice(b"<partition><image>");
        manifest.extend_from_slice(name);
        manifest.extend_from_slice(b"</image><newmd5>placeholder</newmd5></partition>");
    }
    manifest.extend_from_slice(b"</fota>");

    let mut zip = StoredZip::default();
    zip.add("oemapp.ubi", b"synthetic oemapp");
    zip.add("sdxlemur-sysfs.ubi", b"synthetic sysfs");
    zip.add(BOOT_IMAGE_MEMBER, &boot);
    zip.add("NON-HLOS.ubi", b"synthetic nonhlos");
    zip.add("multifota.bin", b"synthetic fota");
    zip.add(MANIFEST_MEMBER, &manifest);
    zip.finish()
}

/// A synthetic `HDR1` boot image to the field recipe: the 380-byte header
/// with the magic, the identity strings and the model id, both CRC-32s in
/// the raw-register convention, and a deterministic payload. Fields the
/// recipe does not pin are left zero.
pub fn synthetic_boot_image(id: BootIdentity<'_>, payload_len: usize) -> Vec<u8> {
    const { assert!(zyhdr1::HEADER_LEN == zytrx::HEADER_LEN) };
    let mut template = [0u8; zyhdr1::HEADER_LEN];
    template[..4].copy_from_slice(&zyhdr1::MAGIC);
    template[zytrx::OFF_MODELID..zytrx::OFF_MODELID + 4]
        .copy_from_slice(&id.model_id.to_be_bytes());
    // the family field widths: chipid 8, boardid 16, swVersionInt 32
    for (off, width, value) in [
        (zytrx::OFF_CHIPID, 8usize, id.chip_id),
        (zytrx::OFF_BOARDID, 16, id.board_id),
        (
            zytrx::OFF_SW_VERSION_INT,
            zytrx::OFF_SW_VERSION_EXT - zytrx::OFF_SW_VERSION_INT,
            id.version,
        ),
    ] {
        let n = value.len().min(width - 1);
        template[off..off + n].copy_from_slice(&value.as_bytes()[..n]);
    }

    let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
    let mut hdr = [0u8; zyhdr1::HEADER_LEN];
    zyhdr1::patch_crcs(&template, &payload, &mut hdr).expect("template is an HDR1 header");
    let mut image = Vec::with_capacity(hdr.len() + payload.len());
    image.extend_from_slice(&hdr);
    image.extend_from_slice(&payload);
    image
}

/// Minimal deterministic ZIP writer with stored members only, so a
/// container can be built byte-exactly without a dependency.
#[derive(Default)]
struct StoredZip {
    out: Vec<u8>,
    /// name, crc32, size, local-header offset
    entries: Vec<(String, u32, u64, usize)>,
}

/// Test support: a well-formed ZIP archive that is not an NR7302 image.
#[cfg(test)]
pub(crate) fn plain_zip() -> Vec<u8> {
    let mut zip = StoredZip::default();
    zip.add("readme.txt", b"not a firmware image");
    zip.finish()
}

/// Test support: a container with the given boot image and manifest.
#[cfg(test)]
pub(crate) fn container_with(boot: &[u8], manifest: &[u8]) -> Vec<u8> {
    let mut zip = StoredZip::default();
    zip.add("oemapp.ubi", b"synthetic oemapp");
    zip.add(BOOT_IMAGE_MEMBER, boot);
    zip.add("multifota.bin", b"synthetic fota");
    zip.add(MANIFEST_MEMBER, manifest);
    zip.finish()
}

/// Test support: the container `synthetic` builds, with the boot member
/// marked deflated in both its headers (its bytes are unchanged: the
/// point is only that the parser must not read them).
#[cfg(test)]
pub(crate) fn synthetic_deflated(id: BootIdentity<'_>, boot_payload_len: usize) -> Vec<u8> {
    let mut data = synthetic(id, boot_payload_len);
    mark_boot_deflated(data.as_mut_slice());
    data
}

/// Test support: [`container_with`], with the boot member marked deflated
/// in both its headers — a mixed archive, as a hand-built one can be.
#[cfg(test)]
pub(crate) fn container_with_deflated_boot(boot: &[u8], manifest: &[u8]) -> Vec<u8> {
    let mut data = container_with(boot, manifest);
    mark_boot_deflated(data.as_mut_slice());
    data
}

/// Mark the boot member deflated in both its headers (its bytes are
/// unchanged: the point is only that the parser must not read them).
#[cfg(test)]
fn mark_boot_deflated(data: &mut [u8]) {
    let eocd = data.len() - 22;
    let cd = le32(data, eocd + 16) as usize;
    let name = BOOT_IMAGE_MEMBER.as_bytes();
    let lho = data[..cd]
        .windows(name.len())
        .position(|w| w == name)
        .expect("name in the local header")
        - 30;
    let entry = cd
        + data[cd..]
            .windows(name.len())
            .position(|w| w == name)
            .expect("name in the central directory")
        - 46;
    data[lho + 8..lho + 10].copy_from_slice(&8u16.to_le_bytes());
    data[entry + 10..entry + 12].copy_from_slice(&8u16.to_le_bytes());
}

impl StoredZip {
    fn add(&mut self, name: &str, data: &[u8]) {
        let lho = self.out.len();
        let crc = zip_crc32(data);
        self.out.extend_from_slice(&LOCAL_MAGIC);
        // version-needed(20), flags(0), method(0 = stored), time, date
        for word in [20u16, 0, 0, 0, 0] {
            self.out.extend_from_slice(&word.to_le_bytes());
        }
        self.out.extend_from_slice(&crc.to_le_bytes());
        for size in [data.len() as u32, data.len() as u32] {
            self.out.extend_from_slice(&size.to_le_bytes());
        }
        self.out
            .extend_from_slice(&(name.len() as u16).to_le_bytes());
        self.out.extend_from_slice(&0u16.to_le_bytes()); // extra length
        self.out.extend_from_slice(name.as_bytes());
        self.out.extend_from_slice(data);
        self.entries
            .push((name.to_string(), crc, data.len() as u64, lho));
    }

    fn finish(mut self) -> Vec<u8> {
        let cd_start = self.out.len();
        for (name, crc, size, lho) in &self.entries {
            self.out.extend_from_slice(&CD_MAGIC);
            // made-by(20), version-needed(20), flags(0), method(0),
            // mod-time(0), mod-date(0)
            for word in [20u16, 20, 0, 0, 0, 0] {
                self.out.extend_from_slice(&word.to_le_bytes());
            }
            self.out.extend_from_slice(&crc.to_le_bytes());
            for size in [*size as u32, *size as u32] {
                self.out.extend_from_slice(&size.to_le_bytes());
            }
            self.out
                .extend_from_slice(&(name.len() as u16).to_le_bytes());
            // extra, comment, disk start, internal attributes
            for word in [0u16, 0, 0, 0] {
                self.out.extend_from_slice(&word.to_le_bytes());
            }
            self.out.extend_from_slice(&0u32.to_le_bytes()); // external attributes
            self.out.extend_from_slice(&(*lho as u32).to_le_bytes());
            self.out.extend_from_slice(name.as_bytes());
        }
        let cd_size = self.out.len() - cd_start;
        self.out.extend_from_slice(&EOCD_MAGIC);
        // this disk, disk holding the directory
        for word in [0u16, 0] {
            self.out.extend_from_slice(&word.to_le_bytes());
        }
        let count = self.entries.len() as u16;
        for word in [count, count] {
            self.out.extend_from_slice(&word.to_le_bytes());
        }
        self.out.extend_from_slice(&(cd_size as u32).to_le_bytes());
        self.out.extend_from_slice(&(cd_start as u32).to_le_bytes());
        self.out.extend_from_slice(&0u16.to_le_bytes()); // comment length
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODEL_ID: u32 = 0x0703_0002;

    /// The NR7302's identity with the test model id and this version.
    fn nr7302(version: &str) -> BootIdentity<'_> {
        BootIdentity::nr7302(MODEL_ID, version)
    }

    fn hdr0_boot_image() -> Vec<u8> {
        let payload = b"payload".repeat(8);
        let mut hdr = [0u8; zytrx::HEADER_LEN];
        ZytrxHeader::build(
            &payload,
            "NR7101",
            "MT7621A",
            0x0701_0001,
            "1.00(ABUV.10)C0",
            &mut hdr,
        );
        let mut image = Vec::new();
        image.extend_from_slice(&hdr);
        image.extend_from_slice(&payload);
        image
    }

    /// The smallest `HDR2` header that verifies by itself.
    fn hdr2_template() -> [u8; zyhdr2::HEADER_LEN] {
        let mut h = [0u8; zyhdr2::HEADER_LEN];
        h[..4].copy_from_slice(&zyhdr2::MAGIC);
        h[zyhdr2::OFF_LEN_H..zyhdr2::OFF_LEN_H + 4]
            .copy_from_slice(&(zyhdr2::HEADER_LEN as u32).to_le_bytes());
        let crc_h = zyhdr2::header_crc(&h);
        h[zyhdr2::OFF_CRC32_H..zyhdr2::OFF_CRC32_H + 4].copy_from_slice(&crc_h.to_le_bytes());
        h
    }

    fn hdr2_boot_image() -> Vec<u8> {
        let payload = vec![0x5Du8; 64];
        let mut hdr = [0u8; zyhdr2::HEADER_LEN];
        Hdr2Header::build_from_template(
            &hdr2_template(),
            &payload,
            0x0701_0002,
            "1.00(ABYD.2)C0",
            &mut hdr,
        )
        .expect("template build");
        let mut image = Vec::new();
        image.extend_from_slice(&hdr);
        image.extend_from_slice(&payload);
        image
    }

    #[test]
    fn zip_fota_parses_and_deep_verifies() {
        let data = synthetic(nr7302("9.99(ZIP.1)conwrt-recovery"), 64);
        assert!(is_zip(&data));
        let f = parse(&data).expect("container");
        assert_eq!(f.members.len(), EXPECTED_MEMBERS.len());
        let boot = f.boot_image.verified().expect("stored boot image");
        assert_eq!(boot.generation, BootGeneration::Hdr1);
        assert_eq!(boot.model_id, MODEL_ID);
        assert_eq!(boot.board_id, "NR7302");
        assert_eq!(boot.version, "9.99(ZIP.1)conwrt-recovery");
        assert_eq!(f.manifest_ok, Some(true));
        assert_eq!(f.boot_generation_mismatch(), None);
        // every member of the tooling's image is present
        for name in EXPECTED_MEMBERS {
            assert!(f.members.iter().any(|m| m.name == name), "missing {name}");
            assert!(f.members.iter().all(|m| m.is_stored()));
        }
    }

    #[test]
    fn zip_without_boot_image_is_not_fota() {
        let mut zip = StoredZip::default();
        zip.add(MANIFEST_MEMBER, b"<fota/>");
        assert_eq!(parse(&zip.finish()), Err(ZipFotaError::MissingMembers));

        // and the mirror: a boot image without the manifest
        let mut zip = StoredZip::default();
        zip.add(BOOT_IMAGE_MEMBER, &synthetic_boot_image(nr7302("v"), 16));
        assert_eq!(parse(&zip.finish()), Err(ZipFotaError::MissingMembers));
    }

    #[test]
    fn not_a_zip_rejected() {
        assert_eq!(
            parse(b"PK\x03\x04nope"),
            Err(ZipFotaError::BadZip("no end-of-central-directory"))
        );
        assert_eq!(parse(b"MZ...."), Err(ZipFotaError::NotZip));
        assert_eq!(parse(b""), Err(ZipFotaError::NotZip));
    }

    #[test]
    fn manifest_mismatch_detected() {
        let data = container_with(
            &synthetic_boot_image(nr7302("v"), 16),
            b"<fota><partition><image>missing.ubi</image></partition></fota>",
        );
        let f = parse(&data).expect("container");
        assert_eq!(f.manifest_ok, Some(false));
    }

    #[test]
    fn corrupted_boot_payload_is_surfaced_as_corrupt() {
        // The same container, but the boot image payload is altered after
        // the CRCs were computed: the ZIP member CRC no longer matches, so
        // the header is not deep-verified — and a direct parse of the
        // member would fail its payload CRC.
        let boot = synthetic_boot_image(nr7302("v"), 64);
        let mut data = container_with(&boot, b"<fota/>");
        let at = data
            .windows(boot.len())
            .position(|w| w == boot.as_slice())
            .expect("boot image embedded verbatim");
        data[at + zyhdr1::HEADER_LEN + 1] ^= 0xFF;
        assert!(matches!(
            Hdr1Header::parse(&data[at..at + boot.len()]),
            Err(zyhdr1::Hdr1Error::PayloadCrcMismatch { .. })
        ));
        let f = parse(&data).expect("container");
        assert_eq!(f.boot_image, BootImageStatus::Corrupt);
        assert_eq!(f.boot_generation_mismatch(), None);
    }

    #[test]
    fn deflated_boot_image_is_structural_only() {
        // Method 8 (deflated): the parser must not try to reach the
        // header; the state says so explicitly.
        let data = synthetic_deflated(nr7302("v"), 64);
        let f = parse(&data).expect("container");
        assert_eq!(f.boot_image, BootImageStatus::Compressed);
        assert_eq!(f.boot_generation_mismatch(), None);
        // the manifest is stored, so it is still deep-checked
        assert_eq!(f.manifest_ok, Some(true));
        // the member table reports the method it saw
        let boot = f
            .members
            .iter()
            .find(|m| m.name == BOOT_IMAGE_MEMBER)
            .unwrap();
        assert_eq!(boot.method, METHOD_DEFLATED);
        assert!(!boot.is_stored());
    }

    #[test]
    fn boot_image_wrong_generation_is_surfaced() {
        // An HDR0 boot member with valid CRCs: it verifies as a boot
        // image, but of the wrong generation — surfaced so the send gate
        // can refuse it by name instead of calling it corrupt.
        let data = container_with(&hdr0_boot_image(), b"<fota/>");
        let f = parse(&data).expect("container");
        let boot = f.boot_image.verified().expect("verified, other generation");
        assert_eq!(boot.generation, BootGeneration::Hdr0);
        assert_eq!(boot.model_id, 0x0701_0001);
        assert_eq!(f.boot_generation_mismatch(), Some(BootGeneration::Hdr0));

        let data = container_with(&hdr2_boot_image(), b"<fota/>");
        let f = parse(&data).expect("container");
        assert_eq!(f.boot_generation_mismatch(), Some(BootGeneration::Hdr2));
    }

    /// A stored member whose bytes no longer match their ZIP CRC.
    fn corrupt_member_bytes(data: &mut [u8], needle: &[u8]) {
        let at = data
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("member data embedded verbatim");
        data[at] ^= 0xFF;
    }

    // #1307: a manifest that names members the archive does not hold is
    // reported with their names, each once and in manifest order, and an
    // element that never closes counts as one. The `image-header` gate
    // fails the image for it (pinned in `safety.rs`); the parser itself
    // still reads the container, so that `analyze image` can say which
    // names are missing.
    #[test]
    fn a_manifest_naming_missing_members_is_reported_with_their_names() {
        let data = container_with(
            &synthetic_boot_image(nr7302("v"), 16),
            b"<fota><partition><image>missing.ubi</image></partition>\
              <partition><image>oemapp.ubi</image></partition>\
              <partition><image>missing.ubi</image></partition>\
              <partition><image>also-missing.bin</image></partition></fota>",
        );
        let f = parse(&data).expect("the container still parses");
        assert_eq!(f.manifest_ok, Some(false));
        assert_eq!(f.manifest_missing, ["missing.ubi", "also-missing.bin"]);

        let data = container_with(
            &synthetic_boot_image(nr7302("v"), 16),
            b"<fota><partition><image>never-closed.ubi</partition></fota>",
        );
        let f = parse(&data).expect("the container still parses");
        assert_eq!(f.manifest_ok, Some(false));
        assert_eq!(f.manifest_missing, ["never-closed.ubi</partition></fota>"]);

        let f = parse(&container_with(
            &synthetic_boot_image(nr7302("v"), 16),
            b"<fota><partition><image>oemapp.ubi</image></partition></fota>",
        ))
        .expect("container");
        assert_eq!(f.manifest_ok, Some(true));
        assert!(f.manifest_missing.is_empty());
    }

    // PINNED, not endorsed — module limit 2. A stored manifest whose ZIP
    // CRC fails is reported exactly like a deflated one (`None`), so the
    // gate's "not deep-checked" wording covers both and the corruption
    // itself is not announced.
    #[test]
    fn a_stored_manifest_with_a_bad_crc_reads_as_not_deep_checked() {
        let marker = b"<image>oemapp.ubi</image>";
        let mut data = synthetic(nr7302("v"), 16);
        corrupt_member_bytes(&mut data, marker);
        let f = parse(&data).expect("container");
        assert_eq!(f.manifest_ok, None);
        assert_eq!(
            f.boot_image
                .verified()
                .expect("boot image unaffected")
                .generation,
            BootGeneration::Hdr1
        );
    }

    // A stored partition image whose bytes no longer match their ZIP CRC
    // is a damaged container, and the receiver writes what it holds: the
    // container is refused as a whole, not reported with a verified boot
    // image in front of the damage.
    #[test]
    fn a_stored_partition_member_with_a_bad_crc_is_refused() {
        for (member, filler) in [
            ("oemapp.ubi", &b"synthetic oemapp"[..]),
            ("sdxlemur-sysfs.ubi", b"synthetic sysfs".as_slice()),
            ("NON-HLOS.ubi", b"synthetic nonhlos".as_slice()),
            ("multifota.bin", b"synthetic fota".as_slice()),
        ] {
            let mut data = synthetic(nr7302("v"), 16);
            corrupt_member_bytes(&mut data, filler);
            assert_eq!(
                parse(&data),
                Err(ZipFotaError::CorruptMember(member.into())),
                "{member}"
            );
        }
        // undamaged: the same container parses
        assert!(parse(&synthetic(nr7302("v"), 16)).is_ok());
    }

    /// Offset of a member's central-directory entry in a writer-produced
    /// archive (no archive comment, so the end record is the last 22 bytes).
    fn directory_entry(data: &[u8], name: &str) -> usize {
        let cd = le32(data, data.len() - 22 + 16) as usize;
        cd + data[cd..]
            .windows(name.len())
            .position(|w| w == name.as_bytes())
            .expect("name in the central directory")
            - 46
    }

    // A deflated member is never deep-checked, but the archive's layout is
    // checked for every member alike: a local header that is not where its
    // directory entry says or is not its own, or a data span that is not
    // complete, makes the container a broken file — never one that is
    // merely "compressed" and passes on a warning.
    #[test]
    fn an_unsound_layout_is_a_broken_archive_even_for_deflated_members() {
        let sound = synthetic_deflated(nr7302("v"), 64);
        assert!(matches!(
            parse(&sound).expect("sound layout").boot_image,
            BootImageStatus::Compressed
        ));
        let boot = |data: &[u8]| directory_entry(data, BOOT_IMAGE_MEMBER);

        // 1. the offset points outside the archive
        let mut data = sound.clone();
        let e = boot(&data);
        let beyond = (data.len() + 4096) as u32;
        data[e + 42..e + 46].copy_from_slice(&beyond.to_le_bytes());
        assert_eq!(
            parse(&data),
            Err(ZipFotaError::BadZip(LAYOUT_UNSOUND)),
            "outside the archive"
        );

        // 2. the offset points at another member's local header: a valid
        //    signature, but not this member's header
        let mut data = sound.clone();
        let other = le32(&data, directory_entry(&data, "oemapp.ubi") + 42);
        let e = boot(&data);
        data[e + 42..e + 46].copy_from_slice(&other.to_le_bytes());
        assert_eq!(
            parse(&data),
            Err(ZipFotaError::BadZip(LAYOUT_UNSOUND)),
            "another member's header"
        );

        // 3. the compressed size runs past the end of the archive
        let mut data = sound.clone();
        let e = boot(&data);
        data[e + 20..e + 24].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
        assert_eq!(
            parse(&data),
            Err(ZipFotaError::BadZip(LAYOUT_UNSOUND)),
            "past the end"
        );

        // 4. the compressed size runs into the next member's header
        let mut data = sound.clone();
        let e = boot(&data);
        let size = le32(&data, e + 20);
        data[e + 20..e + 24].copy_from_slice(&(size + 64).to_le_bytes());
        assert_eq!(
            parse(&data),
            Err(ZipFotaError::BadZip(LAYOUT_OVERLAP)),
            "into the next member"
        );

        // 5. the last member's span runs into the central directory
        let mut data = sound.clone();
        let e = directory_entry(&data, MANIFEST_MEMBER);
        let size = le32(&data, e + 20);
        data[e + 20..e + 24].copy_from_slice(&(size + 16).to_le_bytes());
        assert_eq!(
            parse(&data),
            Err(ZipFotaError::BadZip(LAYOUT_OVERLAP)),
            "into the directory"
        );
    }

    // An archive with one member appended twice is refused before any
    // member is looked at: which copy the receiver writes is not known,
    // and a lookup by name would verify the first and send the second.
    #[test]
    fn a_member_that_appears_twice_is_refused_whatever_its_bytes() {
        fn with_second_oemapp(second: &[u8]) -> Vec<u8> {
            let mut zip = StoredZip::default();
            zip.add("oemapp.ubi", b"synthetic oemapp");
            zip.add("oemapp.ubi", second);
            zip.add(BOOT_IMAGE_MEMBER, &synthetic_boot_image(nr7302("v"), 16));
            zip.add(MANIFEST_MEMBER, b"<fota/>");
            zip.finish()
        }
        let intact = with_second_oemapp(b"a replacement oemapp");
        assert_eq!(parse(&intact), Err(ZipFotaError::BadZip(DUPLICATE_NAME)));
        let mut damaged = with_second_oemapp(b"a replacement oemapp");
        corrupt_member_bytes(&mut damaged, b"a replacement oemapp");
        assert_eq!(
            parse(&damaged),
            Err(ZipFotaError::BadZip(DUPLICATE_NAME)),
            "refused as the duplicate it is, before the damage is even read"
        );
    }

    // PINNED, not endorsed — module limit 1. The end-of-central-directory
    // scan takes the last signature in its window, as Python's `zipfile`
    // does (it documents the assumption that the comment holds none). An
    // archive whose comment carries the signature is refused as a broken
    // ZIP: fail-closed for an accidental comment, and a crafted comment
    // is not modelled.
    #[test]
    fn an_archive_comment_holding_the_eocd_signature_is_refused() {
        let mut data = synthetic(nr7302("v"), 16);
        let eocd = data.len() - 22;
        let mut comment = EOCD_MAGIC.to_vec();
        comment.extend_from_slice(&[b'x'; 40]);
        comment[10..12].copy_from_slice(&0xFFFFu16.to_le_bytes());
        let comment_len = comment.len() as u16;
        data.extend_from_slice(&comment);
        data[eocd + 20..eocd + 22].copy_from_slice(&comment_len.to_le_bytes());
        assert_eq!(
            parse(&data),
            Err(ZipFotaError::BadZip("bad central-directory entry"))
        );
    }

    /// The positive control of the test above: the writer emits no
    /// comment, so an archive of this recipe alone never trips the scan.
    #[test]
    fn the_writer_emits_no_comment() {
        let data = synthetic(nr7302("v"), 16);
        assert_eq!(le16(&data, data.len() - 2), 0);
        assert_eq!(parse(&data).expect("container").manifest_ok, Some(true));
    }
}
