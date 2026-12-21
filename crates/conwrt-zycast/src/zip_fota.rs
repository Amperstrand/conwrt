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
//! * `fotaconfig.xml` — the manifest. It is the vendor's file: the tooling
//!   keeps it and rewrites the `<newmd5>` of each `<partition>` element
//!   whose `<image>` names a member. The root element, the number of
//!   entries and their order are the vendor file's, which the tooling
//!   does not show. What the receiver does with the list is not published.
//!   A stored manifest is scanned for `<image>` names byte by byte, not
//!   parsed as XML; a deflated one is not read,
//! * `sdxlemur-boot.img` — the boot image, itself carrying an **HDR1**
//!   header ([`conwrt_protocols::zyhdr1`]); the tooling keeps the OEM
//!   header and rewrites only its two CRC-32s.
//!
//! This module reads the ZIP central directory without a decompressor.
//! Members stored without compression are validated deeply — their ZIP
//! CRC-32 and, for the boot image, the full `HDR1` header with both
//! CRC-32s. A stored member, the manifest included, whose CRC-32 fails
//! refuses the whole container. Deflated members are validated
//! structurally — the archive's layout, which is checked for every
//! member alike: one disk, each name held once, no extra field, comment
//! or set flag on an entry, no entry whose attributes say it is not a
//! plain file, each local header where its directory entry says, its
//! own, and agreeing with it on CRC-32 and sizes, each data span
//! complete and not empty (a deflated member with no compressed bytes
//! is empty), every byte of the file inside a member, the central
//! directory or the end record, in that order, and nothing that reads
//! as a ZIP64 locator before the end record — with
//! the deep checks explicitly skipped. The tooling deflates, so an image
//! it builds takes the structural path: for it, no member's bytes are
//! verified here.
//!
//! A buffer only counts as this container when it holds exactly the
//! tooling's six members, each stored or deflated: an archive that lacks
//! one of them, carries another, or uses another compression method is
//! not an image the tooling builds, and is refused as such.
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
//! Three limits were pinned by the tests of this module and of
//! [`crate::safety`]; all three are closed:
//!
//! 1. (closed) The end-of-central-directory scan takes the last signature
//!    in the search window, as Python's `zipfile` does, so an archive
//!    comment holding the signature was misread. An archive with a
//!    comment is now refused outright — the tooling writes none — so no
//!    second signature can follow the real record.
//! 2. (closed) A stored manifest whose ZIP CRC does not verify is refused
//!    like any other stored member. It used to be reported like a deflated
//!    one: not deep-checked, which let a damaged manifest pass as an
//!    unread one.
//! 3. (closed, #1307) A manifest that names members missing from the
//!    archive is reported with their names, and the `image-header` gate
//!    fails the image: the tooling's own validator reports a listed image
//!    that is not in the archive as an error (though its build completes),
//!    and what the receiver does with a name that has no data is not
//!    known. A manifest that names no image at all fails it for the same
//!    reason. Both are judged before the boot image's state.

use std::collections::HashSet;
use std::fmt;

use conwrt_protocols::zyhdr1::{self, Hdr1Header};
use conwrt_protocols::zyhdr2::{self, Hdr2Header};
use conwrt_protocols::zytrx::{self, ZytrxHeader};

/// The boot-image member: carries the `HDR1` header.
pub const BOOT_IMAGE_MEMBER: &str = "sdxlemur-boot.img";
/// The partition manifest member.
pub const MANIFEST_MEMBER: &str = "fotaconfig.xml";
/// The members of the tooling's image, in the order its `FILES_TO_INCLUDE`
/// lists them. A buffer classifies as ZIP-FOTA only with exactly these:
/// the tooling cannot build an archive with one missing, and one that
/// carries anything else was not built by it.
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

/// How many missing manifest names [`ZipFota::manifest_missing`] carries:
/// enough to name the problem, not a list a crafted file chooses the
/// length of. Each name is carried by its first 80 characters, for the
/// same reason.
pub const MAX_REPORTED_MISSING_NAMES: usize = 8;

/// A parsed NR7302 ZIP-FOTA container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipFota {
    /// Every member in the central directory, in stored order.
    pub members: Vec<ZipMember>,
    /// Validation state of the `sdxlemur-boot.img` member.
    pub boot_image: BootImageStatus,
    /// Whether every `<image>` name in the manifest is a member of the
    /// archive. `None` when the manifest was not deep-checked: it is
    /// compressed. (A stored manifest whose ZIP CRC does not verify
    /// refuses the container instead.)
    pub manifest_ok: Option<bool>,
    /// The `<image>` names in the manifest that are not members of the
    /// archive, in manifest order, each once, at most
    /// [`MAX_REPORTED_MISSING_NAMES`]. Empty when every name is a member
    /// and when the manifest was not deep-checked.
    pub manifest_missing: Vec<String>,
    /// The stored manifest holds no `<image>` at all. `manifest_ok` is
    /// then `Some(true)`, for want of a name to miss.
    pub manifest_names_no_image: bool,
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

    /// The missing manifest names as one list for a message. It ends in
    /// `…` when the list is full, so that the reader knows there may be
    /// more.
    pub fn missing_manifest_names(&self) -> String {
        let mut text = self.manifest_missing.join(", ");
        if self.manifest_missing.len() >= MAX_REPORTED_MISSING_NAMES {
            text.push_str(", …");
        }
        text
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
    /// A ZIP, but missing a member that makes it an NR7302 image: the
    /// boot image or the manifest. Without those the archive is not
    /// recognizably this container.
    MissingMembers,
    /// Recognizably this container (boot image and manifest present), but
    /// lacking a partition image the tooling packs.
    MissingMember(&'static str),
    /// Recognizably this container, holding a member the tooling does not
    /// pack.
    ForeignMember(String),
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
            Self::MissingMember(name) => write!(
                f,
                "ZIP-FOTA container without the {name} member the field tooling packs"
            ),
            Self::ForeignMember(name) => write!(
                f,
                "ZIP-FOTA container holding {name}, which the field tooling does not pack"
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
/// compressed size later. `Err(LAYOUT_UNSOUND)` when the header at `lho`
/// is not this member's — no local signature there, or method or name
/// differ — or the span does not end inside the archive;
/// `Err(FLAGS_SET)` or `Err(ENTRY_HAS_EXTRA)` when it carries a set flag
/// or an extra field; `Err(HEADER_DISAGREES)` when its CRC-32 or sizes
/// differ from its directory entry's.
fn member_span(
    data: &[u8],
    m: &ZipMember,
    lho: usize,
) -> Result<std::ops::Range<usize>, &'static str> {
    let lh = data
        .get(lho..lho.checked_add(30).ok_or(LAYOUT_UNSOUND)?)
        .ok_or(LAYOUT_UNSOUND)?;
    if lh[..4] != LOCAL_MAGIC || le16(lh, 8) != m.method {
        return Err(LAYOUT_UNSOUND);
    }
    if le16(lh, 6) != 0 {
        return Err(FLAGS_SET);
    }
    let name_len = le16(lh, 26) as usize;
    let extra_len = le16(lh, 28) as usize;
    if extra_len != 0 {
        return Err(ENTRY_HAS_EXTRA);
    }
    let start = lho
        .checked_add(30)
        .and_then(|x| x.checked_add(name_len))
        .and_then(|x| x.checked_add(extra_len))
        .ok_or(LAYOUT_UNSOUND)?;
    let name_at = lho.checked_add(30).ok_or(LAYOUT_UNSOUND)?;
    let name = data
        .get(name_at..name_at.checked_add(name_len).ok_or(LAYOUT_UNSOUND)?)
        .ok_or(LAYOUT_UNSOUND)?;
    if name != m.name.as_bytes() {
        return Err(LAYOUT_UNSOUND);
    }
    // The local header carries the same CRC-32 and sizes as the directory
    // entry in every archive the tooling writes. A reader that took them
    // from here would verify other bytes than one that took them from
    // the directory, so a disagreement is not read either way.
    if lh[14..18] != m.crc32.to_le_bytes()
        || u64::from(le32(lh, 18)) != m.compressed_size
        || u64::from(le32(lh, 22)) != m.size
    {
        return Err(HEADER_DISAGREES);
    }
    let end = start
        .checked_add(usize::try_from(m.compressed_size).map_err(|_| LAYOUT_UNSOUND)?)
        .ok_or(LAYOUT_UNSOUND)?;
    if end > data.len() {
        return Err(LAYOUT_UNSOUND);
    }
    Ok(start..end)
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
/// A member is neither stored nor deflated. The tooling writes deflated;
/// no other method is an archive it builds, and nothing here could read
/// one.
const METHOD_UNSUPPORTED: &str = "a member is neither stored nor deflated";
/// A stored member's two sizes disagree. A reader that takes the
/// uncompressed size would verify other bytes than one that takes the
/// compressed size; a stored member has one length.
const STORED_SIZES_DISAGREE: &str = "a stored member's sizes disagree";
/// A member's local header carries a CRC-32 or sizes other than its
/// directory entry's.
const HEADER_DISAGREES: &str =
    "a member's local header disagrees with its directory entry on CRC-32 or size";
/// The end record names another disk, or two different entry counts.
const MULTI_DISK: &str = "the archive spans disks, or its entry counts disagree";
/// A member with no bytes. Every member of the tooling's image is a
/// partition image or the manifest; none of them is empty. A deflated
/// member with no compressed bytes is empty as every reader sees it,
/// whatever size its entry declares.
const EMPTY_MEMBER: &str = "a member is empty";
/// The twenty bytes before the end record read as a ZIP64 end-record
/// locator. Python's `zipfile` then looks for a ZIP64 end record there,
/// and refuses the archive when it finds none; the tooling writes no
/// ZIP64 structure.
const ZIP64_LOCATOR: &str =
    "the end record is preceded by what reads as a ZIP64 locator, which this archive does not use";
/// An entry's attributes say its member is not a plain file: a symbolic
/// link, a directory, a device, or a DOS directory or volume label. The
/// tooling's `writestr` writes a plain file's, and a receiver that
/// extracts to a filesystem could honour another.
const ENTRY_NOT_A_FILE: &str = "a member's attributes say it is not a plain file";
/// Bytes that belong to no member, to the directory and to the end
/// record: before the first member, between two, before the directory,
/// between the directory and the end record, or after it. The tooling's
/// `zipfile` writes each record right after the last. Anything else is
/// a second archive in the same file or bytes hidden in a gap, and two
/// readers could take different members from it.
const UNACCOUNTED_BYTES: &str =
    "the archive holds bytes outside its members, its central directory and its end record";
/// The archive carries a comment. The tooling writes none, and a comment
/// is where a second end record hides.
const ARCHIVE_COMMENT: &str = "the archive carries a comment";
/// A member's entry carries an extra field or a comment. The tooling
/// writes neither, and other readers take a second name, or another
/// size, from an extra field.
const ENTRY_HAS_EXTRA: &str = "a member's entry carries an extra field or a comment";
/// A member's general-purpose flags are set. The tooling writes none for
/// these names: a set flag says the member is encrypted, or that its
/// sizes follow the data and the header's are zero.
const FLAGS_SET: &str = "a member's general-purpose flags are not all zero";
/// The end record's size for the central directory is not the length of
/// its entries. A reader that takes that many bytes for the directory
/// reads past it, or stops short of it.
const DIRECTORY_SIZE_DISAGREES: &str = "the end record's directory size disagrees with its entries";
const BAD_ENTRY: &str = "bad central-directory entry";

/// Parse the central directory of a ZIP: members plus each member's
/// local-header offset. The end record is the last thing in the file
/// and names a comment of length zero, the directory ends where the end
/// record begins, and no entry carries an extra field, a comment, a set
/// flag or another disk: all as the tooling writes it.
fn parse_directory(data: &[u8]) -> Result<Directory, ZipFotaError> {
    let eocd = eocd_at(data).ok_or(ZipFotaError::BadZip("no end-of-central-directory"))?;
    if le16(data, eocd + 20) != 0 {
        return Err(ZipFotaError::BadZip(ARCHIVE_COMMENT));
    }
    if eocd + 22 != data.len() {
        return Err(ZipFotaError::BadZip(UNACCOUNTED_BYTES));
    }
    if eocd >= 20 && data[eocd - 20..eocd - 16] == [0x50, 0x4b, 0x06, 0x07] {
        return Err(ZipFotaError::BadZip(ZIP64_LOCATOR));
    }
    let entries = le16(data, eocd + 10) as usize;
    let cd_size = le32(data, eocd + 12) as usize;
    let cd_offset = le32(data, eocd + 16) as usize;
    let mut out = Vec::with_capacity(entries.min(1024));
    let mut p = cd_offset;
    for _ in 0..entries {
        let e = data
            .get(p..p.checked_add(46).ok_or(ZipFotaError::BadZip(BAD_ENTRY))?)
            .filter(|e| e[..4] == CD_MAGIC)
            .ok_or(ZipFotaError::BadZip(BAD_ENTRY))?;
        // Another disk. The tooling writes a single-disk archive, and
        // nothing here reads another.
        if le16(e, 34) != 0 {
            return Err(ZipFotaError::BadZip(MULTI_DISK));
        }
        // External attributes. The file type is the top four bits of the
        // high half: 0 for a plain file as `writestr` writes it, 0o100000
        // for one written from the filesystem. The low half carries DOS
        // attributes, where "directory" (0x10) and "volume label" (0x08)
        // say the same of a member. Permissions and the other DOS bits are
        // not read.
        let attrs = le32(e, 38);
        let file_type = (attrs >> 16) & 0xF000;
        if (file_type != 0 && file_type != 0x8000) || attrs & 0x18 != 0 {
            return Err(ZipFotaError::BadZip(ENTRY_NOT_A_FILE));
        }
        if le16(e, 8) != 0 {
            return Err(ZipFotaError::BadZip(FLAGS_SET));
        }
        let name_len = le16(e, 28) as usize;
        let extra_len = le16(e, 30) as usize;
        let comment_len = le16(e, 32) as usize;
        if extra_len != 0 || comment_len != 0 {
            return Err(ZipFotaError::BadZip(ENTRY_HAS_EXTRA));
        }
        let at_name = p.checked_add(46).ok_or(ZipFotaError::BadZip(BAD_ENTRY))?;
        let raw_name = data
            .get(
                at_name
                    ..at_name
                        .checked_add(name_len)
                        .ok_or(ZipFotaError::BadZip(BAD_ENTRY))?,
            )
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
        p = at_name
            .checked_add(name_len)
            .and_then(|x| x.checked_add(extra_len))
            .and_then(|x| x.checked_add(comment_len))
            .ok_or(ZipFotaError::BadZip(BAD_ENTRY))?;
    }
    // One disk and one count: the tooling's `zipfile` writes zeros here
    // and the same count twice, and nothing here reads another.
    if le16(data, eocd + 4) != 0
        || le16(data, eocd + 6) != 0
        || le16(data, eocd + 8) as usize != entries
    {
        return Err(ZipFotaError::BadZip(MULTI_DISK));
    }
    // The directory ends where the end record begins: no ZIP64 record and
    // nothing else in between. Its size is the length of its entries.
    if p != eocd {
        return Err(ZipFotaError::BadZip(UNACCOUNTED_BYTES));
    }
    if cd_size != p - cd_offset {
        return Err(ZipFotaError::BadZip(DIRECTORY_SIZE_DISAGREES));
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
    let bytes = data.get(member_span(data, m, lho).ok()?)?;
    (m.crc32 == zip_crc32(bytes)).then_some(bytes)
}

/// The archive's layout must be sound for every member, deflated ones
/// included: each name held once, each local header where its directory
/// entry says and its own, each data span complete, no span running into
/// the next member or the central directory, and every byte of the file
/// inside a member, the directory or the end record. A damaged offset or
/// size, a copy that lost bytes, an archive with a member appended twice,
/// or one written after other bytes is a broken container — not one that
/// merely cannot be deep-checked.
fn check_layout(data: &[u8], dir: &Directory) -> Result<(), ZipFotaError> {
    let mut names: Vec<&str> = dir.iter().map(|(m, _)| m.name.as_str()).collect();
    names.sort_unstable();
    if names.windows(2).any(|w| w[0] == w[1]) {
        return Err(ZipFotaError::BadZip(DUPLICATE_NAME));
    }
    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(dir.len());
    for (m, lho) in dir {
        if m.method == 0 && m.size != m.compressed_size {
            return Err(ZipFotaError::BadZip(STORED_SIZES_DISAGREE));
        }
        let span = member_span(data, m, *lho).map_err(ZipFotaError::BadZip)?;
        spans.push((*lho, span.end));
    }
    spans.sort_unstable();
    let cd = central_directory_offset(data);
    let overlaps = spans.windows(2).any(|w| w[0].1 > w[1].0)
        || spans.last().zip(cd).is_some_and(|((_, end), cd)| *end > cd);
    if overlaps {
        return Err(ZipFotaError::BadZip(LAYOUT_OVERLAP));
    }
    // Every byte before the directory belongs to a member, the first one
    // to the first byte, each one where the last ends and the last where
    // the directory begins. An archive written after other bytes (a junk
    // archive in front of the real one), or holding bytes between two
    // members, is not one the tooling builds.
    let contiguous = spans.first().is_some_and(|s| s.0 == 0)
        && spans.windows(2).all(|w| w[0].1 == w[1].0)
        && spans.last().zip(cd).is_some_and(|(last, cd)| last.1 == cd);
    if !contiguous {
        return Err(ZipFotaError::BadZip(UNACCOUNTED_BYTES));
    }
    Ok(())
}

/// The archive holds exactly the tooling's members, each stored or
/// deflated. It runs once the boot image and the manifest are there: an
/// archive without those is not this container, and one with them plus
/// anything else off is a damaged or a foreign container.
fn check_members(dir: &Directory) -> Result<(), ZipFotaError> {
    if dir.iter().any(|(m, _)| !matches!(m.method, 0 | 8)) {
        return Err(ZipFotaError::BadZip(METHOD_UNSUPPORTED));
    }
    if dir
        .iter()
        .any(|(m, _)| m.size == 0 || m.compressed_size == 0)
    {
        return Err(ZipFotaError::BadZip(EMPTY_MEMBER));
    }
    for name in EXPECTED_MEMBERS {
        if !dir.iter().any(|(m, _)| m.name == name) {
            return Err(ZipFotaError::MissingMember(name));
        }
    }
    for (m, _) in dir {
        if !EXPECTED_MEMBERS.contains(&m.name.as_str()) {
            return Err(ZipFotaError::ForeignMember(m.name.clone()));
        }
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

/// Parse an NR7302 ZIP-FOTA container. `Ok` requires exactly the
/// tooling's six members, each stored or deflated, a sound layout for
/// every member, and the bytes of every stored member but the boot image
/// matching their CRC-32; the rest is reported, not enforced here (a
/// stored manifest that names members the archive does not hold, or no
/// image at all, is reported, and the `image-header` gate fails the
/// image for it).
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
    let manifest = dir
        .iter()
        .find(|(m, _)| m.name == MANIFEST_MEMBER)
        .ok_or(ZipFotaError::MissingMembers)?;
    check_members(&dir)?;

    // Boot image: stored members are deep-verified — the ZIP member
    // CRC and the header CRCs must both hold.
    let boot_image = if boot.0.method == 0 {
        match stored_bytes_verified(data, &boot.0, boot.1) {
            Some(bytes) => boot_status(bytes),
            None => BootImageStatus::Corrupt,
        }
    } else {
        BootImageStatus::Compressed
    };

    // Manifest: a stored one whose ZIP CRC fails is refused like any
    // other stored member — its text could not be trusted. A stored one
    // that verifies is read: every `<image>…</image>` name must be a
    // member (the tooling's own validator reports a listed image that is
    // not in the archive). A compressed one is not read.
    let mut manifest_ok = None;
    let (mut manifest_missing, mut manifest_names_no_image) = (Vec::new(), false);
    if manifest.0.method == 0 {
        match stored_bytes_verified(data, &manifest.0, manifest.1) {
            Some(bytes) => {
                (manifest_missing, manifest_names_no_image) = manifest_missing_names(bytes, &dir);
                manifest_ok = Some(manifest_missing.is_empty());
            }
            None => return Err(ZipFotaError::CorruptMember(MANIFEST_MEMBER.into())),
        }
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
        manifest_names_no_image,
    })
}

/// Read a stored manifest (no XML dependency): every `<image>…</image>`
/// name must be a member. Linear in the manifest's length: the member
/// names go into a set, so a manifest holding thousands of names costs
/// no more than its own size, and at most [`MAX_REPORTED_MISSING_NAMES`]
/// are carried out, each once and in manifest order, by its first 80
/// characters. An element that never closes counts as one name, the rest
/// of the file: nothing after it can be read. The second value says
/// whether the manifest holds no `<image>` at all. The manifest's MD5
/// values need the uncompressed bytes of every member, so they stay in
/// the Python cross-check.
fn manifest_missing_names(bytes: &[u8], dir: &Directory) -> (Vec<String>, bool) {
    let members: HashSet<&str> = dir.iter().map(|(m, _)| m.name.as_str()).collect();
    let mut entries = 0usize;
    let mut missing: Vec<String> = Vec::new();
    let mut p = 0;
    while missing.len() < MAX_REPORTED_MISSING_NAMES {
        let Some(start) = find_sub(bytes, b"<image>", p) else {
            break;
        };
        entries += 1;
        let s = start + b"<image>".len();
        // an `<image>` with no closing tag: the rest of the file is its
        // name, and is not a member
        let e = find_sub(bytes, b"</image>", s).unwrap_or(bytes.len());
        // names are short; a long span is a crafted or broken manifest
        // and is reported by its beginning only
        let end = e.min(s + 240);
        let name = String::from_utf8_lossy(&bytes[s..end]).into_owned();
        let reported = name.chars().take(80).collect::<String>();
        if !members.contains(name.as_str()) && !missing.contains(&reported) {
            missing.push(reported);
        }
        if e == bytes.len() {
            break;
        }
        p = e;
    }
    (missing, entries == 0)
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

/// Test support: a container with the given boot image and manifest,
/// the four partition images as filler.
#[cfg(test)]
pub(crate) fn container_with(boot: &[u8], manifest: &[u8]) -> Vec<u8> {
    let mut zip = StoredZip::default();
    zip.add("oemapp.ubi", b"synthetic oemapp");
    zip.add("sdxlemur-sysfs.ubi", b"synthetic sysfs");
    zip.add(BOOT_IMAGE_MEMBER, boot);
    zip.add("NON-HLOS.ubi", b"synthetic nonhlos");
    zip.add("multifota.bin", b"synthetic fota");
    zip.add(MANIFEST_MEMBER, manifest);
    zip.finish()
}

/// Test support: the container `synthetic` builds, with one member
/// marked deflated in both its headers (its bytes are unchanged: the
/// point is only that the parser must not read them).
#[cfg(test)]
pub(crate) fn synthetic_member_deflated(
    id: BootIdentity<'_>,
    boot_payload_len: usize,
    member: &str,
) -> Vec<u8> {
    let mut data = synthetic(id, boot_payload_len);
    mark_member_deflated(data.as_mut_slice(), member);
    data
}

/// Test support: `synthetic`, the boot member marked deflated.
#[cfg(test)]
pub(crate) fn synthetic_deflated(id: BootIdentity<'_>, boot_payload_len: usize) -> Vec<u8> {
    synthetic_member_deflated(id, boot_payload_len, BOOT_IMAGE_MEMBER)
}

/// Test support: `synthetic`, every member marked deflated — the
/// tooling's shape (its bytes are unchanged: the point is only that the
/// parser must not read them).
#[cfg(test)]
pub(crate) fn synthetic_all_deflated(id: BootIdentity<'_>, boot_payload_len: usize) -> Vec<u8> {
    let mut data = synthetic(id, boot_payload_len);
    for member in EXPECTED_MEMBERS {
        mark_member_deflated(data.as_mut_slice(), member);
    }
    data
}

/// Test support: [`container_with`], with the boot member marked deflated
/// in both its headers — a mixed archive, as a hand-built one can be.
#[cfg(test)]
pub(crate) fn container_with_deflated_boot(boot: &[u8], manifest: &[u8]) -> Vec<u8> {
    let mut data = container_with(boot, manifest);
    mark_member_deflated(data.as_mut_slice(), BOOT_IMAGE_MEMBER);
    data
}

/// Mark a member deflated in both its headers (its bytes are unchanged:
/// the point is only that the parser must not read them).
#[cfg(test)]
fn mark_member_deflated(data: &mut [u8], member: &str) {
    let eocd = data.len() - 22;
    let cd = le32(data, eocd + 16) as usize;
    let name = member.as_bytes();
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
    data[lho + 8..lho + 10].copy_from_slice(&METHOD_DEFLATED.to_le_bytes());
    data[entry + 10..entry + 12].copy_from_slice(&METHOD_DEFLATED.to_le_bytes());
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
        assert!(f.manifest_missing.is_empty());
        assert!(!f.manifest_names_no_image);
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
        assert_eq!(f.manifest_missing, ["missing.ubi"]);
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
        assert!(f.manifest_missing.is_empty());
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
        assert!(!f.manifest_names_no_image);
    }

    // A stored manifest whose ZIP CRC fails is refused like any other
    // stored member. Until it was, such a file read as "not
    // deep-checked" and passed on a PASS line.
    #[test]
    fn a_stored_manifest_with_a_bad_crc_is_refused() {
        let marker = b"<image>oemapp.ubi</image>";
        let mut data = synthetic(nr7302("v"), 16);
        corrupt_member_bytes(&mut data, marker);
        assert_eq!(
            parse(&data),
            Err(ZipFotaError::CorruptMember(MANIFEST_MEMBER.into()))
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
        // Write a size into both headers, as a sound archive has it: the
        // cases below are about the span, not about the two headers
        // disagreeing (that is the test after this one).
        fn sizes_together(data: &mut [u8], entry: usize, at: usize, word: u32) {
            data[entry + at..entry + at + 4].copy_from_slice(&word.to_le_bytes());
            let lho = le32(data, entry + 42) as usize;
            data[lho + at - 2..lho + at + 2].copy_from_slice(&word.to_le_bytes());
        }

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
        sizes_together(&mut data, e, 20, 0xFFFF_FFF0);
        assert_eq!(
            parse(&data),
            Err(ZipFotaError::BadZip(LAYOUT_UNSOUND)),
            "past the end"
        );

        // 4. the compressed size runs into the next member's header
        let mut data = sound.clone();
        let e = boot(&data);
        let size = le32(&data, e + 20);
        sizes_together(&mut data, e, 20, size + 64);
        assert_eq!(
            parse(&data),
            Err(ZipFotaError::BadZip(LAYOUT_OVERLAP)),
            "into the next member"
        );

        // 5. the last member's span runs into the central directory (the
        //    manifest is stored, so both of its sizes move together)
        let mut data = sound.clone();
        let e = directory_entry(&data, MANIFEST_MEMBER);
        let size = le32(&data, e + 20);
        sizes_together(&mut data, e, 20, size + 16);
        sizes_together(&mut data, e, 24, size + 16);
        assert_eq!(
            parse(&data),
            Err(ZipFotaError::BadZip(LAYOUT_OVERLAP)),
            "into the directory"
        );
    }

    // The local header carries the same CRC-32 and sizes as the directory
    // entry in every archive the tooling writes. Where they disagree, a
    // reader is being told two things about one member: refused, whichever
    // copy is right.
    #[test]
    fn a_local_header_that_disagrees_with_its_directory_entry_is_refused() {
        let sound = synthetic(nr7302("v"), 16);
        let e = directory_entry(&sound, "oemapp.ubi");
        let lho = le32(&sound, e + 42) as usize;
        for (at, width) in [(14usize, 4usize), (18, 4), (22, 4)] {
            let mut data = sound.clone();
            let mut field = data[lho + at..lho + at + width].to_vec();
            field[0] ^= 0x01;
            data[lho + at..lho + at + width].copy_from_slice(&field);
            assert_eq!(
                parse(&data),
                Err(ZipFotaError::BadZip(HEADER_DISAGREES)),
                "local header byte {at}"
            );
        }
        assert!(parse(&sound).is_ok(), "the control parses");
    }

    // The local header is this member's own: it carries the local
    // signature, the directory's method, and the directory's name. A
    // same-length name swap leaves every offset and size right, and only
    // the name says the header is another's — Python's `zipfile` refuses
    // the pair. A local header that says deflated where the directory
    // says stored would have a streaming reader inflate plain bytes.
    #[test]
    fn a_local_header_that_is_not_its_members_own_is_refused() {
        let sound = synthetic(nr7302("v"), 16);
        let entry = directory_entry(&sound, "oemapp.ubi");
        let lho = le32(&sound, entry + 42) as usize;
        assert_eq!(&sound[lho..lho + 4], LOCAL_MAGIC, "the control's signature");
        assert_eq!(
            &sound[lho + 30..lho + 40],
            b"oemapp.ubi",
            "the control's name"
        );

        let mut data = sound.clone();
        data[lho + 39] = b'x';
        assert_eq!(
            parse(&data),
            Err(ZipFotaError::BadZip(LAYOUT_UNSOUND)),
            "another name"
        );

        // a member that is not the first: a damaged first header would
        // stop the file classifying as a ZIP at all
        let entry = directory_entry(&sound, "multifota.bin");
        let lho = le32(&sound, entry + 42) as usize;
        let mut data = sound.clone();
        data[lho] ^= 0xFF;
        assert_eq!(
            parse(&data),
            Err(ZipFotaError::BadZip(LAYOUT_UNSOUND)),
            "no local signature"
        );

        let mut data = sound.clone();
        data[lho + 8..lho + 10].copy_from_slice(&METHOD_DEFLATED.to_le_bytes());
        assert_eq!(
            parse(&data),
            Err(ZipFotaError::BadZip(LAYOUT_UNSOUND)),
            "another method"
        );
        assert!(parse(&sound).is_ok(), "the control parses");
    }

    // One disk and one count: the tooling writes zeros and the same count
    // twice. Python's `zipfile` reads none of these fields on a 32-bit end
    // record, so another reader could be told a different count or disk
    // than this parser holds the archive to: refused rather than read two
    // ways.
    #[test]
    fn a_multi_disk_end_record_is_refused() {
        let sound = synthetic(nr7302("v"), 16);
        let eocd = sound.len() - 22;
        for (at, word) in [(4usize, 1u16), (6, 1), (8, 5)] {
            let mut data = sound.clone();
            data[eocd + at..eocd + at + 2].copy_from_slice(&word.to_le_bytes());
            assert_eq!(
                parse(&data),
                Err(ZipFotaError::BadZip(MULTI_DISK)),
                "end record byte {at}"
            );
        }
    }

    // Every member is a partition image or the manifest: an empty one is
    // a build that lost a file, not an image to send.
    #[test]
    fn an_empty_member_is_refused_by_name() {
        for empty in ["oemapp.ubi", MANIFEST_MEMBER] {
            let mut zip = StoredZip::default();
            for member in EXPECTED_MEMBERS {
                zip.add(member, if member == empty { b"" } else { b"filler" });
            }
            assert_eq!(
                parse(&zip.finish()),
                Err(ZipFotaError::BadZip(EMPTY_MEMBER)),
                "{empty}"
            );
        }
    }

    // A stored member has one length. A directory entry whose uncompressed
    // size differs from its compressed size would be read as `size` bytes
    // by Python's `zipfile` and verified over `compressed_size` bytes
    // here: refused rather than read two ways.
    #[test]
    fn a_stored_member_whose_sizes_disagree_is_refused() {
        let mut data = synthetic(nr7302("v"), 16);
        let e = directory_entry(&data, "oemapp.ubi");
        let size = le32(&data, e + 24);
        data[e + 24..e + 28].copy_from_slice(&(size + 1).to_le_bytes());
        assert_eq!(
            parse(&data),
            Err(ZipFotaError::BadZip(STORED_SIZES_DISAGREE))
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

    /// The archive with `bytes` appended as its comment, its length in
    /// the end record.
    fn with_archive_comment(mut data: Vec<u8>, bytes: &[u8]) -> Vec<u8> {
        let eocd = data.len() - 22;
        data.extend_from_slice(bytes);
        let len = bytes.len() as u16;
        data[eocd + 20..eocd + 22].copy_from_slice(&len.to_le_bytes());
        data
    }

    // An archive with a comment is refused, whatever the comment holds:
    // the tooling writes none. Until it was, a comment carrying the
    // end-of-central-directory signature was misread by the scan (it
    // takes the last signature in the window, as Python's `zipfile`
    // does), and a comment holding anything else passed.
    #[test]
    fn an_archive_with_a_comment_is_refused_whatever_it_holds() {
        let plain = synthetic(nr7302("v"), 16);
        let mut signature = EOCD_MAGIC.to_vec();
        signature.extend_from_slice(&[b'x'; 40]);
        signature[10..12].copy_from_slice(&0xFFFFu16.to_le_bytes());
        for comment in [&b"a vendor build note"[..], signature.as_slice()] {
            let with = with_archive_comment(plain.clone(), comment);
            assert_eq!(
                parse(&with),
                Err(ZipFotaError::BadZip(ARCHIVE_COMMENT)),
                "{comment:?}"
            );
        }
    }

    #[test]
    fn bytes_after_the_end_record_are_refused() {
        let mut data = synthetic(nr7302("v"), 16);
        data.push(0);
        assert_eq!(parse(&data), Err(ZipFotaError::BadZip(UNACCOUNTED_BYTES)));
    }

    /// `data` with `gap` inserted at `at`, and every offset the archive
    /// records moved past it: the same records, `gap.len()` bytes later.
    fn with_gap(data: &[u8], at: usize, gap: &[u8]) -> Vec<u8> {
        let mut out = data[..at].to_vec();
        out.extend_from_slice(gap);
        out.extend_from_slice(&data[at..]);
        let by = gap.len() as u32;
        let eocd = out.len() - 22;
        let cd = le32(&out, eocd + 16) as usize;
        let cd = if cd >= at {
            out[eocd + 16..eocd + 20].copy_from_slice(&(cd as u32 + by).to_le_bytes());
            cd + gap.len()
        } else {
            cd
        };
        let mut p = cd;
        while p + 46 <= eocd && out[p..p + 4] == CD_MAGIC {
            let lho = le32(&out, p + 42);
            if lho as usize >= at {
                out[p + 42..p + 46].copy_from_slice(&(lho + by).to_le_bytes());
            }
            p += 46 + le16(&out, p + 28) as usize;
        }
        out
    }

    // Every byte of the file belongs to a member, the directory or the
    // end record, in that order. Until this held, an archive written after
    // other bytes — a junk archive in front of the real one — was read by
    // its directory and passed, while a reader taking the file from its
    // first local header read the junk; and bytes between two members
    // were sent with no entry naming them.
    #[test]
    fn bytes_outside_the_members_the_directory_and_the_end_record_are_refused() {
        let data = synthetic(nr7302("v"), 16);
        let eocd = data.len() - 22;
        let cd = le32(&data, eocd + 16) as usize;
        let boot = directory_entry(&data, BOOT_IMAGE_MEMBER);
        let boot_lho = le32(&data, boot + 42) as usize;
        // a prefix has to start like an archive to reach the layout check
        let gap = b"PK\x03\x04hidden bytes";
        for at in [0, boot_lho, cd, eocd] {
            let with = with_gap(&data, at, gap);
            assert_eq!(
                parse(&with),
                Err(ZipFotaError::BadZip(UNACCOUNTED_BYTES)),
                "bytes inserted at {at}"
            );
            // the control: the same relocation with nothing inserted
            assert!(
                parse(&with_gap(&data, at, b"")).is_ok(),
                "relocation at {at}"
            );
        }
    }

    // No entry carries an extra field or a comment, in the directory or
    // in the local header. The tooling writes none, and a reader that
    // honours an extra field takes a second name, or another size, from
    // it.
    #[test]
    fn an_entry_with_an_extra_field_or_a_comment_is_refused() {
        let data = synthetic(nr7302("v"), 16);
        let entry = directory_entry(&data, "oemapp.ubi");
        let name_len = le16(&data, entry + 28) as usize;
        // a ZIP64 extra field with nothing in it
        let extra = [0x01u8, 0x00, 0x04, 0x00, 0, 0, 0, 0];

        let mut with = with_gap(&data, entry + 46 + name_len, &extra);
        let e = directory_entry(&with, "oemapp.ubi");
        with[e + 30..e + 32].copy_from_slice(&(extra.len() as u16).to_le_bytes());
        assert_eq!(parse(&with), Err(ZipFotaError::BadZip(ENTRY_HAS_EXTRA)));

        let mut with = with_gap(&data, entry + 46 + name_len, b"note");
        let e = directory_entry(&with, "oemapp.ubi");
        with[e + 32..e + 34].copy_from_slice(&4u16.to_le_bytes());
        assert_eq!(parse(&with), Err(ZipFotaError::BadZip(ENTRY_HAS_EXTRA)));

        // the local header, its member's data after the extra field
        let lho = le32(&data, entry + 42) as usize;
        let local_name = le16(&data, lho + 26) as usize;
        let mut with = with_gap(&data, lho + 30 + local_name, &extra);
        with[lho + 28..lho + 30].copy_from_slice(&(extra.len() as u16).to_le_bytes());
        assert_eq!(parse(&with), Err(ZipFotaError::BadZip(ENTRY_HAS_EXTRA)));
    }

    // No entry has a general-purpose flag set, in either header. The
    // tooling writes none for these names: a set flag says the member is
    // encrypted, or that its sizes follow its data and the header's are
    // zero.
    #[test]
    fn a_set_general_purpose_flag_is_refused() {
        let data = synthetic(nr7302("v"), 16);
        let entry = directory_entry(&data, "oemapp.ubi");
        let lho = le32(&data, entry + 42) as usize;
        for flag in [1u16, 8, 0x0800] {
            let mut with = data.clone();
            with[entry + 8..entry + 10].copy_from_slice(&flag.to_le_bytes());
            assert_eq!(
                parse(&with),
                Err(ZipFotaError::BadZip(FLAGS_SET)),
                "directory flag {flag:#06x}"
            );
            let mut with = data.clone();
            with[lho + 6..lho + 8].copy_from_slice(&flag.to_le_bytes());
            assert_eq!(
                parse(&with),
                Err(ZipFotaError::BadZip(FLAGS_SET)),
                "local flag {flag:#06x}"
            );
        }
    }

    // An entry that starts on another disk. The tooling writes a
    // single-disk archive, and nothing here reads another.
    #[test]
    fn an_entry_on_another_disk_is_refused() {
        let mut data = synthetic(nr7302("v"), 16);
        let entry = directory_entry(&data, "multifota.bin");
        data[entry + 34..entry + 36].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(parse(&data), Err(ZipFotaError::BadZip(MULTI_DISK)));
    }

    // The end record says how long the directory is. Python's `zipfile`
    // reads that many bytes for it, so a wrong length is a broken archive
    // there, and is one here.
    #[test]
    fn an_end_record_whose_directory_size_disagrees_is_refused() {
        let mut data = synthetic(nr7302("v"), 16);
        let eocd = data.len() - 22;
        for byte in [12, 15] {
            let mut with = data.clone();
            with[eocd + byte] ^= 0x01;
            assert_eq!(
                parse(&with),
                Err(ZipFotaError::BadZip(DIRECTORY_SIZE_DISAGREES)),
                "byte {byte} of the size"
            );
        }
        let size = le32(&data, eocd + 12);
        data[eocd + 12..eocd + 16].copy_from_slice(&(size + 1).to_le_bytes());
        assert_eq!(
            parse(&data),
            Err(ZipFotaError::BadZip(DIRECTORY_SIZE_DISAGREES)),
            "one byte longer"
        );
    }

    // The twenty bytes before the end record are the tail of the last
    // directory entry. Made to read as a ZIP64 end-record locator — which
    // the tooling never writes — they send Python's `zipfile` looking for
    // a ZIP64 end record, and it refuses the archive. Refused here too:
    // no reader is to see structure this parser has not accounted for.
    #[test]
    fn a_zip64_locator_before_the_end_record_is_refused() {
        let mut data = synthetic(nr7302("v"), 16);
        let eocd = data.len() - 22;
        let locator = [0x50, 0x4b, 0x06, 0x07];
        // the control: what the writer puts there is not one
        assert_ne!(data[eocd - 20..eocd - 16], locator);
        data[eocd - 20..eocd - 16].copy_from_slice(&locator);
        assert_eq!(parse(&data), Err(ZipFotaError::BadZip(ZIP64_LOCATOR)));
    }

    // A member's entry carries external attributes, whose top four bits
    // name a file type. The tooling's `writestr` sets none, and a member
    // written from the filesystem carries "regular file". Anything else —
    // a symbolic link, a directory, a device — is not an image the tooling
    // builds, and a receiver that extracted to a filesystem could honour
    // it. Permissions are not read.
    #[test]
    fn a_member_whose_attributes_say_it_is_not_a_plain_file_is_refused() {
        let sound = synthetic(nr7302("v"), 16);
        let entry = directory_entry(&sound, "oemapp.ubi");
        assert_eq!(le32(&sound, entry + 38), 0, "the writer sets none");
        for file_type in [
            0o120_000u32, // symbolic link
            0o040_000,    // directory
            0o010_000,    // fifo
            0o020_000,    // character device
            0o060_000,    // block device
            0o140_000,    // socket
        ] {
            let mut data = sound.clone();
            let attrs = (file_type | 0o777) << 16;
            data[entry + 38..entry + 42].copy_from_slice(&attrs.to_le_bytes());
            assert_eq!(
                parse(&data),
                Err(ZipFotaError::BadZip(ENTRY_NOT_A_FILE)),
                "file type {file_type:o}"
            );
        }
        // the DOS "directory" and "volume label" bits say it as well
        for attrs in [0x10u32, 0x08, 0x20 << 16 | 0x10] {
            let mut data = sound.clone();
            data[entry + 38..entry + 42].copy_from_slice(&attrs.to_le_bytes());
            assert_eq!(
                parse(&data),
                Err(ZipFotaError::BadZip(ENTRY_NOT_A_FILE)),
                "attributes {attrs:o}"
            );
        }
        for attrs in [
            0o600u32 << 16,
            0o100_644 << 16,
            0o100_755 << 16,
            0x20 << 16 | 0x21, // the DOS archive, read-only and system bits
        ] {
            let mut data = sound.clone();
            data[entry + 38..entry + 42].copy_from_slice(&attrs.to_le_bytes());
            assert!(parse(&data).is_ok(), "attributes {attrs:o}");
        }
    }

    // A deflated member with no compressed bytes has nothing to inflate,
    // whatever size its entry declares: every reader gets an empty member,
    // and an empty partition is the hazard the empty-member rule is for.
    // Python's `zipfile` writes two bytes for an empty deflated member,
    // never none.
    #[test]
    fn a_deflated_member_with_no_compressed_bytes_is_refused_as_empty() {
        for member in ["multifota.bin", MANIFEST_MEMBER, BOOT_IMAGE_MEMBER] {
            let mut zip = StoredZip::default();
            for name in EXPECTED_MEMBERS {
                zip.add(name, if name == member { b"" } else { b"filler" });
            }
            let mut data = zip.finish();
            let entry = directory_entry(&data, member);
            let lho = le32(&data, entry + 42) as usize;
            for (header, method_at, size_at) in [(entry, 10usize, 24usize), (lho, 8, 22)] {
                data[header + method_at..header + method_at + 2]
                    .copy_from_slice(&METHOD_DEFLATED.to_le_bytes());
                data[header + size_at..header + size_at + 4].copy_from_slice(&80u32.to_le_bytes());
            }
            // the compressed size stays 0, as the empty member was written
            assert_eq!(le32(&data, entry + 20), 0);
            assert_eq!(
                parse(&data),
                Err(ZipFotaError::BadZip(EMPTY_MEMBER)),
                "{member}"
            );
        }
    }

    // The scan takes the last end-record signature in the file. One inside
    // a member's data — stored, so it is sent as it is — is not the last,
    // and is not taken for the record: the six members parse, and the
    // record found is the file's last 22 bytes.
    #[test]
    fn an_end_record_signature_inside_a_members_data_is_not_taken_for_the_record() {
        let mut look_alike = EOCD_MAGIC.to_vec();
        look_alike.extend_from_slice(&[0u8; 18]);
        let mut zip = StoredZip::default();
        for name in EXPECTED_MEMBERS {
            zip.add(
                name,
                if name == "multifota.bin" {
                    &look_alike
                } else {
                    b"filler"
                },
            );
        }
        let data = zip.finish();
        let inside = data
            .windows(22)
            .position(|w| w == look_alike.as_slice())
            .expect("the look-alike is in the file");
        assert!(inside < data.len() - 22, "and not where the record is");
        let f = parse(&data).expect("the real end record is found");
        assert_eq!(f.members.len(), 6);
        assert!(f.manifest_names_no_image, "the manifest is read");
    }

    /// The positive control of the shape tests, on this module's own
    /// writer: its container has no comment, no extra field, no flag, no
    /// member that is not a plain file, no ZIP64 locator before the end
    /// record, and every byte accounted for. The control against the
    /// recipe itself is `tests/test_nr7302_container.py`, which runs an
    /// archive Python's `zipfile` wrote through the CLI.
    #[test]
    fn the_synthetic_container_carries_nothing_the_rules_refuse() {
        let data = synthetic(nr7302("v"), 16);
        let eocd = data.len() - 22;
        assert_eq!(le16(&data, eocd + 20), 0, "no archive comment");
        assert_ne!(data[eocd - 20..eocd - 16], [0x50, 0x4b, 0x06, 0x07]);
        let cd = le32(&data, eocd + 16) as usize;
        let mut p = cd;
        for _ in 0..6 {
            assert_eq!(data[p..p + 4], CD_MAGIC);
            assert_eq!(le16(&data, p + 8), 0, "no flag");
            assert_eq!(le16(&data, p + 30), 0, "no extra field");
            assert_eq!(le16(&data, p + 32), 0, "no comment");
            assert_eq!(le16(&data, p + 34), 0, "one disk");
            assert_eq!(le32(&data, p + 38), 0, "no file type");
            p += 46 + le16(&data, p + 28) as usize;
        }
        assert_eq!(p, eocd, "the directory ends at the end record");
        let f = parse(&data).expect("container");
        assert_eq!(f.manifest_ok, Some(true));
        assert!(f.manifest_missing.is_empty());
    }

    // The tooling packs six members and nothing else, each deflated. A
    // member under another compression method is not an archive it
    // builds — and not one anything here could read.
    #[test]
    fn a_member_under_another_compression_method_is_refused() {
        let mut data = synthetic(nr7302("v"), 16);
        let e = directory_entry(&data, BOOT_IMAGE_MEMBER);
        let lho = le32(&data, e + 42) as usize;
        data[lho + 8..lho + 10].copy_from_slice(&12u16.to_le_bytes());
        data[e + 10..e + 12].copy_from_slice(&12u16.to_le_bytes());
        assert_eq!(parse(&data), Err(ZipFotaError::BadZip(METHOD_UNSUPPORTED)));

        // an archive that is not this container keeps its classification:
        // the method rule is applied only to a recognizable container
        let mut zip = StoredZip::default();
        zip.add("readme.txt", b"not a firmware image");
        let mut data = zip.finish();
        let e = directory_entry(&data, "readme.txt");
        let lho = le32(&data, e + 42) as usize;
        data[lho + 8..lho + 10].copy_from_slice(&12u16.to_le_bytes());
        data[e + 10..e + 12].copy_from_slice(&12u16.to_le_bytes());
        assert_eq!(parse(&data), Err(ZipFotaError::MissingMembers));
    }

    // Boot image and manifest present, but not all six: the tooling
    // cannot build such an archive, so it is a damaged container, not
    // "not an NR7302 image".
    #[test]
    fn a_container_lacking_a_partition_member_is_refused_by_name() {
        let without = |name: &str| {
            let mut zip = StoredZip::default();
            for member in EXPECTED_MEMBERS {
                if member != name {
                    zip.add(member, b"filler");
                }
            }
            zip.finish()
        };
        for name in [
            "oemapp.ubi",
            "sdxlemur-sysfs.ubi",
            "NON-HLOS.ubi",
            "multifota.bin",
        ] {
            assert_eq!(
                parse(&without(name)),
                Err(ZipFotaError::MissingMember(name)),
                "{name}"
            );
        }
        assert!(
            parse(&synthetic(nr7302("v"), 16)).is_ok(),
            "the control parses"
        );
    }

    #[test]
    fn a_member_the_tooling_does_not_pack_is_refused_by_name() {
        let with_extra = |extra: &str| {
            let mut zip = StoredZip::default();
            for member in EXPECTED_MEMBERS {
                zip.add(member, b"filler");
            }
            zip.add(extra, b"filler");
            zip.finish()
        };
        for extra in [
            "evil.sh",
            "../../../etc/passwd",
            "sdxlemur-boot.img.bak",
            "oemapp.ubi/",
        ] {
            assert_eq!(
                parse(&with_extra(extra)),
                Err(ZipFotaError::ForeignMember(extra.into())),
                "{extra}"
            );
        }
    }

    // A stored manifest that names no image at all is reported as such:
    // an empty or a text file passed as "every <image> name is a member"
    // before, with no image named.
    #[test]
    fn a_manifest_that_names_no_image_is_reported_as_such() {
        let cases: [&[u8]; 2] = [b"<fota/>", b"not xml at all"];
        for manifest in cases {
            let data = container_with(&synthetic_boot_image(nr7302("v"), 16), manifest);
            let f = parse(&data).expect("the container still parses");
            assert!(f.manifest_names_no_image, "{manifest:?}");
            assert_eq!(f.manifest_ok, Some(true), "{manifest:?}");
            assert!(f.manifest_missing.is_empty(), "{manifest:?}");
        }
    }

    #[test]
    fn a_compressed_manifest_is_not_read() {
        let data = synthetic_member_deflated(nr7302("v"), 16, MANIFEST_MEMBER);
        let f = parse(&data).expect("container");
        assert_eq!(f.manifest_ok, None);
        assert!(f.manifest_missing.is_empty());
        assert!(!f.manifest_names_no_image);
        assert!(matches!(f.boot_image, BootImageStatus::Verified(_)));
    }

    // The member names are looked up in a set: a manifest holding
    // thousands of names costs its own length, not names times members,
    // and a name is carried out once.
    #[test]
    fn a_manifest_with_thousands_of_names_reports_each_missing_name_once() {
        let mut manifest = Vec::new();
        for _ in 0..20_000 {
            manifest.extend_from_slice(b"<partition><image>oemapp.ubi</image></partition>");
            manifest.extend_from_slice(b"<partition><image>missing.ubi</image></partition>");
        }
        let data = container_with(&synthetic_boot_image(nr7302("v"), 16), &manifest);
        let f = parse(&data).expect("container");
        assert_eq!(f.manifest_ok, Some(false));
        assert_eq!(f.manifest_missing, ["missing.ubi"]);
    }

    #[test]
    fn a_manifest_name_is_reported_by_its_beginning_only() {
        let cases = [
            (
                format!("<image>{}</image>", "x".repeat(400)),
                "x".repeat(80),
            ),
            (format!("<image>{}", "y".repeat(400)), "y".repeat(80)),
        ];
        for (manifest, expected) in cases {
            let data = container_with(&synthetic_boot_image(nr7302("v"), 16), manifest.as_bytes());
            let f = parse(&data).expect("container");
            assert_eq!(f.manifest_missing, [expected.as_str()], "{manifest:?}");
        }
    }

    // The list carried out is bounded: a manifest gets to choose eight
    // names for the gate's text, not the length of it.
    #[test]
    fn a_manifest_reporting_many_missing_names_carries_eight() {
        let mut manifest = Vec::new();
        for i in 0..40 {
            manifest.extend_from_slice(format!("<image>absent-{i:02}.ubi</image>").as_bytes());
        }
        let data = container_with(&synthetic_boot_image(nr7302("v"), 16), &manifest);
        let f = parse(&data).expect("container");
        assert_eq!(f.manifest_ok, Some(false));
        assert_eq!(f.manifest_missing.len(), MAX_REPORTED_MISSING_NAMES);
        assert_eq!(
            f.manifest_missing,
            (0..8)
                .map(|i| format!("absent-{i:02}.ubi"))
                .collect::<Vec<_>>()
        );

        // the same for an element that never closes: the rest of the file
        // is its name, and is carried by its beginning only
        let manifest = format!("<image>{}", "z".repeat(100_000));
        let data = container_with(&synthetic_boot_image(nr7302("v"), 16), manifest.as_bytes());
        let f = parse(&data).expect("container");
        assert_eq!(f.manifest_missing, ["z".repeat(80)]);
    }
}
