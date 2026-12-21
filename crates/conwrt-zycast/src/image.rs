//! Firmware image loading, format detection and header-level validation.
//!
//! zycast "ras" images for the MT7621 family are `HDR0` (zytrx) files
//! wrapping a uImage payload. The bootloader validates both CRC-32s of
//! the header before flashing ("Image checking PASS!" / failure copy of
//! Kernel2 into Kernel on the NR7101), so the sender validates the exact
//! same things *before* sending — a rejected image on the device is a
//! wasted hour of multicast, at best.
//!
//! The EcoNet models (NR7102) use the `HDR2` generation: same fields,
//! little endian, 656-byte header. Its receivers check the same two CRCs
//! over the same ranges, so it is validated here the same way.
//!
//! The NR7302 (Qualcomm SDX65) takes a ZIP-FOTA container — a ZIP archive
//! of FOTA partitions — whose boot image carries an `HDR1` header: the
//! 380-byte `HDR0` layout with little-endian integers. Both are read here
//! ([`crate::zip_fota`]). What the NR7302 receiver checks is not known, so
//! both CRCs are verified on the host against the field tooling's recipe.
//!
//! A buffer that starts like a known container and does not validate is an
//! error, never [`ImageKind::Raw`]: a damaged image must not be sent as an
//! unknown one.

use conwrt_protocols::zyhdr1::{self, Hdr1Error, Hdr1Header};
use conwrt_protocols::zyhdr2::{self, Hdr2Error, Hdr2Header};
use conwrt_protocols::zytrx::{self, ZytrxError, ZytrxHeader};
use std::fmt;
use std::path::Path;

use crate::zip_fota::{self, ZipFota, ZipFotaError};

/// What kind of image was detected in a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageKind {
    /// A `HDR0` (zytrx) image; the header parsed and all CRCs matched.
    Zytrx {
        /// Board ID string from the header (e.g. `"NR7101"`).
        board_id: String,
        /// Chip ID string (e.g. `"MT7621A"`).
        chip_id: String,
        /// Vendor model id (4 BCD digits).
        model_id: u32,
        /// Vendor version string (e.g. `"1.00(ABUV.10)C0"`).
        version: String,
        /// Payload length.
        payload_len: u64,
        /// Whether the payload looks like a uImage kernel image.
        payload_is_uimage: bool,
    },
    /// An `HDR2` image (EcoNet generation, e.g. the NR7102); the header
    /// parsed and both CRCs matched.
    Hdr2 {
        /// Board ID string from the header (e.g. `"NR7102"`).
        board_id: String,
        /// Chip ID string (e.g. `"en7565"`).
        chip_id: String,
        /// Vendor model id (4 BCD digits).
        model_id: u32,
        /// Vendor version string (e.g. `"1.00(ABYD.2)C0"`).
        version: String,
        /// Payload length (`len_t` minus the header).
        payload_len: u64,
        /// Whether the payload starts with an LZMA-alone header, as every
        /// stock image does.
        payload_is_lzma: bool,
    },
    /// A bare `HDR1` image — the header of the boot image inside the
    /// NR7302's ZIP-FOTA container, met without the archive; the header
    /// parsed and both CRCs matched. The format of its payload is not
    /// known, so nothing is claimed about it.
    Hdr1 {
        /// Board ID string from the header (e.g. `"NR7302"`).
        board_id: String,
        /// Chip ID string (e.g. `"SDX65"`).
        chip_id: String,
        /// Vendor model id (4 BCD digits).
        model_id: u32,
        /// Vendor version string (e.g. `"1.00(ACHA.4)b5"`).
        version: String,
        /// Payload length: everything after the 380-byte header.
        payload_len: u64,
    },
    /// An NR7302 ZIP-FOTA container: a ZIP archive with the boot image and
    /// the manifest members present. How deeply the boot image was verified
    /// is inside ([`crate::zip_fota::BootImageStatus`]).
    ZipFota(Box<ZipFota>),
    /// A bare uImage (no zytrx wrapper) — needs an explicit raw override
    /// to be sent.
    UImage {
        /// Image name field if decodable, else empty.
        name: String,
    },
    /// A ZyNOS "bootbase" style bootloader blob (starts with the vendor
    /// name string per the classic `zynos.h` bootbase layout).
    ZyNosBootbase {
        /// Vendor string, e.g. `"ZyXEL"`.
        vendor: String,
        /// Model string, e.g. `"NR7101"` or `""` when unreadable.
        model: String,
    },
    /// Raw binary of unknown format; sending requires an explicit override.
    Raw,
}

/// An image plus its parsed metadata.
#[derive(Debug, Clone)]
pub struct LoadedImage {
    /// File the image came from (informational).
    pub path: String,
    /// Raw bytes.
    pub data: Vec<u8>,
    /// Detected kind and metadata.
    pub kind: ImageKind,
}

/// Errors while loading or classifying an image.
#[derive(Debug)]
pub enum ImageError {
    /// The file could not be read.
    Io(std::io::Error),
    /// The image is not a valid zytrx image; details inside.
    Zytrx(ZytrxError),
    /// The image starts like an `HDR2` image but does not validate; details
    /// inside (a partition dump with padding after `len_t` lands here).
    Hdr2(Hdr2Error),
    /// The image starts like an `HDR1` image but does not validate.
    Hdr1(Hdr1Error),
    /// The image starts like a ZIP archive but its directory does not
    /// parse (truncated, or a broken end-of-central-directory record).
    ZipFota(ZipFotaError),
    /// The image is empty.
    Empty,
}

impl fmt::Display for ImageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {}", e),
            Self::Zytrx(e) => write!(f, "zytrx image invalid: {}", e),
            Self::Hdr2(e) => write!(f, "hdr2 image invalid: {}", e),
            Self::Hdr1(e) => write!(f, "hdr1 image invalid: {}", e),
            Self::ZipFota(e) => write!(f, "ZIP-FOTA container unreadable: {}", e),
            Self::Empty => write!(f, "image is empty"),
        }
    }
}

impl std::error::Error for ImageError {}

/// Decode a classic ZyNOS bootbase header (see `zynos.h` in OpenWrt
/// firmware-utils): `vendor[32] model[32] ...` NUL-padded strings.
fn try_bootbase(data: &[u8]) -> Option<(String, String)> {
    const KNOWN_VENDORS: [&[u8]; 2] = [b"ZyXEL", b"Zyxel"];
    let vendor_field = data.get(..32)?;
    let vend_end = vendor_field.iter().position(|&b| b == 0).unwrap_or(32);
    let vendor = vendor_field.get(..vend_end)?;
    if !KNOWN_VENDORS.iter().any(|v| vendor.eq_ignore_ascii_case(v)) {
        return None;
    }
    let model_field = data.get(32..64)?;
    let model_end = model_field.iter().position(|&b| b == 0).unwrap_or(32);
    let model = model_field
        .get(..model_end)
        .and_then(|m| std::str::from_utf8(m).ok())
        .unwrap_or("");
    Some((
        String::from_utf8_lossy(vendor).into_owned(),
        model.to_string(),
    ))
}

/// Load a file, classify it and verify every CRC the container carries.
pub fn load(path: &Path) -> Result<LoadedImage, ImageError> {
    let data = std::fs::read(path).map_err(ImageError::Io)?;
    if data.is_empty() {
        return Err(ImageError::Empty);
    }
    let kind = classify(&data)?;
    Ok(LoadedImage {
        path: path.display().to_string(),
        data,
        kind,
    })
}

/// Classify a buffer: `HDR0` (zytrx), `HDR2`, `HDR1` or a ZIP-FOTA
/// container (verified as far as its members' compression allows), uImage,
/// bootbase, raw.
pub fn classify(data: &[u8]) -> Result<ImageKind, ImageError> {
    if zytrx::is_zytrx(data) {
        let h = ZytrxHeader::parse(data).map_err(ImageError::Zytrx)?;
        let payload = &data[zytrx::HEADER_LEN..];
        return Ok(ImageKind::Zytrx {
            board_id: h.boardid.unwrap_or_default().to_string(),
            chip_id: h.chipid.unwrap_or_default().to_string(),
            model_id: h.modelid,
            version: h.sw_version_int.unwrap_or_default().to_string(),
            payload_len: payload.len() as u64,
            payload_is_uimage: zytrx::is_uimage(payload),
        });
    }
    if zyhdr2::is_hdr2(data) {
        let h = Hdr2Header::parse(data).map_err(ImageError::Hdr2)?;
        let payload = &data[zyhdr2::HEADER_LEN..];
        return Ok(ImageKind::Hdr2 {
            board_id: h.boardid.unwrap_or_default().to_string(),
            chip_id: h.chipid.unwrap_or_default().to_string(),
            model_id: h.modelid,
            version: h.sw_version_int.unwrap_or_default().to_string(),
            payload_len: payload.len() as u64,
            payload_is_lzma: zyhdr2::lzma_header(payload).is_some(),
        });
    }
    if zyhdr1::is_hdr1(data) {
        let h = Hdr1Header::parse(data).map_err(ImageError::Hdr1)?;
        let payload = &data[zyhdr1::HEADER_LEN..];
        return Ok(ImageKind::Hdr1 {
            board_id: h.boardid.unwrap_or_default().to_string(),
            chip_id: h.chipid.unwrap_or_default().to_string(),
            model_id: h.modelid,
            version: h.sw_version_int.unwrap_or_default().to_string(),
            payload_len: payload.len() as u64,
        });
    }
    if zip_fota::is_zip(data) {
        return match zip_fota::parse(data) {
            Ok(f) => Ok(ImageKind::ZipFota(Box::new(f))),
            // A directory that does not parse, a member that is not one
            // the tooling packs, or a stored member that fails its CRC-32,
            // is a damaged or a foreign file, not an unknown one.
            Err(
                e @ (ZipFotaError::BadZip(_)
                | ZipFotaError::CorruptMember(_)
                | ZipFotaError::MissingMember(_)
                | ZipFotaError::ForeignMember(_)),
            ) => Err(ImageError::ZipFota(e)),
            // A ZIP without the boot image or the manifest is not an
            // NR7302 image (a vendor package, a source archive): nothing is
            // known about it.
            Err(ZipFotaError::NotZip | ZipFotaError::MissingMembers) => Ok(ImageKind::Raw),
        };
    }
    if zytrx::is_uimage(data) {
        // Pull the image name out of the 32-byte name field at offset 32.
        let name = data
            .get(32..64)
            .and_then(|n| {
                let end = n.iter().position(|&b| b == 0).unwrap_or(n.len());
                std::str::from_utf8(&n[..end]).ok()
            })
            .unwrap_or("")
            .to_string();
        return Ok(ImageKind::UImage { name });
    }
    if let Some((vendor, model)) = try_bootbase(data) {
        return Ok(ImageKind::ZyNosBootbase { vendor, model });
    }
    Ok(ImageKind::Raw)
}

impl LoadedImage {
    /// The model id, if a verified header of the image carries one. For a
    /// ZIP-FOTA container it is the nested boot image's, and `None` when
    /// that image was not deep-verified.
    pub fn model_id(&self) -> Option<u32> {
        match &self.kind {
            ImageKind::Zytrx { model_id, .. }
            | ImageKind::Hdr2 { model_id, .. }
            | ImageKind::Hdr1 { model_id, .. } => Some(*model_id),
            ImageKind::ZipFota(f) => f.boot_image.verified().map(|b| b.model_id),
            _ => None,
        }
    }

    /// The board id, if present (the nested boot image's for a ZIP-FOTA
    /// container).
    pub fn board_id(&self) -> Option<&str> {
        match &self.kind {
            ImageKind::Zytrx { board_id, .. }
            | ImageKind::Hdr2 { board_id, .. }
            | ImageKind::Hdr1 { board_id, .. } => Some(board_id),
            ImageKind::ZipFota(f) => f.boot_image.verified().map(|b| b.board_id.as_str()),
            ImageKind::ZyNosBootbase { model, .. } => Some(model),
            _ => None,
        }
    }

    /// The vendor version string, if present (the nested boot image's for
    /// a ZIP-FOTA container).
    pub fn version(&self) -> Option<&str> {
        match &self.kind {
            ImageKind::Zytrx { version, .. }
            | ImageKind::Hdr2 { version, .. }
            | ImageKind::Hdr1 { version, .. } => Some(version),
            ImageKind::ZipFota(f) => f.boot_image.verified().map(|b| b.version.as_str()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zip_fota::BootIdentity;
    use conwrt_protocols::zytrx::ZytrxHeader;

    #[test]
    fn zytrx_image_classifies_with_metadata() {
        let payload: Vec<u8> = (0..uimage_fixture().len()).map(|i| i as u8).collect();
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
        let kind = classify(&image).unwrap();
        match kind {
            ImageKind::Zytrx {
                board_id,
                model_id,
                version,
                payload_is_uimage,
                ..
            } => {
                assert_eq!(board_id, "NR7101");
                assert_eq!(model_id, 0x0701_0001);
                assert_eq!(version, "1.00(ABUV.10)C0");
                assert!(!payload_is_uimage);
            }
            other => panic!("wrong kind: {:?}", other),
        }
    }

    fn uimage_fixture() -> Vec<u8> {
        // A minimal uImage: magic + zero header.
        let mut v = vec![0x27, 0x05, 0x19, 0x56];
        v.extend_from_slice(&[0u8; 60]);
        v
    }

    #[test]
    fn uimage_classifies() {
        let kind = classify(&uimage_fixture()).unwrap();
        assert!(matches!(kind, ImageKind::UImage { .. }));
    }

    #[test]
    fn bootbase_classifies() {
        let mut v = vec![0u8; 1024];
        v[..5].copy_from_slice(b"ZyXEL");
        v[32..37].copy_from_slice(b"NBG66");
        let kind = classify(&v).unwrap();
        match kind {
            ImageKind::ZyNosBootbase { vendor, model } => {
                assert_eq!(vendor, "ZyXEL");
                assert_eq!(model, "NBG66");
            }
            other => panic!("wrong kind: {:?}", other),
        }
    }

    #[test]
    fn garbage_is_raw() {
        assert!(matches!(classify(&[0u8; 64]).unwrap(), ImageKind::Raw));
    }

    /// The smallest header that verifies by itself: a build template.
    fn hdr2_template() -> [u8; zyhdr2::HEADER_LEN] {
        let mut h = [0u8; zyhdr2::HEADER_LEN];
        h[..4].copy_from_slice(&zyhdr2::MAGIC);
        let len = (zyhdr2::HEADER_LEN as u32).to_le_bytes();
        h[zyhdr2::OFF_LEN_H..zyhdr2::OFF_LEN_H + 4].copy_from_slice(&len);
        h[zyhdr2::OFF_CHIPID..zyhdr2::OFF_CHIPID + 6].copy_from_slice(b"en7565");
        h[zyhdr2::OFF_BOARDID..zyhdr2::OFF_BOARDID + 6].copy_from_slice(b"NR7102");
        let crc = zyhdr2::header_crc(&h).to_le_bytes();
        h[zyhdr2::OFF_CRC32_H..zyhdr2::OFF_CRC32_H + 4].copy_from_slice(&crc);
        h
    }

    fn hdr2_image(payload: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; zyhdr2::HEADER_LEN];
        Hdr2Header::build_from_template(
            &hdr2_template(),
            payload,
            0x0701_0002,
            "1.00(ABYD.2)C0",
            &mut hdr,
        )
        .expect("template build");
        let mut image = Vec::new();
        image.extend_from_slice(&hdr);
        image.extend_from_slice(payload);
        image
    }

    #[test]
    fn hdr2_image_classifies_with_metadata() {
        let payload = vec![0x5Du8; 13 + 300];
        let image = hdr2_image(&payload);
        match classify(&image).unwrap() {
            ImageKind::Hdr2 {
                board_id,
                chip_id,
                model_id,
                version,
                payload_len,
                payload_is_lzma,
            } => {
                assert_eq!(board_id, "NR7102");
                assert_eq!(chip_id, "en7565");
                assert_eq!(model_id, 0x0701_0002);
                assert_eq!(version, "1.00(ABYD.2)C0");
                assert_eq!(payload_len, payload.len() as u64);
                assert!(payload_is_lzma);
            }
            other => panic!("wrong kind: {:?}", other),
        }
    }

    #[test]
    fn a_damaged_hdr2_image_is_an_error_not_raw() {
        let mut image = hdr2_image(&[0x5Du8; 64]);
        image[700] ^= 0x01;
        assert!(matches!(
            classify(&image),
            Err(ImageError::Hdr2(Hdr2Error::PayloadCrcMismatch { .. }))
        ));
        // A partition dump: the image followed by its padding.
        image.extend_from_slice(&[0xFFu8; 4096]);
        assert!(matches!(
            classify(&image),
            Err(ImageError::Hdr2(Hdr2Error::LengthInconsistent { .. }))
        ));
    }

    fn loaded(data: Vec<u8>) -> LoadedImage {
        let kind = classify(&data).expect("classifies");
        LoadedImage {
            path: "<test>".into(),
            data,
            kind,
        }
    }

    #[test]
    fn hdr1_image_classifies_with_metadata() {
        let img = loaded(zip_fota::synthetic_boot_image(
            BootIdentity::nr7302(0x0703_0002, "1.00(ACHA.4)b5"),
            300,
        ));
        match &img.kind {
            ImageKind::Hdr1 {
                board_id,
                chip_id,
                model_id,
                version,
                payload_len,
            } => {
                assert_eq!(board_id, "NR7302");
                assert_eq!(chip_id, "SDX65");
                assert_eq!(*model_id, 0x0703_0002);
                assert_eq!(version, "1.00(ACHA.4)b5");
                assert_eq!(*payload_len, 300);
            }
            other => panic!("wrong kind: {:?}", other),
        }
        assert_eq!(img.model_id(), Some(0x0703_0002));
        assert_eq!(img.board_id(), Some("NR7302"));
        assert_eq!(img.version(), Some("1.00(ACHA.4)b5"));
    }

    #[test]
    fn a_damaged_hdr1_image_is_an_error_not_raw() {
        let mut image = zip_fota::synthetic_boot_image(BootIdentity::nr7302(0x0703_0002, "v"), 300);
        image[400] ^= 0x01;
        assert!(matches!(
            classify(&image),
            Err(ImageError::Hdr1(Hdr1Error::PayloadCrcMismatch { .. }))
        ));
        let mut image = zip_fota::synthetic_boot_image(BootIdentity::nr7302(0x0703_0002, "v"), 300);
        image[300] ^= 0x01;
        assert!(matches!(
            classify(&image),
            Err(ImageError::Hdr1(Hdr1Error::HeaderCrcMismatch { .. }))
        ));
    }

    #[test]
    fn zip_fota_container_classifies_from_its_boot_image() {
        let img = loaded(zip_fota::synthetic(
            BootIdentity::nr7302(0x0703_0002, "1.00(ACHA.4)b5"),
            300,
        ));
        assert!(matches!(img.kind, ImageKind::ZipFota(_)));
        assert_eq!(img.model_id(), Some(0x0703_0002));
        assert_eq!(img.board_id(), Some("NR7302"));
        assert_eq!(img.version(), Some("1.00(ACHA.4)b5"));
    }

    #[test]
    fn a_zip_without_the_fota_members_is_raw() {
        // Any other ZIP (a vendor package, a source archive) is not an
        // NR7302 image; nothing is known about it.
        let data = zip_fota::plain_zip();
        assert!(zip_fota::is_zip(&data));
        assert!(matches!(classify(&data), Ok(ImageKind::Raw)));
        assert_eq!(zip_fota::parse(&data), Err(ZipFotaError::MissingMembers));
    }

    #[test]
    fn a_damaged_zip_archive_is_an_error_not_raw() {
        let mut data = zip_fota::synthetic(BootIdentity::nr7302(0x0703_0002, "v"), 300);
        // cut the archive inside its central directory
        data.truncate(data.len() - 200);
        assert!(matches!(
            classify(&data),
            Err(ImageError::ZipFota(ZipFotaError::BadZip(_)))
        ));
    }

    #[test]
    fn a_damaged_stored_partition_is_an_error_not_a_verified_container() {
        // Flip a payload byte of one stored partition image: the boot image
        // and the manifest still verify, and the file is still refused —
        // a container is only as sound as what the receiver writes.
        let mut data = zip_fota::synthetic(BootIdentity::nr7302(0x0703_0002, "v"), 300);
        let filler = b"synthetic oemapp".as_slice();
        let at = data
            .windows(filler.len())
            .position(|w| w == filler)
            .expect("member data embedded verbatim");
        data[at] ^= 0xFF;
        assert!(matches!(
            classify(&data),
            Err(ImageError::ZipFota(ZipFotaError::CorruptMember(name))) if name == "oemapp.ubi"
        ));
    }
}
