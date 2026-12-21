//! `HDR1` firmware image header: the boot image inside the NR7302's
//! ZIP-FOTA container.
//!
//! No NR7302 image has been read by this project: the device is
//! operator-only and Zyxel's CDN serves no public package for it. Every
//! structural claim here is pinned by field tooling that flashes real
//! units (`davidohne/Zyxel_NR7302`, `firmware/rebuild_firmware.sh`) and is
//! exercised against synthetic images built to exactly that recipe —
//! REPORTED, high confidence. The record is
//! `docs/zycast/issues/007-nr7302-zip-fota-hdr1.md`.
//!
//! The header is a hybrid of the two generations this crate already reads:
//! the **380-byte** header of `HDR0` ([`crate::zytrx`]); its two CRC-32
//! fields are stored **little-endian**, as in `HDR2` ([`crate::zyhdr2`]).
//! They are the only integers the field tooling touches.
//!
//! ## Layout (380 bytes)
//!
//! | offset | size | field          | encoding                                        | status          |
//! |--------|------|----------------|-------------------------------------------------|-----------------|
//! | 0      | 4    | magic          | bytes `48 44 52 31` ("HDR1")                    | pinned          |
//! | 12     | 4    | crc32_p        | LE, raw CRC register of `[380, end of file)`    | pinned          |
//! | 260    | 8    | chipid         |                                                 | family offset   |
//! | 268    | 16   | boardid        |                                                 | family offset   |
//! | 284    | 4    | modelid        | four bytes the tooling nibble-packs (`07 03 00 02` is `0x7302`) | offset and packing pinned |
//! | 296    | 32   | swVersionInt   |                                                 | family offset   |
//! | 328    | 36   | swVersionExt   |                                                 | family offset   |
//! | 364    | 4    | kernelChksum   | LE                                              | family offset   |
//! | 372    | 4    | crc32_h        | LE, raw CRC register of the header, this field zeroed | pinned     |
//!
//! "Pinned" means the field tooling writes the field, or compares it and
//! only warns (the model id). "Family
//! offset" means the field is read where the `HDR0` layout puts it, which
//! the tooling neither writes nor reads: the value is reported, never
//! checked. The remaining fields (`verInt`, `verExt`, `code`) are read the
//! same way.
//!
//! The **length words** of the `HDR0` layout (`len_h` at 4, `len_t` at 8,
//! `len_p` at 80) are not read at all. The tooling copies the stock
//! header unchanged when it rebuilds the payload and rewrites only the two
//! CRCs, so those words describe the stock payload, not the one in the
//! file. The payload is defined as *the rest of the file after the 380
//! header bytes*, which is the tooling's own definition, and that is what
//! [`Hdr1Header::len_p`] reports.
//!
//! ## CRC variant
//!
//! Both CRC fields hold the raw register value of the reflected CRC-32, as
//! in [`crate::zytrx`]: see [`crc32_register`]. The tooling's builder
//! stores `zlib.crc32(x) ^ 0xFFFFFFFF`, which is that value. Its own
//! validator compares against `zlib.crc32(x)` instead and therefore warns
//! on every image it builds; images with the raw-register CRCs have
//! flashed in the field, so the builder's form is the one pinned here.
//!
//! ## What the receiver checks
//!
//! Unknown. No bootloader dump and no serial capture of an NR7302 exists;
//! whether the receiver checks either CRC has not been observed. This
//! module verifies both so that a file which contradicts the field recipe
//! is caught on the host.
//!
//! ## Building
//!
//! There is no from-scratch builder: the stock header carries fields this
//! module does not model. [`patch_crcs`] is the one header operation the
//! field tooling performs: a stock header, kept as it is, given new CRCs
//! for a new payload.

use core::fmt;

use crate::zytrx::{
    OFF_BOARDID, OFF_CHIPID, OFF_CODE, OFF_CRC32_H, OFF_CRC32_P, OFF_KERNEL_CHKSUM, OFF_LEN_P,
    OFF_MODELID, OFF_SW_VERSION_EXT, OFF_SW_VERSION_INT, OFF_VER_EXT, OFF_VER_INT, crc32_register,
};

/// Magic bytes of an `HDR1` image: `48 44 52 31`.
pub const MAGIC: [u8; 4] = [0x48, 0x44, 0x52, 0x31];

/// The magic as the little-endian word a loader reads it as.
pub const MAGIC_LE: u32 = 0x3152_4448;

/// Header length in bytes: the `HDR0` length.
pub const HEADER_LEN: usize = 380;

/// Errors from parsing or patching an `HDR1` image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hdr1Error {
    /// Not enough bytes for the fixed header.
    TooShort,
    /// Magic bytes mismatch (not an `HDR1` image).
    BadMagic,
    /// Image CRC mismatch.
    PayloadCrcMismatch {
        /// Stored CRC value.
        stored: u32,
        /// Recomputed CRC value.
        computed: u32,
    },
    /// Header CRC mismatch.
    HeaderCrcMismatch {
        /// Stored CRC value.
        stored: u32,
        /// Recomputed CRC value.
        computed: u32,
    },
    /// A patch template is not an `HDR1` header.
    TemplateUnusable(&'static str),
}

impl fmt::Display for Hdr1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(f, "shorter than the {} byte header", HEADER_LEN),
            Self::BadMagic => write!(f, "bad magic (expected {:02x?})", MAGIC),
            Self::PayloadCrcMismatch { stored, computed } => write!(
                f,
                "image CRC mismatch: stored {:#010x}, computed {:#010x}",
                stored, computed
            ),
            Self::HeaderCrcMismatch { stored, computed } => write!(
                f,
                "header CRC mismatch: stored {:#010x}, computed {:#010x}",
                stored, computed
            ),
            Self::TemplateUnusable(why) => write!(f, "template unusable: {}", why),
        }
    }
}

fn le32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn put_le32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Trim a fixed-size field at the first NUL and decode it as UTF-8.
fn field_str(buf: &[u8]) -> Option<&str> {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..end]).ok()
}

/// Quick check whether a buffer starts with the `HDR1` magic.
pub const fn is_hdr1(image: &[u8]) -> bool {
    image.len() >= 4
        && image[0] == MAGIC[0]
        && image[1] == MAGIC[1]
        && image[2] == MAGIC[2]
        && image[3] == MAGIC[3]
}

/// The raw CRC register of the 380 header bytes with the `crc32_h` field
/// zeroed: the value `crc32_h` is compared against.
pub fn header_crc(header: &[u8]) -> u32 {
    let mut scratch = [0u8; HEADER_LEN];
    scratch.copy_from_slice(&header[..HEADER_LEN]);
    scratch[OFF_CRC32_H..OFF_CRC32_H + 4].fill(0);
    crc32_register(&scratch)
}

/// A parsed `HDR1` image header. String fields borrow from the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hdr1Header<'a> {
    /// Total length of the file. Computed from the buffer, not read: see
    /// the module docs on the length words.
    pub len_t: usize,
    /// Payload length: everything after the 380-byte header. Computed
    /// from the buffer, not read.
    pub len_p: usize,
    /// Stored image CRC.
    pub crc32_p: u32,
    /// `verInt` field, read at the family offset.
    pub ver_int: Option<&'a str>,
    /// `verExt` field, read at the family offset.
    pub ver_ext: Option<&'a str>,
    /// Opaque `code` field, read at the family offset.
    pub code: Option<&'a str>,
    /// Chip ID string (e.g. `"SDX65"`), read at the family offset.
    pub chipid: Option<&'a str>,
    /// Board ID string (e.g. `"NR7302"`), read at the family offset.
    pub boardid: Option<&'a str>,
    /// 4-BCD-digit model id in digit order, e.g. `0x0703_0002` for the NR7302.
    pub modelid: u32,
    /// `swVersionInt` string, read at the family offset.
    pub sw_version_int: Option<&'a str>,
    /// `swVersionExt` string, read at the family offset.
    pub sw_version_ext: Option<&'a str>,
    /// `kernelChksum` (little endian), read at the family offset.
    pub kernel_chksum: u32,
    /// Stored header CRC.
    pub crc32_h: u32,
}

impl<'a> Hdr1Header<'a> {
    /// Parse and validate an `HDR1` image: the magic and both CRCs. The
    /// payload is everything after the 380-byte header.
    pub fn parse(image: &'a [u8]) -> Result<Self, Hdr1Error> {
        if image.len() < HEADER_LEN {
            return Err(Hdr1Error::TooShort);
        }
        if !is_hdr1(image) {
            return Err(Hdr1Error::BadMagic);
        }
        let crc32_p = le32(image, OFF_CRC32_P);
        let computed_p = crc32_register(&image[HEADER_LEN..]);
        if crc32_p != computed_p {
            return Err(Hdr1Error::PayloadCrcMismatch {
                stored: crc32_p,
                computed: computed_p,
            });
        }
        let crc32_h = le32(image, OFF_CRC32_H);
        let computed_h = header_crc(image);
        if crc32_h != computed_h {
            return Err(Hdr1Error::HeaderCrcMismatch {
                stored: crc32_h,
                computed: computed_h,
            });
        }
        Ok(Self::from_fields(image))
    }

    /// Parse the header fields without CRC validation. Useful for triage
    /// of a damaged image and for a header that is to be re-CRC'd.
    pub fn parse_lenient(image: &'a [u8]) -> Result<Self, Hdr1Error> {
        if image.len() < HEADER_LEN {
            return Err(Hdr1Error::TooShort);
        }
        if !is_hdr1(image) {
            return Err(Hdr1Error::BadMagic);
        }
        Ok(Self::from_fields(image))
    }

    fn from_fields(image: &'a [u8]) -> Self {
        Self {
            len_t: image.len(),
            len_p: image.len() - HEADER_LEN,
            crc32_p: le32(image, OFF_CRC32_P),
            ver_int: field_str(&image[OFF_VER_INT..OFF_VER_EXT]),
            ver_ext: field_str(&image[OFF_VER_EXT..OFF_LEN_P]),
            code: field_str(&image[OFF_CODE..OFF_CHIPID]),
            chipid: field_str(&image[OFF_CHIPID..OFF_BOARDID]),
            boardid: field_str(&image[OFF_BOARDID..OFF_MODELID]),
            modelid: u32::from_be_bytes([
                image[OFF_MODELID],
                image[OFF_MODELID + 1],
                image[OFF_MODELID + 2],
                image[OFF_MODELID + 3],
            ]),
            sw_version_int: field_str(&image[OFF_SW_VERSION_INT..OFF_SW_VERSION_EXT]),
            sw_version_ext: field_str(&image[OFF_SW_VERSION_EXT..OFF_KERNEL_CHKSUM]),
            kernel_chksum: le32(image, OFF_KERNEL_CHKSUM),
            crc32_h: le32(image, OFF_CRC32_H),
        }
    }
}

/// Give a stock `HDR1` header the CRCs for `payload`, into `out`: the one
/// header operation the field tooling performs.
///
/// `template` is the first 380 bytes of a stock image. The header is
/// copied as it is and only the two CRC fields change: `crc32_p` over
/// `payload`, then `crc32_h` over the header with that field zeroed.
/// Nothing else about the template is checked — whether a stock header is
/// genuine is the caller's question, and the tooling does not ask it.
pub fn patch_crcs(
    template: &[u8],
    payload: &[u8],
    out: &mut [u8; HEADER_LEN],
) -> Result<(), Hdr1Error> {
    if template.len() < HEADER_LEN {
        return Err(Hdr1Error::TemplateUnusable("shorter than 380 bytes"));
    }
    if template[..4] != MAGIC {
        return Err(Hdr1Error::TemplateUnusable("not an HDR1 header"));
    }
    out.copy_from_slice(&template[..HEADER_LEN]);
    put_le32(out, OFF_CRC32_P, crc32_register(payload));
    out[OFF_CRC32_H..OFF_CRC32_H + 4].fill(0);
    let crc_h = crc32_register(out);
    put_le32(out, OFF_CRC32_H, crc_h);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODEL_ID: u32 = 0x0703_0002;

    /// A stock-shaped header: the magic and the identity strings, as the
    /// field tooling's own images carry them.
    fn template() -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[..4].copy_from_slice(&MAGIC);
        h[OFF_MODELID..OFF_MODELID + 4].copy_from_slice(&MODEL_ID.to_be_bytes());
        h[OFF_CHIPID..OFF_CHIPID + 6].copy_from_slice(b"SDX65\0");
        h[OFF_BOARDID..OFF_BOARDID + 7].copy_from_slice(b"NR7302\0");
        let version = b"1.00(ACHA.4)b5\0\0";
        h[OFF_SW_VERSION_INT..OFF_SW_VERSION_INT + version.len()].copy_from_slice(version);
        h
    }

    fn image(payload: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; HEADER_LEN];
        patch_crcs(&template(), payload, &mut hdr).expect("template");
        let mut v = Vec::new();
        v.extend_from_slice(&hdr);
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn a_recipe_image_parses_and_reports_its_fields() {
        let payload = b"SDX65 boot payload (synthetic)".repeat(4);
        let data = image(&payload);
        let h = Hdr1Header::parse(&data).expect("valid image");
        assert_eq!(h.modelid, MODEL_ID);
        assert_eq!(h.boardid, Some("NR7302"));
        assert_eq!(h.chipid, Some("SDX65"));
        assert_eq!(h.sw_version_int, Some("1.00(ACHA.4)b5"));
        assert_eq!(h.len_t, data.len());
        assert_eq!(h.len_p, payload.len());
        assert_eq!(h.crc32_h, header_crc(&data));
    }

    #[test]
    fn the_crc_convention_is_the_raw_register() {
        // The standard (complemented) CRC-32 of this vector is 0xcbf43926;
        // the stored form is the register before that inversion — what
        // the field tooling writes as `zlib.crc32(x) ^ 0xFFFFFFFF`.
        assert_eq!(crc32_register(b"123456789"), 0x340B_C6D9);
        let payload = b"payload for the CRC check";
        let data = image(payload);
        let h = Hdr1Header::parse(&data).expect("valid image");
        assert_eq!(h.crc32_p, crc32_register(payload));
        let mut header = data[..HEADER_LEN].to_vec();
        header[OFF_CRC32_H..OFF_CRC32_H + 4].fill(0);
        assert_eq!(h.crc32_h, crc32_register(&header));
    }

    #[test]
    fn a_damaged_payload_fails_the_image_crc() {
        let mut data = image(b"payload for the CRC check");
        let stored = Hdr1Header::parse(&data).expect("valid image").crc32_p;
        data[HEADER_LEN + 3] ^= 0x01;
        let computed = crc32_register(&data[HEADER_LEN..]);
        assert_eq!(
            Hdr1Header::parse(&data),
            Err(Hdr1Error::PayloadCrcMismatch { stored, computed })
        );
    }

    #[test]
    fn a_damaged_header_fails_the_header_crc() {
        let mut data = image(b"payload for the CRC check");
        let stored = Hdr1Header::parse(&data).expect("valid image").crc32_h;
        data[OFF_SW_VERSION_INT] ^= 0x01;
        let computed = header_crc(&data);
        assert_eq!(
            Hdr1Header::parse(&data),
            Err(Hdr1Error::HeaderCrcMismatch { stored, computed })
        );
    }

    #[test]
    fn wrong_magic_and_short_buffers_are_refused() {
        let data = image(b"payload");
        assert!(is_hdr1(&data));
        assert!(is_hdr1(&data[..4]));
        assert!(!is_hdr1(b"HDR"));
        let mut other = data.clone();
        other[3] = b'0';
        assert_eq!(Hdr1Header::parse(&other), Err(Hdr1Error::BadMagic));
        assert_eq!(
            Hdr1Header::parse(&data[..HEADER_LEN - 1]),
            Err(Hdr1Error::TooShort)
        );
    }

    #[test]
    fn the_stored_length_words_are_not_read() {
        // Bytes at the HDR0 length offsets describe the stock payload the
        // header was copied from, not this one: whatever they hold, the
        // payload is the rest of the file.
        let mut tpl = template();
        tpl[4..8].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        tpl[8..12].copy_from_slice(&0x0000_0001u32.to_le_bytes());
        tpl[80..84].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        let payload = b"payload that is not 4 GiB";
        let mut hdr = [0u8; HEADER_LEN];
        patch_crcs(&tpl, payload, &mut hdr).expect("template");
        let mut data = Vec::new();
        data.extend_from_slice(&hdr);
        data.extend_from_slice(payload);
        let h = Hdr1Header::parse(&data).expect("valid image");
        assert_eq!(h.len_p, payload.len());
        assert_eq!(h.len_t, data.len());
    }

    #[test]
    fn patch_crcs_rewrites_only_the_two_crc_fields() {
        let mut tpl = template();
        // opaque bytes everywhere the recipe does not pin (the magic stays)
        for (i, b) in tpl.iter_mut().enumerate().skip(4) {
            *b ^= (i as u8).wrapping_mul(37);
        }
        let payload = b"a new payload";
        let mut hdr = [0u8; HEADER_LEN];
        patch_crcs(&tpl, payload, &mut hdr).expect("template");
        for i in 0..HEADER_LEN {
            let is_crc = (OFF_CRC32_P..OFF_CRC32_P + 4).contains(&i)
                || (OFF_CRC32_H..OFF_CRC32_H + 4).contains(&i);
            assert_eq!(hdr[i] == tpl[i], !is_crc, "byte {i}");
        }
        let mut data = Vec::new();
        data.extend_from_slice(&hdr);
        data.extend_from_slice(payload);
        let h = Hdr1Header::parse(&data).expect("patched image verifies");
        let tpl_modelid = u32::from_be_bytes(tpl[OFF_MODELID..OFF_MODELID + 4].try_into().unwrap());
        assert_eq!(h.modelid, tpl_modelid);
    }

    #[test]
    fn patch_crcs_refuses_a_foreign_template() {
        let mut out = [0u8; HEADER_LEN];
        let mut tpl = template();
        tpl[3] = b'2';
        assert_eq!(
            patch_crcs(&tpl, b"p", &mut out),
            Err(Hdr1Error::TemplateUnusable("not an HDR1 header"))
        );
        assert_eq!(
            patch_crcs(&template()[..100], b"p", &mut out),
            Err(Hdr1Error::TemplateUnusable("shorter than 380 bytes"))
        );
    }
}
