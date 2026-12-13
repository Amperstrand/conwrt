//! `HDR0` (zytrx) firmware image header used by Zyxel MT7621A devices.
//!
//! The format is implemented by the OpenWrt `firmware-utils` `zytrx` tool
//! (Bjørn Mork, 2021, GPL-2.0-only, based on `add_header.c`). Images in
//! this format are what the zycast bootloader receiver writes to its
//! Kernel/Kernel2 partitions ("ras" image type) and what the OEM web UI
//! accepts for upgrades.
//!
//! ## Layout (380 bytes, all integers big endian)
//!
//! | offset | size | field          | notes                                   |
//! |--------|------|----------------|-----------------------------------------|
//! | 0      | 4    | magic          | bytes `30 52 44 48` ("HDR0" reversed)   |
//! | 4      | 4    | len_h          | header length = 380                     |
//! | 8      | 4    | len_t          | total file length = 380 + payload        |
//! | 12     | 4    | crc32_p        | CRC-32 (vendor variant) of the payload  |
//! | 16     | 32   | verInt         | `"5.0.0.0\n"` zero padded               |
//! | 48     | 32   | verExt         | `"\n"` zero padded                      |
//! | 80     | 4    | len_p          | payload length                          |
//! | 84     | 12   | pad1           | zero                                    |
//! | 96     | 164  | code           | `"3 6035 122 0\n"` zero padded          |
//! | 260    | 8    | chipid         | `"MT7621A"` zero padded                 |
//! | 268    | 16   | boardid       | e.g. `"NR7101"` zero padded             |
//! | 284    | 4    | modelid       | 4 BCD digits, e.g. `0x07010001`         |
//! | 288    | 8    | pad2           | zero                                   |
//! | 296    | 32   | swVersionInt   | e.g. `"1.00(ABUV.0)D0"`                 |
//! | 328    | 32   | swVersionExt   | identical to swVersionInt              |
//! | 360    | 4    | pad4           | zero                                   |
//! | 364    | 4    | kernelChksum  | dummy `0x12345678` (reported, unchecked)|
//! | 368    | 4    | pad5           | zero                                   |
//! | 372    | 4    | crc32_h        | CRC-32 of the 380 header bytes (see below)|
//! | 376    | 4    | pad6           | zero                                   |
//!
//! ## CRC variant (important)
//!
//! The polynomial is the standard reflected CRC-32 (`0xEDB88320`), register
//! initialised to `0xFFFFFFFF`, no reflection of input/output — identical
//! to zlib's `crc32()`. **However** the stored value is the register
//! *without* the usual final XOR: the C tool computes `crc32buf()` (which
//! already returns `~register`) and then stores `htonl(~crc)`, inverting a
//! second time. The byte-exact stored value is therefore the raw register
//! value. See [`crc32_register`] and the oracle tests that pin this
//! behaviour to the compiled reference tool.
//!
//! `crc32_h` is computed over the full 380 header bytes with the
//! `crc32_h` field itself still zero.
//!
//! Parsed string fields borrow from the input buffer so this module stays
//! usable from `no_std` without an allocator.

use core::fmt;

/// Header magic as stored on disk: the ASCII string "HDR0" byte-reversed
/// (`30 52 44 48`).
pub const MAGIC: [u8; 4] = [0x30, 0x52, 0x44, 0x48];
/// Fixed header length.
pub const HEADER_LEN: usize = 380;
/// Field offsets in the header.
pub const OFF_LEN_H: usize = 4;
/// Offset of `len_t`.
pub const OFF_LEN_T: usize = 8;
/// Offset of `crc32_p`.
pub const OFF_CRC32_P: usize = 12;
/// Offset of `verInt`.
pub const OFF_VER_INT: usize = 16;
/// Offset of `verExt`.
pub const OFF_VER_EXT: usize = 48;
/// Offset of `len_p`.
pub const OFF_LEN_P: usize = 80;
/// Offset of `code`.
pub const OFF_CODE: usize = 96;
/// Offset of `chipid`.
pub const OFF_CHIPID: usize = 260;
/// Offset of `boardid`.
pub const OFF_BOARDID: usize = 268;
/// Offset of `modelid`.
pub const OFF_MODELID: usize = 284;
/// Offset of `swVersionInt`.
pub const OFF_SW_VERSION_INT: usize = 296;
/// Offset of `swVersionExt`.
pub const OFF_SW_VERSION_EXT: usize = 328;
/// Offset of `kernelChksum`.
pub const OFF_KERNEL_CHKSUM: usize = 364;
/// Offset of `crc32_h`.
pub const OFF_CRC32_H: usize = 372;

/// Default values used by the reference tool for the opaque fields.
pub const DEFAULT_VER_INT: &[u8; 8] = b"5.0.0.0\n";
/// Default `verExt` filler.
pub const DEFAULT_VER_EXT: &[u8; 1] = b"\n";
/// Default `code` filler.
pub const DEFAULT_CODE: &[u8; 13] = b"3 6035 122 0\n";
/// Dummy kernel checksum emitted by the reference tool (never validated).
pub const DEFAULT_KERNEL_CHKSUM: u32 = 0x1234_5678;

/// Standard reflected CRC-32 register value (poly `0xEDB88320`, init
/// `0xFFFFFFFF`, input bytes processed LSB-first, **no final XOR**).
///
/// This matches the value the C tool stores in the image: `crc32buf()`
/// returns `~register`, and the caller stores `~crc32buf(...)` — the two
/// inversions cancel, leaving the raw register value on disk.
pub fn crc32_register(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

/// Trim a fixed-size field at the first NUL and decode it as UTF-8.
fn field_str(buf: &[u8]) -> Option<&str> {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..end]).ok()
}

/// A parsed `HDR0` image header. String fields borrow from the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZytrxHeader<'a> {
    /// Total file length (header + payload).
    pub len_t: u32,
    /// Payload length.
    pub len_p: u32,
    /// Stored payload CRC-32 (vendor variant).
    pub crc32_p: u32,
    /// `verInt` field, decoded.
    pub ver_int: Option<&'a str>,
    /// `verExt` field, decoded.
    pub ver_ext: Option<&'a str>,
    /// Opaque `code` field, decoded.
    pub code: Option<&'a str>,
    /// Chip ID string, e.g. `"MT7621A"`.
    pub chipid: Option<&'a str>,
    /// Board ID string, e.g. `"NR7101"`.
    pub boardid: Option<&'a str>,
    /// 4-BCD-digit model id, e.g. `0x07010001` for the NR7101.
    pub modelid: u32,
    /// `swVersionInt` string.
    pub sw_version_int: Option<&'a str>,
    /// `swVersionExt` string.
    pub sw_version_ext: Option<&'a str>,
    /// Dummy kernel checksum.
    pub kernel_chksum: u32,
    /// Stored header CRC-32 (vendor variant, over the header with this
    /// field zeroed).
    pub crc32_h: u32,
}

/// Errors from parsing or validating a `HDR0` image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZytrxError {
    /// Not enough bytes for the fixed header.
    TooShort,
    /// Magic bytes mismatch (not a zytrx image).
    BadMagic,
    /// `len_h` is not 380.
    BadHeaderLength(u32),
    /// `len_t != 380 + len_p` or `len_p` disagrees with the buffer size.
    LengthInconsistent {
        /// Header-declared total length.
        len_t: u32,
        /// Header-declared payload length.
        len_p: u32,
        /// Actual buffer length.
        actual: usize,
    },
    /// Payload CRC mismatch.
    PayloadCrcMismatch {
        /// Stored CRC-32 value.
        stored: u32,
        /// Recomputed CRC-32 value.
        computed: u32,
    },
    /// Header CRC mismatch.
    HeaderCrcMismatch {
        /// Stored CRC-32 value.
        stored: u32,
        /// Recomputed CRC-32 value.
        computed: u32,
    },
}

impl fmt::Display for ZytrxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(f, "shorter than the {} byte header", HEADER_LEN),
            Self::BadMagic => write!(f, "bad magic (expected {:02x?})", MAGIC),
            Self::BadHeaderLength(n) => {
                write!(f, "header length field is {}, expected {}", n, HEADER_LEN)
            }
            Self::LengthInconsistent {
                len_t,
                len_p,
                actual,
            } => write!(
                f,
                "length fields inconsistent: len_t={}, len_p={}, actual {} bytes",
                len_t, len_p, actual
            ),
            Self::PayloadCrcMismatch { stored, computed } => {
                write!(
                    f,
                    "payload CRC mismatch: stored {:#010x}, computed {:#010x}",
                    stored, computed
                )
            }
            Self::HeaderCrcMismatch { stored, computed } => {
                write!(
                    f,
                    "header CRC mismatch: stored {:#010x}, computed {:#010x}",
                    stored, computed
                )
            }
        }
    }
}

fn be32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

impl<'a> ZytrxHeader<'a> {
    /// Parse and fully validate a `HDR0` image (header + payload).
    pub fn parse(image: &'a [u8]) -> Result<Self, ZytrxError> {
        if image.len() < HEADER_LEN {
            return Err(ZytrxError::TooShort);
        }
        if image[0..4] != MAGIC {
            return Err(ZytrxError::BadMagic);
        }
        let len_h = be32(image, OFF_LEN_H);
        if len_h as usize != HEADER_LEN {
            return Err(ZytrxError::BadHeaderLength(len_h));
        }
        let len_t = be32(image, OFF_LEN_T);
        let len_p = be32(image, OFF_LEN_P);
        if len_t as usize != HEADER_LEN + len_p as usize
            || image.len() != HEADER_LEN + len_p as usize
        {
            return Err(ZytrxError::LengthInconsistent {
                len_t,
                len_p,
                actual: image.len(),
            });
        }
        let crc32_p = be32(image, OFF_CRC32_P);
        let computed_p = crc32_register(&image[HEADER_LEN..]);
        if crc32_p != computed_p {
            return Err(ZytrxError::PayloadCrcMismatch {
                stored: crc32_p,
                computed: computed_p,
            });
        }
        let crc32_h = be32(image, OFF_CRC32_H);
        // The header CRC is computed with the crc32_h field itself zeroed
        // (the C tool computes it before assigning the field).
        let mut hdr_scratch = [0u8; HEADER_LEN];
        hdr_scratch.copy_from_slice(&image[..HEADER_LEN]);
        hdr_scratch[OFF_CRC32_H..OFF_CRC32_H + 4].fill(0);
        let computed_h = crc32_register(&hdr_scratch);
        if crc32_h != computed_h {
            return Err(ZytrxError::HeaderCrcMismatch {
                stored: crc32_h,
                computed: computed_h,
            });
        }
        Ok(Self::from_fields(image))
    }

    /// Parse the header fields without CRC or length validation.
    /// Useful for triage of damaged images.
    pub fn parse_lenient(image: &'a [u8]) -> Result<Self, ZytrxError> {
        if image.len() < HEADER_LEN {
            return Err(ZytrxError::TooShort);
        }
        if image[0..4] != MAGIC {
            return Err(ZytrxError::BadMagic);
        }
        Ok(Self::from_fields(image))
    }

    fn from_fields(image: &'a [u8]) -> Self {
        Self {
            len_t: be32(image, OFF_LEN_T),
            len_p: be32(image, OFF_LEN_P),
            crc32_p: be32(image, OFF_CRC32_P),
            ver_int: field_str(&image[OFF_VER_INT..OFF_VER_EXT]),
            ver_ext: field_str(&image[OFF_VER_EXT..OFF_LEN_P]),
            code: field_str(&image[OFF_CODE..OFF_CHIPID]),
            chipid: field_str(&image[OFF_CHIPID..OFF_BOARDID]),
            boardid: field_str(&image[OFF_BOARDID..OFF_MODELID]),
            modelid: be32(image, OFF_MODELID),
            sw_version_int: field_str(&image[OFF_SW_VERSION_INT..OFF_SW_VERSION_EXT]),
            sw_version_ext: field_str(&image[OFF_SW_VERSION_EXT..OFF_KERNEL_CHKSUM]),
            kernel_chksum: be32(image, OFF_KERNEL_CHKSUM),
            crc32_h: be32(image, OFF_CRC32_H),
        }
    }

    /// Serialize a header for `payload` into `out`, computing both CRC
    /// fields exactly like the reference tool.
    ///
    /// Byte-compatible with `zytrx` for the fields the C tool sets (pinned
    /// by the oracle test `zytrx_builder_matches_c_reference`).
    pub fn build(
        payload: &[u8],
        boardid: &str,
        chipid: &str,
        modelid: u32,
        version: &str,
        out: &mut [u8; HEADER_LEN],
    ) {
        out.fill(0);
        out[0..4].copy_from_slice(&MAGIC);
        out[OFF_LEN_H..OFF_LEN_H + 4].copy_from_slice(&(HEADER_LEN as u32).to_be_bytes());
        out[OFF_LEN_T..OFF_LEN_T + 4]
            .copy_from_slice(&((HEADER_LEN + payload.len()) as u32).to_be_bytes());
        out[OFF_LEN_P..OFF_LEN_P + 4].copy_from_slice(&(payload.len() as u32).to_be_bytes());

        out[OFF_VER_INT..OFF_VER_INT + DEFAULT_VER_INT.len()].copy_from_slice(DEFAULT_VER_INT);
        out[OFF_VER_EXT..OFF_VER_EXT + DEFAULT_VER_EXT.len()].copy_from_slice(DEFAULT_VER_EXT);
        out[OFF_CODE..OFF_CODE + DEFAULT_CODE.len()].copy_from_slice(DEFAULT_CODE);
        out[OFF_KERNEL_CHKSUM..OFF_KERNEL_CHKSUM + 4]
            .copy_from_slice(&DEFAULT_KERNEL_CHKSUM.to_be_bytes());

        let chip = chipid.as_bytes();
        let chip_len = core::cmp::min(chip.len(), OFF_BOARDID - OFF_CHIPID);
        out[OFF_CHIPID..OFF_CHIPID + chip_len].copy_from_slice(&chip[..chip_len]);

        let board = boardid.as_bytes();
        let board_len = core::cmp::min(board.len(), OFF_MODELID - OFF_BOARDID);
        out[OFF_BOARDID..OFF_BOARDID + board_len].copy_from_slice(&board[..board_len]);

        out[OFF_MODELID..OFF_MODELID + 4].copy_from_slice(&modelid.to_be_bytes());

        let ver = version.as_bytes();
        let ver_len = core::cmp::min(ver.len(), OFF_KERNEL_CHKSUM - OFF_SW_VERSION_INT);
        out[OFF_SW_VERSION_INT..OFF_SW_VERSION_INT + ver_len].copy_from_slice(&ver[..ver_len]);
        out[OFF_SW_VERSION_EXT..OFF_SW_VERSION_EXT + ver_len].copy_from_slice(&ver[..ver_len]);

        // Payload CRC (register value, no final xor — the C tool's double
        // inversion cancels out).
        let pc = crc32_register(payload);
        out[OFF_CRC32_P..OFF_CRC32_P + 4].copy_from_slice(&pc.to_be_bytes());
        // Header CRC over all 380 bytes with the crc32_h field still zero.
        let hc = crc32_register(out);
        out[OFF_CRC32_H..OFF_CRC32_H + 4].copy_from_slice(&hc.to_be_bytes());
    }
}

/// Quick check whether a buffer starts with the `HDR0` magic.
pub const fn is_zytrx(image: &[u8]) -> bool {
    image.len() >= 4
        && image[0] == MAGIC[0]
        && image[1] == MAGIC[1]
        && image[2] == MAGIC[2]
        && image[3] == MAGIC[3]
}

/// uImage magic (big endian `0x27051956`), the usual payload of a "ras" image.
pub const UIMAGE_MAGIC: [u8; 4] = [0x27, 0x05, 0x19, 0x56];

/// Quick check whether a buffer starts with a uImage header.
pub const fn is_uimage(image: &[u8]) -> bool {
    image.len() >= 4
        && image[0] == UIMAGE_MAGIC[0]
        && image[1] == UIMAGE_MAGIC[1]
        && image[2] == UIMAGE_MAGIC[2]
        && image[3] == UIMAGE_MAGIC[3]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_then_parse_roundtrips() {
        let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let mut hdr = [0u8; HEADER_LEN];
        ZytrxHeader::build(
            &payload,
            "NR7101",
            "MT7621A",
            0x0701_0001,
            "1.00(ABUV.0)D0",
            &mut hdr,
        );
        let mut image = Vec::new();
        image.extend_from_slice(&hdr);
        image.extend_from_slice(&payload);
        let h = ZytrxHeader::parse(&image).expect("roundtrip parse");
        assert_eq!(h.boardid, Some("NR7101"));
        assert_eq!(h.chipid, Some("MT7621A"));
        assert_eq!(h.modelid, 0x0701_0001);
        assert_eq!(h.sw_version_int, Some("1.00(ABUV.0)D0"));
        assert_eq!(h.len_p as usize, payload.len());
        assert_eq!(h.len_t as usize, HEADER_LEN + payload.len());
    }

    #[test]
    fn crc_register_matches_zlib_semantics() {
        // "123456789" with standard CRC-32 = 0xCBF43926 (after final xor).
        // Our register value is the pre-xor complement: !0xCBF43926.
        let r = crc32_register(b"123456789");
        assert_eq!(r, !0xCBF4_3926);
    }

    #[test]
    fn corruption_is_detected() {
        let payload = vec![0x5Au8; 2048];
        let mut hdr = [0u8; HEADER_LEN];
        ZytrxHeader::build(&payload, "NR7101", "MT7621A", 0x0701_0001, "v", &mut hdr);
        let mut image = Vec::new();
        image.extend_from_slice(&hdr);
        image.extend_from_slice(&payload);
        let mut bad = image.clone();
        bad[HEADER_LEN + 100] ^= 0x01;
        assert!(matches!(
            ZytrxHeader::parse(&bad),
            Err(ZytrxError::PayloadCrcMismatch { .. })
        ));
        let mut bad2 = image.clone();
        bad2[300] ^= 0x80;
        assert!(matches!(
            ZytrxHeader::parse(&bad2),
            Err(ZytrxError::HeaderCrcMismatch { .. })
        ));
    }

    #[test]
    fn magic_detectors() {
        assert!(is_zytrx(&[0x30, 0x52, 0x44, 0x48, 0]));
        assert!(is_uimage(&[0x27, 0x05, 0x19, 0x56, 0]));
        assert!(!is_zytrx(&[0, 0, 0, 0]));
    }
}
