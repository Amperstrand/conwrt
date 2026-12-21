//! `HDR2` firmware image header: the second ZyXEL container generation.
//!
//! Used by the EcoNet (EN75xx) models such as the NR7102. It shares the field
//! offsets of the `HDR0` header in [`crate::zytrx`] for the common fields, with
//! three differences: every integer is **little endian**, the header is
//! **656 bytes** (0x290) instead of 380, and the last 276 bytes
//! `[0x17c, 0x290)` are an RSA signature block (zeros in every stock image
//! read so far).
//!
//! ## Layout (656 bytes, integers little endian)
//!
//! | offset | size | field          | notes                                        |
//! |--------|------|----------------|----------------------------------------------|
//! | 0      | 4    | magic          | bytes `48 44 52 32` ("HDR2")                  |
//! | 4      | 4    | len_h          | header length = 656                          |
//! | 8      | 4    | len_t          | total image length; the receivers use this   |
//! | 12     | 4    | crc32_p        | raw CRC register of `[0x290, len_t)`         |
//! | 16     | 32   | verInt         |                                              |
//! | 48     | 32   | verExt         |                                              |
//! | 80     | 4    | len_p          | read by neither receiver                     |
//! | 96     | 164  | code           |                                              |
//! | 128    | 4    | load address   | where the kernel is decompressed to          |
//! | 132    | 4    | fw_encrypt     |                                              |
//! | 136    | 4    | tail length    | length of the base64 tail after the payload  |
//! | 260    | 8    | chipid         | e.g. `"en7565"`                              |
//! | 268    | 16   | boardid        | e.g. `"NR7102"`                              |
//! | 284    | 4    | modelid        | 4 BCD digits in digit order, e.g. `07 01 00 02` |
//! | 292    | 4    | upgrade counter|                                              |
//! | 296    | 32   | swVersionInt   |                                              |
//! | 328    | 36   | swVersionExt   |                                              |
//! | 364    | 4    | kernelChksum   | read by neither receiver                     |
//! | 372    | 4    | crc32_h        | raw CRC register of the header with this field zeroed |
//! | 380    | 276  | signature      | RSA block; zeros in the stock images         |
//!
//! ## CRC variant
//!
//! Both CRC fields hold the raw register value of the reflected CRC-32, as in
//! [`crate::zytrx`]: see [`crc32_register`]. The image CRC covers exactly
//! `[0x290, len_t)`, the same range both NR7102 receivers check.
//!
//! ## What the receivers check
//!
//! | receiver | checks |
//! |----------|--------|
//! | stock userspace daemon (the multicast receiver) | magic, the header CRC over the 656 bytes, the image CRC over `[0x290, end of file)`, the model digits |
//! | bootloader boot path | magic, `len_t` ≥ 0x290, the image CRC over `[0x290, len_t)` |
//! | bootloader console and multicast client | none of this header: it accepts a 380- or 256-byte big-endian header only |
//!
//! [`check`] evaluates exactly these gates. Nothing here decodes LZMA or
//! verifies a signature.
//!
//! ## Building
//!
//! The header carries fields this module does not model, so there is no
//! from-scratch builder. [`Hdr2Header::build_from_template`] starts from a
//! header that itself verifies and changes only the lengths, the CRCs, the
//! model id and the version strings.

use core::fmt;

use crate::zytrx::crc32_register;

/// Header magic as stored on disk: the ASCII string "HDR2".
pub const MAGIC: [u8; 4] = [0x48, 0x44, 0x52, 0x32];
/// The magic as a little-endian u32, the way the receivers compare it.
pub const MAGIC_LE: u32 = 0x3252_4448;
/// Fixed header length (0x290).
pub const HEADER_LEN: usize = 656;
/// Offset of `len_h`.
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
pub const OFF_LEN_P: usize = 0x50;
/// Offset of `code`.
pub const OFF_CODE: usize = 0x60;
/// Offset of the kernel load address.
pub const OFF_LOAD_ADDR: usize = 0x80;
/// Offset of `fw_encrypt`.
pub const OFF_FW_ENCRYPT: usize = 0x84;
/// Offset of the base64 tail length.
pub const OFF_TAIL_LEN: usize = 0x88;
/// Offset of `chipid`.
pub const OFF_CHIPID: usize = 0x104;
/// Offset of `boardid`.
pub const OFF_BOARDID: usize = 0x10c;
/// Offset of `modelid`.
pub const OFF_MODELID: usize = 0x11c;
/// Offset of the upgrade counter.
pub const OFF_UPGRADE_COUNTER: usize = 0x124;
/// Offset of `swVersionInt`.
pub const OFF_SW_VERSION_INT: usize = 0x128;
/// Offset of `swVersionExt`.
pub const OFF_SW_VERSION_EXT: usize = 0x148;
/// Offset of `kernelChksum`.
pub const OFF_KERNEL_CHKSUM: usize = 0x16c;
/// Offset of `crc32_h`.
pub const OFF_CRC32_H: usize = 0x174;
/// Offset of the RSA signature block.
pub const OFF_SIGNATURE: usize = 0x17c;
/// Length of the RSA signature block.
pub const SIGNATURE_LEN: usize = HEADER_LEN - OFF_SIGNATURE;

/// Errors from parsing, validating or building an `HDR2` image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hdr2Error {
    /// Not enough bytes for the fixed header.
    TooShort,
    /// Magic bytes mismatch (not an `HDR2` image).
    BadMagic,
    /// `len_h` is not 656.
    BadHeaderLength(u32),
    /// `len_t` disagrees with the buffer size.
    LengthInconsistent {
        /// Header-declared total length.
        len_t: u32,
        /// Actual buffer length.
        actual: usize,
    },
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
    /// A build template is not a header that verifies by itself.
    TemplateUnusable(&'static str),
}

impl fmt::Display for Hdr2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(f, "shorter than the {} byte header", HEADER_LEN),
            Self::BadMagic => write!(f, "bad magic (expected {:02x?})", MAGIC),
            Self::BadHeaderLength(n) => {
                write!(f, "header length field is {}, expected {}", n, HEADER_LEN)
            }
            Self::LengthInconsistent { len_t, actual } => write!(
                f,
                "length fields inconsistent: len_t={}, actual {} bytes",
                len_t, actual
            ),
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

/// Quick check whether a buffer starts with the `HDR2` magic.
pub const fn is_hdr2(image: &[u8]) -> bool {
    image.len() >= 4
        && image[0] == MAGIC[0]
        && image[1] == MAGIC[1]
        && image[2] == MAGIC[2]
        && image[3] == MAGIC[3]
}

/// The raw CRC register of the header with the `crc32_h` field zeroed: the
/// value both receivers compare `crc32_h` against.
pub fn header_crc(header: &[u8]) -> u32 {
    let mut scratch = [0u8; HEADER_LEN];
    scratch.copy_from_slice(&header[..HEADER_LEN]);
    scratch[OFF_CRC32_H..OFF_CRC32_H + 4].fill(0);
    crc32_register(&scratch)
}

/// The model id as the four bytes on disk, most significant digit first.
pub const fn modelid_bytes(modelid: u32) -> [u8; 4] {
    modelid.to_be_bytes()
}

/// A parsed `HDR2` image header. String fields borrow from the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hdr2Header<'a> {
    /// Header length (`len_h`).
    pub len_h: u32,
    /// Total image length (`len_t`).
    pub len_t: u32,
    /// Stored image CRC.
    pub crc32_p: u32,
    /// `verInt` field, decoded.
    pub ver_int: Option<&'a str>,
    /// `verExt` field, decoded.
    pub ver_ext: Option<&'a str>,
    /// `len_p` (read by neither receiver).
    pub len_p: u32,
    /// Opaque `code` field, decoded.
    pub code: Option<&'a str>,
    /// Kernel load address (+0x80).
    pub load_addr: u32,
    /// `fw_encrypt`.
    pub fw_encrypt: u32,
    /// Base64 tail length.
    pub tail_len: u32,
    /// Chip ID string, e.g. `"en7565"`.
    pub chipid: Option<&'a str>,
    /// Board ID string, e.g. `"NR7102"`.
    pub boardid: Option<&'a str>,
    /// 4-BCD-digit model id in digit order, e.g. `0x0701_0002` for the NR7102.
    pub modelid: u32,
    /// Upgrade counter.
    pub upgrade_counter: u32,
    /// `swVersionInt` string.
    pub sw_version_int: Option<&'a str>,
    /// `swVersionExt` string.
    pub sw_version_ext: Option<&'a str>,
    /// `kernelChksum` (read by neither receiver).
    pub kernel_chksum: u32,
    /// Stored header CRC.
    pub crc32_h: u32,
    /// The RSA signature block `[0x17c, 0x290)`.
    pub signature: &'a [u8],
}

impl<'a> Hdr2Header<'a> {
    /// Parse and fully validate an `HDR2` image: header length, `len_t`
    /// equal to the buffer length, and both CRCs.
    pub fn parse(image: &'a [u8]) -> Result<Self, Hdr2Error> {
        if image.len() < HEADER_LEN {
            return Err(Hdr2Error::TooShort);
        }
        if !is_hdr2(image) {
            return Err(Hdr2Error::BadMagic);
        }
        let len_h = le32(image, OFF_LEN_H);
        if len_h as usize != HEADER_LEN {
            return Err(Hdr2Error::BadHeaderLength(len_h));
        }
        let len_t = le32(image, OFF_LEN_T);
        if len_t as usize != image.len() {
            return Err(Hdr2Error::LengthInconsistent {
                len_t,
                actual: image.len(),
            });
        }
        let crc32_p = le32(image, OFF_CRC32_P);
        let computed_p = crc32_register(&image[HEADER_LEN..]);
        if crc32_p != computed_p {
            return Err(Hdr2Error::PayloadCrcMismatch {
                stored: crc32_p,
                computed: computed_p,
            });
        }
        let crc32_h = le32(image, OFF_CRC32_H);
        let computed_h = header_crc(image);
        if crc32_h != computed_h {
            return Err(Hdr2Error::HeaderCrcMismatch {
                stored: crc32_h,
                computed: computed_h,
            });
        }
        Ok(Self::from_fields(image))
    }

    /// Parse the header fields without CRC or length validation. Useful for
    /// triage of damaged images and of partition dumps, which carry padding
    /// and old bytes after `len_t`.
    pub fn parse_lenient(image: &'a [u8]) -> Result<Self, Hdr2Error> {
        if image.len() < HEADER_LEN {
            return Err(Hdr2Error::TooShort);
        }
        if !is_hdr2(image) {
            return Err(Hdr2Error::BadMagic);
        }
        Ok(Self::from_fields(image))
    }

    fn from_fields(image: &'a [u8]) -> Self {
        Self {
            len_h: le32(image, OFF_LEN_H),
            len_t: le32(image, OFF_LEN_T),
            crc32_p: le32(image, OFF_CRC32_P),
            ver_int: field_str(&image[OFF_VER_INT..OFF_VER_EXT]),
            ver_ext: field_str(&image[OFF_VER_EXT..OFF_LEN_P]),
            len_p: le32(image, OFF_LEN_P),
            code: field_str(&image[OFF_CODE..OFF_CHIPID]),
            load_addr: le32(image, OFF_LOAD_ADDR),
            fw_encrypt: le32(image, OFF_FW_ENCRYPT),
            tail_len: le32(image, OFF_TAIL_LEN),
            chipid: field_str(&image[OFF_CHIPID..OFF_BOARDID]),
            boardid: field_str(&image[OFF_BOARDID..OFF_MODELID]),
            modelid: u32::from_be_bytes([
                image[OFF_MODELID],
                image[OFF_MODELID + 1],
                image[OFF_MODELID + 2],
                image[OFF_MODELID + 3],
            ]),
            upgrade_counter: le32(image, OFF_UPGRADE_COUNTER),
            sw_version_int: field_str(&image[OFF_SW_VERSION_INT..OFF_SW_VERSION_EXT]),
            sw_version_ext: field_str(&image[OFF_SW_VERSION_EXT..OFF_KERNEL_CHKSUM]),
            kernel_chksum: le32(image, OFF_KERNEL_CHKSUM),
            crc32_h: le32(image, OFF_CRC32_H),
            signature: &image[OFF_SIGNATURE..HEADER_LEN],
        }
    }

    /// Serialize a header for `payload` into `out`, starting from
    /// `template`: the first 656 bytes of a stock image, which must verify
    /// by itself and must not be the header of an encrypted image (the
    /// payload here is plain). Only the lengths, both CRCs, the model id
    /// and the version strings are set; the signature block and the tail
    /// length are zeroed; every other field is the template's.
    pub fn build_from_template(
        template: &[u8],
        payload: &[u8],
        modelid: u32,
        version: &str,
        out: &mut [u8; HEADER_LEN],
    ) -> Result<(), Hdr2Error> {
        if template.len() < HEADER_LEN {
            return Err(Hdr2Error::TemplateUnusable("shorter than 656 bytes"));
        }
        if !is_hdr2(template) {
            return Err(Hdr2Error::TemplateUnusable("not an HDR2 header"));
        }
        if le32(template, OFF_LEN_H) as usize != HEADER_LEN {
            return Err(Hdr2Error::TemplateUnusable("len_h is not 656"));
        }
        if le32(template, OFF_CRC32_H) != header_crc(template) {
            return Err(Hdr2Error::TemplateUnusable(
                "its header CRC does not verify",
            ));
        }
        if le32(template, OFF_FW_ENCRYPT) != 0 {
            return Err(Hdr2Error::TemplateUnusable(
                "it is the header of an encrypted image",
            ));
        }
        if payload.len() > u32::MAX as usize - HEADER_LEN {
            return Err(Hdr2Error::TemplateUnusable("payload too long"));
        }
        out.copy_from_slice(&template[..HEADER_LEN]);
        put_le32(out, OFF_LEN_H, HEADER_LEN as u32);
        put_le32(out, OFF_LEN_T, (HEADER_LEN + payload.len()) as u32);
        put_le32(out, OFF_LEN_P, payload.len() as u32);
        out[OFF_MODELID..OFF_MODELID + 4].copy_from_slice(&modelid_bytes(modelid));

        let ver = version.as_bytes();
        let ver_len = core::cmp::min(ver.len(), OFF_SW_VERSION_EXT - OFF_SW_VERSION_INT);
        out[OFF_SW_VERSION_INT..OFF_SW_VERSION_EXT].fill(0);
        out[OFF_SW_VERSION_EXT..OFF_KERNEL_CHKSUM].fill(0);
        out[OFF_SW_VERSION_INT..OFF_SW_VERSION_INT + ver_len].copy_from_slice(&ver[..ver_len]);
        out[OFF_SW_VERSION_EXT..OFF_SW_VERSION_EXT + ver_len].copy_from_slice(&ver[..ver_len]);

        put_le32(out, OFF_TAIL_LEN, 0);
        out[OFF_SIGNATURE..HEADER_LEN].fill(0);

        put_le32(out, OFF_CRC32_P, crc32_register(payload));
        let crc_h = header_crc(out);
        put_le32(out, OFF_CRC32_H, crc_h);
        Ok(())
    }
}

/// The 13-byte header of an LZMA-alone stream, as the payload of every
/// stock `HDR2` image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzmaHeader {
    /// The properties byte.
    pub props: u8,
    /// Dictionary size.
    pub dict_size: u32,
    /// Uncompressed size, when the stream states it (all `0xFF` = unknown).
    pub uncompressed_size: Option<u64>,
}

/// Parse the LZMA-alone header at the start of `payload`. `None` when there
/// are fewer than 13 bytes or the properties byte is out of range.
pub fn lzma_header(payload: &[u8]) -> Option<LzmaHeader> {
    if payload.len() < 13 || payload[0] > 224 {
        return None;
    }
    let dict_size = le32(payload, 1);
    let mut size = [0u8; 8];
    size.copy_from_slice(&payload[5..13]);
    let raw = u64::from_le_bytes(size);
    Some(LzmaHeader {
        props: payload[0],
        dict_size,
        uncompressed_size: if raw == u64::MAX { None } else { Some(raw) },
    })
}

/// One receiver gate that an image failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// Shorter than the 656-byte header.
    TooShort {
        /// Actual length.
        len: usize,
    },
    /// The first four bytes are not `HDR2`.
    BadMagic {
        /// The first four bytes, zero padded.
        found: [u8; 4],
    },
    /// `len_h` is not 656.
    BadHeaderLength {
        /// The value found.
        found: u32,
    },
    /// The header CRC does not verify (the daemon rejects this).
    HeaderCrc {
        /// Stored value.
        stored: u32,
        /// Recomputed value.
        computed: u32,
    },
    /// The image CRC over `[0x290, len_t)` does not verify (both reject this).
    ImageCrc {
        /// Stored value.
        stored: u32,
        /// Recomputed value.
        computed: u32,
    },
    /// `len_t` is below 656 or beyond the end of the file (the bootloader
    /// reads past what was written).
    Truncated {
        /// Header-declared total length.
        len_t: u32,
        /// Actual length.
        len: usize,
    },
    /// The file is longer than `len_t`: the daemon computes its CRC to the
    /// end of the file and rejects it.
    NotToLength {
        /// Header-declared total length.
        len_t: u32,
        /// Actual length.
        len: usize,
    },
    /// The model digits are not the expected ones (the daemon rejects this
    /// silently).
    Model {
        /// Expected model id.
        expected: u32,
        /// The model id in the header.
        found: u32,
    },
    /// Larger than the partition the daemon writes it to.
    TooLargeForPartition {
        /// Header-declared total length.
        len_t: u32,
        /// Partition size.
        partition: u32,
    },
    /// The payload does not start with a usable LZMA-alone header.
    NoLzma,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len } => write!(
                f,
                "{} bytes, shorter than the {} byte header",
                len, HEADER_LEN
            ),
            Self::BadMagic { found } => write!(f, "magic {:02x?}, expected {:02x?}", found, MAGIC),
            Self::BadHeaderLength { found } => {
                write!(f, "len_h is {}, expected {}", found, HEADER_LEN)
            }
            Self::HeaderCrc { stored, computed } => write!(
                f,
                "header CRC stored {:#010x}, computed {:#010x}",
                stored, computed
            ),
            Self::ImageCrc { stored, computed } => write!(
                f,
                "image CRC stored {:#010x}, computed {:#010x}",
                stored, computed
            ),
            Self::Truncated { len_t, len } => {
                write!(f, "len_t {} but the file is {} bytes", len_t, len)
            }
            Self::NotToLength { len_t, len } => {
                write!(
                    f,
                    "len_t {} but the file is {} bytes: the daemon checks the CRC to the end of the file",
                    len_t, len
                )
            }
            Self::Model { expected, found } => write!(
                f,
                "model id {:02x?}, expected {:02x?}",
                modelid_bytes(*found),
                modelid_bytes(*expected)
            ),
            Self::TooLargeForPartition { len_t, partition } => {
                write!(f, "{} bytes, the partition holds {}", len_t, partition)
            }
            Self::NoLzma => write!(
                f,
                "the payload does not start with a usable LZMA-alone header"
            ),
        }
    }
}

/// The outcome of one receiver gate.
pub type Gate = Result<&'static str, Failure>;

/// The result of [`check`]: every gate, by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateReport {
    /// The first four bytes are `HDR2` (both receivers).
    pub magic: Gate,
    /// The header length field (reported; neither receiver tests it).
    pub header_len: Gate,
    /// The header CRC (the daemon).
    pub header_crc: Gate,
    /// The image CRC over `[0x290, len_t)` (both).
    pub image_crc: Gate,
    /// `len_t` equals the file length (the daemon checks its CRC to the end).
    pub length: Gate,
    /// The model digits (the daemon).
    pub model: Gate,
    /// The image fits the partition.
    pub partition: Gate,
    /// The payload starts with a usable LZMA-alone header.
    pub lzma: Gate,
}

impl GateReport {
    /// Every gate, in a fixed order, as `(name, outcome)`.
    pub fn gates(&self) -> [(&'static str, &Gate); 8] {
        [
            ("magic", &self.magic),
            ("header length", &self.header_len),
            ("header CRC", &self.header_crc),
            ("image CRC", &self.image_crc),
            ("file length", &self.length),
            ("model id", &self.model),
            ("partition size", &self.partition),
            ("LZMA header", &self.lzma),
        ]
    }

    /// Whether every gate passed.
    pub fn all_pass(&self) -> bool {
        self.gates().iter().all(|(_, g)| g.is_ok())
    }

    /// The first gate the stock userspace daemon checks that failed: it
    /// tests the magic, the header CRC, the image CRC to the end of the
    /// file, the model digits, and nothing else. `None` when the daemon
    /// would accept the file.
    pub fn daemon_refusal(&self) -> Option<&Failure> {
        [
            &self.magic,
            &self.header_crc,
            &self.image_crc,
            &self.length,
            &self.model,
        ]
        .into_iter()
        .find_map(|g| g.as_ref().err())
    }

    /// The first gate the bootloader's boot path checks that failed: it
    /// tests the magic and the image CRC over `[0x290, len_t)`. `None`
    /// when the boot path would accept the file.
    pub fn boot_refusal(&self) -> Option<&Failure> {
        [&self.magic, &self.image_crc]
            .into_iter()
            .find_map(|g| g.as_ref().err())
    }
}

/// Check an image against exactly what the two NR7102 receivers check.
///
/// `expected_model` is the model id in digit order (the profile's); `None`
/// skips the model gate. `partition_len` is the size of the partition the
/// daemon writes to; `None` skips that gate. Both are optional because the
/// image itself is checked the same way whatever they are.
pub fn check(image: &[u8], expected_model: Option<u32>, partition_len: Option<u32>) -> GateReport {
    let magic = if is_hdr2(image) {
        Ok("bytes 48 44 52 32")
    } else {
        let mut found = [0u8; 4];
        let n = core::cmp::min(4, image.len());
        found[..n].copy_from_slice(&image[..n]);
        Err(Failure::BadMagic { found })
    };
    if image.len() < HEADER_LEN {
        let short = Err(Failure::TooShort { len: image.len() });
        return GateReport {
            magic,
            header_len: short.clone(),
            header_crc: short.clone(),
            image_crc: short.clone(),
            length: short.clone(),
            model: short.clone(),
            partition: short.clone(),
            lzma: short,
        };
    }
    let h = Hdr2Header::from_fields(image);
    let header_len = if h.len_h as usize == HEADER_LEN {
        Ok("656")
    } else {
        Err(Failure::BadHeaderLength { found: h.len_h })
    };
    let header_crc = if h.crc32_h == header_crc(image) {
        Ok("matches over the 656-byte header")
    } else {
        Err(Failure::HeaderCrc {
            stored: h.crc32_h,
            computed: header_crc(image),
        })
    };
    let image_crc = if (h.len_t as usize) < HEADER_LEN || h.len_t as usize > image.len() {
        Err(Failure::Truncated {
            len_t: h.len_t,
            len: image.len(),
        })
    } else {
        let computed = crc32_register(&image[HEADER_LEN..h.len_t as usize]);
        if h.crc32_p == computed {
            Ok("matches over [0x290, len_t)")
        } else {
            Err(Failure::ImageCrc {
                stored: h.crc32_p,
                computed,
            })
        }
    };
    let length = if h.len_t as usize == image.len() {
        Ok("len_t equals the file length")
    } else {
        Err(Failure::NotToLength {
            len_t: h.len_t,
            len: image.len(),
        })
    };
    let model = match expected_model {
        Some(expected) if expected != h.modelid => Err(Failure::Model {
            expected,
            found: h.modelid,
        }),
        Some(_) => Ok("the expected digits"),
        None => Ok("not compared"),
    };
    let partition = match partition_len {
        Some(limit) if h.len_t > limit => Err(Failure::TooLargeForPartition {
            len_t: h.len_t,
            partition: limit,
        }),
        Some(_) => Ok("fits"),
        None => Ok("not compared"),
    };
    let lzma = if lzma_header(&image[HEADER_LEN..]).is_some() {
        Ok("parses")
    } else {
        Err(Failure::NoLzma)
    };
    GateReport {
        magic,
        header_len,
        header_crc,
        image_crc,
        length,
        model,
        partition,
        lzma,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NR7102: u32 = 0x0701_0002;

    /// A header shaped like the stock NR7102 one, self-consistent, so that
    /// it can serve as a build template.
    fn stock_like_header(modelid: u32, version: &str) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[0..4].copy_from_slice(&MAGIC);
        put_le32(&mut h, OFF_LEN_H, HEADER_LEN as u32);
        put_le32(&mut h, OFF_LEN_T, 0x010f_6531);
        h[OFF_VER_INT..OFF_VER_INT + 8].copy_from_slice(b"5.0.0.0\n");
        h[OFF_VER_EXT] = b'\n';
        h[OFF_CODE..OFF_CODE + 13].copy_from_slice(b"3 6035 122 0\n");
        put_le32(&mut h, OFF_LOAD_ADDR, 0x8000_2000);
        h[OFF_CHIPID..OFF_CHIPID + 6].copy_from_slice(b"en7565");
        h[OFF_BOARDID..OFF_BOARDID + 6].copy_from_slice(b"NR7102");
        h[OFF_MODELID..OFF_MODELID + 4].copy_from_slice(&modelid_bytes(modelid));
        let v = version.as_bytes();
        h[OFF_SW_VERSION_INT..OFF_SW_VERSION_INT + v.len()].copy_from_slice(v);
        put_le32(&mut h, OFF_KERNEL_CHKSUM, 0xdcd0_63bb);
        seal(&mut h);
        h
    }

    /// Something that starts with the 13-byte header of an LZMA-alone stream.
    fn lzma_like_payload(n: usize) -> Vec<u8> {
        let mut p = vec![0x5Au8; 13 + n];
        p[0] = 0x5d;
        p[1..5].copy_from_slice(&0x0080_0000u32.to_le_bytes());
        p
    }

    fn build_from(template: &[u8], payload: &[u8], modelid: u32, version: &str) -> Vec<u8> {
        let mut hdr = [0u8; HEADER_LEN];
        Hdr2Header::build_from_template(template, payload, modelid, version, &mut hdr)
            .expect("template build");
        let mut image = Vec::with_capacity(HEADER_LEN + payload.len());
        image.extend_from_slice(&hdr);
        image.extend_from_slice(payload);
        image
    }

    fn build(payload: &[u8], modelid: u32, version: &str) -> Vec<u8> {
        build_from(
            &stock_like_header(NR7102, "1.00(ABYD.2)C0"),
            payload,
            modelid,
            version,
        )
    }

    /// Write the header CRC of a test header into it.
    fn seal(h: &mut [u8]) {
        let crc = header_crc(h);
        put_le32(h, OFF_CRC32_H, crc);
    }

    /// The names of the gates that failed.
    fn failed(report: &GateReport) -> Vec<&'static str> {
        report
            .gates()
            .iter()
            .filter(|(_, g)| g.is_err())
            .map(|(n, _)| *n)
            .collect()
    }

    #[test]
    fn template_build_roundtrips_and_passes_every_gate() {
        let payload = lzma_like_payload(70_000);
        let image = build(&payload, NR7102, "9.99(ABYD.9)conwrt");
        let h = Hdr2Header::parse(&image).expect("roundtrip parse");
        assert_eq!(h.len_t as usize, image.len());
        assert_eq!(h.len_p as usize, payload.len());
        assert_eq!(h.modelid, NR7102);
        assert_eq!(h.sw_version_int, Some("9.99(ABYD.9)conwrt"));
        assert_eq!(h.sw_version_ext, Some("9.99(ABYD.9)conwrt"));
        let report = check(&image, Some(NR7102), Some(30 * 1024 * 1024));
        assert!(report.all_pass(), "{:?}", report);
    }

    #[test]
    fn build_keeps_the_opaque_fields_and_clears_the_signature() {
        let mut template = stock_like_header(NR7102, "1.00(ABYD.2)C0");
        template[OFF_SIGNATURE..HEADER_LEN].fill(0xA5);
        put_le32(&mut template, OFF_TAIL_LEN, 7);
        seal(&mut template);
        let image = build_from(&template, &lzma_like_payload(64), 0x0701_0009, "x");
        let h = Hdr2Header::parse(&image).expect("parse");
        assert_eq!(h.load_addr, 0x8000_2000);
        assert_eq!(h.chipid, Some("en7565"));
        assert_eq!(h.boardid, Some("NR7102"));
        assert_eq!(h.kernel_chksum, 0xdcd0_63bb);
        assert!(h.signature.iter().all(|&b| b == 0));
        assert_eq!(h.tail_len, 0);
        assert_eq!(h.modelid, 0x0701_0009);
        assert_eq!(h.sw_version_int, Some("x"));
    }

    #[test]
    fn a_template_that_does_not_verify_is_refused() {
        let mut hdr = [0u8; HEADER_LEN];
        let mut template = stock_like_header(NR7102, "v");
        template[OFF_CRC32_H] ^= 1;
        assert_eq!(
            Hdr2Header::build_from_template(&template, &[0; 32], NR7102, "v", &mut hdr),
            Err(Hdr2Error::TemplateUnusable(
                "its header CRC does not verify"
            ))
        );
        assert_eq!(
            Hdr2Header::build_from_template(&[0u8; 100], &[0; 32], NR7102, "v", &mut hdr),
            Err(Hdr2Error::TemplateUnusable("shorter than 656 bytes"))
        );
        let mut not_hdr2 = stock_like_header(NR7102, "v");
        not_hdr2[0] = 0x30;
        assert_eq!(
            Hdr2Header::build_from_template(&not_hdr2, &[0; 32], NR7102, "v", &mut hdr),
            Err(Hdr2Error::TemplateUnusable("not an HDR2 header"))
        );
        let mut encrypted = stock_like_header(NR7102, "v");
        put_le32(&mut encrypted, OFF_FW_ENCRYPT, 1);
        seal(&mut encrypted);
        assert_eq!(
            Hdr2Header::build_from_template(&encrypted, &[0; 32], NR7102, "v", &mut hdr),
            Err(Hdr2Error::TemplateUnusable(
                "it is the header of an encrypted image"
            ))
        );
    }

    #[test]
    fn each_defect_fails_exactly_its_own_gate() {
        let good = build(&lzma_like_payload(4_096), NR7102, "v");
        assert!(failed(&check(&good, Some(NR7102), None)).is_empty());

        let mut bad_payload = good.clone();
        bad_payload[HEADER_LEN + 10] ^= 0x01;
        assert_eq!(
            failed(&check(&bad_payload, Some(NR7102), None)),
            ["image CRC"]
        );

        let mut bad_header = good.clone();
        bad_header[0x100] ^= 0x01;
        assert_eq!(
            failed(&check(&bad_header, Some(NR7102), None)),
            ["header CRC"]
        );

        assert_eq!(failed(&check(&good, Some(0x0701_0001), None)), ["model id"]);
        assert!(check(&good, None, None).all_pass());

        // len_t beyond the end of the file: the bootloader would read past
        // what was written.
        let truncated = good[..good.len() - 3].to_vec();
        assert!(matches!(
            Hdr2Header::parse(&truncated),
            Err(Hdr2Error::LengthInconsistent { .. })
        ));
        assert_eq!(
            failed(&check(&truncated, Some(NR7102), None)),
            ["image CRC", "file length"]
        );

        // A partition dump: the image followed by whatever the partition
        // holds after it (0xFF up to an erase-block boundary, then old
        // bytes). The strict parser refuses it; the bootloader's own range
        // still verifies, but the daemon, which checks to the end of the
        // file, would not take it.
        let mut padded = good.clone();
        padded.extend_from_slice(&[0xFFu8; 1_024]);
        assert_eq!(
            Hdr2Header::parse_lenient(&padded).unwrap().len_t as usize,
            good.len()
        );
        assert!(matches!(
            Hdr2Header::parse(&padded),
            Err(Hdr2Error::LengthInconsistent { .. })
        ));
        assert_eq!(failed(&check(&padded, Some(NR7102), None)), ["file length"]);

        assert_eq!(
            failed(&check(&good, Some(NR7102), Some(4_096))),
            ["partition size"]
        );

        let not_lzma = build(&[0xFFu8; 300], NR7102, "v");
        assert_eq!(
            failed(&check(&not_lzma, Some(NR7102), None)),
            ["LZMA header"]
        );

        // Shorter than a header: only the magic can still be right.
        let short = check(&good[..100], None, None);
        assert!(short.magic.is_ok());
        assert!(short.gates()[1..].iter().all(|(_, g)| g.is_err()));
        assert!(matches!(
            check(b"HDR0", None, None).magic,
            Err(Failure::BadMagic { .. })
        ));
    }

    #[test]
    fn a_bad_header_length_field_is_reported_but_is_no_receiver_gate() {
        let mut image = build(&lzma_like_payload(64), NR7102, "v");
        put_le32(&mut image, OFF_LEN_H, 380);
        seal(&mut image);
        let report = check(&image, Some(NR7102), None);
        assert!(report.header_len.is_err());
        assert!(report.image_crc.is_ok() && report.header_crc.is_ok());
        assert!(matches!(
            Hdr2Header::parse(&image),
            Err(Hdr2Error::BadHeaderLength(380))
        ));
    }

    #[test]
    fn lzma_header_parses() {
        let mut p = vec![0x5du8; 13];
        p[1..5].copy_from_slice(&0x0100_0000u32.to_le_bytes());
        p[5..13].copy_from_slice(&6_909_872u64.to_le_bytes());
        assert_eq!(
            lzma_header(&p),
            Some(LzmaHeader {
                props: 0x5d,
                dict_size: 0x0100_0000,
                uncompressed_size: Some(6_909_872),
            })
        );
        p[5..13].fill(0xFF);
        assert_eq!(lzma_header(&p).unwrap().uncompressed_size, None);
        p[0] = 225;
        assert_eq!(lzma_header(&p), None);
        assert_eq!(lzma_header(&p[..12]), None);
    }
}
