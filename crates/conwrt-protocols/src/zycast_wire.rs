//! Zyxel "Multiboot" multicast flashing protocol (zycast) — wire format.
//!
//! Many Zyxel bootloaders implement an undocumented, unauthenticated image
//! transfer over UDP multicast. The protocol description below was reverse
//! engineered from bootloader binaries by Bjørn Mork (published in the
//! OpenWrt `firmware-utils` `zycast.c`, GPL-2.0-only, 2024) and validated on
//! hardware (NR7101 serial console logs; NR7302 field flashing guide).
//!
//! ## Wire format
//!
//! UDP datagrams to multicast destination `225.0.0.0:5631`; source address
//! and port are arbitrary. Each datagram is one 30-byte header followed by
//! up to 1024 bytes of payload:
//!
//! | offset | size | field              | notes                                    |
//! |--------|------|--------------------|------------------------------------------|
//! | 0      | 4    | magic              | `7a 79 78 00` (`"zyx\0"`)                |
//! | 4      | 2    | checksum           | one's-complement sum of payload (u16 BE) |
//! | 6      | 4    | packet id          | sequential from 0, u32 BE                |
//! | 10     | 4    | packet length      | payload bytes in this packet, u32 BE     |
//! | 14     | 4    | file length        | total length of this file, u32 BE         |
//! | 18     | 2    | unused bits        | upper 16 bits of the image bitmap, u16 BE |
//! | 20     | 1    | image type         | single type bit for this packet          |
//! | 21     | 1    | images             | bitmap of all types in the transfer       |
//! | 22     | 2    | country code       | two uppercase ASCII characters           |
//! | 23     | 1    | flags              | post-transfer actions                    |
//! | 24     | 5    | reserved           | unused by observed implementations        |
//!
//! All integers are big endian.
//!
//! ## Image types (bit positions)
//!
//! | bit | value | name      | typical partition |
//! |-----|-------|-----------|-------------------|
//! | 0   | 0x01  | bootbase  | Bootloader        |
//! | 1   | 0x02  | rom       | data / rom        |
//! | 2   | 0x04  | ras       | Kernel            |
//! | 3   | 0x08  | romd      | rom-d             |
//! | 4   | 0x10  | backup    | Kernel2           |
//!
//! **Warning:** flash offsets for each image type are *hardcoded in the
//! bootloader* and vary per device. Flashing a `bootbase` image can brick
//! the device; the sender refuses it by default (see the safety gates in
//! `conwrt-zycast`).
//!
//! ## Chunk size invariant
//!
//! Testing indicates receivers expect **exactly 1024-byte payload chunks**:
//! smaller chunks corrupt the download and larger chunks hang it waiting
//! for packet ids that never arrive. The final packet of a file is the only
//! one allowed to be short.

use core::fmt;

/// Multicast destination group used by every observed bootloader.
pub const DEST_ADDR: [u8; 4] = [225, 0, 0, 0];
/// UDP destination port of the bootloader receiver.
pub const DEST_PORT: u16 = 5631;
/// Protocol-fixed payload chunk size. Smaller chunks corrupt, larger hang.
pub const CHUNK_SIZE: usize = 1024;
/// Header length in bytes.
pub const HEADER_LEN: usize = 30;
/// Maximum datagram size (header + chunk).
pub const MAX_DATAGRAM: usize = HEADER_LEN + CHUNK_SIZE;
/// Magic bytes `"zyx\0"` (`0x7a 0x79 0x78 0x00`).
pub const MAGIC: [u8; 4] = [0x7a, 0x79, 0x78, 0x00];
/// Default two-letter country code used by the reference implementation.
pub const DEFAULT_COUNTRY: [u8; 2] = *b"FF";

/// Image types understood by the protocol.
///
/// The enum covers the five types documented in the protocol description;
/// the raw bit values are what goes on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ImageType {
    /// "bootbase" — bootloader image. **Dangerous.**
    Bootbase = 0x01,
    /// "rom" — data partition image.
    Rom = 0x02,
    /// "ras" — main firmware (kernel) image.
    Ras = 0x04,
    /// "romd" — rom-d partition image.
    Romd = 0x08,
    /// "backup" — secondary firmware (Kernel2) image.
    Backup = 0x10,
}

impl ImageType {
    /// Wire bit value for this image type.
    pub const fn bit(self) -> u8 {
        self as u8
    }

    /// Parse a single-bit image type value.
    pub fn from_bit(bit: u8) -> Option<Self> {
        match bit {
            0x01 => Some(Self::Bootbase),
            0x02 => Some(Self::Rom),
            0x04 => Some(Self::Ras),
            0x08 => Some(Self::Romd),
            0x10 => Some(Self::Backup),
            _ => None,
        }
    }

    /// Lowercase protocol name ("ras", "bootbase", ...).
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bootbase => "bootbase",
            Self::Rom => "rom",
            Self::Ras => "ras",
            Self::Romd => "romd",
            Self::Backup => "backup",
        }
    }
}

impl fmt::Display for ImageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Flags controlling actions taken after a complete transfer.
///
/// Only these three bits are documented; unknown bits are treated as
/// potentially harmful by both the sender (refuses to emit) and the
/// receiver model (rejects, unless told otherwise).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Flag {
    /// Set the bootloader DebugFlag variable.
    SetDebug = 0x01,
    /// Erase the "rom" (data) partition.
    EraseRom = 0x02,
    /// Erase the "rom-d" partition.
    EraseRomd = 0x04,
}

impl Flag {
    /// Wire bit value.
    pub const fn bit(self) -> u8 {
        self as u8
    }

    /// Parse one flag bit; `None` for unknown/undocumented bits.
    pub fn from_bit(bit: u8) -> Option<Self> {
        match bit {
            0x01 => Some(Self::SetDebug),
            0x02 => Some(Self::EraseRom),
            0x04 => Some(Self::EraseRomd),
            _ => None,
        }
    }

    /// Human-readable description.
    pub const fn description(self) -> &'static str {
        match self {
            Self::SetDebug => "set bootloader DebugFlag",
            Self::EraseRom => "erase the 'rom' (data) partition after transfer",
            Self::EraseRomd => "erase the 'rom-d' partition after transfer",
        }
    }
}

/// Mask of the bits with documented meaning (all three flag bits).
pub const KNOWN_FLAG_MASK: u8 = 0x07;

/// True if `flags` contains any bit that is not documented in the protocol
/// description. The reference sender never emits such bits; receivers may
/// treat them as harmful (see the safety gates in `conwrt-zycast`).
pub const fn has_unknown_flag_bits(flags: u8) -> bool {
    flags & !KNOWN_FLAG_MASK != 0
}

/// A parsed or to-be-encoded 30-byte zycast packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// One's-complement sum of the payload bytes.
    pub checksum: u16,
    /// Sequential packet id, starting at 0 within each file.
    pub packet_id: u32,
    /// Payload length of this packet (1..=1024; only the final packet may be short).
    pub packet_len: u32,
    /// Total length of the file this packet belongs to.
    pub file_len: u32,
    /// Upper 16 bits of the combined image bitmap; purpose unknown, zero in practice.
    pub unused_bits: u16,
    /// Single image-type bit for this packet (see [`ImageType`]).
    pub image_type: u8,
    /// Bitmap of *all* image types included in the transfer.
    pub images: u8,
    /// Two uppercase ASCII characters.
    pub country: [u8; 2],
    /// Post-transfer action flags.
    pub flags: u8,
    /// Reserved bytes; not used by observed implementations.
    pub reserved: [u8; 5],
}

impl Default for Header {
    fn default() -> Self {
        Self {
            checksum: 0,
            packet_id: 0,
            packet_len: 0,
            file_len: 0,
            unused_bits: 0,
            image_type: ImageType::Ras.bit(),
            images: ImageType::Ras.bit(),
            country: DEFAULT_COUNTRY,
            flags: Flag::SetDebug.bit(),
            reserved: [0; 5],
        }
    }
}

/// Errors produced when parsing a header off the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Buffer is smaller than the fixed header length.
    TooShort,
    /// Magic bytes do not match `b"zyx\0"`.
    BadMagic,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(f, "buffer shorter than {} byte header", HEADER_LEN),
            Self::BadMagic => write!(f, "bad magic (expected {:02x?})", MAGIC),
        }
    }
}

impl Header {
    /// Encode the header into exactly [`HEADER_LEN`] bytes (big endian).
    pub fn encode_into(&self, out: &mut [u8]) {
        debug_assert!(out.len() >= HEADER_LEN);
        let o = &mut out[..HEADER_LEN];
        o[0..4].copy_from_slice(&MAGIC);
        o[4..6].copy_from_slice(&self.checksum.to_be_bytes());
        o[6..10].copy_from_slice(&self.packet_id.to_be_bytes());
        o[10..14].copy_from_slice(&self.packet_len.to_be_bytes());
        o[14..18].copy_from_slice(&self.file_len.to_be_bytes());
        o[18..20].copy_from_slice(&self.unused_bits.to_be_bytes());
        o[20] = self.image_type;
        o[21] = self.images;
        o[22] = self.country[0];
        o[23] = self.country[1];
        o[24] = self.flags;
        o[25..30].copy_from_slice(&self.reserved);
    }

    /// Parse a header from a received datagram prefix.
    pub fn parse(buf: &[u8]) -> Result<Self, ParseError> {
        if buf.len() < HEADER_LEN {
            return Err(ParseError::TooShort);
        }
        if buf[0..4] != MAGIC {
            return Err(ParseError::BadMagic);
        }
        Ok(Self {
            checksum: u16::from_be_bytes([buf[4], buf[5]]),
            packet_id: u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]),
            packet_len: u32::from_be_bytes([buf[10], buf[11], buf[12], buf[13]]),
            file_len: u32::from_be_bytes([buf[14], buf[15], buf[16], buf[17]]),
            unused_bits: u16::from_be_bytes([buf[18], buf[19]]),
            image_type: buf[20],
            images: buf[21],
            country: [buf[22], buf[23]],
            flags: buf[24],
            reserved: [buf[25], buf[26], buf[27], buf[28], buf[29]],
        })
    }

    /// The combined 32-bit image bitmap as described by the protocol
    /// (bits 0-7: included types, bits 8-15: this packet's type, upper
    /// 16 bits: unknown purpose).
    pub fn image_bitmap(&self) -> u32 {
        ((self.unused_bits as u32) << 16) | ((self.image_type as u32) << 8) | self.images as u32
    }

    /// True if this header's `image_type` is a single known bit that is
    /// also present in the `images` transfer bitmap.
    pub fn type_consistent(&self) -> bool {
        ImageType::from_bit(self.image_type).is_some() && (self.images & self.image_type) != 0
    }
}

/// Payload checksum: one's-complement-style sum used by the protocol.
///
/// Exact semantics of the reference implementation
/// (`zycast.c:chksum`): sum all payload bytes into a `u32`, fold the top
/// half into the bottom once, then truncate to `u16`. No further folding is
/// performed; this intentionally reproduces the C behaviour bit for bit.
pub fn checksum(payload: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for &b in payload {
        sum += b as u32;
    }
    (sum >> 16).wrapping_add(sum) as u16
}

/// Static configuration describing one file within a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSpec {
    /// Image type of this file.
    pub image_type: ImageType,
    /// Bitmap of all types included in the whole transfer (sender fills this in).
    pub images: u8,
    /// Total file length in bytes.
    pub file_len: u32,
    /// Country code.
    pub country: [u8; 2],
    /// Post-transfer flags.
    pub flags: u8,
}

/// Sequential packetizer for one file of a transfer.
///
/// Produces the exact byte stream the reference C implementation emits:
/// packet ids start at 0, every packet except the last carries exactly
/// [`CHUNK_SIZE`] payload bytes, and each packet's checksum covers only its
/// own payload.
pub struct Packetizer<'a> {
    data: &'a [u8],
    pos: usize,
    next_id: u32,
    spec: FileSpec,
}

impl<'a> Packetizer<'a> {
    /// Create a packetizer for `data` of image type `spec.image_type`.
    pub fn new(data: &'a [u8], spec: FileSpec) -> Self {
        Self {
            data,
            pos: 0,
            next_id: 0,
            spec,
        }
    }

    /// Total number of packets this file will be split into.
    pub fn packet_count(&self) -> u32 {
        self.data.len().div_ceil(CHUNK_SIZE) as u32
    }

    /// Encode the next packet (header + payload) into `out`; returns the
    /// number of bytes written, or `None` when the file is complete.
    pub fn next_into(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.pos >= self.data.len() {
            return None;
        }
        let end = core::cmp::min(self.pos + CHUNK_SIZE, self.data.len());
        let payload = &self.data[self.pos..end];
        let header = Header {
            checksum: checksum(payload),
            packet_id: self.next_id,
            packet_len: payload.len() as u32,
            file_len: self.spec.file_len,
            unused_bits: 0,
            image_type: self.spec.image_type.bit(),
            images: self.spec.images,
            country: self.spec.country,
            flags: self.spec.flags,
            reserved: [0; 5],
        };
        header.encode_into(out);
        out[HEADER_LEN..HEADER_LEN + payload.len()].copy_from_slice(payload);
        self.pos = end;
        self.next_id += 1;
        Some(HEADER_LEN + payload.len())
    }
}

impl<'a> Iterator for Packetizer<'a> {
    type Item = (Header, &'a [u8]);

    /// Iterate `(header, payload)` pairs without a scratch buffer.
    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.data.len() {
            return None;
        }
        let end = core::cmp::min(self.pos + CHUNK_SIZE, self.data.len());
        let payload = &self.data[self.pos..end];
        let header = Header {
            checksum: checksum(payload),
            packet_id: self.next_id,
            packet_len: payload.len() as u32,
            file_len: self.spec.file_len,
            unused_bits: 0,
            image_type: self.spec.image_type.bit(),
            images: self.spec.images,
            country: self.spec.country,
            flags: self.spec.flags,
            reserved: [0; 5],
        };
        self.pos = end;
        self.next_id += 1;
        Some((header, payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let h = Header {
            checksum: 0x1234,
            packet_id: 0x0A0B0C0D,
            packet_len: 1024,
            file_len: 16_535_069,
            unused_bits: 0,
            image_type: ImageType::Ras.bit(),
            images: ImageType::Ras.bit() | ImageType::Backup.bit(),
            country: *b"FF",
            flags: Flag::SetDebug.bit(),
            reserved: [0; 5],
        };
        let mut buf = [0u8; HEADER_LEN];
        h.encode_into(&mut buf);
        assert_eq!(&buf[0..4], &MAGIC);
        let h2 = Header::parse(&buf).unwrap();
        assert_eq!(h, h2);
    }

    #[test]
    fn checksum_matches_reference_semantics() {
        // Reproduce the C behaviour: sum folded once, truncated to u16.
        let payload = [0xFFu8; 1024];
        let sum: u32 = 0xFF * 1024; // 261120 = 0x3FC00
        let expected = ((sum >> 16) + sum) as u16;
        assert_eq!(checksum(&payload), expected);
        // empty payload
        assert_eq!(checksum(&[]), 0);
        // single byte
        assert_eq!(checksum(&[0x01]), 1);
    }

    #[test]
    fn packetizer_splits_and_sequences() {
        let data: Vec<u8> = (0..2050u32).map(|i| i as u8).collect();
        let spec = FileSpec {
            image_type: ImageType::Ras,
            images: ImageType::Ras.bit(),
            file_len: data.len() as u32,
            country: *b"FF",
            flags: 0,
        };
        let mut p = Packetizer::new(&data, spec);
        assert_eq!(p.packet_count(), 3);

        let (h0, p0) = p.next().unwrap();
        assert_eq!(h0.packet_id, 0);
        assert_eq!(h0.packet_len as usize, CHUNK_SIZE);
        assert_eq!(h0.checksum, checksum(p0));
        assert_eq!(p0.len(), 1024);

        let (_h1, p1) = p.next().unwrap();
        assert_eq!(p1.len(), 1024);

        let (h2, p2) = p.next().unwrap();
        assert_eq!(h2.packet_id, 2);
        assert_eq!(p2.len(), 2);
        assert!(p.next().is_none());
    }

    #[test]
    fn image_bitmap_combines_fields() {
        let h = Header {
            unused_bits: 0x1234,
            image_type: 0x04,
            images: 0x14,
            ..Header::default()
        };
        assert_eq!(h.image_bitmap(), 0x1234_0414);
        assert!(h.type_consistent());
    }

    #[test]
    fn unknown_flag_bits_detected() {
        assert!(!has_unknown_flag_bits(0));
        assert!(!has_unknown_flag_bits(0x07));
        assert!(has_unknown_flag_bits(0x08));
        assert!(has_unknown_flag_bits(0xFF));
    }

    #[test]
    fn bad_magic_rejected() {
        let mut buf = [0u8; HEADER_LEN];
        buf[..4].copy_from_slice(&MAGIC);
        assert!(Header::parse(&buf).is_ok());
        buf[0] = b'x';
        assert_eq!(Header::parse(&buf), Err(ParseError::BadMagic));
        assert_eq!(Header::parse(&buf[..10]), Err(ParseError::TooShort));
    }
}
