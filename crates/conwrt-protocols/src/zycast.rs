//! # zycast — ZyXEL multicast flash protocol
//!
//! Rust port of ZyXEL's proprietary "Multiboot" multicast flash protocol:
//! firmware images are streamed as UDP multicast to `225.0.0.0:5631`,
//! split into 1024-byte chunks under a 30-byte big-endian header, with no
//! acknowledgement — the Z-Loader bootloader in its multicast listen
//! window reassembles the chunks across repeated sender loops and writes
//! the image to flash when a complete, checksum-consistent file arrives.
//!
//! Wire-compatible with the hardware-tested Go implementation in
//! `cmd/zycast/` and derived from `zycast.c` (Bjørn Mork, GPL-2.0,
//! openwrt/firmware-utils) — the protocol source of truth. The core
//! encoding here is `no_std` (pure byte math); the sender runtime is
//! `std`-gated and uses the [`socket2`] crate for `SO_BINDTODEVICE`
//! interface binding (libraries-first, ADR-0001; the Go implementation
//! made the same syscall by hand).
//!
//! NR7101 flash envelope (bench-tested, AGENTS.md): the bootloader
//! auto-enters its ~7 s multicast listen window on EVERY boot, so the
//! sender must be running BEFORE the target is power-cycled, must use a
//! BOUNDED loop count (an unbounded sender plus listen-on-every-boot is
//! the documented infinite-reflash hazard), and must be dead before the
//! next power cycle of any ZyXEL device on the same L2 domain.

#![allow(clippy::cast_possible_truncation)]

use core::fmt;

/// Header magic `"zyx\0"` (big-endian on the wire).
pub const MAGIC: u32 = 0x7A79_7800;
/// Fixed per-packet header length.
pub const HEADER_LEN: usize = 30;
/// Maximum payload chunk length.
pub const CHUNK_LEN: usize = 1024;
/// Default multicast group.
pub const DEFAULT_GROUP: &str = "225.0.0.0";
/// Default multicast UDP port.
pub const DEFAULT_PORT: u16 = 5631;
/// Default inter-packet delay (matches the Go/C reference: ~75 s per
/// 7.6 MB loop).
pub const DEFAULT_PACKET_DELAY_MS: u64 = 10;
/// Default pause between sender loops.
pub const DEFAULT_LOOP_GAP_MS: u64 = 200;

/// Target-partition bitmap carried in header bytes 20/21.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageType {
    /// 0x01 — bootloader partition.
    Bootbase,
    /// 0x02 — ROM data partition.
    Rom,
    /// 0x04 — RAS firmware (kernel); the default for firmware images.
    Ras,
    /// 0x08 — ROMD partition.
    Romd,
    /// 0x10 — backup kernel slot (kernel2).
    Backup,
}

impl core::str::FromStr for ImageType {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "bootbase" => Ok(Self::Bootbase),
            "rom" => Ok(Self::Rom),
            "ras" => Ok(Self::Ras),
            "romd" => Ok(Self::Romd),
            "backup" => Ok(Self::Backup),
            _ => Err("image type must be one of bootbase|rom|ras|romd|backup"),
        }
    }
}

impl ImageType {
    /// SPEC §4: wire byte carries the type bit directly (map to [Self]).
    pub fn from_wire_bits(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Self::Bootbase),
            0x02 => Some(Self::Rom),
            0x04 => Some(Self::Ras),
            0x08 => Some(Self::Romd),
            0x10 => Some(Self::Backup),
            _ => None,
        }
    }

    /// Wire bitmap bit for this image type.
    #[must_use]
    pub const fn bit(self) -> u8 {
        match self {
            Self::Bootbase => 0x01,
            Self::Rom => 0x02,
            Self::Ras => 0x04,
            Self::Romd => 0x08,
            Self::Backup => 0x10,
        }
    }

    /// Parse the CLI/Go-spelling of an image type.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "bootbase" => Some(Self::Bootbase),
            "rom" => Some(Self::Rom),
            "ras" => Some(Self::Ras),
            "romd" => Some(Self::Romd),
            "backup" => Some(Self::Backup),
            _ => None,
        }
    }
}

impl fmt::Display for ImageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bootbase => "bootbase",
            Self::Rom => "rom",
            Self::Ras => "ras",
            Self::Romd => "romd",
            Self::Backup => "backup",
        })
    }
}

/// Why a payload was refused by [`validate_payload`].
///
/// The distinction matters for the operator: a `SysupgradeTar` is a *valid
/// OpenWrt image for the wrong channel* (the two-region NAND flow, #782),
/// not a corrupt file — the guidance differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadError {
    /// Fewer than 4 bytes — nothing to inspect.
    TooShort,
    /// A valid OpenWrt sysupgrade-tar: kernel+root members for TWO flash
    /// regions. One RAS container can never carry it (#782/#910).
    SysupgradeTar,
    /// Anything else without a ZyXEL RAS magic.
    NotRas,
}

impl fmt::Display for PayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooShort => "payload is shorter than 4 bytes",
            Self::SysupgradeTar => {
                "payload is an OpenWrt sysupgrade tar (kernel+root for two \
                 flash regions) — one RAS multicast cannot install it; use \
                 the two-stage flow (initramfs + sysupgrade, #782/#910)"
            }
            Self::NotRas => "payload carries no ZyXEL RAS magic",
        })
    }
}

impl core::error::Error for PayloadError {}

/// Magic per the RE'd flash-commit gate (conwrt-bench
/// docs/research/2026-11-10-zloader-re-findings.md §2 [P]):
/// firmware 0x30524448 / bootloader 0x34524448 — which the REAL
/// NR7101 images store LE-loaded as file bytes "0RDH"/"4RDH"
/// (verified against the stock 25.12.6 image, sha b4b6c10a…,
/// #836/#847). The ASCII "HDR0"/"HDR4" spellings are kept for
/// synthetic/legacy payloads, as is the 83 80 00 00 constant from
/// a different ZyXEL family.
const RAS_MAGICS: [[u8; 4]; 5] = [
    *b"HDR0",
    *b"HDR4",
    *b"0RDH", // 0x30524448 LE-stored — real firmware images
    *b"4RDH", // 0x34524448 LE-stored — real bootloader images
    [0x83, 0x80, 0x00, 0x00],
];

/// Kernel-slot payload gate: refuse non-RAS payloads BEFORE any multicast.
///
/// A sysupgrade tar container ("sysupgrade-…" first member), a squashfs, or
/// any stray file flashed raw into a bootloader slot is a brick. Found
/// live: the Rust CLI happily accepted an ASU sysupgrade .bin as "type=ras"
/// (that field is the PARTITION selector, not a format check). Moved here
/// from the CLI (2026-11-29) so the fixtures can pin it — the #782 class:
/// the format question must be answered offline, before any unit spends a
/// listen window.
///
/// `allow_raw` is the deliberate-research escape hatch (the #847 lesson:
/// never hard-refuse what might be a genuine image — gate, hint, escape).
pub fn validate_payload(image: &[u8], ty: ImageType, allow_raw: bool) -> Result<(), PayloadError> {
    if allow_raw || !matches!(ty, ImageType::Ras | ImageType::Backup) {
        return Ok(());
    }
    if image.len() < 4 {
        return Err(PayloadError::TooShort);
    }
    if image.starts_with(b"sysupgrade-") {
        // OpenWrt sysupgrade-tar: the first member header starts with the
        // "sysupgrade-<target>/" directory name (verified: the NR7101's
        // squashfs-sysupgrade.bin opens with "sysupgrade-zyxel_nr7101/").
        return Err(PayloadError::SysupgradeTar);
    }
    if RAS_MAGICS.iter().any(|m| image.starts_with(m)) {
        Ok(())
    } else {
        Err(PayloadError::NotRas)
    }
}

/// ZyXEL payload checksum: byte sum accumulated in a `u32` (wrapping,
/// exactly like the Go/C originals), folded once into 16 bits.
///
/// NOTE: this is a plain fold — no one's-complement, no zero substitution
/// (it is NOT the internet checksum).
#[must_use]
/// Wire header, SPEC §2 (conwrt #691): 30 bytes, big-endian fields.
/// Single source of truth for framing; sender and future receivers share it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// SPEC §2 +4: checksum16 over the payload (BE).
    pub checksum: u16,
    /// SPEC §2 +6: block sequence number (BE; reassembly key, §5).
    pub block_seq: u32,
    /// SPEC §2 +0xa: payload length in bytes (BE).
    pub payload_len: u32,
    /// SPEC §2 +0xe: total image size (BE).
    pub total_size: u32,
    /// SPEC §4 +0x12: stream type bit.
    pub image_type: ImageType,
    /// SPEC §2 +0x15: sender's total-type mask (completion condition, §5).
    pub total_type_mask: u8,
    /// SPEC §7 +0x16: command tail flags (e.g. 0x02 erase rom, 0x04 erase romd).
    pub cmd_flags: u16,
    /// SPEC §7 +0x18: command bits.
    pub cmd_bits: u8,
}

impl Header {
    /// SPEC §2: encode into the fixed 30-byte wire header.
    pub fn encode(&self, out: &mut [u8; HEADER_LEN]) {
        out[..3].copy_from_slice(b"zyx");
        out[3] = 0;
        out[4..6].copy_from_slice(&self.checksum.to_be_bytes());
        out[6..10].copy_from_slice(&self.block_seq.to_be_bytes());
        out[10..14].copy_from_slice(&self.payload_len.to_be_bytes());
        out[14..18].copy_from_slice(&self.total_size.to_be_bytes());
        out[18] = self.image_type.bit(); // SPEC §4: type bit at +0x12 low byte (&0xff00 at gate)
        out[20] = 0;
        out[21] = self.total_type_mask;
        out[22..24].copy_from_slice(&self.cmd_flags.to_be_bytes());
        out[24] = self.cmd_bits;
        for b in out[25..HEADER_LEN].iter_mut() {
            *b = 0xFF;
        }
    }

    /// SPEC §2: decode; None on bad magic/framing (§6 gate entry).
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < HEADER_LEN || &buf[0..3] != b"zyx" {
            return None;
        }
        Some(Self {
            checksum: u16::from_be_bytes([buf[4], buf[5]]),
            block_seq: u32::from_be_bytes(buf[6..10].try_into().ok()?),
            payload_len: u32::from_be_bytes(buf[10..14].try_into().ok()?),
            total_size: u32::from_be_bytes(buf[14..18].try_into().ok()?),
            image_type: ImageType::from_wire_bits(buf[18])?,
            total_type_mask: buf[21],
            cmd_flags: u16::from_be_bytes([buf[22], buf[23]]),
            cmd_bits: buf[24],
        })
    }
}

/// SPEC §3: checksum16 — byte-sum folded once (receiver FUN_8402f740).
pub fn checksum(data: &[u8]) -> u16 {
    let mut total: u32 = 0;
    for &b in data {
        total = total.wrapping_add(u32::from(b));
    }
    total.wrapping_add(total >> 16) as u16
}

/// Number of chunks a file of `file_len` bytes splits into (`u32`: the
/// wire index type — a >4 GiB×1024 image is beyond every target's flash).
#[must_use]
pub fn chunk_count(file_len: usize) -> u32 {
    u32::try_from(file_len.div_ceil(CHUNK_LEN)).expect("chunk count fits u32")
}

/// Encode the packet for chunk `index` of `image` into `out`.
///
/// `out` must be at least [`HEADER_LEN`] + the chunk length (at most
/// [`PACKET_MAX`]). Returns the number of bytes written.
///
/// # Panics
/// If `index` is not a valid chunk of `image` or `out` is too small.
#[must_use]
pub fn encode_packet(image: &[u8], index: u32, ty: ImageType, out: &mut [u8]) -> usize {
    let start = index as usize * CHUNK_LEN;
    assert!(
        start < image.len() || image.is_empty() && start == 0,
        "chunk {index} out of range for {}-byte image",
        image.len()
    );
    let end = (start + CHUNK_LEN).min(image.len());
    let chunk = &image[start..end];
    let wire_len = HEADER_LEN + chunk.len();
    let out_len = out.len();
    let buf = out
        .get_mut(..wire_len)
        .unwrap_or_else(|| panic!("out buffer too small: need {wire_len}, have {out_len}"));

    buf[0..4].copy_from_slice(&MAGIC.to_be_bytes());
    buf[4..6].copy_from_slice(&checksum(chunk).to_be_bytes());
    buf[6..10].copy_from_slice(&index.to_be_bytes());
    buf[10..14].copy_from_slice(&(chunk.len() as u32).to_be_bytes());
    buf[14..18].copy_from_slice(&(image.len() as u32).to_be_bytes());
    buf[18..20].fill(0); // unused
    buf[20] = ty.bit();
    buf[21] = ty.bit(); // "images": same bitmap as type (Go parity)
    buf[22] = b'F'; // country "FF"
    buf[23] = b'F';
    buf[24] = 0x01; // FLAG_SET_DEBUG
    buf[25..30].fill(0); // reserved
    buf[HEADER_LEN..].copy_from_slice(chunk);
    wire_len
}

/// Largest possible wire packet (full chunk).
pub const PACKET_MAX: usize = HEADER_LEN + CHUNK_LEN;

/// Host-sender conveniences over the same core — the split header/chunk
/// view (#498's sender assembles packets from these; identical bytes to
/// [`encode_packet`], relocated with the 2026-10-24 tier move).
pub const CHUNK_SIZE: usize = CHUNK_LEN;
/// Pause between full send loops (Go parity).
pub const LOOP_PAUSE_MS: u64 = DEFAULT_LOOP_GAP_MS;
/// Inter-packet delay default (Go parity).
pub const DEFAULT_DELAY_MS: u64 = DEFAULT_PACKET_DELAY_MS;
/// Bounded loop count by default — the bootloader auto-listens on EVERY
/// boot, so an unbounded sender is the documented infinite-reflash
/// hazard (AGENTS.md envelope rule).
pub const DEFAULT_LOOPS: u32 = 3;

/// The chunk at `pid` (last chunk is short).
#[must_use]
pub fn chunk_at(image: &[u8], pid: u32) -> &[u8] {
    let start = pid as usize * CHUNK_LEN;
    let end = (start + CHUNK_LEN).min(image.len());
    &image[start.min(image.len())..end]
}

/// The 30-byte header for one chunk (field-for-field [`encode_packet`]'s
/// first half; pinned byte-identical by the golden vectors).
#[must_use]
pub fn header(chunk: &[u8], pid: u32, file_len: u32, ty: ImageType) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[0..4].copy_from_slice(&MAGIC.to_be_bytes());
    h[4..6].copy_from_slice(&checksum(chunk).to_be_bytes());
    h[6..10].copy_from_slice(&pid.to_be_bytes());
    h[10..14].copy_from_slice(&(chunk.len() as u32).to_be_bytes());
    h[14..18].copy_from_slice(&file_len.to_be_bytes());
    h[18..20].fill(0);
    h[20] = ty.bit();
    h[21] = ty.bit();
    h[22] = b'F';
    h[23] = b'F';
    h[24] = 0x01;
    h[25..30].fill(0);
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- payload gate (validate_payload) — the #782/#847 pins ----
    // Fixture shapes mirror the real artifacts: the stock NR7101
    // initramfs-recovery.bin opens "0RDH" (sha b4b6c10a…), and the
    // squashfs-sysupgrade.bin opens "sysupgrade-zyxel_nr7101/".

    #[test]
    fn gate_accepts_every_real_ras_magic() {
        for magic in [
            &b"0RDH...."[..],
            b"HDR0....",
            b"HDR4....",
            b"4RDH....",
            &[0x83u8, 0x80, 0x00, 0x00, 0xff, 0xff],
        ] {
            assert!(
                validate_payload(magic, ImageType::Ras, false).is_ok(),
                "RAS magic {magic:?} must pass the gate"
            );
        }
    }

    #[test]
    fn gate_refuses_the_sysupgrade_tar_with_the_two_region_reason() {
        // the exact opening bytes of the NR7101 squashfs-sysupgrade.bin
        let tar = b"sysupgrade-zyxel_nr7101/\x00\x00\x00\x00kernel-rootfs";
        let err = validate_payload(tar, ImageType::Ras, false).unwrap_err();
        assert_eq!(err, PayloadError::SysupgradeTar);
        // the guidance must teach the two-stage flow, not just refuse
        let msg = err.to_string();
        assert!(
            msg.contains("two"),
            "message should name the two-region reality"
        );
        assert!(msg.contains("#782"), "message should cite the analysis");
    }

    #[test]
    fn gate_refuses_random_and_short_payloads() {
        assert_eq!(
            validate_payload(b"\x00\x01", ImageType::Ras, false).unwrap_err(),
            PayloadError::TooShort
        );
        assert_eq!(
            validate_payload(b"hsqs - squashfs!", ImageType::Ras, false).unwrap_err(),
            PayloadError::NotRas
        );
        assert_eq!(
            validate_payload(b"ELF\x02garbage", ImageType::Ras, false).unwrap_err(),
            PayloadError::NotRas
        );
    }

    #[test]
    fn gate_escape_hatch_and_non_kernel_slots_pass() {
        // the #847 lesson: --allow-raw is the deliberate-research path
        assert!(validate_payload(b"anything", ImageType::Ras, true).is_ok());
        // other slots (rom/bootbase/romd) are not kernel-slot flashes
        assert!(validate_payload(b"anything", ImageType::Rom, false).is_ok());
        assert!(validate_payload(b"anything", ImageType::Bootbase, false).is_ok());
    }

    /// Golden vectors generated from the Go implementation's semantics
    /// (cmd/zycast/main.go, hardware-tested) — see docs/zycast.md §6.
    #[test]
    fn checksum_goldens() {
        assert_eq!(checksum(b""), 0x0000);
        assert_eq!(checksum(&[0xff; 1024]), 0xFC03);
        // 0xAA+0xBB+0xCC+0xDD+0xEE = 1020 = 0x03FC
        assert_eq!(checksum(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE]), 0x03FC);
        // 9+8+7+6+5 = 35 = 0x23
        assert_eq!(checksum(&[9, 8, 7, 6, 5]), 0x0023);
    }

    #[test]
    fn chunk_counts() {
        assert_eq!(chunk_count(0), 0);
        assert_eq!(chunk_count(1), 1);
        assert_eq!(chunk_count(1024), 1);
        assert_eq!(chunk_count(1025), 2);
        assert_eq!(chunk_count(2053), 3);
    }

    #[test]
    fn image_type_roundtrip() {
        for ty in [
            ImageType::Bootbase,
            ImageType::Rom,
            ImageType::Ras,
            ImageType::Romd,
            ImageType::Backup,
        ] {
            assert_eq!(ImageType::parse(&ty.to_string()), Some(ty));
        }
        assert_eq!(ImageType::parse("nope"), None);
        assert_eq!(ImageType::Ras.bit(), 0x04);
    }

    /// Full 35-byte packet for a 5-byte RAS image, chunk 0 — golden hex
    /// produced independently (python struct, replicating the Go layout).
    #[test]
    fn encode_packet_golden_first_chunk() {
        let image = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let mut out = [0u8; PACKET_MAX];
        let n = encode_packet(&image, 0, ImageType::Ras, &mut out);
        assert_eq!(n, 35);
        let expected =
            hex("7a79780003fc000000000000000500000005000004044646010000000000aabbccddee");
        assert_eq!(&out[..n], &expected[..]);
    }

    /// Tail chunk (index 2) of a 2048+5-byte image: 5-byte payload,
    /// file_len 2053 = 0x805, payload checksum 0x0023.
    #[test]
    fn encode_packet_golden_tail_chunk() {
        let mut image = vec![0u8; 2048];
        for (i, b) in image.iter_mut().enumerate() {
            *b = (i % 256) as u8;
        }
        image.extend_from_slice(&[9, 8, 7, 6, 5]);
        assert_eq!(image.len(), 2053);

        let mut out = [0u8; PACKET_MAX];
        let n = encode_packet(&image, 2, ImageType::Ras, &mut out);
        assert_eq!(n, 35);
        let expected =
            hex("7a79780000230000000200000005000008050000040446460100000000000908070605");
        assert_eq!(&out[..n], &expected[..]);
    }

    /// A full-size middle chunk must fill the packet to PACKET_MAX and
    /// place the chunk at offset 30.
    #[test]
    fn encode_packet_full_chunk() {
        let image = vec![0xA5; 3 * CHUNK_LEN];
        let mut out = [0u8; PACKET_MAX];
        let n = encode_packet(&image, 1, ImageType::Ras, &mut out);
        assert_eq!(n, PACKET_MAX);
        assert_eq!(
            out[4..6],
            checksum(&image[CHUNK_LEN..2 * CHUNK_LEN]).to_be_bytes()
        );
        assert!(out[HEADER_LEN..].iter().all(|&b| b == 0xA5));
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
            .collect()
    }
}

/// Multicast sender runtime (Linux: `SO_BINDTODEVICE` via [`socket2`]).
#[cfg(feature = "std")]
pub mod sender {
    use super::{ImageType, PACKET_MAX, chunk_count, encode_packet};
    use std::io;
    use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
    use std::time::Duration;

    /// Sender configuration.
    #[derive(Debug, Clone)]
    pub struct SendConfig {
        /// Multicast group (IPv4).
        pub group: Ipv4Addr,
        /// Multicast UDP port.
        pub port: u16,
        /// Egress network interface name (`SO_BINDTODEVICE`).
        pub iface: String,
        /// Target partition bitmap.
        pub image_type: ImageType,
        /// Loop bound: `None` = unlimited (discouraged — see module docs).
        pub loops: Option<u32>,
        /// Inter-packet delay.
        pub packet_delay: Duration,
        /// Pause between loops.
        pub loop_gap: Duration,
    }

    impl Default for SendConfig {
        fn default() -> Self {
            Self {
                group: Ipv4Addr::new(225, 0, 0, 0),
                port: super::DEFAULT_PORT,
                iface: String::new(),
                image_type: ImageType::Ras,
                loops: Some(3),
                packet_delay: Duration::from_millis(super::DEFAULT_PACKET_DELAY_MS),
                loop_gap: Duration::from_millis(super::DEFAULT_LOOP_GAP_MS),
            }
        }
    }

    /// Counters reported after [`send`] returns.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct SendStats {
        /// Completed whole-image loops.
        pub loops_completed: u32,
        /// Total packets sent.
        pub packets_sent: u64,
    }

    /// Stream `image` as zycast multicast.
    ///
    /// `stop` is polled between packets (and between loops) — return
    /// `true` to unwind; `on_loop` is called with `(loop_index_1_based,
    /// chunks)` when a loop completes. Errors abort immediately; a stop
    /// returns the stats collected so far.
    pub fn send<F, L>(
        image: &[u8],
        cfg: &SendConfig,
        mut stop: F,
        mut on_loop: L,
    ) -> io::Result<SendStats>
    where
        F: FnMut() -> bool,
        L: FnMut(u32, u32),
    {
        if image.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty image"));
        }
        if cfg.iface.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no egress interface configured",
            ));
        }
        let chunks = chunk_count(image.len());
        let dst = SocketAddrV4::new(cfg.group, cfg.port);

        let sock_raw = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        // SO_BINDTODEVICE pins egress to the named interface so the
        // multicast leaves the right L2 segment (and only that one).
        // The Go original falls back to IP_MULTICAST_IF on non-Linux;
        // this port targets Linux/OpenWrt senders only.
        sock_raw.bind_device(Some(cfg.iface.as_bytes()))?;
        let any = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
        sock_raw.bind(&any.into())?;
        let sock: UdpSocket = sock_raw.into();

        let mut stats = SendStats::default();
        let mut pkt = [0u8; PACKET_MAX];
        loop {
            for index in 0..chunks {
                if stop() {
                    return Ok(stats);
                }
                let n = encode_packet(image, index, cfg.image_type, &mut pkt);
                sock.send_to(&pkt[..n], dst)?;
                stats.packets_sent += 1;
                std::thread::sleep(cfg.packet_delay);
            }
            stats.loops_completed += 1;
            on_loop(stats.loops_completed, chunks);
            if let Some(max) = cfg.loops {
                if stats.loops_completed >= max {
                    return Ok(stats);
                }
            }
            if stop() {
                return Ok(stats);
            }
            std::thread::sleep(cfg.loop_gap);
        }
    }
}
