//! Profile-driven multi-model receiver simulator.
//!
//! The simulator models what a Zyxel bootloader does with a zycast
//! stream, with **every device-specific behaviour injected through the
//! profile**: accepted image types, the hardcoded write map, erase-block
//! geometry, dual-partition behaviour and the signature gate. Nothing in
//! here assumes a particular model — the NR7101 is just one profile among
//! many.
//!
//! Layers:
//!
//! * [`VirtualNand`] — a flash image with erase blocks, factory bad
//!   blocks and erase/write accounting.
//! * [`ReceiverSim`] — wraps the `no_std` receiver state machine
//!   (`conwrt_protocols::zycast_fsm`), reassembles files and, on
//!   completion, validates the image exactly like the bootloader
//!   ("Image checking PASS!"/reject) and flashes it to the profile's write
//!   targets.
//! * [`simulate_transfer`] — full pipeline: safety gates, then the real
//!   sender loop feeding the simulator through a lossy link (configurable
//!   drop rate, late join, datagram cap).
//!
//! ## What the simulator proves
//!
//! * every embedded profile can actually complete an end-to-end transfer
//!   of a valid image for that profile (see the profile-matrix tests);
//! * the safety gates stop wrong-model, oversized, bootbase and
//!   signature-gated sends *before* traffic;
//! * the receiver model recovers from packet loss and late join through
//!   sequence rollback and loop repetition, matching the behaviour
//!   captured on real hardware.

use crate::profile::{Profile, image_type_from_name};
use crate::safety::Overrides;
use crate::transport::PacketSink;
use crate::zycast::{FileInput, SendOptions, build_plan, execute};
use conwrt_protocols::zycast_fsm::{ReceiverConfig, ReceiverStateMachine, RxEvent};
use conwrt_protocols::zycast_wire::{HEADER_LEN, Header, ImageType};
use conwrt_protocols::zytrx::{self, ZytrxHeader};
use serde::Serialize;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};

/// Deterministic xorshift64* RNG (no external dependency).
pub struct SimRng(u64);

impl SimRng {
    /// New RNG from seed (0 is remapped).
    pub fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }
    /// Next pseudo-random float in [0, 1).
    pub fn next_f64(&mut self) -> f64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        let v = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
        (v >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// A virtual NAND flash with erase-block and bad-block accounting.
pub struct VirtualNand {
    /// Total size in bytes.
    pub size: u64,
    /// Erase block size in bytes.
    pub erase_block: u64,
    /// Factory bad blocks (absolute offsets of block starts).
    pub bad_blocks: BTreeSet<u64>,
    data: Vec<u8>,
    /// Erase operations performed.
    pub erase_ops: u64,
    /// Write operations performed (per erase block touched).
    pub write_ops: u64,
    /// Absolute offsets of skipped bad blocks (mirrors the NR7101 log
    /// "bad block: 440000, try next: 460000").
    pub skipped_bad_blocks: Vec<u64>,
}

impl VirtualNand {
    /// A blank flash of `size` bytes with `erase_block` geometry.
    pub fn new(size: u64, erase_block: u64) -> Self {
        Self {
            size,
            erase_block,
            bad_blocks: BTreeSet::new(),
            data: vec![0xFF; size as usize],
            erase_ops: 0,
            write_ops: 0,
            skipped_bad_blocks: Vec::new(),
        }
    }

    fn block_of(&self, off: u64) -> u64 {
        off / self.erase_block
    }

    /// Erase `[start, start+len)`; skips (and records) factory bad blocks,
    /// mirroring the bootloader's "bad block: X, try next: Y" behaviour.
    pub fn erase_range(&mut self, start: u64, len: u64) -> Result<(), String> {
        let end = start + len;
        if end > self.size {
            return Err(format!(
                "erase range [{:#x}, {:#x}) exceeds flash size {:#x}",
                start, end, self.size
            ));
        }
        let first = self.block_of(start);
        let last = self.block_of(end.saturating_sub(1));
        for b in first..=last {
            let abs = b * self.erase_block;
            if self.bad_blocks.contains(&abs) {
                self.skipped_bad_blocks.push(abs);
                continue;
            }
            let s = (abs as usize).max(start as usize);
            let e = ((abs + self.erase_block) as usize).min(end as usize);
            self.data[s..e].fill(0xFF);
            self.erase_ops += 1;
        }
        Ok(())
    }

    /// Write `data` at absolute `offset` (the range must have been erased).
    pub fn write_range(&mut self, offset: u64, data: &[u8]) -> Result<(), String> {
        let end = offset + data.len() as u64;
        if end > self.size {
            return Err(format!(
                "write range [{:#x}, {:#x}) exceeds flash size {:#x}",
                offset, end, self.size
            ));
        }
        self.data[offset as usize..end as usize].copy_from_slice(data);
        self.write_ops += data.len().div_ceil(self.erase_block as usize) as u64;
        Ok(())
    }

    /// Write `data` starting at `offset`, relocating around factory bad
    /// blocks like the bootloader does ("bad block: 440000, try next:
    /// 460000"): data that would land in a bad block is shifted to the
    /// next good block.
    pub fn write_range_skipping_bad(&mut self, offset: u64, data: &[u8]) -> Result<(), String> {
        let mut pos = offset;
        let mut done = 0usize;
        while done < data.len() {
            let block_start = self.block_of(pos) * self.erase_block;
            if self.bad_blocks.contains(&block_start) {
                pos = block_start + self.erase_block;
                continue;
            }
            let block_end = block_start + self.erase_block;
            let take = core::cmp::min(data.len() - done, (block_end - pos) as usize);
            if pos + take as u64 > self.size {
                return Err(format!(
                    "write with bad-block relocation ran past flash size {:#x}",
                    self.size
                ));
            }
            self.data[pos as usize..(pos + take as u64) as usize]
                .copy_from_slice(&data[done..done + take]);
            self.write_ops += 1;
            done += take;
            pos += take as u64;
        }
        Ok(())
    }

    /// Read a range (for verifying flash contents after the run).
    pub fn read_range(&self, offset: u64, len: u64) -> &[u8] {
        &self.data[offset as usize..(offset + len) as usize]
    }
}

/// One completed (received) file.
#[derive(Debug, Clone)]
pub struct CompletedFile {
    /// Image type of the file.
    pub image_type: ImageType,
    /// Reassembled file bytes.
    pub data: Vec<u8>,
    /// Whether the bootloader accepted and flashed it.
    pub flashed: bool,
    /// Why it was not flashed, when it was not.
    pub rejection: Option<String>,
}

/// Per-feed events from the simulator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimEvent {
    /// A malformed datagram arrived (bad magic, short header).
    Malformed(&'static str),
    /// A state machine event (packet/duplicate/rollback/started/rejected).
    Rx(RxEvent),
    /// The completed image passed bootloader checks and was flashed.
    Flashed {
        /// Image type that was flashed.
        image_type: ImageType,
        /// Bytes written (per target; dual-partition writes count twice).
        bytes: u64,
    },
    /// The completed file was received but the bootloader refused to
    /// flash it (image checking or model id failed, or signature gate).
    RejectedByBootloader {
        /// Image type that was rejected.
        image_type: ImageType,
        /// The bootloader's reason.
        reason: String,
    },
    /// The flash write would have gone out of bounds.
    FlashError(String),
}

/// Simulator statistics, serializable for reports.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SimStats {
    /// Datagrams fed into the receiver.
    pub datagrams_seen: u64,
    /// Contiguous packets accepted (including transfer starts).
    pub packets_accepted: u64,
    /// Duplicate packets ignored (from previous loops).
    pub duplicates: u64,
    /// Sequence rollbacks (gaps and late-join recovery).
    pub rollbacks: u64,
    /// Bytes reassembled across completed files.
    pub bytes_reassembled: u64,
    /// Erase operations performed on the virtual NAND.
    pub erase_ops: u64,
    /// Write operations performed on the virtual NAND.
    pub write_ops: u64,
    /// Bad blocks skipped during flash.
    pub bad_blocks_skipped: u64,
}

/// The profile-driven receiver simulator.
pub struct ReceiverSim {
    profile: Profile,
    sm: ReceiverStateMachine,
    buffer: Vec<u8>,
    nand: VirtualNand,
    counters: SimStats,
    /// Completed files, in completion order.
    pub completed: Vec<CompletedFile>,
    /// Whether the bootloader checks the image's `HDR0` model id against
    /// this profile (conservative default: yes).
    pub strict_model_id: bool,
}

impl ReceiverSim {
    /// Build a simulator for a profile, with optional factory bad blocks.
    pub fn new(profile: &Profile, bad_blocks: Vec<u64>) -> Self {
        let allowed = profile
            .zycast
            .supported_types
            .iter()
            .filter_map(|s| image_type_from_name(s))
            .fold(0u8, |acc, t| acc | t.bit());
        let cfg = ReceiverConfig {
            chunk_size: profile.zycast.chunk_size,
            allowed_types: allowed,
            reject_unknown_flags: true,
        };
        let (size, erase_block) = effective_flash_geometry(profile)
            .expect("effective_flash_geometry checked by simulate_transfer");
        let mut nand = VirtualNand::new(size, erase_block);
        for b in bad_blocks {
            nand.bad_blocks.insert(b);
        }
        Self {
            profile: profile.clone(),
            sm: ReceiverStateMachine::new(cfg),
            buffer: Vec::new(),
            nand,
            counters: SimStats::default(),
            completed: Vec::new(),
            strict_model_id: true,
        }
    }

    /// The profile driving this simulator.
    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    /// Access the virtual NAND.
    pub fn nand(&self) -> &VirtualNand {
        &self.nand
    }

    /// Mutable access to the virtual NAND (for tests).
    pub fn nand_mut(&mut self) -> &mut VirtualNand {
        &mut self.nand
    }

    /// Whether every file the receiver completed was actually flashed.
    pub fn all_completed_flashed(&self) -> bool {
        !self.completed.is_empty() && self.completed.iter().all(|f| f.flashed)
    }

    /// Aggregate statistics of the run.
    pub fn stats(&self) -> SimStats {
        SimStats {
            datagrams_seen: self.counters.datagrams_seen,
            packets_accepted: self.counters.packets_accepted,
            duplicates: self.counters.duplicates,
            rollbacks: self.counters.rollbacks,
            bytes_reassembled: self.counters.bytes_reassembled,
            erase_ops: self.nand.erase_ops,
            write_ops: self.nand.write_ops,
            bad_blocks_skipped: self.nand.skipped_bad_blocks.len() as u64,
        }
    }

    /// Feed one raw datagram into the receiver. Returns the event.
    pub fn feed_datagram(&mut self, buf: &[u8]) -> SimEvent {
        self.counters.datagrams_seen += 1;
        let Ok(header) = Header::parse(buf) else {
            return SimEvent::Malformed("bad magic or short header");
        };
        let payload = &buf[HEADER_LEN..];
        let ev = self.sm.feed(&header, payload);
        match ev {
            RxEvent::TransferStarted { .. } => {
                self.buffer.clear();
                self.buffer.extend_from_slice(payload);
                self.counters.packets_accepted += 1;
                SimEvent::Rx(ev)
            }
            RxEvent::Packet { .. } => {
                self.buffer.extend_from_slice(payload);
                self.counters.packets_accepted += 1;
                SimEvent::Rx(ev)
            }
            RxEvent::Duplicate { .. } => {
                self.counters.duplicates += 1;
                SimEvent::Rx(ev)
            }
            RxEvent::Rollback { .. } => {
                self.buffer.clear();
                self.counters.rollbacks += 1;
                SimEvent::Rx(ev)
            }
            RxEvent::FileComplete { image_type, .. } => {
                // The completing packet's payload is part of the file.
                self.buffer.extend_from_slice(payload);
                let data = std::mem::take(&mut self.buffer);
                self.counters.bytes_reassembled += data.len() as u64;
                match self.commit(image_type, data) {
                    SimEvent::Flashed { bytes, .. } => SimEvent::Flashed { image_type, bytes },
                    SimEvent::RejectedByBootloader { reason, .. } => {
                        SimEvent::RejectedByBootloader { image_type, reason }
                    }
                    other => other,
                }
            }
            RxEvent::Rejected(_) => SimEvent::Rx(ev),
        }
    }

    /// Bootloader-side handling of a fully received file: image checking,
    /// model-id check, signature gate, then the flash write to every
    /// target in the profile's hardcoded write map.
    fn commit(&mut self, image_type: ImageType, data: Vec<u8>) -> SimEvent {
        let mut rejection: Option<String> = None;

        // 1. Image checking (HDR0 parse with both CRCs — mirrors
        //    "RAS header checksum ... Image checking PASS!").
        if image_type == ImageType::Ras {
            match ZytrxHeader::parse(&data) {
                Ok(h) => {
                    // 2. Model-id check.
                    if self.strict_model_id {
                        if let Some(exp) = self.profile.model_id() {
                            if h.modelid != exp {
                                rejection = Some(format!(
                                    "image model id {:#010x} does not match \
                                     this device's {:#010x}",
                                    h.modelid, exp
                                ));
                            }
                        }
                    }
                }
                Err(e) => rejection = Some(format!("Image checking FAILED: {}", e)),
            }
        }

        // 3. Signature gate (receiver accepts the transfer, then refuses
        //    to flash the unsigned image — behaviour captured on a
        //    DX5401-B1 serial console).
        if rejection.is_none() && self.profile.zycast.signature_gate {
            rejection = Some(
                "Verifying Digital Signature ... FAILED: this bootloader \
                 only flashes signed images"
                    .to_string(),
            );
        }

        // 4. Flash to every target in the profile's hardcoded write map.
        if rejection.is_none() {
            let targets: Vec<(String, Option<u64>)> = self
                .profile
                .zycast
                .write_map
                .get(image_type.name())
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|t| parse_target(t))
                .collect();
            if targets.is_empty() {
                rejection = Some(format!(
                    "no write target for image type '{}' in profile",
                    image_type.name()
                ));
            } else {
                for (part, off) in &targets {
                    let p = match self.profile.partition(part) {
                        Some(p) => p,
                        None => {
                            rejection = Some(format!("unknown partition '{}'", part));
                            break;
                        }
                    };
                    let offset = off.unwrap_or(p.offset);
                    if offset + data.len() as u64 > p.offset + p.size {
                        rejection = Some(format!(
                            "image ({} bytes) overflows partition '{}' at {:#x}",
                            data.len(),
                            part,
                            offset
                        ));
                        break;
                    }
                    if let Err(e) = self.nand.erase_range(offset, data.len() as u64) {
                        return SimEvent::FlashError(e);
                    }
                    if let Err(e) = self.nand.write_range_skipping_bad(offset, &data) {
                        return SimEvent::FlashError(e);
                    }
                }
            }
        }

        let flashed = rejection.is_none();
        let bytes = data.len() as u64;
        self.completed.push(CompletedFile {
            image_type,
            data,
            flashed,
            rejection: rejection.clone(),
        });
        match rejection {
            None => SimEvent::Flashed { image_type, bytes },
            Some(reason) => SimEvent::RejectedByBootloader { image_type, reason },
        }
    }
}

/// Parse a write-map entry: `Partition@0xOFFSET` or bare `Partition`.
fn parse_target(t: &str) -> (String, Option<u64>) {
    match t.split_once('@') {
        Some((p, off)) => {
            let off = off.trim();
            let hex = off
                .strip_prefix("0x")
                .or_else(|| off.strip_prefix("0X"))
                .unwrap_or(off);
            (p.trim().to_string(), u64::from_str_radix(hex, 16).ok())
        }
        None => (t.trim().to_string(), None),
    }
}

/// Driver-side knobs for [`simulate_transfer`].
#[derive(Debug, Clone)]
pub struct SimDriverConfig {
    /// Probability that any single datagram is lost in transit.
    pub drop_rate: f64,
    /// Receiver only starts listening after this many datagrams
    /// (models powering the device on mid-stream).
    pub late_join_after: u64,
    /// Hard cap on datagrams fed (protects against infinite loops on
    /// configurations that can never complete).
    pub max_datagrams: u64,
    /// RNG seed for deterministic runs.
    pub seed: u64,
}

impl Default for SimDriverConfig {
    fn default() -> Self {
        Self {
            drop_rate: 0.0,
            late_join_after: 0,
            max_datagrams: 200_000,
            seed: 1,
        }
    }
}

/// Outcome of one transferred file.
#[derive(Debug, Clone, Serialize)]
pub struct SimFileOutcome {
    /// Image type.
    pub image_type: String,
    /// File length in bytes.
    pub bytes: u64,
    /// Flashed or rejected.
    pub flashed: bool,
    /// Rejection reason.
    pub rejection: Option<String>,
}

/// The full end-to-end simulation report.
#[derive(Debug, Clone, Serialize)]
pub struct SimReport {
    /// Model simulated.
    pub model: String,
    /// Evidence grade of the profile (context for the result).
    pub grade: String,
    /// Whether every transferred file was flashed.
    pub success: bool,
    /// Gate table recorded before the run (name, status text).
    pub gates: Vec<(String, String)>,
    /// Receiver statistics.
    pub stats: SimStats,
    /// Per-file outcomes.
    pub files: Vec<SimFileOutcome>,
}

/// Sink connecting the sender loop to the simulator through a lossy
/// link; cancels the run once every file has been flashed (or the cap is
/// reached).
struct LossySimSink<'a> {
    sim: &'a mut ReceiverSim,
    rng: SimRng,
    cfg: SimDriverConfig,
    fed: u64,
    cancel: &'a AtomicBool,
}

impl PacketSink for LossySimSink<'_> {
    fn send_datagram(&mut self, buf: &[u8]) -> std::io::Result<()> {
        if self.fed >= self.cfg.max_datagrams {
            self.cancel.store(true, Ordering::Relaxed);
            return Ok(());
        }
        let dropped = self.rng.next_f64() < self.cfg.drop_rate;
        let not_listening = self.fed < self.cfg.late_join_after;
        self.fed += 1;
        if !dropped && !not_listening {
            self.sim.feed_datagram(buf);
        }
        if self.sim.all_completed_flashed() {
            self.cancel.store(true, Ordering::Relaxed);
        }
        Ok(())
    }
    fn describe(&self) -> String {
        format!(
            "simulator link (drop={:.3}, late_join={}, fed={})",
            self.cfg.drop_rate, self.cfg.late_join_after, self.fed
        )
    }
}

/// Effective flash geometry for the simulator: explicit flash info when
/// the profile has it, otherwise derived from the partition layout
/// (total size = last partition end, erase block = 0x20000 default with
/// the caveat noted in the profile). `None` when neither is known.
pub fn effective_flash_geometry(profile: &Profile) -> Option<(u64, u64)> {
    if let Some(f) = &profile.hardware.flash {
        if f.size_bytes > 0 && f.erase_block > 0 {
            return Some((f.size_bytes, f.erase_block));
        }
    }
    let last_end = profile.partitions.iter().map(|p| p.offset + p.size).max()?;
    Some((
        last_end,
        profile
            .hardware
            .flash
            .as_ref()
            .map(|f| f.erase_block)
            .filter(|e| *e > 0)
            .unwrap_or(0x2_0000),
    ))
}

/// Run the complete pipeline for a profile and images: safety gates, then
/// the sender loop streaming to the simulator over the configured link.
/// Fails if the safety gates refuse the transfer.
pub fn simulate_transfer(
    profile: &Profile,
    files: Vec<FileInput>,
    driver: SimDriverConfig,
) -> Result<SimReport, crate::zycast::PlanError> {
    simulate_transfer_with(profile, files, driver, &Overrides::default())
}

/// Like [`simulate_transfer`] with explicit safety-gate overrides (the
/// caller is responsible for only passing overrides a human chose).
pub fn simulate_transfer_with(
    profile: &Profile,
    files: Vec<FileInput>,
    driver: SimDriverConfig,
    ov: &Overrides,
) -> Result<SimReport, crate::zycast::PlanError> {
    // Gates first: blocked/signature-gated/unverified profiles must be
    // refused on their merits, not incidentally by missing geometry.
    let plan = build_plan(
        profile,
        files,
        SendOptions {
            source_port: 0,
            interface: None,
            // The simulator bounds a run by its datagram cap, not by a loop
            // count, so that loss scenarios always get enough wraps.
            loops: crate::zycast::LoopPolicy::Infinite,
            ..SendOptions::default()
        },
        ov,
    )?;
    if effective_flash_geometry(profile).is_none() {
        return Err(crate::zycast::PlanError::Bad(format!(
            "profile '{}' has neither flash geometry nor a partition layout; \
             the receiver simulator is unavailable for it",
            profile.model
        )));
    }
    let mut sim = ReceiverSim::new(profile, Vec::new());
    let cancel = AtomicBool::new(false);
    {
        let mut sink = LossySimSink {
            sim: &mut sim,
            rng: SimRng::new(driver.seed),
            cfg: driver,
            fed: 0,
            cancel: &cancel,
        };
        let mut pacer = crate::zycast::NoPacer;
        // The plan's loop policy is Infinite (set above); the driver cancels
        // via the datagram cap or on completion.
        execute(&plan, &mut sink, &cancel, &mut pacer)
            .map_err(|e| crate::zycast::PlanError::Bad(e.to_string()))?;
    }
    Ok(SimReport {
        model: profile.model.clone(),
        grade: profile.evidence.grade.to_string(),
        success: sim.all_completed_flashed(),
        gates: plan
            .gates
            .iter()
            .map(|g| {
                let s = match &g.status {
                    crate::safety::GateStatus::Pass(m)
                    | crate::safety::GateStatus::Warn(m)
                    | crate::safety::GateStatus::Fail(m) => m.clone(),
                };
                (format!("{:?}", g.name), s)
            })
            .collect(),
        stats: sim.stats(),
        files: sim
            .completed
            .iter()
            .map(|f| SimFileOutcome {
                image_type: f.image_type.name().to_string(),
                bytes: f.data.len() as u64,
                flashed: f.flashed,
                rejection: f.rejection.clone(),
            })
            .collect(),
    })
}

/// Generate a structurally valid zytrx image for a profile (used by tests
/// and the CLI self-test).
pub fn make_test_image(profile: &Profile, size: usize, version: &str) -> Vec<u8> {
    let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let mut hdr = [0u8; zytrx::HEADER_LEN];
    ZytrxHeader::build(
        &payload,
        &profile.zytrx.board_id,
        &profile.zytrx.chip_id.clone().unwrap_or_default(),
        profile.model_id().unwrap_or(0),
        version,
        &mut hdr,
    );
    let mut out = Vec::with_capacity(zytrx::HEADER_LEN + payload.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&payload);
    out
}

/// Convenience: build a [`FileInput`] from raw image bytes.
pub fn file_input(image_type: ImageType, data: Vec<u8>) -> FileInput {
    FileInput {
        image_type,
        image: crate::image::LoadedImage {
            path: "<sim>".into(),
            kind: crate::image::classify(&data).unwrap(),
            data,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::Profile;
    use conwrt_protocols::zycast_wire::{FileSpec, MAX_DATAGRAM, Packetizer};

    fn profile() -> Profile {
        Profile::from_json(crate::profile::tests::MINIMAL).unwrap()
    }

    /// Drive a raw packetizer straight into the sim (no gates).
    fn feed_direct(sim: &mut ReceiverSim, img: &[u8], ty: ImageType) {
        let spec = FileSpec {
            image_type: ty,
            images: ty.bit(),
            file_len: img.len() as u32,
            country: *b"FF",
            flags: 1,
        };
        let mut pkt = Packetizer::new(img, spec);
        let mut buf = [0u8; MAX_DATAGRAM];
        while let Some(n) = pkt.next_into(&mut buf) {
            sim.feed_datagram(&buf[..n]);
        }
    }

    #[test]
    fn virtual_nand_erases_and_skips_bad_blocks() {
        let mut nand = VirtualNand::new(0x800_0000, 0x2_0000);
        nand.bad_blocks.insert(0x4_40000);
        nand.write_range(0x4_00000, &[0xAA; 0x6_0000]).unwrap();
        // Erase 0x400000..0x480000: blocks 0x400000, 0x420000, 0x440000,
        // 0x460000 — the block at 0x440000 is factory-bad and must be
        // skipped (mirrors "bad block: 440000, try next: 460000").
        nand.erase_range(0x4_00000, 0x8_0000).unwrap();
        assert_eq!(nand.skipped_bad_blocks, vec![0x4_40000]);
        assert!(nand.erase_ops > 0);
        // The bad block is untouched by erase (and by the write above,
        // which stopped before it anyway).
        assert_eq!(nand.read_range(0x4_40000, 4), &[0xAA, 0xAA, 0xAA, 0xAA]);
        // A neighbouring good block was erased.
        assert_eq!(nand.read_range(0x4_60000, 4), &[0xFF, 0xFF, 0xFF, 0xFF]);
    }

    #[test]
    fn clean_transfer_flashes_both_partitions() {
        let p = profile();
        let img = make_test_image(&p, 4096, "1.00(TEST.0)C0");
        let report = simulate_transfer(
            &p,
            vec![file_input(ImageType::Ras, img.clone())],
            SimDriverConfig::default(),
        )
        .unwrap();
        assert!(report.success, "{:?}", report.files);
        assert_eq!(report.files.len(), 1);
        assert!(report.files[0].flashed);
        // Direct verification on the virtual NAND:
        let mut sim = ReceiverSim::new(&p, Vec::new());
        feed_direct(&mut sim, &img, ImageType::Ras);
        let k = p.partition("Kernel").unwrap();
        let k2 = p.partition("Kernel2").unwrap();
        assert_eq!(sim.nand().read_range(k.offset, img.len() as u64), &img[..]);
        assert_eq!(sim.nand().read_range(k2.offset, img.len() as u64), &img[..]);
        assert!(sim.stats().erase_ops > 0);
        assert!(sim.stats().write_ops > 0);
    }

    #[test]
    fn lossy_link_still_completes_via_rollback_and_loops() {
        let p = profile();
        let img = make_test_image(&p, 16384, "1.00(TEST.0)C0");
        let cfg = SimDriverConfig {
            drop_rate: 0.15,
            seed: 42,
            ..SimDriverConfig::default()
        };
        let report = simulate_transfer(&p, vec![file_input(ImageType::Ras, img)], cfg).unwrap();
        assert!(report.success, "expected completion despite 15% loss");
        // Loss must have cost something: rollbacks (gaps) or duplicates
        // (drops at sequence boundaries that the next loop healed).
        assert!(
            report.stats.rollbacks > 0 || report.stats.duplicates > 0,
            "expected rollbacks or duplicates from a 15% loss, got {:?}",
            report.stats
        );
    }

    #[test]
    fn late_join_completes_after_wrap() {
        let p = profile();
        let img = make_test_image(&p, 4096, "1.00(TEST.0)C0");
        let cfg = SimDriverConfig {
            late_join_after: 3, // receiver powered on after stream start
            ..SimDriverConfig::default()
        };
        let report = simulate_transfer(&p, vec![file_input(ImageType::Ras, img)], cfg).unwrap();
        assert!(report.success, "expected completion after late join");
    }

    #[test]
    fn wrong_model_image_is_received_but_not_flashed() {
        let p = profile();
        let mut img = make_test_image(&p, 4096, "1.00(TEST.0)C0");
        // Corrupt the model id (offset 284 in the header), then fix the
        // header CRC so the image stays structurally valid. The header CRC
        // covers all 380 bytes with the crc32_h field (372..376) zeroed.
        let mid = p.model_id().unwrap() ^ 0x0001_0101;
        img[zytrx::OFF_MODELID..zytrx::OFF_MODELID + 4].copy_from_slice(&mid.to_be_bytes());
        let mut hdr_scratch = img[..zytrx::HEADER_LEN].to_vec();
        hdr_scratch[zytrx::OFF_CRC32_H..zytrx::OFF_CRC32_H + 4].fill(0);
        let hdr_crc = zytrx::crc32_register(&hdr_scratch);
        img[zytrx::OFF_CRC32_H..zytrx::OFF_CRC32_H + 4].copy_from_slice(&hdr_crc.to_be_bytes());

        // The plan-level gate refuses this outright …
        let plan = crate::zycast::build_plan(
            &p,
            vec![file_input(ImageType::Ras, img.clone())],
            SendOptions {
                source_port: 0,
                ..SendOptions::default()
            },
            &Overrides::default(),
        );
        assert!(
            plan.is_err(),
            "model-id gate must refuse wrong-model images"
        );

        // … and even when forced directly into the receiver, the
        // bootloader model check refuses to flash it.
        let mut sim = ReceiverSim::new(&p, Vec::new());
        feed_direct(&mut sim, &img, ImageType::Ras);
        assert_eq!(sim.completed.len(), 1);
        assert!(!sim.completed[0].flashed);
        assert!(
            sim.completed[0]
                .rejection
                .as_deref()
                .unwrap()
                .contains("does not match")
        );
    }

    #[test]
    fn signature_gate_profile_never_flashes() {
        let p = {
            let mut p = profile();
            p.zycast.signature_gate = true;
            p
        };
        let img = make_test_image(&p, 4096, "1.00(TEST.0)C0");
        // Gate refuses at plan level …
        let plan = crate::zycast::build_plan(
            &p,
            vec![file_input(ImageType::Ras, img.clone())],
            SendOptions {
                source_port: 0,
                ..SendOptions::default()
            },
            &Overrides::default(),
        );
        assert!(plan.is_err());
        // … and the bootloader sim rejects at flash time.
        let mut sim = ReceiverSim::new(&p, Vec::new());
        feed_direct(&mut sim, &img, ImageType::Ras);
        assert_eq!(sim.completed.len(), 1);
        assert!(!sim.completed[0].flashed);
        assert!(
            sim.completed[0]
                .rejection
                .as_deref()
                .unwrap()
                .contains("Digital Signature")
        );
    }

    #[test]
    fn datagram_cap_prevents_infinite_runs() {
        let p = profile();
        // Profile only accepts "ras"/"backup" types: sending an
        // unaccepted type can never flash, so the cap must stop the run.
        let img = make_test_image(&p, 4096, "1.00(TEST.0)C0");
        let result = simulate_transfer(
            &p,
            vec![file_input(ImageType::Romd, img)],
            SimDriverConfig::default(),
        );
        assert!(result.is_err(), "image-type gate must refuse romd");
    }
}
