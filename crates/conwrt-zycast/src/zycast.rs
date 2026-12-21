//! The zycast sender: plan construction, gate enforcement, streaming.
//!
//! A [`SendPlan`] is built from a device profile, the images to send and
//! the user's options. Building the plan runs every applicable safety gate
//! (see [`crate::safety`]); a failing gate refuses the plan before any
//! traffic is generated.
//!
//! [`execute`] streams the plan to any [`crate::transport::PacketSink`] —
//! real UDP multicast, a record file, the simulator, or a dry run.
//!
//! ## Loop policy (hardware-proven default)
//!
//! Receivers power on **while the sender is already running** (this is the
//! documented field procedure — see the NR7302 flashing guide) and only
//! flash after receiving a complete, gap-free sequence of a file. The
//! sender therefore repeats the whole transfer **forever** by default and
//! is stopped with Ctrl-C once the target reboots or the operator is
//! satisfied; this mirrors the reference C implementation. A fixed loop
//! count is accepted for lab use, but a count below three cannot deliver
//! a complete sequence to a receiver that joined mid-stream — the plan
//! records a warning in that case.
//!
//! A receiver that is a daemon in the vendor firmware arms late and
//! listens once (see [`crate::profile::Receiver`]). For such a profile the
//! plan refuses a stream that ends before the window opens and names the
//! loop count that would cover it ([`SendPlan::window_cover`]).

use crate::profile::{Profile, ReceiverClass};
use crate::safety::{Gate, Gates, Overrides, evaluate};
use crate::transport::PacketSink;
use conwrt_protocols::zycast_wire::{
    CHUNK_SIZE, FileSpec, Flag, HEADER_LEN, Header, ImageType, Packetizer, checksum,
};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// How many times the sender repeats the full transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopPolicy {
    /// Repeat forever. conwrt policy: never the default. The bootloader
    /// listens on EVERY boot, so an unbounded sender is a reflash loop (the
    /// 2026-09 incident class, see `docs/zycast.md` §1b). Opt-in only, via
    /// `conwrt zycast send --forever`.
    Infinite,
    /// Repeat a fixed number of times (the default): a receiver that joins
    /// late or loses packets completes on a later loop, and the stream ends
    /// by itself.
    Fixed(u32),
}

/// Default number of loops for a fixed loop policy. The bench-proven count
/// for the NR7101 flow (15 loops at the 10 ms pacing of a ~7 MB image takes
/// roughly 18 minutes and leaves late-joining receivers enough wraps).
pub const DEFAULT_LOOPS: u32 = 15;

/// Pause between two loops, matching the Go/C reference senders' loop gap.
pub const LOOP_GAP_MS: u64 = 200;

impl Default for LoopPolicy {
    fn default() -> Self {
        Self::Fixed(DEFAULT_LOOPS)
    }
}

/// One image to send, with its target image type.
#[derive(Debug, Clone)]
pub struct FileInput {
    /// Protocol image type of this file.
    pub image_type: ImageType,
    /// The loaded (and gate-checked) image.
    pub image: crate::image::LoadedImage,
}

/// Sender options filled from the CLI (or defaults from the profile).
#[derive(Debug, Clone)]
pub struct SendOptions {
    /// Override the profile's country code (`None` = profile default).
    pub country: Option<String>,
    /// Override the profile's inter-packet delay (milliseconds).
    pub packet_delay_ms: Option<u64>,
    /// Loop policy; defaults to a bounded [`LoopPolicy::Fixed`] of
    /// [`DEFAULT_LOOPS`] loops (conwrt policy: the stream always ends).
    pub loops: LoopPolicy,
    /// Egress interface unicast address, if given.
    pub interface: Option<Ipv4Addr>,
    /// Sender source port (also the exclusive-bind flash mutex).
    pub source_port: u16,
    /// Skip the `set-debug` default flag.
    pub no_debug_flag: bool,
}

impl Default for SendOptions {
    fn default() -> Self {
        Self {
            country: None,
            packet_delay_ms: None,
            loops: LoopPolicy::default(),
            interface: None,
            source_port: 5634,
            no_debug_flag: false,
        }
    }
}

/// A fully validated send plan.
#[derive(Debug, Clone)]
pub struct SendPlan {
    /// The device profile this plan targets.
    pub profile: Profile,
    /// Images to send, in order.
    pub files: Vec<FileInput>,
    /// Effective country code.
    pub country: [u8; 2],
    /// Effective post-transfer flags.
    pub flags: u8,
    /// Effective inter-packet delay.
    pub packet_delay_ms: u64,
    /// Loop policy.
    pub loops: LoopPolicy,
    /// Egress interface.
    pub interface: Option<Ipv4Addr>,
    /// Sender source port.
    pub source_port: u16,
    /// Destination (multicast group, port).
    pub dest: SocketAddrV4,
    /// The gate report computed at plan time.
    pub gates: Vec<Gate>,
}

/// Errors from plan construction.
#[derive(Debug)]
pub enum PlanError {
    /// A safety gate failed; the full report is included.
    Gates(Gates),
    /// Bad input (country code format, unknown interface, ...).
    Bad(String),
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gates(g) => write!(f, "safety gate failure:\n{}", g),
            Self::Bad(m) => write!(f, "{}", m),
        }
    }
}

impl std::error::Error for PlanError {}

/// Build a validated plan. Fails if any gate fails.
pub fn build_plan(
    profile: &Profile,
    files: Vec<FileInput>,
    opts: SendOptions,
    ov: &Overrides,
) -> Result<SendPlan, PlanError> {
    if files.is_empty() {
        return Err(PlanError::Bad("no images given".into()));
    }
    let mut gates = Vec::new();
    for f in &files {
        let g = evaluate(profile, f.image_type, Some(&f.image), ov);
        gates.extend(g.gates);
    }
    let all = Gates { gates };
    if !all.ok() {
        return Err(PlanError::Gates(all));
    }

    let country = match &opts.country {
        Some(c) => {
            let b = c.as_bytes();
            if b.len() != 2 || !b.iter().all(|x| x.is_ascii_uppercase()) {
                return Err(PlanError::Bad(format!(
                    "country code must be two uppercase ASCII characters, got {:?}",
                    c
                )));
            }
            [b[0], b[1]]
        }
        None => {
            let b = profile.zycast.country_code.as_bytes();
            [b[0], b[1]]
        }
    };

    let mut flags = 0u8;
    if !opts.no_debug_flag
        && profile
            .zycast
            .default_flags
            .iter()
            .any(|f| f == "set-debug")
    {
        flags |= Flag::SetDebug.bit();
    }
    if ov.erase_rom {
        flags |= Flag::EraseRom.bit();
    }
    if ov.erase_romd {
        flags |= Flag::EraseRomd.bit();
    }

    let dest = SocketAddrV4::new(
        Ipv4Addr::from_str(&profile.zycast.destination)
            .map_err(|e| PlanError::Bad(format!("bad destination: {}", e)))?,
        profile.zycast.port,
    );

    Ok(SendPlan {
        profile: profile.clone(),
        files,
        country,
        flags,
        packet_delay_ms: opts
            .packet_delay_ms
            .unwrap_or(profile.zycast.packet_delay_ms),
        loops: opts.loops,
        interface: opts.interface,
        source_port: opts.source_port,
        dest,
        gates: all.gates,
    })
    .and_then(|plan| {
        // A receiver that arms after power-on must find the stream still
        // running: a bounded stream that ends earlier is refused here,
        // before anyone waits a minute for a window that never sees a packet.
        if let LoopPolicy::Fixed(n) = plan.loops {
            if let Some(w) = plan.window_cover() {
                if n < w.min_loops {
                    return Err(PlanError::Bad(format!(
                        "the stream ends after {}, but this receiver arms {} s after \
                         power-on{}: its window would never be reached. Use `--loops {}` \
                         or more, or `--forever`",
                        seconds_text(w.stream.unwrap_or_default()),
                        w.arms_after_s,
                        w.waits_s
                            .map(|s| format!(" and then waits {s} s for a first packet"))
                            .unwrap_or_default(),
                        w.min_loops
                    )));
                }
            }
        }
        Ok(plan)
    })
}

/// `55.2s`, `3m6.0s`: a duration for plan and gate text.
pub fn seconds_text(d: Duration) -> String {
    let tenths = d.as_millis() / 100;
    if tenths >= 600 {
        format!(
            "{}m{}.{:01}s",
            tenths / 600,
            (tenths / 10) % 60,
            tenths % 10
        )
    } else {
        format!("{}.{:01}s", tenths / 10, tenths % 10)
    }
}

/// How the sender's stream relates to the window of a receiver that arms
/// after power-on (see [`Profile::receiver`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowCover {
    /// Seconds after power-on at which the receiver arms.
    pub arms_after_s: u64,
    /// How long the receiver then waits for a first packet (`None` when
    /// that was not measured).
    pub waits_s: Option<u64>,
    /// How long the stream runs under the plan; `None` for `--forever`.
    pub stream: Option<Duration>,
    /// The stream length that is sure to put datagrams inside the window.
    pub needed: Duration,
    /// The fewest loops whose stream is that long.
    pub min_loops: u32,
}

impl SendPlan {
    /// Total payload bytes across all files.
    pub fn total_bytes(&self) -> u64 {
        self.files.iter().map(|f| f.image.data.len() as u64).sum()
    }

    /// Total datagram count for one complete loop.
    pub fn datagrams_per_loop(&self) -> u64 {
        self.files
            .iter()
            .map(|f| f.image.data.len().div_ceil(CHUNK_SIZE) as u64)
            .sum()
    }

    /// Rough lower bound of one loop's duration at the configured delay.
    pub fn loop_duration(&self) -> Duration {
        Duration::from_millis(self.datagrams_per_loop() * self.packet_delay_ms.max(1))
    }

    /// How long `loops` loops keep the stream running, loop gaps included.
    pub fn stream_duration(&self, loops: u32) -> Duration {
        let loops = loops.max(1) as u64;
        let loop_ms = self.loop_duration().as_millis() as u64;
        Duration::from_millis(loop_ms * loops + LOOP_GAP_MS * (loops - 1))
    }

    /// For a receiver that arms after power-on, with a measured arm time:
    /// the window against this plan's stream. `None` for every other
    /// profile.
    pub fn window_cover(&self) -> Option<WindowCover> {
        let rx = self.profile.receiver.as_ref()?;
        if rx.class != ReceiverClass::Userspace {
            return None;
        }
        let arms_after_s = rx.arms_after_s?;
        let waits_s = rx.waits_s;
        // The window spans [arm, arm + waits). A stream that ends at or
        // after arm + waits has sent datagrams throughout it.
        let needed = Duration::from_secs(arms_after_s + waits_s.unwrap_or(0));
        let cycle = self.loop_duration() + Duration::from_millis(LOOP_GAP_MS);
        let min_loops = (needed + Duration::from_millis(LOOP_GAP_MS))
            .as_millis()
            .div_ceil(cycle.as_millis().max(1));
        let min_loops = u32::try_from(min_loops).unwrap_or(u32::MAX).max(1);
        Some(WindowCover {
            arms_after_s,
            waits_s,
            stream: match self.loops {
                LoopPolicy::Infinite => None,
                LoopPolicy::Fixed(n) => Some(self.stream_duration(n)),
            },
            needed,
            min_loops,
        })
    }

    /// The transfer-wide `images` bitmap (all file types OR-ed).
    pub fn images_bitmap(&self) -> u8 {
        self.files
            .iter()
            .fold(0u8, |acc, f| acc | f.image_type.bit())
    }

    /// Country code as a display string.
    pub fn country_string(&self) -> String {
        String::from_utf8_lossy(&self.country).into_owned()
    }
}

/// Statistics of an executed send.
#[derive(Debug, Clone, Default)]
pub struct SendReport {
    /// Datagrams handed to the sink.
    pub datagrams: u64,
    /// Payload bytes handed to the sink (header excluded).
    pub payload_bytes: u64,
    /// Number of complete loops started.
    pub loops_started: u32,
    /// Whether the run ended by cancellation (normal for `Infinite`).
    pub cancelled: bool,
    /// Wall time of the run.
    pub elapsed: Duration,
}

/// Inter-packet pacing strategy.
pub trait Pacer {
    /// Called after each datagram (except the last of a run) with the
    /// 1-based datagram index.
    fn pace(&mut self, datagram_index: u64);
    /// Called once between two loops. Real-time pacers pause here (the
    /// reference senders' loop gap); test pacers do nothing.
    fn loop_gap(&mut self) {}
}

/// Real-time pacer: sleeps `delay_ms` between datagrams (matches
/// `zycast -t`: "No need to kill the network. The target can't process
/// packets as fast as we send them anyway.") and [`LOOP_GAP_MS`] between
/// loops.
pub struct SleepPacer {
    /// Delay between datagrams.
    pub delay_ms: u64,
}

impl Pacer for SleepPacer {
    fn pace(&mut self, _i: u64) {
        std::thread::sleep(Duration::from_millis(self.delay_ms));
    }

    fn loop_gap(&mut self) {
        std::thread::sleep(Duration::from_millis(LOOP_GAP_MS));
    }
}

/// Test/lab pacer: no waiting.
#[derive(Default)]
pub struct NoPacer;

impl Pacer for NoPacer {
    fn pace(&mut self, _i: u64) {}
}

/// Stream the plan to `sink`, pacing with `pacer`, until the loop policy
/// is satisfied or `cancel` becomes true. Returns send statistics.
pub fn execute(
    plan: &SendPlan,
    sink: &mut dyn PacketSink,
    cancel: &AtomicBool,
    pacer: &mut dyn Pacer,
) -> std::io::Result<SendReport> {
    let started = Instant::now();
    let mut report = SendReport::default();
    let images = plan.images_bitmap();
    let mut scratch = [0u8; HEADER_LEN + CHUNK_SIZE];

    'outer: loop {
        report.loops_started += 1;
        for file in &plan.files {
            let spec = FileSpec {
                image_type: file.image_type,
                images,
                file_len: file.image.data.len() as u32,
                country: plan.country,
                flags: plan.flags,
            };
            let mut pkt = Packetizer::new(&file.image.data, spec);
            while let Some(n) = pkt.next_into(&mut scratch) {
                if cancel.load(Ordering::Relaxed) {
                    report.cancelled = true;
                    break 'outer;
                }
                sink.send_datagram(&scratch[..n])?;
                report.datagrams += 1;
                report.payload_bytes += n as u64 - HEADER_LEN as u64;
                if !cancel.load(Ordering::Relaxed) {
                    pacer.pace(report.datagrams);
                }
            }
            if cancel.load(Ordering::Relaxed) {
                report.cancelled = true;
                break 'outer;
            }
        }
        match plan.loops {
            LoopPolicy::Infinite => {}
            LoopPolicy::Fixed(n) => {
                if report.loops_started >= n {
                    break;
                }
            }
        }
        // Loop gap: the reference senders pause between passes, which also
        // gives the receiver a quiet moment to roll its descriptor back to
        // packet 0 before the next wrap arrives.
        if !cancel.load(Ordering::Relaxed) {
            pacer.loop_gap();
        }
    }
    report.elapsed = started.elapsed();
    Ok(report)
}

/// Verify a datagram against the plan's parameters (used by tests and the
/// simulator to double-check every field the reference sender would set).
pub fn datagram_matches_plan(plan: &SendPlan, buf: &[u8]) -> Result<(), String> {
    let h = Header::parse(buf).map_err(|e| format!("bad header: {}", e))?;
    let payload = &buf[HEADER_LEN..];
    if payload.len() as u32 != h.packet_len {
        return Err(format!(
            "payload {} != header packet_len {}",
            payload.len(),
            h.packet_len
        ));
    }
    if h.checksum != checksum(payload) {
        return Err("checksum mismatch".into());
    }
    if h.country != plan.country {
        return Err(format!(
            "country {:?} != plan {:?}",
            h.country, plan.country
        ));
    }
    if h.flags != plan.flags {
        return Err(format!(
            "flags {:#04x} != plan {:#04x}",
            h.flags, plan.flags
        ));
    }
    if h.images != plan.images_bitmap() {
        return Err(format!(
            "images bitmap {:#04x} != plan {:#04x}",
            h.images,
            plan.images_bitmap()
        ));
    }
    let known = plan
        .files
        .iter()
        .any(|f| f.image_type.bit() == h.image_type && f.image.data.len() as u32 == h.file_len);
    if !known {
        return Err(format!(
            "no planned file has type {:#04x} with length {}",
            h.image_type, h.file_len
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::{LoadedImage, classify};
    use crate::profile::Profile;

    fn plan_two_files() -> SendPlan {
        let p = Profile::from_json(crate::profile::tests::MINIMAL).unwrap();
        let mk = |ty: ImageType, size: usize| FileInput {
            image_type: ty,
            image: LoadedImage {
                path: "<gen>".into(),
                data: build_zx(size),
                kind: classify(&build_zx(size)).unwrap(),
            },
        };
        let files = vec![mk(ImageType::Ras, 3000), mk(ImageType::Backup, 1500)];
        build_plan(&p, files, SendOptions::default(), &Overrides::default()).unwrap()
    }

    fn build_zx(size: usize) -> Vec<u8> {
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let mut hdr = [0u8; conwrt_protocols::zytrx::HEADER_LEN];
        conwrt_protocols::zytrx::ZytrxHeader::build(
            &payload,
            "TEST-1",
            "MT7621A",
            0x0102_0304,
            "v",
            &mut hdr,
        );
        let mut v = Vec::new();
        v.extend_from_slice(&hdr);
        v.extend_from_slice(&payload);
        v
    }

    #[test]
    fn plan_counts_datagrams() {
        let plan = plan_two_files();
        // 3000+380 bytes -> 4 packets; 1500+380 -> 2 packets
        assert_eq!(plan.datagrams_per_loop(), 6);
        assert_eq!(plan.total_bytes(), 3380 + 1880);
        assert_eq!(
            plan.images_bitmap(),
            ImageType::Ras.bit() | ImageType::Backup.bit()
        );
    }

    #[test]
    fn execute_produces_valid_stream() {
        use crate::transport::NullSink;
        let mut plan = plan_two_files();
        plan.loops = LoopPolicy::Fixed(2);
        let cancel = AtomicBool::new(false);
        let mut sink = NullSink::new();
        let mut pacer = NoPacer;
        let report = execute(&plan, &mut sink, &cancel, &mut pacer).unwrap();
        assert_eq!(report.loops_started, 2);
        assert_eq!(report.datagrams, 12);
        assert!(!report.cancelled);
        // re-verify every datagram field by field via record sink
        let mut buf: Vec<u8> = Vec::new();
        {
            let mut rec = crate::transport::RecordSink::new(&mut buf).unwrap();
            let mut pacer = NoPacer;
            execute(&plan, &mut rec, &cancel, &mut pacer).unwrap();
        }
        let mut it = crate::transport::RecordIter::new(&buf[..]).unwrap();
        let mut checked = 0;
        while let Some(d) = it.next_datagram().unwrap() {
            datagram_matches_plan(&plan, &d).unwrap();
            checked += 1;
        }
        assert_eq!(checked, 12);
    }

    #[test]
    fn fixed_single_loop_is_allowed_but_warned_in_docs() {
        // one loop is legal for lab use; the plan records it as given.
        let p = Profile::from_json(crate::profile::tests::MINIMAL).unwrap();
        let files = vec![FileInput {
            image_type: ImageType::Ras,
            image: LoadedImage {
                path: "<gen>".into(),
                data: build_zx(1000),
                kind: classify(&build_zx(1000)).unwrap(),
            },
        }];
        let opts = SendOptions {
            loops: LoopPolicy::Fixed(1),
            ..SendOptions::default()
        };
        let plan = build_plan(&p, files, opts, &Overrides::default()).unwrap();
        assert_eq!(plan.loops, LoopPolicy::Fixed(1));
    }

    #[test]
    fn cancel_stops_mid_loop() {
        let plan = plan_two_files();
        let cancel = AtomicBool::new(false);
        let mut sink = crate::transport::NullSink::new();
        let pacer = |i: u64| {
            if i == 3 {
                cancel.store(true, Ordering::Relaxed);
            }
        };
        // closure-based pacer via adapter
        struct F<F2: FnMut(u64)>(F2);
        impl<F2: FnMut(u64)> Pacer for F<F2> {
            fn pace(&mut self, i: u64) {
                (self.0)(i)
            }
        }
        let report = execute(&plan, &mut sink, &cancel, &mut F(pacer)).unwrap();
        assert!(report.cancelled);
        assert!(report.datagrams <= 5);
    }

    #[test]
    fn bad_country_rejected() {
        let p = Profile::from_json(crate::profile::tests::MINIMAL).unwrap();
        let files = vec![FileInput {
            image_type: ImageType::Ras,
            image: LoadedImage {
                path: "<gen>".into(),
                data: build_zx(1000),
                kind: classify(&build_zx(1000)).unwrap(),
            },
        }];
        let opts = SendOptions {
            country: Some("xx".into()), // must be uppercase
            ..SendOptions::default()
        };
        assert!(build_plan(&p, files, opts, &Overrides::default()).is_err());
    }

    #[test]
    fn a_late_arming_receiver_gets_a_stream_that_reaches_its_window() {
        use crate::profile::{AfterWrite, Receiver, ReceiverClass};
        let mut p = Profile::from_json(crate::profile::tests::MINIMAL).unwrap();
        p.receiver = Some(Receiver {
            class: ReceiverClass::Userspace,
            arms_after_s: Some(55),
            waits_s: Some(3),
            after_write: AfterWrite::Parks,
        });
        let files = || {
            vec![FileInput {
                image_type: ImageType::Ras,
                image: LoadedImage {
                    path: "<gen>".into(),
                    data: build_zx(3000),
                    kind: classify(&build_zx(3000)).unwrap(),
                },
            }]
        };
        // 4 datagrams a loop at 10 ms: 15 loops keep the stream up for
        // 740 ms. The receiver arms at 55 s: the plan is refused and
        // names what would work.
        let err = build_plan(&p, files(), SendOptions::default(), &Overrides::default())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("arms 55 s after power-on and then waits 3 s")
                && err.contains("--loops 243"),
            "{err}"
        );

        // The smallest loop count that covers the window is accepted …
        let opts = SendOptions {
            loops: LoopPolicy::Fixed(243),
            ..SendOptions::default()
        };
        let plan = build_plan(&p, files(), opts, &Overrides::default()).unwrap();
        let w = plan
            .window_cover()
            .expect("a userspace receiver with an arm time");
        assert_eq!(w.min_loops, 243);
        assert_eq!(w.needed, Duration::from_secs(58));
        assert!(w.stream.unwrap() >= w.needed);
        // … one loop fewer is not.
        let opts = SendOptions {
            loops: LoopPolicy::Fixed(242),
            ..SendOptions::default()
        };
        assert!(build_plan(&p, files(), opts, &Overrides::default()).is_err());

        // `--forever` has no end to check.
        let opts = SendOptions {
            loops: LoopPolicy::Infinite,
            ..SendOptions::default()
        };
        let plan = build_plan(&p, files(), opts, &Overrides::default()).unwrap();
        assert!(plan.window_cover().unwrap().stream.is_none());

        // An unmeasured arm time leaves the plan to the operator.
        p.receiver.as_mut().unwrap().arms_after_s = None;
        let plan = build_plan(&p, files(), SendOptions::default(), &Overrides::default()).unwrap();
        assert!(plan.window_cover().is_none());

        // The bootloader-level receiver is not subject to this.
        let p = Profile::from_json(crate::profile::tests::MINIMAL).unwrap();
        let plan = build_plan(&p, files(), SendOptions::default(), &Overrides::default()).unwrap();
        assert!(plan.window_cover().is_none());
    }
}
