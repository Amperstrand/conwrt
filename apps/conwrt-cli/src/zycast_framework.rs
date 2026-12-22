//! The `conwrt zycast` subcommand tree: send, validate, profiles,
//! simulate, observe.

use clap::{Args, Subcommand};
use conwrt_protocols::zycast_wire::ImageType;
use conwrt_zycast::profile::{Profile, image_type_from_name};
use conwrt_zycast::safety::{FlashMutex, Overrides};
use conwrt_zycast::sim::{self, SimDriverConfig};
use conwrt_zycast::transport::PacketSink;
use conwrt_zycast::zycast::{
    FileInput, LoopPolicy, SendOptions, SendReport, SleepPacer, build_plan, execute,
};
use conwrt_zycast::{image as imglib, registry};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

#[derive(Subcommand)]
pub enum ZycastCommand {
    /// List available device profiles with evidence grades
    Profiles {
        /// Only show profiles of this grade
        #[arg(long)]
        grade: Option<String>,
        /// Show full evidence details
        #[arg(long)]
        verbose: bool,
    },
    /// Validate an image against a profile (all safety gates, no traffic)
    Validate {
        /// Device profile name (see `profiles`)
        #[arg(long)]
        profile: String,
        /// Image type of the file being validated
        #[arg(long, default_value = "ras")]
        image_type: String,
        /// The image file
        path: PathBuf,
        /// Override flags (see `send`)
        #[command(flatten)]
        overrides: OverrideArgs,
    },
    /// Send an image over multicast to a powered-off device
    Send {
        /// Device profile name (see `profiles`)
        #[arg(long)]
        profile: String,
        /// Image type of the primary image
        #[arg(long, default_value = "ras")]
        image_type: String,
        /// The image file to flash
        path: PathBuf,
        /// Outgoing interface: a unicast IPv4 address of the interface (for
        /// example `192.168.1.4`). Required for a real send — an unset
        /// interface would stream the multicast out the OS default route
        /// toward unintended listeners (fail closed, like the legacy
        /// `conwrt zycast -i`). Optional for `--dry-run`.
        #[arg(long)]
        interface: Option<Ipv4Addr>,
        /// Inter-packet delay in milliseconds (default: profile)
        #[arg(long)]
        delay_ms: Option<u64>,
        /// Country code (two uppercase letters; default: profile)
        #[arg(long)]
        country: Option<String>,
        /// Source port; binding it exclusively is the flash mutex.
        /// 0 = ephemeral port (mutex via lock file only)
        #[arg(long, default_value_t = 5634)]
        source_port: u16,
        /// Stop after N loops instead of the bounded default of 15. A
        /// receiver that powers on late or loses packets may not complete
        /// within too few loops.
        #[arg(long)]
        loops: Option<u32>,
        /// Loop until stopped with Ctrl-C (conflicts with `--loops`).
        /// conwrt policy: never the default — the bootloader listens on
        /// EVERY boot, so an unbounded sender is a reflash loop.
        #[arg(long)]
        forever: bool,
        /// Dry run: evaluate all gates and report, send nothing
        #[arg(long)]
        dry_run: bool,
        /// Do not set the bootloader DebugFlag after the transfer
        #[arg(long)]
        no_debug_flag: bool,
        /// Proceed without an interactive confirmation prompt
        #[arg(long)]
        yes: bool,
        /// Override flags (see below)
        #[command(flatten)]
        overrides: OverrideArgs,
    },
    /// Run the profile-driven receiver simulator end-to-end (no traffic)
    Simulate {
        /// Device profile name
        #[arg(long)]
        profile: String,
        /// Synthetic image size in bytes (generates a valid image in the
        /// profile's generation)
        #[arg(long, default_value_t = 16384)]
        image_size: usize,
        /// Simulated packet loss probability
        #[arg(long, default_value_t = 0.0)]
        drop_rate: f64,
        /// Receiver starts listening after N datagrams (late join)
        #[arg(long, default_value_t = 0)]
        late_join_after: u64,
        /// RNG seed for deterministic runs
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// Write the JSON report to a file
        #[arg(long)]
        report: Option<PathBuf>,
        /// Override flags (see `send`). A simulation sends no packets, so
        /// `--allow-unverified` is the way to rehearse a `derived` model, and
        /// a profile's send hold does not apply.
        #[command(flatten)]
        overrides: OverrideArgs,
        /// End the simulated stream after N loops, as `send --loops N` would.
        /// Default: the stream runs to the datagram cap. For a receiver that
        /// arms after power-on the report says whether those loops reach its
        /// window, and the command exits non-zero when they do not.
        #[arg(long)]
        loops: Option<u32>,
    },
    /// Passively listen on the flashing port for diagnostics (sends nothing)
    Observe {
        /// UDP port to listen on
        #[arg(long, default_value_t = conwrt_protocols::zycast_wire::DEST_PORT)]
        port: u16,
        /// How long to listen, in seconds
        #[arg(long, default_value_t = 60)]
        seconds: u64,
    },
}

/// Explicit safety-override flags shared by `send` and `validate`.
#[derive(Args)]
pub struct OverrideArgs {
    /// Accept an image without a valid header of the profile's generation (a warning, not a pass).
    /// Does not apply to a ZIP-FOTA profile (NR7302): there only the archive can be sent
    #[arg(long, default_value_t = false)]
    pub allow_raw: bool,
    /// Profile has no model id; accept the image's id after manual check
    #[arg(long, default_value_t = false)]
    pub allow_unknown_model: bool,
    /// Allow bootloader (bootbase) images — still refused by profiles
    #[arg(long, default_value_t = false)]
    pub allow_bootbase: bool,
    /// Use a profile whose evidence grade is derived/unverified
    #[arg(long, default_value_t = false)]
    pub allow_unverified: bool,
    /// Erase the "rom" (data) partition after the transfer (destructive)
    #[arg(long, default_value_t = false)]
    pub erase_rom: bool,
    /// Erase the "rom-d" partition after the transfer (destructive)
    #[arg(long, default_value_t = false)]
    pub erase_romd: bool,
    /// Release the profile's send hold. Only for whoever holds the
    /// authorization the hold names
    #[arg(long, default_value_t = false)]
    pub release_hold: bool,
}

impl OverrideArgs {
    fn to_overrides(&self) -> Overrides {
        Overrides {
            allow_raw: self.allow_raw,
            allow_unknown_model: self.allow_unknown_model,
            allow_bootbase: self.allow_bootbase,
            allow_unverified: self.allow_unverified,
            erase_rom: self.erase_rom,
            erase_romd: self.erase_romd,
            release_hold: self.release_hold,
        }
    }
}

fn load_profile(name: &str) -> Result<Profile, String> {
    if let Some(p) = registry::get(name) {
        return Ok(p.clone());
    }
    let p = PathBuf::from(name);
    if p.exists() {
        registry::load_profile_file(&p)
            .map_err(|e| format!("profile file '{}' is not a valid profile: {}", name, e))
    } else {
        Err(format!(
            "unknown profile '{}'. Use `conwrt zycast profiles` to list them, \
             or pass a path to a profile JSON file.",
            name
        ))
    }
}

fn print_gates(gates: &[conwrt_zycast::safety::Gate]) {
    for g in gates {
        println!("{}", g);
    }
}

/// The confirmation lines for a Userspace-class receiver (a daemon in the
/// stock firmware). `dual`: whether the profile records that the receiver
/// writes both firmware partitions (#1319 — the backups line follows the
/// profile, not a hardcoded "both").
fn userspace_confirmation(dual: bool) -> Vec<String> {
    let partitions = if dual {
        "both firmware partitions"
    } else {
        "the firmware partition"
    };
    vec![
        "acknowledgement or rollback. The receiver is a daemon in the stock".into(),
        "firmware and listens once per boot: power-cycle the unit NOW, while".into(),
        "this sender streams. After an accepted transfer it takes nothing".into(),
        "more until the next power cycle. Keep a backup of the partition".into(),
        format!("it writes ({partitions}) and the vendor image as the rollback artifact."),
    ]
}

/// The confirmation lines for a bootloader-class receiver, or a profile that
/// records no receiver at all (every such profile today). #1319: the
/// partitions line follows `writes_both_partitions`, and the 10-minute write
/// window is attributed to its only source — the NR7101's bench incidents
/// (docs/zycast.md §1b) — because no profile records a write window of its
/// own. The number is a floor to follow, not a measurement for the model
/// being flashed.
fn bootloader_confirmation(dual: bool) -> Vec<String> {
    let partitions = if dual {
        "both firmware partitions"
    } else {
        "the firmware partition"
    };
    vec![
        format!("acknowledgement or rollback. Keep backups of {partitions} and"),
        "keep the vendor image for this model as the rollback artifact.".into(),
        "Reboot or power the device on while this sender streams; do not".into(),
        "power-cycle it again until the stream has ended and the write".into(),
        "window (10 more minutes) is over. The 10 minutes is the NR7101's".into(),
        "measured window (docs/zycast.md §1b), followed as a floor: no".into(),
        "profile records a write window of its own.".into(),
    ]
}

/// The line printed after a completed send. #1319: the window is attributed
/// to the NR7101 (docs/zycast.md §1b) and marked as a floor — no profile
/// records its own write window — and the writer is "the receiver", not
/// "the bootloader": thirteen of the fifteen profiles have no receiver
/// record at all, and two of those name a userspace daemon.
const STREAM_ENDED_LINE: &str = "Stream ended. Do NOT power-cycle the device for the next \
     10 minutes (the NR7101's measured window, docs/zycast.md §1b — a floor: \
     no profile records its own write window): the receiver can keep writing \
     for minutes after it has the image, and a power cut inside that window \
     wedges the unit. One boot cycle after that engages the new image.";

fn print_plan_summary(plan: &conwrt_zycast::zycast::SendPlan) {
    println!();
    println!("Send plan:");
    println!(
        "  device        : {} (grade {})",
        plan.profile.model, plan.profile.evidence.grade
    );
    println!(
        "  bootloader    : {}",
        plan.profile.zycast.bootloader_family
    );
    println!("  destination   : {}", plan.dest);
    println!(
        "  source port   : {} (exclusive bind = flash mutex)",
        plan.source_port
    );
    println!(
        "  interface     : {}",
        plan.interface
            .map(|i| i.to_string())
            .unwrap_or_else(|| "OS default".into())
    );
    println!("  country       : {}", plan.country_string());
    println!("  flags         : {:#04x}", plan.flags);
    println!(
        "  pacing        : {} ms between datagrams",
        plan.packet_delay_ms
    );
    println!(
        "  loops         : {}",
        match plan.loops {
            LoopPolicy::Infinite => "infinite (--forever; Ctrl-C to stop)".to_string(),
            LoopPolicy::Fixed(n) => format!("{n} (bounded; the stream ends by itself)"),
        }
    );
    for f in &plan.files {
        println!(
            "  file          : {} as '{}' ({} bytes, {} datagrams/loop)",
            f.image.path,
            f.image_type.name(),
            f.image.data.len(),
            f.image
                .data
                .len()
                .div_ceil(conwrt_protocols::zycast_wire::CHUNK_SIZE)
        );
    }
    println!("  write map     : {:?}", plan.profile.zycast.write_map);
    let dual = plan.profile.zycast.writes_both_partitions;
    println!(
        "  dual-partition write: {} (back up both partitions first!)",
        if dual {
            "YES — image is written to Kernel AND Kernel2"
        } else {
            "no"
        }
    );
    println!(
        "  est. per loop : {} datagrams ≈ {}",
        plan.datagrams_per_loop(),
        humantime_ms(plan.loop_duration().as_millis() as u64)
    );
    print_receiver_rules(plan);
}

/// For a receiver that is a daemon in the vendor firmware: its timing, the
/// start rule that follows from it, and whether the plan's stream reaches
/// its window.
fn print_receiver_rules(plan: &conwrt_zycast::zycast::SendPlan) {
    use conwrt_zycast::profile::{AfterWrite, ReceiverClass};
    let Some(rx) = plan.profile.receiver.as_ref() else {
        return;
    };
    if rx.class != ReceiverClass::Userspace {
        return;
    }
    let waits = rx
        .waits_s
        .map(|w| format!(", then waits {w} s for a first packet"))
        .unwrap_or_default();
    let arms = rx
        .arms_after_s
        .map(|a| format!("arms {a} s after power-on{waits}"))
        .unwrap_or_else(|| "arms late in boot (the time was not measured)".to_string());
    let after = if plan.profile.after_write() == AfterWrite::Parks {
        "accepts nothing more until a power cycle"
    } else {
        "listens again after a reboot"
    };
    println!("  receiver      : a daemon in the stock firmware, an install path and not a");
    println!("                  rescue path; it {arms}, once per boot, and");
    println!("                  {after} after an accepted transfer");
    println!("  start rule    : start this sender FIRST, then power the unit on: the stream");
    println!("                  must still be running when the window opens");
    if let Some(w) = plan.window_cover() {
        let loops = match plan.loops {
            LoopPolicy::Infinite => None,
            LoopPolicy::Fixed(n) => Some(n),
        };
        match (loops, w.stream) {
            (Some(n), Some(s)) => println!(
                "  window cover  : {n} loops keep the stream up for {}; the window \
                 needs {} (at least {} loop(s))",
                conwrt_zycast::zycast::seconds_text(s),
                conwrt_zycast::zycast::seconds_text(w.needed),
                w.min_loops
            ),
            _ => println!(
                "  window cover  : an endless stream covers the window at {}; {} loop(s) would",
                conwrt_zycast::zycast::seconds_text(w.needed),
                w.min_loops
            ),
        }
    }
}

fn humantime_ms(ms: u64) -> String {
    let s = ms / 1000;
    if s >= 60 {
        format!("{}m{}s", s / 60, s % 60)
    } else {
        format!("{}.{:01}s", s, (ms % 1000) / 100)
    }
}

fn confirm(question: &str) -> bool {
    println!("{}", question);
    print!("Type 'flash' to proceed: ");
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    line.trim().eq_ignore_ascii_case("flash")
}

pub fn run(cmd: ZycastCommand) -> Result<(), String> {
    match cmd {
        ZycastCommand::Profiles { grade, verbose } => {
            let profiles: Vec<&Profile> = registry::all()
                .into_iter()
                .filter(|p| {
                    grade
                        .as_deref()
                        .map(|g| p.evidence.grade.to_string() == g)
                        .unwrap_or(true)
                })
                .collect();
            println!(
                "{:<24} {:<14} {:<12} {:<22} NOTES",
                "MODEL", "GRADE", "OPENWRT?", "BOOTLOADER"
            );
            for p in profiles {
                let openwrt = if p.evidence.notes.contains("OpenWrt target") {
                    "yes"
                } else {
                    "?"
                };
                println!(
                    "{:<24} {:<14} {:<12} {:<22} {}",
                    p.model,
                    p.evidence.grade.to_string(),
                    openwrt,
                    p.zycast.bootloader_family,
                    if verbose {
                        p.evidence.sources.join(" ")
                    } else {
                        p.evidence.notes.chars().take(48).collect::<String>()
                    }
                );
                if verbose {
                    println!(
                        "    partitions: {}",
                        p.partitions
                            .iter()
                            .map(|x| format!("{}@{:#x}", x.name, x.offset))
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                    println!("    write map : {:?}", p.zycast.write_map);
                    println!(
                        "    receiver  : {} ({} after a write), image format {}",
                        p.receiver_class(),
                        p.after_write(),
                        p.image_format()
                    );
                    if let Some(hold) = &p.zycast.send_hold {
                        println!("    send hold : {hold}");
                    }
                }
            }
            Ok(())
        }

        ZycastCommand::Validate {
            profile,
            image_type,
            path,
            overrides,
        } => {
            let p = load_profile(&profile)?;
            let ty = image_type_from_name(&image_type)
                .ok_or_else(|| format!("unknown image type '{}'", image_type))?;
            let image = imglib::load(&path).map_err(|e| e.to_string())?;
            let report =
                conwrt_zycast::safety::evaluate(&p, ty, Some(&image), &overrides.to_overrides());
            print_gates(&report.gates);
            if let Some(v) = image.version() {
                println!();
                println!("image version  : {}", v);
            }
            if let Some(b) = image.board_id() {
                println!("image board id : {}", b);
            }
            // #1314: the last line is the one a script or a tired operator
            // reads — print it from the statuses, not from ok(): a WARN is
            // not a pass even when the send is allowed.
            let warned: Vec<&str> = report
                .gates
                .iter()
                .filter(|g| g.status.is_warn())
                .map(|g| g.name)
                .collect();
            if report.ok() {
                println!();
                if warned.is_empty() {
                    println!("OK: all gates passed");
                } else {
                    println!(
                        "OK: no gate failed ({} warning{}: {})",
                        warned.len(),
                        if warned.len() == 1 { "" } else { "s" },
                        warned.join(", ")
                    );
                }
                Ok(())
            } else {
                println!();
                Err(format!("REFUSED: {}", report.first_failure().unwrap()))
            }
        }

        ZycastCommand::Send {
            profile,
            image_type,
            path,
            interface,
            delay_ms,
            country,
            source_port,
            loops,
            forever,
            dry_run,
            no_debug_flag,
            yes,
            overrides,
        } => {
            let loops = match (loops, forever) {
                (Some(_), true) => {
                    return Err("`--loops` and `--forever` are mutually exclusive".into());
                }
                (Some(n), false) => LoopPolicy::Fixed(n),
                (None, true) => LoopPolicy::Infinite,
                (None, false) => LoopPolicy::default(),
            };
            let p = load_profile(&profile)?;
            let ty = image_type_from_name(&image_type)
                .ok_or_else(|| format!("unknown image type '{}'", image_type))?;
            let image = imglib::load(&path).map_err(|e| e.to_string())?;
            let files = vec![FileInput {
                image_type: ty,
                image,
            }];
            let opts = SendOptions {
                country,
                packet_delay_ms: delay_ms,
                loops,
                interface,
                source_port,
                no_debug_flag,
            };
            let plan = build_plan(&p, files, opts, &overrides.to_overrides())
                .map_err(|e| e.to_string())?;
            print_gates(&plan.gates);
            print_plan_summary(&plan);

            if dry_run {
                println!();
                println!("dry run: no packets were sent");
                return Ok(());
            }
            // Fail closed without an explicit egress interface: the multicast
            // would otherwise leave via the OS default route.
            if plan.interface.is_none() {
                return Err(
                    "refusing to send: --interface is required (the multicast stream must be \
                     pinned to the flashing interface; without it the OS default route \
                     decides where the firmware goes)"
                        .into(),
                );
            }
            if !yes {
                println!();
                println!(
                    "WARNING: this writes {} to the device's flash with NO",
                    plan.files
                        .iter()
                        .map(|f| f.image.path.clone())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                // #1319: the confirmation says what the PROFILE records.
                // "both firmware partitions" only where writes_both_partitions
                // is true, and the 10-minute window is attributed to its only
                // source (the NR7101's bench incidents, docs/zycast.md §1b) —
                // no profile records a write window of its own, so the number
                // is a floor everywhere it is printed, never a measurement
                // for the model being flashed.
                let dual = plan.profile.zycast.writes_both_partitions;
                let lines = if plan.profile.receiver_class()
                    == conwrt_zycast::profile::ReceiverClass::Userspace
                {
                    userspace_confirmation(dual)
                } else {
                    bootloader_confirmation(dual)
                };
                for l in &lines {
                    println!("{}", l);
                }
                if !confirm("Ready to flash? This cannot be undone.") {
                    return Err("aborted by user".into());
                }
            }

            // Flash mutex: with a fixed source port the exclusive UDP
            // bind inside UdpSink::new IS the mutex (a second instance
            // fails to bind). The advisory lock file below serializes
            // the remaining cases (ephemeral port, dry runs by other
            // tooling).
            let _mutex = FlashMutex::acquire(0).map_err(|e| format!("flash mutex: {}", e))?;
            // Ctrl-C: the default SIGINT behaviour (terminate) is exactly
            // what the field procedure requires — stopping the sender is
            // always safe because the receiver only flashes complete,
            // verified files.
            let cancel = Arc::new(AtomicBool::new(false));

            let mut sink = conwrt_zycast::transport::UdpSink::new(
                plan.dest,
                plan.source_port,
                plan.interface,
                false,
            )
            .map_err(|e| {
                format!(
                    "cannot open sender socket: {}\n(hint: another conwrt/zycast sender \
                 may be running — the flash mutex binds port {})",
                    e, plan.source_port
                )
            })?;
            println!();
            println!("sending via {} …", sink.describe());

            let mut pacer = SleepPacer {
                delay_ms: plan.packet_delay_ms.max(1),
            };
            let report: SendReport =
                execute(&plan, &mut sink, &cancel, &mut pacer).map_err(|e| e.to_string())?;
            println!();
            println!(
                "sent {} datagrams ({} bytes payload) over {} loop(s), {:?}{}",
                report.datagrams,
                report.payload_bytes,
                report.loops_started,
                report.elapsed,
                if report.cancelled {
                    ", stopped by user".into()
                } else {
                    String::new()
                }
            );
            println!("{}", STREAM_ENDED_LINE);
            Ok(())
        }

        ZycastCommand::Simulate {
            profile,
            image_size,
            drop_rate,
            late_join_after,
            seed,
            report,
            overrides,
            loops,
        } => {
            let p = load_profile(&profile)?;
            let img = sim::make_test_image(&p, image_size, "9.99(SIM.1)conwrt-recovery");
            let cfg = SimDriverConfig {
                drop_rate,
                late_join_after,
                seed,
                fixed_loops: loops,
                ..SimDriverConfig::default()
            };
            // No packet leaves the host: a hold on sending does not apply.
            let ov = Overrides {
                release_hold: true,
                ..overrides.to_overrides()
            };
            let r = sim::simulate_transfer_with(
                &p,
                vec![sim::file_input(ImageType::Ras, img)],
                cfg,
                &ov,
            )
            .map_err(|e| e.to_string())?;
            let json = serde_json::to_string_pretty(&r).map_err(|e| e.to_string())?;
            if let Some(path) = report {
                std::fs::write(&path, &json).map_err(|e| e.to_string())?;
                eprintln!("report written to {}", path.display());
            }
            println!("{}", json);
            if r.success {
                Ok(())
            } else if let Some(w) = r.receiver.window.as_ref().filter(|w| !w.covered) {
                Err(format!(
                    "simulation did not complete: {} (see report)",
                    w.note
                ))
            } else {
                Err("simulation did not complete (see report)".into())
            }
        }

        ZycastCommand::Observe { port, seconds } => {
            let cancel = Arc::new(AtomicBool::new(false));
            println!(
                "listening passively on 0.0.0.0:{} for {}s (tip: run `tcpdump -i <iface> igmp` \
                 to watch the bootloader join the multicast group)",
                port, seconds
            );
            let events =
                conwrt_zycast::observe::observe(port, Duration::from_secs(seconds), &cancel)
                    .map_err(|e| e.to_string())?;
            if events.is_empty() {
                println!("nothing observed; the receiver is silent by design");
            }
            for e in events {
                println!("  {:>7.?}  {}", e.after, e.what);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod confirmation_tests {
    use super::*;

    fn joined(dual: bool) -> (String, String) {
        (
            bootloader_confirmation(dual).join("\n"),
            userspace_confirmation(dual).join("\n"),
        )
    }

    #[test]
    fn the_confirmations_name_the_partitions_the_profile_records() {
        // #1319: "both firmware partitions" only where the profile says the
        // receiver writes both (five profiles record false, the NR7302 and
        // the LTE3316-M604 among them — they were told to back up both).
        let (boot_dual, user_dual) = joined(true);
        assert!(boot_dual.contains("both firmware partitions"));
        assert!(user_dual.contains("both firmware partitions"));
        let (boot_one, user_one) = joined(false);
        assert!(
            boot_one.contains("the firmware partition")
                && !boot_one.contains("both firmware partitions"),
            "{boot_one}"
        );
        assert!(
            user_one.contains("the firmware partition")
                && !user_one.contains("both firmware partitions"),
            "{user_one}"
        );
    }

    #[test]
    fn the_bootloader_confirmation_attributes_the_write_window() {
        // The 10 minutes is the NR7101's bench measurement, from
        // docs/zycast.md §1b — printed for every profile without a receiver
        // record, so it must say whose number it is and that it is a floor.
        let (boot, _) = joined(false);
        assert!(boot.contains("10 more minutes"), "{boot}");
        assert!(boot.contains("NR7101"), "{boot}");
        assert!(boot.contains("docs/zycast.md §1b"), "{boot}");
        assert!(boot.contains("floor"), "{boot}");
    }

    #[test]
    fn the_stream_ended_line_attributes_the_write_window() {
        assert!(STREAM_ENDED_LINE.contains("10 minutes"));
        assert!(STREAM_ENDED_LINE.contains("NR7101"));
        assert!(STREAM_ENDED_LINE.contains("docs/zycast.md §1b"));
        assert!(STREAM_ENDED_LINE.contains("floor"));
        // Not "the bootloader writes the kernel": thirteen of the fifteen
        // profiles record no receiver, and two of the recorded ones are
        // userspace daemons — the writer is whoever the profile names.
        assert!(!STREAM_ENDED_LINE.contains("the bootloader writes"));
        assert!(STREAM_ENDED_LINE.contains("One boot cycle"));
    }
}
