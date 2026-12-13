//! The `conwrt analyze` subcommand: automated binary analysis.
//!
//! Three analysis lines:
//!
//! * `analyze image <file>` — classify a firmware image (zytrx/uImage/
//!   bootbase/raw), verify all CRCs, dump every header field, and match
//!   it against the model registry by model id / board id.
//! * `analyze bootloader <file>` — scan a bootloader (or full NAND dump)
//!   for the fingerprint database strings, identify the bootloader
//!   family, and report which profiles use that family.
//! * `analyze partitions <file> <profile>` — check a raw dump against a
//!   profile's expected partition layout (offsets where known content
//!   should sit).

use clap::Subcommand;
use conwrt_protocols::zytrx;
use conwrt_zycast::registry;
use conwrt_zycast::{image as imglib, profile::Profile};
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum AnalyzeCommand {
    /// Classify and validate a firmware image; match it to known models
    Image {
        /// Image file to analyze
        path: PathBuf,
    },
    /// Identify a bootloader / flash dump via the fingerprint database
    Bootloader {
        /// Bootloader partition or full NAND dump
        path: PathBuf,
        /// The dump is a full flash; also report per-partition offsets
        #[arg(long)]
        full_flash: bool,
        /// Look up partition contents of a specific profile
        #[arg(long)]
        profile: Option<String>,
    },
}

pub fn run(cmd: AnalyzeCommand) -> Result<(), String> {
    match cmd {
        AnalyzeCommand::Image { path } => analyze_image(&path),
        AnalyzeCommand::Bootloader {
            path,
            full_flash,
            profile,
        } => analyze_bootloader(&path, full_flash, profile),
    }
}

fn analyze_image(path: &std::path::Path) -> Result<(), String> {
    let image = imglib::load(path).map_err(|e| e.to_string())?;
    println!("file      : {}", path.display());
    println!("size      : {} bytes", image.data.len());
    match &image.kind {
        imglib::ImageKind::Zytrx {
            board_id,
            chip_id,
            model_id,
            version,
            payload_len,
            payload_is_uimage,
        } => {
            println!("format    : zytrx (HDR0), all CRCs verified");
            println!("board id  : {}", board_id);
            println!("chip id   : {}", chip_id);
            println!("model id  : {:#010x}", model_id);
            println!("version   : {}", version);
            println!(
                "payload   : {} bytes, uImage: {}",
                payload_len,
                if *payload_is_uimage { "yes" } else { "no" }
            );
            if *payload_is_uimage {
                describe_uimage(&image.data[zytrx::HEADER_LEN..]);
            }
            // Match against the registry.
            let matches: Vec<&Profile> = registry::all()
                .into_iter()
                .filter(|p| {
                    p.model_id() == Some(*model_id)
                        || p.zytrx.board_id.eq_ignore_ascii_case(board_id)
                })
                .collect();
            if matches.is_empty() {
                println!("registry  : no profile matches this model id");
            } else {
                for m in matches {
                    println!(
                        "registry  : matches profile '{}' (grade {})",
                        m.model, m.evidence.grade
                    );
                    for t in &m.zycast.write_map {
                        println!("            zycast would write '{}' to {:?}", t.0, t.1);
                    }
                }
            }
        }
        imglib::ImageKind::UImage { name } => {
            println!("format    : bare uImage (no zytrx header)");
            println!("image name: {}", name);
            describe_uimage(&image.data);
            println!("note      : zycast receivers only flash images they can");
            println!("            verify; a bare uImage needs --allow-raw to send.");
        }
        imglib::ImageKind::ZyNosBootbase { vendor, model } => {
            println!("format    : ZyNOS bootbase blob");
            println!("vendor    : {}", vendor);
            println!("model     : {}", model);
            println!("note      : this looks like a BOOTLOADER image; conwrt refuses to send");
        }
        imglib::ImageKind::Raw => {
            println!("format    : raw/unknown");
            println!("entropy   : {:.2} bits/byte", entropy(&image.data));
            println!("note      : sending this requires --allow-raw");
        }
    }
    Ok(())
}

fn describe_uimage(data: &[u8]) {
    // Minimal uImage header dump (all big endian).
    if data.len() < 64 {
        return;
    }
    let be32 = |off: usize| -> u32 {
        u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
    };
    let ih_arch = be32(12);
    let ih_type = be32(16);
    let ih_comp = be32(20);
    let ih_size = be32(24);
    let arch = match ih_arch {
        2 => "ARM",
        5 => "MIPS",
        8 => "MIPS64",
        15 => "aarch64",
        _ => "other",
    };
    println!(
        "uImage    : arch {} ({:#x}), type {:#x}, comp {:#x}, data {} bytes",
        arch, ih_arch, ih_type, ih_comp, ih_size
    );
}

fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data.iter().take(1 << 20) {
        counts[b as usize] += 1;
    }
    let n = counts.iter().sum::<u64>() as f64;
    let mut h = 0.0;
    for c in counts {
        if c > 0 {
            let p = c as f64 / n;
            h -= p * p.log2();
        }
    }
    h
}

fn analyze_bootloader(
    path: &std::path::Path,
    full_flash: bool,
    profile_name: Option<String>,
) -> Result<(), String> {
    let data = std::fs::read(path).map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
    println!("file      : {} ({} bytes)", path.display(), data.len());

    // 1. Fingerprint identification.
    let db = registry::fingerprints();
    match db.identify(&data) {
        Some((fam, hit)) => {
            println!("family    : {}", fam.id);
            println!("matched  : {:?}", hit);
            println!("desc      : {}", fam.description);
            println!(
                "multicast receiver : {}",
                if fam.multicast_receiver {
                    "present"
                } else {
                    "absent/unknown"
                }
            );
            println!(
                "signature gate     : {}",
                if fam.signature_gate {
                    "YES (unsigned zycast images rejected)"
                } else {
                    "not observed"
                }
            );
            if !fam.notes.is_empty() {
                println!("notes     : {}", fam.notes);
            }
            let users: Vec<&Profile> = registry::all()
                .into_iter()
                .filter(|p| p.zycast.bootloader_family == fam.id)
                .collect();
            if !users.is_empty() {
                println!(
                    "profiles  : {:?}",
                    users.iter().map(|p| p.model.as_str()).collect::<Vec<_>>()
                );
            }
        }
        None => {
            println!("family    : unidentified (no fingerprint hit)");
            println!("hint      : check for banner strings like 'Z-LOADER',");
            println!("            'Multiboot client version', 'zloader'");
        }
    }

    // 2. Known magic scan (first hits only).
    let hits = scan_magics(&data);
    for (off, what) in hits.iter().take(12) {
        println!("magic     : {:#010x} {}", off, what);
    }

    // 3. Architecture heuristic from common string domains.
    if let Some(p) = profile_name.as_deref().and_then(registry::get) {
        println!("profile   : {}", p.model);
        if full_flash {
            for part in &p.partitions {
                let off = part.offset as usize;
                let end = (off + part.size as usize).min(data.len());
                if off >= data.len() {
                    continue;
                }
                let sample = &data[off..end.min(off + 64)];
                let printable = sample
                    .iter()
                    .filter(|b| b.is_ascii_graphic() || **b == b' ')
                    .count();
                println!(
                    "  {:<12} {:#010x}..{:#010x}  head: {}",
                    part.name,
                    part.offset,
                    part.offset + part.size,
                    String::from_utf8_lossy(&sample[..sample.len().min(16)])
                        .chars()
                        .map(|c| if c.is_ascii_graphic() { c } else { '.' })
                        .collect::<String>()
                );
                let _ = printable;
            }
        }
        println!(
            "bootbase partition expected at {:#x} ({} bytes)",
            p.partitions[0].offset, p.partitions[0].size
        );
    } else if full_flash {
        println!("note      : pass --profile <model> to map offsets onto partitions");
    }
    Ok(())
}

fn scan_magics(data: &[u8]) -> Vec<(usize, &'static str)> {
    let mut out = Vec::new();
    let mut off = 0;
    while let Some(rel) = find(&data[off..], &[0x30, 0x52, 0x44, 0x48]) {
        out.push((off + rel, "HDR0 (zytrx image)"));
        off += rel + 4;
    }
    off = 0;
    while let Some(rel) = find(&data[off..], &[0x27, 0x05, 0x19, 0x56]) {
        out.push((off + rel, "uImage"));
        off += rel + 4;
    }
    off = 0;
    while let Some(rel) = find(&data[off..], &[0x1f, 0x8b]) {
        out.push((off + rel, "gzip"));
        off += rel + 2;
        if out.len() > 32 {
            break;
        }
    }
    off = 0;
    while let Some(rel) = find(&data[off..], &[0x5d, 0x00, 0x00]) {
        out.push((off + rel, "LZMA"));
        off += rel + 3;
        if out.len() > 32 {
            break;
        }
    }
    off = 0;
    while let Some(rel) = find(&data[off..], &[0x7f, b'E', b'L', b'F']) {
        out.push((off + rel, "ELF"));
        off += rel + 4;
        if out.len() > 32 {
            break;
        }
    }
    out.sort();
    out
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
