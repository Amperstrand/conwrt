//! The `conwrt analyze` subcommand: automated binary analysis.
//!
//! Three analysis lines:
//!
//! * `analyze image <file>` — classify a firmware image (zytrx/HDR2/HDR1/
//!   an NR7302 ZIP-FOTA container/uImage/bootbase/raw), verify all CRCs,
//!   dump every header field, and match it against the model registry by
//!   model id / board id.
//! * `analyze bootloader <file>` — scan a bootloader (or full NAND dump)
//!   for the fingerprint database strings, identify the bootloader
//!   family, and report which profiles use that family. The strings are
//!   searched in the dump's own bytes and in every LZMA-alone stream it
//!   holds: a compressed stage hides its banner from a plain search.
//! * `analyze partitions <file> <profile>` — check a raw dump against a
//!   profile's expected partition layout (offsets where known content
//!   should sit).

use clap::Subcommand;
use conwrt_protocols::zytrx;
use conwrt_zycast::profile::BootloaderFamily;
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
            println!(
                "model id  : {:#010x} (the same four bytes reversed: {:#010x})",
                model_id,
                model_id.swap_bytes()
            );
            println!("version   : {}", version);
            println!(
                "payload   : {} bytes, uImage: {}",
                payload_len,
                if *payload_is_uimage { "yes" } else { "no" }
            );
            if *payload_is_uimage {
                describe_uimage(&image.data[zytrx::HEADER_LEN..]);
            }
            if let Ok(h) = zytrx::ZytrxHeader::parse(&image.data) {
                let note = if h.kernel_chksum == zytrx::DEFAULT_KERNEL_CHKSUM {
                    " (the dummy conwrt writes; no known receiver reads this field)"
                } else {
                    " (unchecked: no known receiver reads this field)"
                };
                println!("kernelCs  : {:#010x}{}", h.kernel_chksum, note);
            }
            // Match against the registry: the model id as the file stores it
            // in the profile's byte order, or the board id. A profile that
            // carries this id in the other byte order is still listed, with a
            // note: the send gate refuses those bytes.
            let matches: Vec<&Profile> = registry::all()
                .into_iter()
                .filter(|p| {
                    p.model_id_in_file() == Some(*model_id)
                        || p.model_id() == Some(*model_id)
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
                    if m.model_id_in_file() != Some(*model_id) {
                        println!(
                            "            note: profile {} stores its model id in {} order \
                             ({:#010x}); the send gate refuses these bytes",
                            m.model,
                            m.zytrx.model_id_order,
                            m.model_id_in_file().unwrap_or(0)
                        );
                    }
                    for t in &m.zycast.write_map {
                        println!("            zycast would write '{}' to {:?}", t.0, t.1);
                    }
                }
            }
        }
        imglib::ImageKind::Hdr2 {
            board_id,
            chip_id,
            model_id,
            version,
            payload_len,
            payload_is_lzma,
        } => {
            println!("format    : zytrx (HDR2), all CRCs verified");
            println!("board id  : {}", board_id);
            println!("chip id   : {}", chip_id);
            println!("model id  : {:#010x}", model_id);
            println!("version   : {}", version);
            println!(
                "payload   : {} bytes, LZMA: {}",
                payload_len,
                if *payload_is_lzma { "yes" } else { "no" }
            );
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
                        println!(
                            "                            zycast would write '{}' to {:?}",
                            t.0, t.1
                        );
                    }
                }
            }
            println!("note      : 'conwrt hdr2 check <file>' evaluates this image");
            println!("            against what the stock daemon and the bootloader check.");
        }
        imglib::ImageKind::Hdr1 {
            board_id,
            chip_id,
            model_id,
            version,
            payload_len,
        } => {
            println!("format    : zytrx (HDR1), both CRCs verified");
            println!("board id  : {}", board_id);
            println!("chip id   : {}", chip_id);
            println!(
                "model id  : {:#010x} (big-endian BCD, digit order)",
                model_id
            );
            println!("version   : {}", version);
            println!(
                "payload   : {} bytes (the rest of the file; its format is not known)",
                payload_len
            );
            let matches: Vec<&Profile> = registry::all()
                .into_iter()
                .filter(|p| {
                    p.model_id() == Some(*model_id)
                        || p.zytrx.board_id.eq_ignore_ascii_case(board_id)
                })
                .collect();
            if matches.is_empty() {
                println!("registry  : no profile matches this model id or board id");
            } else {
                for m in matches {
                    println!(
                        "registry  : matches profile '{}' (grade {})",
                        m.model, m.evidence.grade
                    );
                    if m.image_format() == conwrt_zycast::profile::ImageFormat::ZipFota {
                        println!(
                            "            note: {} takes {}; on its own this is the boot \
                             image without its archive",
                            m.model,
                            m.image_format().description()
                        );
                    }
                }
            }
        }
        imglib::ImageKind::ZipFota(f) => {
            use conwrt_zycast::zip_fota::{BootImageStatus, EXPECTED_MEMBERS};
            println!(
                "format    : NR7302 ZIP-FOTA container (Qualcomm SDX65), {} members",
                f.members.len()
            );
            for m in &f.members {
                let method = match m.method {
                    0 => "stored",
                    8 => "deflated",
                    _ => "method?",
                };
                let known = EXPECTED_MEMBERS.contains(&m.name.as_str());
                println!(
                    "member    : {} ({} bytes, {}, crc32 {:08x}){}",
                    m.name,
                    m.size,
                    method,
                    m.crc32,
                    if known {
                        ""
                    } else {
                        "  (not in the field tooling's member list)"
                    }
                );
            }
            match &f.boot_image {
                BootImageStatus::Verified(boot) => {
                    println!(
                        "boot image: {} header verified (both CRCs)",
                        boot.generation
                    );
                    println!("board id  : {}", boot.board_id);
                    println!("chip id   : {}", boot.chip_id);
                    println!("model id  : {:#010x}", boot.model_id);
                    if !boot.version.is_empty() {
                        println!("version   : {}", boot.version);
                    }
                    if let Some(other) = f.boot_generation_mismatch() {
                        println!(
                            "            the NR7302 recipe pins HDR1; the send gate refuses {other}"
                        );
                    }
                    let matches: Vec<&Profile> = registry::all()
                        .into_iter()
                        .filter(|p| {
                            p.model_id() == Some(boot.model_id)
                                || p.zytrx.board_id.eq_ignore_ascii_case(&boot.board_id)
                        })
                        .collect();
                    if matches.is_empty() {
                        println!("registry  : no profile matches this model id or board id");
                    } else {
                        for m in matches {
                            println!(
                                "registry  : matches profile '{}' (grade {})",
                                m.model, m.evidence.grade
                            );
                        }
                    }
                }
                BootImageStatus::Corrupt => {
                    println!("boot image: stored but FAILED verification (ZIP CRC or its header)");
                }
                BootImageStatus::Compressed => println!(
                    "boot image: compressed — its header could not be verified (structural \
                     check only; run this on sdxlemur-boot.img after decompressing)"
                ),
            }
            match f.manifest_ok {
                Some(true) => println!("manifest  : all <image> entries name a member"),
                Some(false) => println!(
                    "manifest  : NAMES MEMBERS MISSING FROM THE ARCHIVE: {} \
                     (zycast refuses this image)",
                    f.manifest_missing.join(", ")
                ),
                None => {
                    println!("manifest  : not deep-checked (compressed, or its member CRC failed)")
                }
            }
            println!(
                "note      : the manifest's MD5 values are checked by \
                 scripts/nr7302_container.py, not here."
            );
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

/// Fields of the 64-byte legacy uImage header (`include/image.h`).
#[derive(Debug, PartialEq, Eq)]
struct UImageInfo {
    hcrc: u32,
    time: u32,
    size: u32,
    load: u32,
    ep: u32,
    dcrc: u32,
    os: u8,
    arch: u8,
    image_type: u8,
    comp: u8,
    name: String,
}

/// Parse the legacy uImage header. Layout, all integers big endian: magic,
/// `hcrc`, `time`, `size`, `load`, `ep`, `dcrc` (u32 each), then `os`,
/// `arch`, `type`, `comp` (u8 each) and `name[32]`.
fn parse_uimage(data: &[u8]) -> Option<UImageInfo> {
    if data.get(..4)? != [0x27u8, 0x05, 0x19, 0x56] || data.len() < 64 {
        return None;
    }
    let be32 =
        |off: usize| u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
    let name_field = &data[32..64];
    let name_end = name_field.iter().position(|&b| b == 0).unwrap_or(32);
    Some(UImageInfo {
        hcrc: be32(4),
        time: be32(8),
        size: be32(12),
        load: be32(16),
        ep: be32(20),
        dcrc: be32(24),
        os: data[28],
        arch: data[29],
        image_type: data[30],
        comp: data[31],
        name: String::from_utf8_lossy(&name_field[..name_end]).into_owned(),
    })
}

/// `IH_ARCH_*` names (subset).
fn uimage_arch(a: u8) -> &'static str {
    match a {
        2 => "ARM",
        3 => "x86",
        5 => "MIPS",
        6 => "MIPS64",
        7 => "PowerPC",
        22 => "ARM64",
        24 => "x86_64",
        26 => "RISC-V",
        _ => "other",
    }
}

/// `IH_OS_*` names (subset).
fn uimage_os(o: u8) -> &'static str {
    match o {
        5 => "Linux",
        17 => "U-Boot",
        _ => "other",
    }
}

/// `IH_TYPE_*` names (subset).
fn uimage_type(t: u8) -> &'static str {
    match t {
        2 => "kernel",
        3 => "ramdisk",
        4 => "multi-file",
        5 => "firmware",
        6 => "script",
        7 => "filesystem",
        8 => "flat_dt",
        _ => "other",
    }
}

/// `IH_COMP_*` names.
fn uimage_comp(c: u8) -> &'static str {
    match c {
        0 => "none",
        1 => "gzip",
        2 => "bzip2",
        3 => "lzma",
        4 => "lzo",
        5 => "lz4",
        6 => "zstd",
        _ => "other",
    }
}

fn describe_uimage(data: &[u8]) {
    match parse_uimage(data) {
        Some(i) => println!(
            "uImage    : name {:?}, os {} ({}), arch {} ({}), type {} ({}), comp {} ({}), \
             data {} bytes, load {:#x}, entry {:#x}",
            i.name,
            uimage_os(i.os),
            i.os,
            uimage_arch(i.arch),
            i.arch,
            uimage_type(i.image_type),
            i.image_type,
            uimage_comp(i.comp),
            i.comp,
            i.size,
            i.load,
            i.ep
        ),
        None => println!("uImage    : no valid legacy uImage header"),
    }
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

    // 1. Fingerprint identification: in the dump's own bytes, then in the
    //    LZMA-alone streams a container holds around its stages.
    let db = registry::fingerprints();
    if data.starts_with(b"ECNT") {
        println!("container : ECNT");
    }
    let streams = lzma_streams(&data);
    if !streams.is_empty() {
        let listed: Vec<String> = streams
            .iter()
            .map(|s| format!("{:#x} ({} bytes)", s.offset, s.data.len()))
            .collect();
        println!(
            "lzma      : {} stream(s): {}",
            streams.len(),
            listed.join(", ")
        );
    }
    let mut identified: Vec<(&BootloaderFamily, &str, String)> = Vec::new();
    if let Some((fam, hit)) = db.identify(&data) {
        let at = find(&data, hit.as_bytes()).unwrap_or_default();
        identified.push((fam, hit, format!("at {at:#x}")));
    }
    for s in &streams {
        if let Some((fam, hit)) = db.identify(&s.data) {
            identified.push((
                fam,
                hit,
                format!("inside the LZMA stream at {:#x}", s.offset),
            ));
        }
    }
    for (fam, hit, found) in &identified {
        print_family(fam, hit, found);
    }
    if identified.is_empty() {
        println!("family    : unidentified (no fingerprint hit)");
        println!("hint      : check for banner strings like 'Z-LOADER',");
        println!("            'Multiboot client version', 'zloader'");
        if !streams.is_empty() {
            println!("            (the LZMA streams above were searched too)");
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
        if p.partitions.is_empty() {
            println!(
                "note      : profile {} has no partition table, so offsets cannot be mapped",
                p.model
            );
        } else {
            println!(
                "bootbase partition expected at {:#x} ({} bytes)",
                p.partitions[0].offset, p.partitions[0].size
            );
        }
    } else if full_flash {
        println!("note      : pass --profile <model> to map offsets onto partitions");
    }
    Ok(())
}

/// One identified bootloader family, and where its string was found.
fn print_family(fam: &BootloaderFamily, hit: &str, found: &str) {
    println!("family    : {}", fam.id);
    println!("matched  : {hit:?} ({found})");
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

/// An LZMA-alone stream inside a dump: where it starts and what it holds.
struct LzmaStream {
    offset: usize,
    /// The decompressed bytes.
    data: Vec<u8>,
}

/// No bootloader stage is larger than this.
const LZMA_OUTPUT_CAP: usize = 64 << 20;

/// Parse the 13-byte header at the start of `b` as one an LZMA-alone stream
/// of a bootloader stage would carry: `Some(None)` for a stream that does
/// not state its size, `None` when the bytes are not such a header. The
/// rules on the dictionary and the size are what keeps the zero runs of
/// compressed data from passing for a stream: a real stage uses a dictionary
/// of at least 64 KiB and is never empty.
fn alone_header(b: &[u8]) -> Option<Option<u64>> {
    if b.len() < 13 || b[0] > 224 {
        return None;
    }
    // Properties byte: (pb * 5 + lp) * 9 + lc, with lc + lp at most 4, the
    // rule of the format itself.
    let lc = (b[0] % 9) as u32;
    let lp = ((b[0] / 9) % 5) as u32;
    if lc + lp > 4 {
        return None;
    }
    let dict = u32::from_le_bytes([b[1], b[2], b[3], b[4]]);
    if !(0x1_0000..=(64 << 20)).contains(&dict) || !dict.is_power_of_two() {
        return None;
    }
    let raw = u64::from_le_bytes(b[5..13].try_into().ok()?);
    if raw == u64::MAX {
        return Some(None);
    }
    ((1..=LZMA_OUTPUT_CAP as u64).contains(&raw)).then_some(Some(raw))
}

/// Decompress the LZMA-alone stream at the start of `src`: its bytes, and
/// how much of `src` it used. `None` unless the stream ends cleanly and has
/// the length its header declares.
fn decompress_alone(src: &[u8], declared: Option<u64>) -> Option<(Vec<u8>, usize)> {
    use xz2::stream::{Action, Status, Stream};
    let mut decoder = Stream::new_lzma_decoder(u64::MAX).ok()?;
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let before_in = decoder.total_in();
        let status = decoder
            .process(&src[before_in as usize..], &mut buf, Action::Run)
            .ok()?;
        let written = decoder.total_out() as usize - out.len();
        let read = (decoder.total_in() - before_in) as usize;
        out.extend_from_slice(&buf[..written]);
        if matches!(status, Status::StreamEnd) {
            break;
        }
        if out.len() > LZMA_OUTPUT_CAP || (read == 0 && written == 0) {
            return None;
        }
    }
    if declared.is_some_and(|n| n != out.len() as u64) {
        return None;
    }
    Some((out, decoder.total_in() as usize))
}

/// Every LZMA-alone stream in the dump, in file order. A bootloader that
/// keeps its stages compressed (the `ECNT` container of the EcoNet
/// platform) hides its banner strings inside these.
fn lzma_streams(data: &[u8]) -> Vec<LzmaStream> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 13 <= data.len() {
        match alone_header(&data[i..]).and_then(|d| decompress_alone(&data[i..], d)) {
            Some((bytes, used)) => {
                out.push(LzmaStream {
                    offset: i,
                    data: bytes,
                });
                i += used.max(1);
            }
            None => i += 1,
        }
    }
    out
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

#[cfg(test)]
mod tests {
    use super::{alone_header, lzma_streams, parse_uimage, uimage_arch, uimage_comp, uimage_type};
    use conwrt_zycast::registry;
    use std::io::Write;

    /// Compress `bytes` as an LZMA-alone stream, the way liblzma writes one
    /// for a stream of unknown length: no size in the header.
    fn alone(bytes: &[u8]) -> Vec<u8> {
        use xz2::stream::{LzmaOptions, Stream};
        let options = LzmaOptions::new_preset(6).expect("preset 6");
        let stream = Stream::new_lzma_encoder(&options).expect("alone encoder");
        let mut encoder = xz2::write::XzEncoder::new_stream(Vec::new(), stream);
        encoder.write_all(bytes).expect("compress");
        encoder.finish().expect("finish")
    }

    #[test]
    fn a_stream_is_found_inside_a_container_and_decompressed() {
        let stage = stage();
        let mut dump = vec![0u8; 0x400];
        dump[..4].copy_from_slice(b"ECNT");
        dump.extend(alone(&stage));
        dump.extend_from_slice(&[0xEE; 64]);

        let streams = lzma_streams(&dump);
        assert_eq!(
            streams.len(),
            1,
            "one stream: not a second one in its tail or the filler"
        );
        assert_eq!(streams[0].offset, 0x400);
        assert_eq!(streams[0].data, stage);
        let db = registry::fingerprints();
        assert!(
            db.identify(&dump).is_none(),
            "the banner is invisible in the compressed dump"
        );
        assert_eq!(
            db.identify(&streams[0].data).unwrap().0.id,
            "zloader-2.0-multiboot"
        );
    }

    /// The stage of `stage()`, compressed as an LZMA-alone stream that
    /// states its size and carries no end-of-payload marker: the shape a
    /// bootloader container holds, which liblzma's own encoder never writes.
    /// The bytes are fixed here for that reason. Python's `lzma` is no help
    /// either: it writes the size as "unknown" and ends with the marker, and
    /// patching the size by hand leaves the marker in, which the vendored
    /// decoder refuses.
    const KNOWN_SIZE_STREAM: &[u8] = &[
        0x5d, 0x00, 0x00, 0x80, 0x00, 0x20, 0x4e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x6f, 0xfd, 0xf7, 0xc2, 0x80, 0xf4, 0x66, 0xba, 0xeb, 0x4c, 0xc0, 0x06, 0x05, 0x4b, 0xc6,
        0x64, 0x81, 0xe0, 0x5d, 0xde, 0x85, 0xd7, 0x57, 0x46, 0x37, 0x0f, 0xa9, 0x37, 0x96, 0x26,
        0x84, 0xb5, 0xa9, 0x25, 0x2f, 0x44, 0x10, 0xea, 0x5c, 0xc5, 0x4b, 0x7f, 0x76, 0x06, 0xda,
        0xe9, 0xf4, 0xc4, 0x01, 0x56, 0x2a, 0x30, 0xf8, 0x0f, 0xee, 0xec, 0x90, 0xdf, 0xee, 0x86,
        0xcb, 0xfa, 0x18, 0xe6, 0x80, 0x6c, 0xd8, 0x7e, 0xcc, 0x9b, 0x89, 0x04, 0x4d, 0xe6, 0xbf,
        0xa1, 0x5c, 0xe8, 0xa7, 0x38, 0x71, 0x89, 0x87, 0x33, 0xba, 0x85, 0x54, 0x7b, 0xfd, 0x3f,
        0x32, 0x72, 0xa3, 0x27, 0xd6, 0x6d, 0x46, 0x5a, 0x1b, 0x67, 0x83, 0xea, 0xee, 0xf8, 0x00,
    ];

    fn stage() -> Vec<u8> {
        let mut stage = vec![0u8; 20_000];
        stage[300..313].copy_from_slice(b"ZyXEL zloader");
        let client = b"Multiboot client version: 2.0";
        stage[900..900 + client.len()].copy_from_slice(client);
        stage
    }

    #[test]
    fn a_stream_that_states_its_size_is_taken_at_its_word() {
        let stream = KNOWN_SIZE_STREAM;
        assert_eq!(alone_header(stream), Some(Some(20_000)));
        let streams = lzma_streams(stream);
        assert_eq!(streams.len(), 1);
        assert_eq!(streams[0].data, stage());

        // A header that promises more than the data holds is refused, and
        // so is a stream that lost its tail.
        let mut more = stream.to_vec();
        more[5..13].copy_from_slice(&20_001u64.to_le_bytes());
        assert!(lzma_streams(&more).is_empty());
        assert!(lzma_streams(&stream[..stream.len() - 4]).is_empty());
    }

    #[test]
    fn bytes_that_are_not_a_stream_yield_none() {
        // A deterministic pseudo-random buffer: a plain search for the LZMA
        // magic would flag some of these offsets; none decompresses.
        let mut x: u32 = 0x1234_5678;
        let mut blob: Vec<u8> = (0..65_536)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        blob[100..103].copy_from_slice(&[0x5d, 0x00, 0x00]);
        assert!(lzma_streams(&blob).is_empty());
        assert!(lzma_streams(&[]).is_empty());
        assert!(alone_header(&[]).is_none(), "not even a header");
        assert!(
            alone_header(&[0x5d, 0x00, 0x00, 0x80, 0x00]).is_none(),
            "half a header"
        );
        assert!(
            alone_header(&[0x5d, 0x00, 0x00, 0x80, 0x00, 0xa0, 0x7c, 0, 0, 0, 0, 0, 0])
                == Some(Some(31_904))
        );
        assert!(
            alone_header(&[0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_none(),
            "properties byte out of range"
        );
        assert!(
            alone_header(&[0x0e, 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 1, 0, 0, 0, 0]).is_none(),
            "literal context bits plus literal position bits above four"
        );
        assert!(
            alone_header(&[0x5d, 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0, 0, 0, 0, 0]).is_none(),
            "dictionary size not a power of two"
        );
        // What a zero run inside a compressed stage looks like: a properties
        // byte that passes, a 64 KiB dictionary and no size at all. That is
        // the shape of every false candidate in the NR7102's partition.
        assert!(
            alone_header(&[0x00, 0x00, 0x00, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0]).is_none(),
            "an empty stream is not a stage"
        );
        assert!(
            alone_header(&[0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x20, 0, 0, 0, 0, 0, 0]).is_none(),
            "an 8 KiB dictionary is not a stage's"
        );
    }

    /// A legacy uImage header in the shape the ZyXEL MT7621 images use:
    /// Linux, MIPS, kernel, LZMA, loaded at 0x80001000.
    fn header() -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[0..4].copy_from_slice(&[0x27, 0x05, 0x19, 0x56]);
        h[4..8].copy_from_slice(&0x2aea_7df2u32.to_be_bytes());
        h[8..12].copy_from_slice(&0x6398_29ebu32.to_be_bytes());
        h[12..16].copy_from_slice(&0x0159_dac7u32.to_be_bytes());
        h[16..20].copy_from_slice(&0x8000_1000u32.to_be_bytes());
        h[20..24].copy_from_slice(&0x8000_1000u32.to_be_bytes());
        h[24..28].copy_from_slice(&0xe3a3_73fbu32.to_be_bytes());
        h[28] = 5; // IH_OS_LINUX
        h[29] = 5; // IH_ARCH_MIPS
        h[30] = 2; // IH_TYPE_KERNEL
        h[31] = 3; // IH_COMP_LZMA
        h[32..48].copy_from_slice(b"OpenWrt Linux-3.");
        h
    }

    #[test]
    fn uimage_fields_are_read_at_their_real_offsets() {
        // Regression: the first version read ih_size/ih_load/ih_ep as
        // arch/type/comp and printed "arch other (0x159dac7)" for this header.
        let i = parse_uimage(&header()).expect("valid uImage header");
        assert_eq!(i.size, 0x0159_dac7);
        assert_eq!(i.load, 0x8000_1000);
        assert_eq!(i.ep, 0x8000_1000);
        assert_eq!(i.dcrc, 0xe3a3_73fb);
        assert_eq!((i.os, i.arch, i.image_type, i.comp), (5, 5, 2, 3));
        assert_eq!(i.name, "OpenWrt Linux-3.");
    }

    #[test]
    fn uimage_names_follow_include_image_h() {
        assert_eq!(uimage_arch(5), "MIPS");
        assert_eq!(uimage_arch(6), "MIPS64");
        assert_eq!(uimage_arch(22), "ARM64");
        assert_eq!(uimage_type(2), "kernel");
        assert_eq!(uimage_comp(3), "lzma");
        assert_eq!(uimage_comp(1), "gzip");
    }

    #[test]
    fn uimage_rejects_wrong_magic_and_short_input() {
        let mut h = header();
        h[0] = 0;
        assert!(parse_uimage(&h).is_none());
        assert!(parse_uimage(&header()[..63]).is_none());
    }
}
