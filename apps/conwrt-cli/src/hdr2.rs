//! The `conwrt hdr2` subcommand: `HDR2` image tooling for the EcoNet models.
//!
//! * `hdr2 check` — read an image's header and evaluate it against exactly
//!   what the two NR7102 receivers check: the stock userspace daemon and the
//!   bootloader's boot path. Offline; nothing is sent.
//! * `hdr2 build` — wrap a payload in an `HDR2` header derived from a stock
//!   header (the first 656 bytes of a stock image). The stock header carries
//!   fields this tool does not model (the kernel load address, the product
//!   code), so it is kept, and only the lengths, both CRCs, the model id and
//!   the version are set. A template that does not verify, that belongs to an
//!   encrypted image, or that carries another board's id than the profile is
//!   refused. Offline; nothing is sent.

use clap::Subcommand;
use conwrt_protocols::zyhdr2::{self, GateReport, Hdr2Header, check};
use conwrt_zycast::registry;
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Hdr2Command {
    /// Check an HDR2 image against what the NR7102 receivers check
    Check {
        /// Image file: a vendor-style image, or the first len_t bytes of one
        path: PathBuf,
        /// Device profile name (provides the model id to expect)
        #[arg(long)]
        profile: Option<String>,
        /// Size in bytes of the partition the daemon writes to (default:
        /// the profile's `ras` target, else its largest partition, else not
        /// compared)
        #[arg(long)]
        partition_size: Option<u32>,
    },
    /// Build an HDR2 image from a stock header template
    Build {
        /// A stock HDR2 image: its first 656 bytes are the template
        #[arg(long)]
        template: PathBuf,
        /// Device profile name (provides the model id); default: the template's
        #[arg(long)]
        profile: Option<String>,
        /// Version string for swVersionInt/Ext; default: the template's
        #[arg(long)]
        sw_version: Option<String>,
        /// Input payload (it must start with an LZMA-alone header to boot)
        input: PathBuf,
        /// Output image; default: <input>.hdr2.bin
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

/// The model id as its four two-digit groups, in the order the daemon
/// compares them: `0x07010002` prints as `07 01 00 02`.
fn digits(modelid: u32) -> String {
    zyhdr2::modelid_bytes(modelid)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

fn read(path: &std::path::Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("cannot read {}: {}", path.display(), e))
}

fn show(path: &std::path::Path, data: &[u8], h: &Hdr2Header<'_>) {
    println!("file      : {}", path.display());
    println!("size      : {} bytes", data.len());
    println!("len_t     : {}", h.len_t);
    println!("len_p     : {} (read by neither receiver)", h.len_p);
    println!("crc32_p   : {:#010x}", h.crc32_p);
    println!("crc32_h   : {:#010x}", h.crc32_h);
    println!("verInt    : {:?}", h.ver_int.unwrap_or(""));
    println!("verExt    : {:?}", h.ver_ext.unwrap_or(""));
    println!("code      : {:?}", h.code.unwrap_or(""));
    println!("load addr : {:#010x}", h.load_addr);
    println!("fwEncrypt : {}", h.fw_encrypt);
    println!("tail len  : {}", h.tail_len);
    println!("chipid    : {:?}", h.chipid.unwrap_or(""));
    println!("boardid   : {:?}", h.boardid.unwrap_or(""));
    println!("modelid   : {:#010x} ({})", h.modelid, digits(h.modelid));
    println!("upgCount  : {}", h.upgrade_counter);
    println!("swVerInt  : {:?}", h.sw_version_int.unwrap_or(""));
    println!("swVerExt  : {:?}", h.sw_version_ext.unwrap_or(""));
    println!(
        "kernelCs  : {:#010x} (read by neither receiver)",
        h.kernel_chksum
    );
    println!(
        "signature : {} bytes, {}",
        h.signature.len(),
        if h.signature.iter().all(|&b| b == 0) {
            "all zero"
        } else {
            "not zero"
        }
    );
    let payload = &data[zyhdr2::HEADER_LEN..];
    match zyhdr2::lzma_header(payload) {
        Some(z) => println!(
            "lzma      : props {} (lc {} lp {} pb {}), dictionary {:#x}, uncompressed {}",
            z.props,
            z.props % 9,
            (z.props / 9) % 5,
            z.props / 45,
            z.dict_size,
            match z.uncompressed_size {
                Some(n) => format!("{} bytes", n),
                None => "size not stated (ended by an end marker)".to_string(),
            }
        ),
        None => println!("lzma      : the payload does not start with a usable LZMA-alone header"),
    }
}

/// Print every gate; return whether all passed.
fn report(report: &GateReport) -> bool {
    for (name, gate) in report.gates() {
        match gate {
            Ok(why) => println!("  pass  {:<15} {}", name, why),
            Err(e) => println!("  FAIL  {:<15} {}", name, e),
        }
    }
    report.all_pass()
}

/// The profile named on the command line, if any.
fn named_profile(
    profile: &Option<String>,
) -> Result<Option<&'static conwrt_zycast::Profile>, String> {
    match profile {
        Some(name) => registry::get(name)
            .map(Some)
            .ok_or_else(|| format!("unknown profile '{}'", name)),
        None => Ok(None),
    }
}

fn profile_model_id(profile: Option<&conwrt_zycast::Profile>) -> Result<Option<u32>, String> {
    match profile {
        Some(p) => p
            .model_id()
            .map(Some)
            .ok_or_else(|| format!("profile '{}' has no model id", p.model)),
        None => Ok(None),
    }
}

/// The partition size to compare against: the flag, else the smallest of
/// the partitions the profile's daemon writes a `ras` image to, else the
/// profile's largest partition, else none.
fn partition_limit(flag: Option<u32>, profile: Option<&conwrt_zycast::Profile>) -> Option<u32> {
    match (flag, profile) {
        (Some(n), _) => Some(n),
        (None, Some(p)) => {
            let targets = p.ras_targets();
            let sizes: Vec<u64> = if targets.is_empty() {
                p.partitions.iter().map(|part| part.size).collect()
            } else {
                targets
                    .iter()
                    .filter_map(|t| p.partition(t))
                    .map(|part| part.size)
                    .collect()
            };
            sizes
                .into_iter()
                .filter_map(|s| u32::try_from(s).ok())
                .min()
        }
        (None, None) => None,
    }
}

pub fn run(cmd: Hdr2Command) -> Result<(), String> {
    match cmd {
        Hdr2Command::Check {
            path,
            profile,
            partition_size,
        } => {
            let data = read(&path)?;
            let h = Hdr2Header::parse_lenient(&data)
                .map_err(|e| format!("{}: {}", path.display(), e))?;
            show(&path, &data, &h);
            let p = named_profile(&profile)?;
            let expected = profile_model_id(p)?;
            let limit = partition_limit(partition_size, p);
            println!("receivers : what the stock daemon and the bootloader's boot path check");
            let all = report(&check(&data, expected, limit));
            if all {
                println!(
                    "result    : every receiver gate passes{}",
                    if expected.is_some() {
                        ""
                    } else {
                        " (no --profile: the model id was not compared)"
                    }
                );
                println!("note      : this says the bytes are consistent, not that they boot");
            } else {
                println!("result    : a receiver would REJECT this image");
                return Err("the image does not pass the receivers' gates".to_string());
            }
            Ok(())
        }
        Hdr2Command::Build {
            template,
            profile,
            sw_version,
            input,
            output,
        } => {
            // The profile's generation is settled before anything is read.
            let p = named_profile(&profile)?;
            if let Some(p) = p {
                if p.image_format() != conwrt_zycast::profile::ImageFormat::Hdr2 {
                    return Err(format!(
                        "{} takes {}; build it with {}",
                        p.model,
                        p.image_format().description(),
                        p.image_format().builder()
                    ));
                }
            }
            let template = read(&template)?;
            let t = Hdr2Header::parse_lenient(&template).map_err(|e| format!("template: {}", e))?;
            let model_id = match profile_model_id(p)? {
                Some(m) => m,
                None => t.modelid,
            };
            if let (Some(p), Some(board)) = (p, t.boardid) {
                if !board.is_empty() && board != p.zytrx.board_id {
                    return Err(format!(
                        "the template carries board id {}, the profile is {}",
                        board, p.zytrx.board_id
                    ));
                }
            }
            let version =
                sw_version.unwrap_or_else(|| t.sw_version_int.unwrap_or_default().to_string());
            if version.is_empty() {
                return Err("no version: pass --sw-version".to_string());
            }
            let payload = read(&input)?;
            let mut hdr = [0u8; zyhdr2::HEADER_LEN];
            Hdr2Header::build_from_template(&template, &payload, model_id, &version, &mut hdr)
                .map_err(|e| format!("{}: {}", input.display(), e))?;
            let mut image = Vec::with_capacity(hdr.len() + payload.len());
            image.extend_from_slice(&hdr);
            image.extend_from_slice(&payload);
            println!(
                "template  : {} bytes, model id {:#010x}",
                template.len(),
                t.modelid
            );
            let built = Hdr2Header::parse_lenient(&image).map_err(|e| e.to_string())?;
            show(&input, &image, &built);
            println!("receivers : what the stock daemon and the bootloader's boot path check");
            if !report(&check(&image, Some(model_id), partition_limit(None, p))) {
                return Err("the built image does not pass its own gates; nothing written".into());
            }
            let out_path = output.unwrap_or_else(|| {
                let mut o = input.clone();
                o.set_extension("hdr2.bin");
                o
            });
            std::fs::write(&out_path, &image)
                .map_err(|e| format!("cannot write {}: {}", out_path.display(), e))?;
            println!(
                "wrote {} ({} bytes) for model id {:#010x}",
                out_path.display(),
                image.len(),
                model_id
            );
            println!(
                "note      : a valid header is not a bootable kernel; boot it from RAM \
                 before it goes anywhere near a bootable slot"
            );
            Ok(())
        }
    }
}
