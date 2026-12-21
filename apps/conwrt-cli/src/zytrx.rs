//! The `conwrt zytrx` subcommand: firmware image header tooling.
//!
//! * `zytrx build` — wrap a payload (typically a uImage kernel) in a
//!   `HDR0` header for one of the models in the registry
//!   (byte-compatible with the OpenWrt `zytrx` tool).
//! * `zytrx info` — dump the header of an existing image.

use clap::Subcommand;
use conwrt_protocols::zytrx::ZytrxHeader;
use conwrt_zycast::registry;
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum ZytrxCommand {
    /// Wrap a payload image in a zytrx (HDR0) header
    Build {
        /// Device profile name (provides board id, chip id, model id)
        #[arg(long)]
        profile: String,
        /// Version string for swVersionInt/Ext (e.g. "9.99(ABUV.9)conwrt-recovery")
        #[arg(long)]
        sw_version: String,
        /// Input payload (e.g. a uImage kernel)
        input: PathBuf,
        /// Output image; default: <input>.zytrx.bin
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Dump the header of a zytrx image
    Info {
        /// Image file
        path: PathBuf,
    },
}

pub fn run(cmd: ZytrxCommand) -> Result<(), String> {
    match cmd {
        ZytrxCommand::Build {
            profile,
            sw_version,
            input,
            output,
        } => {
            let p =
                registry::get(&profile).ok_or_else(|| format!("unknown profile '{}'", profile))?;
            if p.image_format() != conwrt_zycast::profile::ImageFormat::Zytrx {
                return Err(format!(
                    "{} takes {}; build it with {}",
                    p.model,
                    p.image_format().description(),
                    p.image_format().builder()
                ));
            }
            let payload = std::fs::read(&input)
                .map_err(|e| format!("cannot read {}: {}", input.display(), e))?;
            let mut hdr = [0u8; conwrt_protocols::zytrx::HEADER_LEN];
            let chip_id = p.zytrx.chip_id.clone().ok_or_else(|| {
                format!(
                    "profile '{}' has no chip id; cannot build a zytrx header for it",
                    p.model
                )
            })?;
            let model_id = p.model_id().ok_or_else(|| {
                format!(
                    "profile '{}' has no known zytrx model id; cannot build a \
                     header for it",
                    p.model
                )
            })?;
            // The four digit bytes go into the file in the byte order the
            // profile names: what the model's vendor package uses.
            let file_id = p.model_id_in_file().expect("model id parsed above");
            ZytrxHeader::build(
                &payload,
                &p.zytrx.board_id,
                &chip_id,
                file_id,
                &sw_version,
                &mut hdr,
            );
            let out_path = output.unwrap_or_else(|| {
                let mut o = input.clone();
                o.set_extension("zytrx.bin");
                o
            });
            let mut out = Vec::with_capacity(hdr.len() + payload.len());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(&payload);
            std::fs::write(&out_path, &out)
                .map_err(|e| format!("cannot write {}: {}", out_path.display(), e))?;
            println!(
                "wrote {} ({} bytes) for {} (model id {:#010x}, {} order in the file)",
                out_path.display(),
                out.len(),
                p.model,
                model_id,
                p.zytrx.model_id_order
            );
            Ok(())
        }
        ZytrxCommand::Info { path } => {
            let data = std::fs::read(&path)
                .map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
            let h = ZytrxHeader::parse_lenient(&data)
                .map_err(|e| format!("{}: {}", path.display(), e))?;
            println!("file     : {}", path.display());
            println!("len_t    : {}", h.len_t);
            println!("len_p    : {}", h.len_p);
            println!("crc32_p  : {:#010x}", h.crc32_p);
            println!("crc32_h  : {:#010x}", h.crc32_h);
            println!("verInt   : {:?}", h.ver_int.unwrap_or(""));
            println!("verExt   : {:?}", h.ver_ext.unwrap_or(""));
            println!("code     : {:?}", h.code.unwrap_or(""));
            println!("chipid   : {:?}", h.chipid.unwrap_or(""));
            println!("boardid  : {:?}", h.boardid.unwrap_or(""));
            println!(
                "modelid  : {:#010x} (the same four bytes reversed: {:#010x})",
                h.modelid,
                h.modelid.swap_bytes()
            );
            println!("swVerInt : {:?}", h.sw_version_int.unwrap_or(""));
            println!("swVerExt : {:?}", h.sw_version_ext.unwrap_or(""));
            let chksum_note = if h.kernel_chksum == conwrt_protocols::zytrx::DEFAULT_KERNEL_CHKSUM {
                " (the dummy conwrt writes; no known receiver reads this field)"
            } else {
                " (unchecked: no known receiver reads this field)"
            };
            println!("kernelCs : {:#010x}{}", h.kernel_chksum, chksum_note);
            // full verification (may fail if payload is damaged)
            match ZytrxHeader::parse(&data) {
                Ok(_) => println!("verify   : all CRCs OK"),
                Err(e) => println!("verify   : FAILED ({})", e),
            }
            Ok(())
        }
    }
}
