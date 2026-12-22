//! Safety gates and the host-side flash mutex.
//!
//! zycast receivers accept **any** image over multicast with zero
//! authentication, and the flash offsets are hardcoded per device. The
//! only defence against a wrong-image brick is on the *sender* side.
//! Every send therefore passes through the gate set below; a `Fail` gate
//! aborts the send before a single packet leaves the host.
//!
//! ## The gates
//!
//! | gate              | fails when                                                 |
//! |-------------------|------------------------------------------------------------|
//! | profile           | the profile's evidence grade requires an explicit override |
//! | hold              | the profile carries a send hold and `--release-hold` was not given |
//! | receiver          | never fails: a warning that the receiver is a daemon in the vendor firmware, an install path and not a rescue path |
//! | signature         | the device's bootloader verifies signatures (unsigned = dead end) |
//! | image-type        | the requested image type is not accepted by this profile   |
//! | bootbase          | a bootloader image is requested (needs `allow_bootbase` on profile AND CLI) |
//! | image-header      | the image is not a fully valid image of the generation the receiver takes (unless raw allowed); for the NR7302's ZIP-FOTA generation the archive only, a compressed boot image warning |
//! | model-id          | the image's model id does not match the profile, is unknown, or is registered to another bundled model (the last above every override) |
//! | size              | the image does not fit the bootloader's write targets        |
//! | erase-flags       | destructive post-transfer flags were requested              |
//! | mutex             | another sender holds the flash mutex                        |
//!
//! ## Flash mutex design
//!
//! Earlier single-device tooling bound a "mutex" UDP port that the sender
//! itself never used (the sender sent from an ephemeral source port), so
//! two concurrent senders could both proceed — the mutex was ineffective.
//! Here the sender socket itself **binds the mutex port as its source
//! port** (single-socket mutex): a second instance fails at `bind()` with
//! "address already in use". An advisory `flock` on a lock file backs the
//! port lock up for cases where the port is unavailable (for example a
//! deliberately ephemeral source port).

use crate::image::{ImageKind, LoadedImage};
use crate::profile::{AfterWrite, ImageFormat, ModelIdOrder, Profile, ReceiverClass};
use crate::zip_fota::{BootGeneration, BootImageStatus, ZipFota};
use conwrt_protocols::zycast_wire::ImageType;
use std::fmt;
use std::fs::File;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};

/// Per-send options carrying the explicit user overrides.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Overrides {
    /// `--allow-raw`: accept an image that is not a fully valid image of
    /// the profile's generation (as a warning). Under a `zip_fota`
    /// profile it does not apply: there only the archive can be sent.
    pub allow_raw: bool,
    /// `--allow-unknown-model`: the profile has no model id but the image
    /// was checked by other means.
    pub allow_unknown_model: bool,
    /// `--allow-bootbase`: send a bootloader image. Profile must ALSO
    /// allow it (`bootbase` is never a profile default).
    pub allow_bootbase: bool,
    /// `--allow-unverified`: use a profile whose evidence grade is
    /// `derived` or `unverified`.
    pub allow_unverified: bool,
    /// `--release-hold`: release the profile's send hold. Only for whoever
    /// holds the authorization the hold names.
    pub release_hold: bool,
    /// `--erase-rom`: erase the "rom" (data) partition after transfer.
    pub erase_rom: bool,
    /// `--erase-romd`: erase the "rom-d" partition after transfer.
    pub erase_romd: bool,
}

/// Outcome of one gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateStatus {
    /// Gate passed.
    Pass(String),
    /// Gate passed, but the operator should read the note (e.g. a
    /// documented-but-unproven profile).
    Warn(String),
    /// Gate failed; the send is refused.
    Fail(String),
}

impl GateStatus {
    /// Whether the gate allows sending.
    pub fn is_fail(&self) -> bool {
        matches!(self, Self::Fail(_))
    }

    /// Whether the gate passed with a warning the operator should read
    /// (the send is allowed, the note is not a pass).
    pub fn is_warn(&self) -> bool {
        matches!(self, Self::Warn(_))
    }
}

/// The named result of one gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gate {
    /// Gate name, e.g. `model-id`.
    pub name: &'static str,
    /// Outcome with human-readable detail.
    pub status: GateStatus,
}

impl fmt::Display for Gate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (tag, msg) = match &self.status {
            GateStatus::Pass(m) => ("PASS", m),
            GateStatus::Warn(m) => ("WARN", m),
            GateStatus::Fail(m) => ("FAIL", m),
        };
        write!(f, "[{:>4}] {:<14} {}", tag, self.name, msg)
    }
}

/// The full gate report for one planned send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gates {
    /// Individual gates in evaluation order.
    pub gates: Vec<Gate>,
}

impl Gates {
    /// Whether all gates allow sending.
    pub fn ok(&self) -> bool {
        self.gates.iter().all(|g| !g.status.is_fail())
    }

    /// First failing gate, if any.
    pub fn first_failure(&self) -> Option<&Gate> {
        self.gates.iter().find(|g| g.status.is_fail())
    }
}

impl fmt::Display for Gates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for g in &self.gates {
            writeln!(f, "{}", g)?;
        }
        Ok(())
    }
}

/// First sentence of a note, capped, for gate output (the full text stays
/// in the profile and `conwrt zycast profiles --verbose`).
fn summarize(notes: &str) -> String {
    let first = notes.split(". ").next().unwrap_or(notes);
    if first.chars().count() > 160 {
        let cut: String = first.chars().take(157).collect();
        format!("{cut}…")
    } else {
        first.to_string()
    }
}

/// The image-header outcome for an image of the other container
/// generation than the receiver takes.
fn generation_mismatch(ov: &Overrides, image: &str, profile: &Profile) -> GateStatus {
    let what = format!(
        "{}, but {} takes {}; its receiver checks the magic and refuses the other",
        image,
        profile.model,
        profile.image_format().description()
    );
    if ov.allow_raw {
        GateStatus::Warn(format!(
            "{what}. Accepted via --allow-raw: expect a refusal on the unit"
        ))
    } else {
        GateStatus::Fail(format!(
            "{what}. Build it with {} instead",
            profile.image_format().builder()
        ))
    }
}

/// The image-header outcome for a bare image offered to a ZIP-FOTA model.
/// Fatal with no override: unlike the `HDR0`/`HDR2` pair, nothing has been
/// observed of what the NR7302 receiver does with a file that is not its
/// archive, so there is no "the receiver refuses it" to lean on.
fn not_the_fota_container(image: &str, profile: &Profile) -> GateStatus {
    GateStatus::Fail(format!(
        "{image}, but {} takes {}: the archive, not a bare image. Build it with {}.",
        profile.model,
        profile.image_format().description(),
        profile.image_format().builder()
    ))
}

/// The image-header outcome for a ZIP-FOTA container offered to a model of
/// another generation. Fatal with no override, like the bare image under a
/// ZIP-FOTA model: an archive carries no header those receivers check.
fn fota_container_under_other(wants: ImageFormat, bytes: usize, profile: &Profile) -> GateStatus {
    GateStatus::Fail(format!(
        "the image is an NR7302 ZIP-FOTA container ({bytes} bytes), but {} takes {}: \
         an archive carries no header that receiver checks",
        profile.model,
        wants.description()
    ))
}

/// The image-header outcome for a ZIP-FOTA container under a ZIP-FOTA
/// profile, by how deeply its boot image could be verified.
fn zip_fota_status(f: &ZipFota) -> GateStatus {
    // #1307: a stored manifest that names members the archive does not
    // hold fails the image, whatever the state of the boot image. The
    // manifest is read on its own: an archive with a compressed boot image
    // and a manifest naming missing members is no less inconsistent. The
    // tooling's own validator reports a listed image that is not in the
    // archive as an error (its build completes regardless), and what the
    // receiver does with a name that has no data is not known.
    //
    // A stored manifest that names no image at all fails it for the same
    // reason: the tooling reads the manifest as XML for its partition
    // entries, and nothing shows a vendor file without one.
    if f.manifest_names_no_image {
        return GateStatus::Fail(
            "NR7302 ZIP-FOTA container: the manifest names no image at all — \
             instructions the receiver cannot follow"
                .into(),
        );
    }
    if let Some(false) = f.manifest_ok {
        return GateStatus::Fail(format!(
            "NR7302 ZIP-FOTA container: the manifest names members the archive does not \
             hold ({}) — instructions the receiver cannot follow",
            f.missing_manifest_names()
        ));
    }
    match &f.boot_image {
        BootImageStatus::Verified(boot) => match boot.generation {
            BootGeneration::Hdr1 => {
                let manifest = match f.manifest_ok {
                    Some(true) => "every <image> name in the manifest is a member",
                    None => "manifest not deep-checked (compressed)",
                    Some(false) => unreachable!("checked before the boot image"),
                };
                GateStatus::Pass(format!(
                    "NR7302 ZIP-FOTA container: {} members, boot image HDR1 header \
                     verified (both CRCs), {manifest}",
                    f.members.len()
                ))
            }
            other => GateStatus::Fail(format!(
                "ZIP-FOTA container: the boot image is {other}, but the NR7302 recipe \
                 pins HDR1 — not an image the field tooling builds"
            )),
        },
        BootImageStatus::Corrupt => GateStatus::Fail(
            "ZIP-FOTA container: the stored sdxlemur-boot.img failed its ZIP CRC or \
             its header verification"
                .into(),
        ),
        BootImageStatus::Compressed => {
            // The tooling deflates every member, so a compressed boot image
            // comes with a compressed manifest: the warning says which, so
            // the operator knows what was read and what was not.
            let manifest = match f.manifest_ok {
                Some(true) => "; every <image> name in the manifest is a member",
                None => "; the manifest is compressed too, so its names were not read",
                Some(false) => unreachable!("checked before the boot image"),
            };
            GateStatus::Warn(format!(
                "ZIP-FOTA container: sdxlemur-boot.img is compressed, so its HDR1 header \
                 could not be verified (structural check only{manifest} — decompress it \
                 manually if you want certainty)"
            ))
        }
    }
}

/// Evaluate every gate for sending `image` of `image_type` under `profile`.
///
/// `image` is `None` for erase-only operations (no transfer, only
/// post-transfer flags).
pub fn evaluate(
    profile: &Profile,
    image_type: ImageType,
    image: Option<&LoadedImage>,
    ov: &Overrides,
) -> Gates {
    let mut gates = Vec::new();

    // --- profile gate -------------------------------------------------
    let grade = profile.evidence.grade;
    let grade_gate = if grade.sends_by_default() {
        GateStatus::Pass(format!(
            "grade {}, sources: {}",
            grade,
            profile.evidence.sources.join(", ")
        ))
    } else if grade == crate::profile::EvidenceGrade::Blocked {
        GateStatus::Fail(format!(
            "profile is blocked: {} ({})",
            summarize(&profile.evidence.notes),
            grade
        ))
    } else if ov.allow_unverified {
        GateStatus::Warn(format!(
            "grade {} accepted via --allow-unverified: {}",
            grade,
            summarize(&profile.evidence.notes)
        ))
    } else {
        GateStatus::Fail(format!(
            "profile grade is {} ({}). Use --allow-unverified if you have verified this device yourself.",
            grade,
            grade.meaning()
        ))
    };
    gates.push(Gate {
        name: "profile",
        status: grade_gate,
    });

    // --- hold gate ------------------------------------------------------
    if let Some(hold) = &profile.zycast.send_hold {
        gates.push(Gate {
            name: "hold",
            status: if ov.release_hold {
                GateStatus::Warn(format!("hold released by --release-hold: {hold}"))
            } else {
                GateStatus::Fail(format!(
                    "profile is held: {hold}. --release-hold is for whoever holds \
                     that authorization"
                ))
            },
        });
    }

    // --- receiver gate --------------------------------------------------
    let rx = profile.receiver.as_ref();
    let receiver_gate = match rx.map(|r| r.class) {
        // #1308: the sentence used to be "it listens on every boot", a
        // measured fact for the NR7101 and an inference for its MT7621
        // siblings; for other profiles it is neither, and a field report
        // contradicts it for the NR7302. No profile declares a
        // bootloader-level receiver, so the default says only what holds:
        // the profile records none.
        None | Some(ReceiverClass::Bootloader) => GateStatus::Pass(
            "assumed bootloader-level: the profile records no receiver, so whether its \
             window opens on every boot is not stated here"
                .into(),
        ),
        Some(ReceiverClass::Userspace) => {
            let timing = match (rx.unwrap().arms_after_s, rx.unwrap().waits_s) {
                (Some(arm), Some(wait)) => {
                    format!(
                        "it arms {arm} s after power-on and then waits {wait} s for a first packet"
                    )
                }
                (Some(arm), None) => format!("it arms {arm} s after power-on"),
                (None, Some(wait)) => format!("once started, it waits {wait} s for a first packet"),
                (None, None) => "its arm time was not measured".to_string(),
            };
            let after = if profile.after_write() == AfterWrite::Parks {
                " and accepts nothing more until a power cycle"
            } else {
                ""
            };
            GateStatus::Warn(format!(
                "a daemon in the stock firmware, an install path and not a rescue \
                 path: {timing}, once per boot{after}. An image it accepts and that \
                 then hangs leaves no stock system to receive a rollback"
            ))
        }
    };
    gates.push(Gate {
        name: "receiver",
        status: receiver_gate,
    });

    // --- signature gate ------------------------------------------------
    gates.push(Gate {
        name: "signature",
        status: if profile.zycast.signature_gate {
            GateStatus::Fail(
                "this bootloader verifies digital signatures; unsigned zycast \
                 transfers are received but rejected at flash time"
                    .into(),
            )
        } else {
            GateStatus::Pass("no signature gate observed on this family".into())
        },
    });

    // --- image-type gate ------------------------------------------------
    gates.push(Gate {
        name: "image-type",
        status: if profile.supports(image_type) {
            GateStatus::Pass(format!(
                "'{}' accepted by {}",
                image_type.name(),
                profile.model
            ))
        } else {
            GateStatus::Fail(format!(
                "'{}' is not in {} supported types {:?}",
                image_type.name(),
                profile.model,
                profile.zycast.supported_types
            ))
        },
    });

    // --- bootbase gate ---------------------------------------------------
    if image_type == ImageType::Bootbase {
        // Profiles cannot list bootbase in supported_types at all
        // (validation refuses), so this branch always fails: bootloader
        // flashing over zycast is deliberately not supported.
        gates.push(Gate {
            name: "bootbase",
            status: GateStatus::Fail(
                "bootbase (bootloader) images are never profile-supported; \
                 flashing a bootloader over zycast can brick the device"
                    .into(),
            ),
        });
    }

    // --- image-header gate ----------------------------------------------
    if let Some(img) = image {
        let wants = profile.image_format();
        let status = match &img.kind {
            // A valid image of the other generation is refused by the
            // receiver: it checks the magic before anything else.
            ImageKind::Zytrx { .. } if wants == ImageFormat::Hdr2 => {
                generation_mismatch(ov, "a valid plain-generation (HDR0) image", profile)
            }
            ImageKind::Hdr2 { .. } if wants == ImageFormat::Zytrx => {
                generation_mismatch(ov, "a valid HDR2 image", profile)
            }
            // The NR7302 takes its archive and nothing else: a bare image
            // of any generation is refused with no override.
            ImageKind::Zytrx { .. } if wants == ImageFormat::ZipFota => {
                not_the_fota_container("a valid plain-generation (HDR0) image", profile)
            }
            ImageKind::Hdr2 { .. } if wants == ImageFormat::ZipFota => {
                not_the_fota_container("a valid HDR2 image", profile)
            }
            ImageKind::Hdr1 { .. } if wants == ImageFormat::ZipFota => not_the_fota_container(
                "a valid HDR1 image (the boot image without its archive)",
                profile,
            ),
            ImageKind::ZipFota(_) if wants != ImageFormat::ZipFota => {
                fota_container_under_other(wants, img.data.len(), profile)
            }
            // A bare HDR1 image under an HDR0/HDR2 profile: the other
            // generation, on the same terms as HDR0 and HDR2 are to each
            // other. The model-id gate below still compares the image's
            // model id, which it could not do for an unknown format.
            ImageKind::Hdr1 { .. } => generation_mismatch(ov, "a valid HDR1 image", profile),
            ImageKind::ZipFota(f) => zip_fota_status(f),
            ImageKind::Zytrx { .. } => GateStatus::Pass(format!(
                "valid HDR0 image ({} bytes, both CRCs verified)",
                img.data.len()
            )),
            ImageKind::Hdr2 { .. } => GateStatus::Pass(format!(
                "valid HDR2 image ({} bytes, both CRCs verified), the generation \
                 this receiver takes",
                img.data.len()
            )),
            ImageKind::ZyNosBootbase { .. } => GateStatus::Fail(
                "ZyNOS bootbase blob: this is a BOOTLOADER image, not firmware; \
                 zycast must not carry it"
                    .into(),
            ),
            // Under a ZIP-FOTA profile the overrides do not reach a file
            // that is not the archive: nothing is known of what that
            // receiver does with one. This arm stands above both
            // --allow-raw arms on purpose — a bare uImage is such a file.
            _ if wants == ImageFormat::ZipFota => GateStatus::Fail(format!(
                "{} offered to {}, which takes {}: only the archive can be sent under \
                 this profile, and --allow-raw does not apply",
                match &img.kind {
                    ImageKind::UImage { .. } => "a bare uImage",
                    _ => "a file of unknown format",
                },
                profile.model,
                wants.description()
            )),
            ImageKind::UImage { .. } if ov.allow_raw => GateStatus::Warn(
                "raw uImage accepted via --allow-raw (no zytrx header: the \
                 receiver cannot verify it, and neither can we)"
                    .into(),
            ),
            other if ov.allow_raw => GateStatus::Warn(format!(
                "{} accepted via --allow-raw: no header to validate, the \
                 receiver decides alone",
                match other {
                    ImageKind::UImage { .. } => "bare uImage",
                    _ => "unknown format",
                }
            )),
            other => GateStatus::Fail(format!(
                "{}: not a valid zytrx image. zycast receivers only flash \
                 images their bootloader can verify; use --allow-raw only if \
                 you know why.",
                match other {
                    ImageKind::UImage { .. } => "bare uImage".to_string(),
                    ImageKind::ZyNosBootbase { .. } => "ZyNOS bootbase blob".to_string(),
                    _ => "unknown format".to_string(),
                }
            )),
        };
        gates.push(Gate {
            name: "image-header",
            status,
        });

        // --- model-id gate -----------------------------------------------
        // Compared over the four bytes as the file stores them, in the byte
        // order the profile names (`model_id_order`).
        let expected = profile.model_id_in_file();
        let got = img.model_id();
        let status = match (expected, got) {
            (Some(exp), Some(g)) => {
                if exp == g {
                    GateStatus::Pass(format!(
                        "image model id {:#010x} matches {} ({} order)",
                        g, profile.model, profile.zytrx.model_id_order
                    ))
                } else {
                    let mut msg = format!(
                        "image model id {:#010x} ({}) does not match the selected \
                         profile {} ({:#010x}, {} order). Flashing another model's \
                         image is the classic way to brick a device.",
                        g,
                        img.board_id().unwrap_or("?"),
                        profile.model,
                        exp,
                        profile.zytrx.model_id_order
                    );
                    let other_order = match profile.zytrx.model_id_order {
                        ModelIdOrder::Digits => profile.model_id().map(u32::swap_bytes),
                        ModelIdOrder::Reversed => profile.model_id(),
                    };
                    if other_order == Some(g) {
                        msg.push_str(&format!(
                            " It carries this profile's own digits in the other byte \
                             order; profile {} stores them in {} order.",
                            profile.model, profile.zytrx.model_id_order
                        ));
                    }
                    GateStatus::Fail(msg)
                }
            }
            (None, Some(g)) => {
                // #1313: `--allow-unknown-model` covers ids the registry
                // does not know. An id the bundled registry assigns to
                // ANOTHER model is not unknown: the registry already says
                // which device this image is for, and the `(Some, Some)`
                // arm above refuses the same situation with no override at
                // all — so this refusal sits above every override too.
                // Digits in either byte order count: a swapped order is
                // still that model's digits.
                if let Some(other) = crate::registry::by_model_id(g) {
                    GateStatus::Fail(format!(
                        "profile {} has no model id, but the image's model id \
                         {:#010x} is registered to {} — flashing another model's \
                         image is the classic way to brick a device. \
                         --allow-unknown-model covers ids the registry does not \
                         know, not ids it assigns to another model. If {} and {} \
                         truly share this id, fix the profile data; do not send.",
                        profile.model, g, other.model, other.model, profile.model
                    ))
                } else if ov.allow_unknown_model {
                    GateStatus::Warn(format!(
                        "profile has no model id; image is {:#010x} accepted via \
                         --allow-unknown-model",
                        g
                    ))
                } else {
                    GateStatus::Fail(format!(
                        "profile has no known model id (not in the vendor zytrx \
                         table); image carries {:#010x}. Use --allow-unknown-model \
                         only after verifying this image is for {}.",
                        g, profile.model
                    ))
                }
            }
            (Some(exp), None) => {
                if ov.allow_raw && ov.allow_unknown_model {
                    GateStatus::Warn(format!(
                        "image carries no model id (not a zytrx image); profile {} \
                         expects {:#010x}. Both --allow-raw and \
                         --allow-unknown-model were given — you are on your own.",
                        profile.model, exp
                    ))
                } else {
                    GateStatus::Fail(format!(
                        "image has no model id (not a zytrx image) but profile {} \
                         expects {:#010x}; use --allow-raw with care",
                        profile.model, exp
                    ))
                }
            }
            (None, None) => {
                if ov.allow_unknown_model {
                    GateStatus::Warn(
                        "neither profile nor image carries a model id; \
                         accepted via --allow-unknown-model"
                            .into(),
                    )
                } else {
                    GateStatus::Fail(
                        "no model id on either side; cannot verify image/device \
                         match. Use --allow-unknown-model only after manual \
                         verification."
                            .into(),
                    )
                }
            }
        };
        gates.push(Gate {
            name: "model-id",
            status,
        });

        // --- size gate ----------------------------------------------------
        let len = img.data.len() as u64;
        let status = match profile.zycast.max_image_bytes {
            Some(max) if len > max => GateStatus::Fail(format!(
                "image is {} bytes but the bootloader's write targets hold at \
                 most {} bytes",
                len, max
            )),
            Some(max) => GateStatus::Pass(format!(
                "{} bytes fit the write target(s) (max {})",
                len, max
            )),
            None => GateStatus::Warn(format!(
                "no size cap known for this profile: verify manually that {} \
                 bytes fit the device's firmware partition",
                len
            )),
        };
        gates.push(Gate {
            name: "size",
            status,
        });
    }

    // --- erase-flags gate -------------------------------------------------
    let mut erased = Vec::new();
    if ov.erase_rom {
        erased.push("rom (data)");
    }
    if ov.erase_romd {
        erased.push("rom-d");
    }
    gates.push(Gate {
        name: "erase-flags",
        status: if erased.is_empty() {
            GateStatus::Pass("no destructive post-transfer erase requested".into())
        } else {
            GateStatus::Warn(format!(
                "the following will be ERASED after the transfer: {}",
                erased.join(", ")
            ))
        },
    });

    Gates { gates }
}

/// The host-side flash mutex: an exclusively bound UDP port (the sender's
/// own source port) plus an advisory `flock`.
///
/// Holding the `UdpMutex` guard keeps the port bound; dropping it
/// releases both locks.
pub struct FlashMutex {
    _socket: Option<std::net::UdpSocket>,
    _lock: nix::fcntl::Flock<File>,
    port: u16,
}

impl FlashMutex {
    /// Acquire the mutex for `port` (0 = portless, flock only).
    pub fn acquire(port: u16) -> io::Result<Self> {
        let socket = if port != 0 {
            let addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
            // No SO_REUSEADDR: a concurrent sender must fail to bind.
            let sock = std::net::UdpSocket::bind(addr).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "flash mutex: port {} already in use by another zycast sender: {}",
                        port, e
                    ),
                )
            })?;
            Some(sock)
        } else {
            None
        };
        let path = std::env::temp_dir().join("conwrt-zycast.lock");
        let file = File::create(&path)?;
        let lock = nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock)
            .map_err(|(_, errno)| {
                io::Error::new(
                    io::Error::from_raw_os_error(errno as i32).kind(),
                    format!(
                        "flash mutex: lock file {} already held: {errno}",
                        path.display()
                    ),
                )
            })?;
        Ok(Self {
            _socket: socket,
            _lock: lock,
            port,
        })
    }

    /// The bound port (for diagnostics).
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl fmt::Debug for FlashMutex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FlashMutex(port={})", self.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::Profile;

    fn profile() -> Profile {
        Profile::from_json(crate::profile::tests::MINIMAL).unwrap()
    }

    fn zytrx_image(model_id: u32, board: &str, size: usize) -> LoadedImage {
        use conwrt_protocols::zytrx::ZytrxHeader;
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let mut hdr = [0u8; conwrt_protocols::zytrx::HEADER_LEN];
        ZytrxHeader::build(
            &payload,
            board,
            "MT7621A",
            model_id,
            "1.00(ABUV.10)C0",
            &mut hdr,
        );
        let mut data = Vec::new();
        data.extend_from_slice(&hdr);
        data.extend_from_slice(&payload);
        LoadedImage {
            path: "<test>".into(),
            kind: crate::image::classify(&data).unwrap(),
            data,
        }
    }

    #[test]
    fn matching_image_passes_all_gates() {
        let p = profile();
        let img = zytrx_image(0x0102_0304, "TEST-1", 4096);
        let g = evaluate(&p, ImageType::Ras, Some(&img), &Overrides::default());
        assert!(g.ok(), "{}", g);
        assert_eq!(g.first_failure(), None);
    }

    #[test]
    fn model_id_mismatch_is_fatal() {
        let p = profile();
        let img = zytrx_image(0x0A0B_0C0D, "OTHER-9", 4096);
        let g = evaluate(&p, ImageType::Ras, Some(&img), &Overrides::default());
        assert!(!g.ok());
        assert!(g.first_failure().unwrap().name == "model-id");
    }

    #[test]
    fn reversed_model_id_order_is_compared_in_the_profiles_order() {
        let json = crate::profile::tests::MINIMAL.replace(
            "\"model_id\": \"0x01020304\"",
            "\"model_id\": \"0x05010001\", \"model_id_order\": \"reversed\"",
        );
        let p = Profile::from_json(&json).unwrap();
        assert_eq!(p.model_id_in_file(), Some(0x0100_0105));

        // The four digit bytes as the vendor package stores them.
        let good = zytrx_image(0x0100_0105, "TEST-1", 4096);
        let g = evaluate(&p, ImageType::Ras, Some(&good), &Overrides::default());
        assert!(g.ok(), "{}", g);

        // The same digits in digit order: this model's number, wrong bytes.
        let wrong = zytrx_image(0x0501_0001, "TEST-1", 4096);
        let g = evaluate(&p, ImageType::Ras, Some(&wrong), &Overrides::default());
        let first = g.first_failure().expect("the gate refuses");
        assert_eq!(first.name, "model-id");
        match &first.status {
            GateStatus::Fail(m) => assert!(m.contains("other byte order"), "{m}"),
            other => panic!("expected a failure, got {:?}", other),
        }
    }

    #[test]
    fn registered_foreign_id_is_refused_even_with_the_unknown_model_override() {
        // #1313: the profile has no model id, so the operator reaches for
        // --allow-unknown-model — but the image's id is NR7101's, and the
        // registry says so. "Unknown model" must not override a
        // KNOWN-model answer: the (Some, Some) arm above refuses the same
        // situation with no override at all.
        let p = Profile::from_json(
            &crate::profile::tests::MINIMAL
                .replace("\"model_id\": \"0x01020304\"", "\"model_id\": null"),
        )
        .unwrap();
        assert_eq!(p.model_id(), None);
        let ov = Overrides {
            allow_unknown_model: true,
            ..Default::default()
        };

        // NR7101's registered id, digit order.
        let img = zytrx_image(0x0701_0001, "TEST-1", 4096);
        let g = evaluate(&p, ImageType::Ras, Some(&img), &ov);
        let gate = g.gates.iter().find(|x| x.name == "model-id").unwrap();
        match &gate.status {
            GateStatus::Fail(m) => {
                assert!(m.contains("registered to NR7101"), "{m}");
                assert!(m.contains("brick"), "{m}");
            }
            other => panic!("expected a failure above the override, got {:?}", other),
        }

        // The same digits in the other byte order are still NR7101's.
        let img = zytrx_image(0x0701_0001u32.swap_bytes(), "TEST-1", 4096);
        let g = evaluate(&p, ImageType::Ras, Some(&img), &ov);
        let gate = g.gates.iter().find(|x| x.name == "model-id").unwrap();
        assert!(gate.status.is_fail(), "{}", g);

        // An id NO bundled profile owns is the override's legitimate case.
        let img = zytrx_image(0x9988_7766, "TEST-1", 4096);
        let g = evaluate(&p, ImageType::Ras, Some(&img), &ov);
        let gate = g.gates.iter().find(|x| x.name == "model-id").unwrap();
        assert!(!gate.status.is_fail(), "{}", g);
        assert!(
            g.ok(),
            "an unregistered id behind the override sends: {}",
            g
        );
    }

    #[test]
    fn raw_image_needs_override() {
        let p = profile();
        let img = LoadedImage {
            path: "<raw>".into(),
            data: vec![0xA5; 2048],
            kind: ImageKind::Raw,
        };
        let g = evaluate(&p, ImageType::Ras, Some(&img), &Overrides::default());
        assert!(!g.ok());
        let ov = Overrides {
            allow_raw: true,
            allow_unknown_model: true, // raw image carries no model id
            ..Overrides::default()
        };
        let g2 = evaluate(&p, ImageType::Ras, Some(&img), &ov);
        assert!(g2.ok(), "{}", g2);
    }

    #[test]
    fn unsupported_type_is_fatal() {
        let p = profile();
        let img = zytrx_image(0x0102_0304, "TEST-1", 4096);
        let g = evaluate(&p, ImageType::Romd, Some(&img), &Overrides::default());
        assert!(g.first_failure().unwrap().name == "image-type");
    }

    #[test]
    fn bootbase_is_always_fatal() {
        let p = profile();
        let img = zytrx_image(0x0102_0304, "TEST-1", 4096);
        let ov = Overrides {
            allow_bootbase: true, // even with the CLI override …
            ..Overrides::default()
        };
        let g = evaluate(&p, ImageType::Bootbase, Some(&img), &ov);
        // … profiles never support bootbase, so the gate still fails.
        assert!(!g.ok());
        assert!(
            g.first_failure().unwrap().name == "image-type"
                || g.first_failure().unwrap().name == "bootbase"
        );
    }

    #[test]
    fn signature_gate_blocks_send() {
        let mut p = profile();
        p.zycast.signature_gate = true;
        let img = zytrx_image(0x0102_0304, "TEST-1", 4096);
        let g = evaluate(&p, ImageType::Ras, Some(&img), &Overrides::default());
        assert!(g.first_failure().unwrap().name == "signature");
    }

    fn gate<'a>(g: &'a Gates, name: &str) -> &'a Gate {
        g.gates
            .iter()
            .find(|g| g.name == name)
            .expect("gate exists")
    }

    #[test]
    fn a_held_profile_is_refused_until_released() {
        let mut p = profile();
        p.zycast.send_hold = Some("a row in the decision log".into());
        let img = zytrx_image(0x0102_0304, "TEST-1", 4096);
        let g = evaluate(&p, ImageType::Ras, Some(&img), &Overrides::default());
        assert!(!g.ok());
        assert_eq!(g.first_failure().unwrap().name, "hold");
        // --allow-unverified does not lift a hold; only --release-hold does.
        let still = Overrides {
            allow_unverified: true,
            ..Overrides::default()
        };
        let g1 = evaluate(&p, ImageType::Ras, Some(&img), &still);
        assert_eq!(g1.first_failure().unwrap().name, "hold");
        let released = Overrides {
            release_hold: true,
            ..Overrides::default()
        };
        let g2 = evaluate(&p, ImageType::Ras, Some(&img), &released);
        assert!(g2.ok(), "{}", g2);
        assert!(matches!(gate(&g2, "hold").status, GateStatus::Warn(_)));
        // A profile without a hold has no hold gate at all.
        let g3 = evaluate(
            &profile(),
            ImageType::Ras,
            Some(&img),
            &Overrides::default(),
        );
        assert!(g3.gates.iter().all(|g| g.name != "hold"));
    }

    fn userspace(kind: crate::profile::ImageFormat) -> Profile {
        let mut p = profile();
        p.image_format = Some(kind);
        p.receiver = Some(crate::profile::Receiver {
            class: crate::profile::ReceiverClass::Userspace,
            arms_after_s: Some(55),
            waits_s: Some(3),
            after_write: crate::profile::AfterWrite::Parks,
        });
        p
    }

    #[test]
    fn a_userspace_receiver_warns_and_never_fails_on_its_own() {
        let p = userspace(ImageFormat::Zytrx);
        let img = zytrx_image(0x0102_0304, "TEST-1", 4096);
        let g = evaluate(&p, ImageType::Ras, Some(&img), &Overrides::default());
        assert!(g.ok(), "{}", g);
        match &gate(&g, "receiver").status {
            GateStatus::Warn(m) => {
                assert!(
                    m.contains("55 s after power-on") && m.contains("3 s"),
                    "{m}"
                );
                assert!(m.contains("not a rescue path"), "{m}");
                // #1310: the joined sentence reads as one.
                assert!(
                    m.contains("once per boot and accepts nothing more until a power cycle"),
                    "{m}"
                );
                assert!(!m.contains("bootand"), "{m}");
            }
            other => panic!("expected a warning, got {other:?}"),
        }
        // A receiver that reboots after a write adds nothing to the sentence.
        let mut reboots = userspace(ImageFormat::Zytrx);
        reboots.receiver.as_mut().unwrap().after_write = crate::profile::AfterWrite::Reboot;
        let g1 = evaluate(&reboots, ImageType::Ras, Some(&img), &Overrides::default());
        match &gate(&g1, "receiver").status {
            GateStatus::Warn(m) => assert!(m.contains("once per boot. An image"), "{m}"),
            other => panic!("expected a warning, got {other:?}"),
        }
        // #1308: the default passes, and says only what holds: no receiver
        // is recorded, so the gate does not state that it listens on every
        // boot.
        let g0 = evaluate(
            &profile(),
            ImageType::Ras,
            Some(&img),
            &Overrides::default(),
        );
        match &gate(&g0, "receiver").status {
            GateStatus::Pass(m) => {
                assert!(m.contains("assumed bootloader-level"), "{m}");
                assert!(m.contains("the profile records no receiver"), "{m}");
                assert!(!m.contains("it listens on every boot"), "{m}");
            }
            other => panic!("expected the default to pass, got {other:?}"),
        }
    }

    fn hdr2_image(model_id: u32, size: usize) -> LoadedImage {
        use conwrt_protocols::zyhdr2::{self, Hdr2Header};
        let mut template = [0u8; zyhdr2::HEADER_LEN];
        template[..4].copy_from_slice(&zyhdr2::MAGIC);
        let len = (zyhdr2::HEADER_LEN as u32).to_le_bytes();
        template[zyhdr2::OFF_LEN_H..zyhdr2::OFF_LEN_H + 4].copy_from_slice(&len);
        let crc = zyhdr2::header_crc(&template).to_le_bytes();
        template[zyhdr2::OFF_CRC32_H..zyhdr2::OFF_CRC32_H + 4].copy_from_slice(&crc);
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let mut hdr = [0u8; zyhdr2::HEADER_LEN];
        Hdr2Header::build_from_template(&template, &payload, model_id, "1.00(ABYD.2)C0", &mut hdr)
            .expect("template build");
        let mut data = Vec::new();
        data.extend_from_slice(&hdr);
        data.extend_from_slice(&payload);
        LoadedImage {
            path: "<hdr2>".into(),
            kind: crate::image::classify(&data).unwrap(),
            data,
        }
    }

    #[test]
    fn an_image_of_the_other_generation_is_refused() {
        // An HDR0 image for a model whose daemon wants HDR2 …
        let p = userspace(ImageFormat::Hdr2);
        let img = zytrx_image(0x0102_0304, "TEST-1", 4096);
        let g = evaluate(&p, ImageType::Ras, Some(&img), &Overrides::default());
        let first = g.first_failure().unwrap();
        assert_eq!(first.name, "image-header");
        assert!(first.to_string().contains("conwrt hdr2 build"), "{first}");
        // … and an HDR2 image for a model of the plain generation.
        let img2 = hdr2_image(0x0102_0304, 4096);
        let g2 = evaluate(
            &profile(),
            ImageType::Ras,
            Some(&img2),
            &Overrides::default(),
        );
        let first = g2.first_failure().unwrap();
        assert_eq!(first.name, "image-header");
        assert!(first.to_string().contains("conwrt zytrx build"), "{first}");
        // --allow-raw carries the operator's own judgement, as a warning.
        let ov = Overrides {
            allow_raw: true,
            ..Overrides::default()
        };
        let g3 = evaluate(&p, ImageType::Ras, Some(&img), &ov);
        assert!(g3.ok(), "{}", g3);
        assert!(matches!(
            gate(&g3, "image-header").status,
            GateStatus::Warn(_)
        ));
        // The matching generation passes and says so.
        let g4 = evaluate(&p, ImageType::Ras, Some(&img2), &Overrides::default());
        assert!(g4.ok(), "{}", g4);
        assert!(matches!(
            gate(&g4, "image-header").status,
            GateStatus::Pass(_)
        ));
    }

    // ---- the NR7302's ZIP-FOTA generation --------------------------------

    fn zip_fota_profile() -> Profile {
        let mut p = profile();
        p.image_format = Some(ImageFormat::ZipFota);
        p
    }

    fn loaded(path: &str, data: Vec<u8>) -> LoadedImage {
        LoadedImage {
            path: path.into(),
            kind: crate::image::classify(&data).unwrap(),
            data,
        }
    }

    /// A ZIP-FOTA container with stored members, built to the field
    /// recipe; its boot image carries `model_id`.
    fn zip_fota_image(model_id: u32, size: usize) -> LoadedImage {
        loaded(
            "<zip-fota>",
            crate::zip_fota::synthetic(crate::zip_fota::BootIdentity::nr7302(model_id, "v"), size),
        )
    }

    /// A bare HDR1 image carrying `model_id`.
    fn hdr1_image(model_id: u32, size: usize) -> LoadedImage {
        loaded(
            "<hdr1>",
            crate::zip_fota::synthetic_boot_image(
                crate::zip_fota::BootIdentity::nr7302(model_id, "v"),
                size,
            ),
        )
    }

    /// A stored manifest naming every image the archive holds, as the
    /// tooling's does: for a test whose subject is the boot image.
    fn sound_manifest() -> Vec<u8> {
        let mut xml = String::from("<fota>");
        for image in [
            "oemapp.ubi",
            "sdxlemur-sysfs.ubi",
            "sdxlemur-boot.img",
            "NON-HLOS.ubi",
            "multifota.bin",
        ] {
            xml.push_str("<partition><image>");
            xml.push_str(image);
            xml.push_str("</image><newmd5>0</newmd5></partition>");
        }
        xml.push_str("</fota>");
        xml.into_bytes()
    }

    fn every_override() -> Overrides {
        Overrides {
            allow_raw: true,
            allow_unknown_model: true,
            ..Overrides::default()
        }
    }

    #[test]
    fn zip_fota_container_passes_under_a_zip_fota_profile() {
        let p = zip_fota_profile();
        let img = zip_fota_image(0x0102_0304, 4096);
        let g = evaluate(&p, ImageType::Ras, Some(&img), &Overrides::default());
        assert!(g.ok(), "{}", g);
        let h = gate(&g, "image-header").to_string();
        assert!(
            h.contains("6 members")
                && h.contains("HDR1 header verified (both CRCs)")
                && h.contains("every <image> name in the manifest is a member"),
            "{h}"
        );
        // the model id is the nested boot image's
        assert!(matches!(gate(&g, "model-id").status, GateStatus::Pass(_)));
    }

    #[test]
    fn zip_fota_profile_refuses_every_bare_image_with_no_override() {
        // The NR7302 takes its archive and nothing else. Right model id or
        // not, --allow-raw does not carry a bare image under this profile.
        let p = zip_fota_profile();
        let bare = [
            ("HDR0", zytrx_image(0x0102_0304, "TEST-1", 4096)),
            ("HDR2", hdr2_image(0x0102_0304, 4096)),
            ("HDR1", hdr1_image(0x0102_0304, 4096)),
        ];
        for (name, img) in bare {
            let g = evaluate(&p, ImageType::Ras, Some(&img), &Overrides::default());
            let first = g.first_failure().unwrap();
            assert_eq!(first.name, "image-header", "{name}");
            assert!(
                first.to_string().contains("rebuild_firmware.sh"),
                "{name}: {first}"
            );
            let g2 = evaluate(&p, ImageType::Ras, Some(&img), &every_override());
            assert!(
                !g2.ok(),
                "{name}: the overrides must not carry a bare image: {g2}"
            );
            assert_eq!(g2.first_failure().unwrap().name, "image-header", "{name}");
        }
    }

    #[test]
    fn a_file_that_is_not_the_archive_is_refused_under_a_zip_fota_profile() {
        // Raw bytes, a bare uImage, a ZIP that is not an NR7302 image.
        let p = zip_fota_profile();
        let raw = LoadedImage {
            path: "<raw>".into(),
            data: vec![0xA5; 2048],
            kind: ImageKind::Raw,
        };
        let plain_zip = loaded("<zip>", crate::zip_fota::plain_zip());
        assert!(matches!(plain_zip.kind, ImageKind::Raw));
        for img in [raw, plain_zip] {
            let g = evaluate(&p, ImageType::Ras, Some(&img), &every_override());
            assert!(!g.ok(), "{}", g);
            assert_eq!(g.first_failure().unwrap().name, "image-header");
        }
    }

    #[test]
    fn a_bare_uimage_stays_refused_under_a_zip_fota_profile_with_the_overrides() {
        // --allow-raw carries a bare uImage under every other profile. Under
        // a ZIP-FOTA profile it must not: the archive-only refusal stands
        // above the override, so the model-id gate (which lets an image
        // without an id through --allow-unknown-model) is never reached.
        let p = zip_fota_profile();
        let mut bytes = vec![0x27, 0x05, 0x19, 0x56];
        bytes.extend_from_slice(&[0u8; 60]);
        let img = loaded("<uimage>", bytes);
        assert!(matches!(img.kind, ImageKind::UImage { .. }));
        for ov in [Overrides::default(), every_override()] {
            let g = evaluate(&p, ImageType::Ras, Some(&img), &ov);
            assert!(!g.ok(), "{ov:?}: {g}");
            let first = g.first_failure().unwrap();
            assert_eq!(first.name, "image-header", "{ov:?}");
            let text = first.to_string();
            assert!(
                text.contains("a bare uImage") && text.contains("--allow-raw does not apply"),
                "{ov:?}: {text}"
            );
        }
        // the override still carries the same file under an HDR0 profile
        let g = evaluate(&profile(), ImageType::Ras, Some(&img), &every_override());
        assert!(
            matches!(gate(&g, "image-header").status, GateStatus::Warn(_)),
            "{g}"
        );
    }

    #[test]
    fn zip_fota_container_is_refused_by_profiles_of_the_other_generations() {
        let img = zip_fota_image(0x0102_0304, 4096);
        let others = [("HDR0", profile()), ("HDR2", userspace(ImageFormat::Hdr2))];
        for (name, p) in others {
            let g = evaluate(&p, ImageType::Ras, Some(&img), &Overrides::default());
            let first = g.first_failure().unwrap();
            assert_eq!(first.name, "image-header", "{name}");
            assert!(first.to_string().contains("ZIP-FOTA container"), "{first}");
            // unlike an HDR0/HDR2 swap, --allow-raw does not downgrade it
            let g2 = evaluate(&p, ImageType::Ras, Some(&img), &every_override());
            assert!(!g2.ok(), "{name}: {g2}");
            assert_eq!(g2.first_failure().unwrap().name, "image-header", "{name}");
        }
    }

    #[test]
    fn a_boot_image_of_the_wrong_generation_is_fatal_by_name() {
        let p = zip_fota_profile();
        // The manifest names every member, so that the manifest rules
        // leave this failure to the boot image.
        let manifest = sound_manifest();
        // an HDR0 image, CRCs valid, as the archive's boot member
        let data = crate::zip_fota::container_with(
            &zytrx_image(0x0102_0304, "TEST-1", 64).data,
            &manifest,
        );
        let img = loaded("<zip-fota>", data);
        let g = evaluate(&p, ImageType::Ras, Some(&img), &Overrides::default());
        let first = g.first_failure().unwrap();
        assert_eq!(first.name, "image-header");
        assert!(first.to_string().contains("boot image is HDR0"), "{first}");
        // … a stored boot image whose header no longer verifies (the ZIP
        // CRC of the member matches: it was computed over damaged bytes) …
        let id = crate::zip_fota::BootIdentity::nr7302(0x0102_0304, "v");
        let mut damaged = crate::zip_fota::synthetic_boot_image(id, 64);
        damaged[381] ^= 0xFF;
        let img = loaded(
            "<zip-fota>",
            crate::zip_fota::container_with(&damaged, &manifest),
        );
        let g = evaluate(&p, ImageType::Ras, Some(&img), &every_override());
        let first = g.first_failure().unwrap();
        assert_eq!(first.name, "image-header");
        assert!(first.to_string().contains("failed its ZIP CRC"), "{first}");
        // … and one whose bytes were altered behind the archive's CRC.
        let boot = crate::zip_fota::synthetic_boot_image(id, 64);
        let mut data = crate::zip_fota::container_with(&boot, &manifest);
        let at = data
            .windows(boot.len())
            .position(|w| w == boot.as_slice())
            .expect("boot image embedded verbatim");
        data[at + 381] ^= 0xFF;
        let img = loaded("<zip-fota>", data);
        let g = evaluate(&p, ImageType::Ras, Some(&img), &every_override());
        let first = g.first_failure().unwrap();
        assert_eq!(first.name, "image-header");
        assert!(first.to_string().contains("failed its ZIP CRC"), "{first}");
    }

    #[test]
    fn a_deflated_container_is_a_structural_check_only() {
        // The field tooling deflates, so this is the path a real image
        // takes: the header gate can only warn, and no model id is read.
        // Under the real profile (no model id of its own) the send needs
        // --allow-unknown-model, as for any image whose id is unknown.
        let p = crate::registry::get("nr7302").expect("the NR7302 profile");
        assert_eq!(p.image_format(), ImageFormat::ZipFota);
        assert!(p.model_id().is_none());
        let img = loaded(
            "<zip-fota>",
            crate::zip_fota::synthetic_deflated(
                crate::zip_fota::BootIdentity::nr7302(0x0703_0002, "1.00(ACHA.4)b5"),
                4096,
            ),
        );
        let g = evaluate(p, ImageType::Ras, Some(&img), &Overrides::default());
        assert!(!g.ok(), "{}", g);
        assert_eq!(g.first_failure().unwrap().name, "model-id");
        let ov = Overrides {
            allow_unknown_model: true,
            ..Overrides::default()
        };
        let g2 = evaluate(p, ImageType::Ras, Some(&img), &ov);
        assert!(g2.ok(), "{}", g2);
        let h = gate(&g2, "image-header").to_string();
        assert!(
            h.contains("compressed") && h.contains("structural check only"),
            "{h}"
        );
    }

    // The gate's text says what was read. The boot image stored and the
    // manifest deflated: the pass says the manifest was not read. The boot
    // image deflated — the tooling's shape has every member deflated — the
    // warning says the manifest was not read either; with a stored
    // manifest beside it, that the names were checked.
    #[test]
    fn the_header_gate_says_whether_the_manifest_was_read() {
        let p = zip_fota_profile();
        let ov = Overrides {
            allow_unknown_model: true,
            ..Overrides::default()
        };
        // the test profile's model id, which the stored boot image names
        let id = crate::zip_fota::BootIdentity::nr7302(0x0102_0304, "v");

        let mixed = loaded(
            "<zip-fota>",
            crate::zip_fota::synthetic_member_deflated(id, 16, crate::zip_fota::MANIFEST_MEMBER),
        );
        let g = evaluate(&p, ImageType::Ras, Some(&mixed), &ov);
        assert!(g.ok(), "{g}");
        let h = gate(&g, "image-header").to_string();
        assert!(
            h.contains("HDR1 header verified")
                && h.contains("manifest not deep-checked (compressed)"),
            "{h}"
        );

        // the NR7302's own profile, which has no model id of its own: a
        // compressed boot image needs --allow-unknown-model, as anywhere
        let p = crate::registry::get("nr7302").expect("the NR7302 profile");
        let all_deflated = loaded(
            "<zip-fota>",
            crate::zip_fota::synthetic_all_deflated(id, 64),
        );
        let g = evaluate(p, ImageType::Ras, Some(&all_deflated), &ov);
        let h = gate(&g, "image-header").to_string();
        assert!(
            h.contains(
                "structural check only; the manifest is compressed too, so its names were not read"
            ),
            "{h}"
        );

        let mixed = loaded(
            "<zip-fota>",
            crate::zip_fota::container_with_deflated_boot(
                &crate::zip_fota::synthetic_boot_image(id, 16),
                &sound_manifest(),
            ),
        );
        let g = evaluate(p, ImageType::Ras, Some(&mixed), &ov);
        assert!(g.ok(), "{g}");
        let h = gate(&g, "image-header").to_string();
        assert!(
            h.contains("structural check only; every <image> name in the manifest is a member"),
            "{h}"
        );
    }

    // #1307: a manifest that names members the archive does not hold
    // fails the image-header gate, with the names, and no override
    // carries it. The tooling keeps the vendor's manifest and its
    // validator reports such a one as an error, so it is no image to
    // send on; what the receiver does with a name that has no data is not
    // known. The handoff passed one, and no test covered it. The refusal
    // comes before the boot image's state: a compressed boot image alone
    // is a warning, and must not carry an inconsistent manifest past the
    // gate with it.
    #[test]
    fn a_manifest_naming_missing_members_fails_the_header_gate() {
        let p = zip_fota_profile();
        let data = crate::zip_fota::container_with(
            &crate::zip_fota::synthetic_boot_image(
                crate::zip_fota::BootIdentity::nr7302(0x0102_0304, "v"),
                64,
            ),
            b"<fota><partition><image>missing.ubi</image></partition></fota>",
        );
        let img = loaded("<zip-fota>", data);
        for ov in [Overrides::default(), every_override()] {
            let g = evaluate(&p, ImageType::Ras, Some(&img), &ov);
            assert!(!g.ok(), "{ov:?}: {g}");
            let first = g.first_failure().unwrap();
            assert_eq!(first.name, "image-header", "{ov:?}");
            let h = first.to_string();
            assert!(
                h.contains("manifest names members the archive does not hold (missing.ubi)"),
                "{ov:?}: {h}"
            );
        }

        let mixed = crate::zip_fota::container_with_deflated_boot(
            &crate::zip_fota::synthetic_boot_image(
                crate::zip_fota::BootIdentity::nr7302(0x0102_0304, "v"),
                64,
            ),
            b"<fota><partition><image>missing.ubi</image></partition></fota>",
        );
        let img = loaded("<zip-fota>", mixed);
        let g = evaluate(&p, ImageType::Ras, Some(&img), &Overrides::default());
        assert!(!g.ok(), "{g}");
        let first = g.first_failure().unwrap();
        assert_eq!(first.name, "image-header", "{g}");
        let h = first.to_string();
        assert!(
            h.contains("manifest names members the archive does not hold (missing.ubi)"),
            "{h}"
        );
    }

    // The rule of #1307 covers a stored manifest that names no image at
    // all: the tooling keeps the vendor's fotaconfig.xml, reads it as XML
    // for its partition entries, and nothing shows a vendor file without
    // one. It passed as "every <image> name in the manifest is a member",
    // which held for want of a name. Like #1307's, the refusal comes
    // whatever the state of the boot image.
    #[test]
    fn a_manifest_naming_no_image_at_all_fails_the_header_gate() {
        let p = zip_fota_profile();
        let boot = crate::zip_fota::synthetic_boot_image(
            crate::zip_fota::BootIdentity::nr7302(0x0102_0304, "v"),
            64,
        );
        for manifest in [&b"<fota/>"[..], b"not xml at all"] {
            let img = loaded(
                "<zip-fota>",
                crate::zip_fota::container_with(&boot, manifest),
            );
            for ov in [Overrides::default(), every_override()] {
                let g = evaluate(&p, ImageType::Ras, Some(&img), &ov);
                assert!(!g.ok(), "{manifest:?} {ov:?}: {g}");
                let first = g.first_failure().unwrap();
                assert_eq!(first.name, "image-header", "{manifest:?} {ov:?}");
                let h = first.to_string();
                assert!(
                    h.contains("manifest names no image at all"),
                    "{manifest:?} {ov:?}: {h}"
                );
            }
        }

        // The boot member marked deflated: a compressed boot image alone
        // is a warning, and does not carry this manifest past the gate.
        let mixed = crate::zip_fota::container_with_deflated_boot(&boot, b"<fota/>");
        let img = loaded("<zip-fota>", mixed);
        for ov in [Overrides::default(), every_override()] {
            let g = evaluate(&p, ImageType::Ras, Some(&img), &ov);
            assert!(!g.ok(), "{ov:?}: {g}");
            let first = g.first_failure().unwrap();
            assert_eq!(first.name, "image-header", "{ov:?}: {g}");
            let h = first.to_string();
            assert!(h.contains("manifest names no image at all"), "{ov:?}: {h}");
        }
    }

    // The names in the gate's text are bounded: a manifest gets to choose
    // eight, and the text says there may be more. Unbounded, a stored
    // manifest chose the length of the failure message.
    #[test]
    fn a_manifest_with_many_missing_names_names_eight_in_the_gate_text() {
        let p = zip_fota_profile();
        let mut manifest = Vec::new();
        for i in 0..40 {
            manifest.extend_from_slice(format!("<image>absent-{i:02}.ubi</image>").as_bytes());
        }
        let img = loaded(
            "<zip-fota>",
            crate::zip_fota::container_with(
                &crate::zip_fota::synthetic_boot_image(
                    crate::zip_fota::BootIdentity::nr7302(0x0102_0304, "v"),
                    64,
                ),
                &manifest,
            ),
        );
        let g = evaluate(&p, ImageType::Ras, Some(&img), &Overrides::default());
        let first = g.first_failure().unwrap();
        assert_eq!(first.name, "image-header");
        let h = first.to_string();
        assert!(
            h.contains(
                "does not hold (absent-00.ubi, absent-01.ubi, absent-02.ubi, absent-03.ubi, \
                 absent-04.ubi, absent-05.ubi, absent-06.ubi, absent-07.ubi, …)"
            ),
            "{h}"
        );
        assert!(!h.contains("absent-08"), "{h}");
    }

    #[test]
    fn a_bare_hdr1_image_is_a_generation_mismatch_not_an_unknown_format() {
        // Under an HDR0 profile a bare HDR1 image meets the rule HDR2
        // meets: fatal, a warning under --allow-raw. Its model id is
        // compared either way, so another model's HDR1 image stays fatal
        // whatever the overrides — as `Raw`, the handoff's class for it,
        // both overrides together would have carried it.
        let p = profile();
        let img = hdr1_image(0x0102_0304, 4096);
        let g = evaluate(&p, ImageType::Ras, Some(&img), &Overrides::default());
        let first = g.first_failure().unwrap();
        assert_eq!(first.name, "image-header");
        assert!(first.to_string().contains("conwrt zytrx build"), "{first}");
        let g2 = evaluate(&p, ImageType::Ras, Some(&img), &every_override());
        assert!(g2.ok(), "{}", g2);
        assert!(matches!(
            gate(&g2, "image-header").status,
            GateStatus::Warn(_)
        ));

        let other = hdr1_image(0x0703_0002, 4096);
        let g3 = evaluate(&p, ImageType::Ras, Some(&other), &Overrides::default());
        assert_eq!(g3.first_failure().unwrap().name, "image-header");
        let g4 = evaluate(&p, ImageType::Ras, Some(&other), &every_override());
        assert!(!g4.ok(), "{}", g4);
        assert_eq!(g4.first_failure().unwrap().name, "model-id");
    }

    #[test]
    fn oversize_image_is_fatal() {
        let p = profile();
        // max_image_bytes is 32243712 in MINIMAL; craft a huge image.
        let img = zytrx_image(0x0102_0304, "TEST-1", 4096);
        let big = LoadedImage {
            path: "<big>".into(),
            kind: img.kind.clone(),
            data: vec![0u8; 33_000_000],
        };
        let g = evaluate(&p, ImageType::Ras, Some(&big), &Overrides::default());
        assert!(g.first_failure().unwrap().name == "size");
    }

    #[test]
    fn mutex_bind_conflicts() {
        let m1 = FlashMutex::acquire(45678).unwrap();
        let err = FlashMutex::acquire(45678).unwrap_err();
        assert!(err.to_string().contains("flash mutex"));
        drop(m1);
        // After release it can be taken again.
        assert!(FlashMutex::acquire(45678).is_ok());
    }

    // RESOLVED (#1313): the NR7302's profile carries no model id of its
    // own, so the model-id gate has nothing to compare the boot image's id
    // with — but the registry has: an id the bundled registry assigns to
    // ANOTHER model is not "unknown", and `--allow-unknown-model` no longer
    // carries it. The refusal sits above every override, exactly as the
    // (Some, Some) arm refuses a foreign id with no override at all; the
    // digits count in either byte order. Ids no bundled profile owns stay
    // the override's legitimate case.
    #[test]
    fn an_override_does_not_carry_a_container_whose_boot_image_names_another_model() {
        let p = crate::registry::get("nr7302").expect("the NR7302 profile");
        assert!(p.model_id().is_none());
        let other = crate::zip_fota::BootIdentity {
            model_id: 0x0701_0001,
            board_id: "NR7101",
            chip_id: "MT7621A",
            version: "1.00(ABUV.10)C0",
        };
        let img = loaded(
            "<zip-fota>",
            crate::zip_fota::container_with(
                &crate::zip_fota::synthetic_boot_image(other, 64),
                b"<fota><partition><image>oemapp.ubi</image></partition></fota>",
            ),
        );
        let g = evaluate(p, ImageType::Ras, Some(&img), &Overrides::default());
        assert_eq!(g.first_failure().unwrap().name, "model-id");
        let ov = Overrides {
            allow_unknown_model: true,
            ..Overrides::default()
        };
        let g2 = evaluate(p, ImageType::Ras, Some(&img), &ov);
        assert!(
            !g2.ok(),
            "a registered foreign id is above the override: {}",
            g2
        );
        let m = gate(&g2, "model-id").to_string();
        assert!(
            m.contains("registered to NR7101") && m.contains("brick"),
            "{m}"
        );
    }
}
