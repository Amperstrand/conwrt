//! conwrt-zycast — Multi-platform ZyXEL Multiboot (zycast) recovery framework.
//!
//! Legacy single-device surface (preserved for existing callers and tests):
//! - [`protocol`] — pure wire format pinned by golden vectors
//! - [`sender`] — bounded-loop UDP multicast sender with `SO_BINDTODEVICE`
//! - [`simulator`] — fake Z-Loader UDP simulator
//!
//! Multi-platform recovery framework:
//! - [`profile`] / [`registry`] — embedded graded device profiles (`profiles/*.json`)
//! - [`image`] — `HDR0` (zytrx), uImage, and ZyNOS bootbase classification + CRC checks
//! - [`zip_fota`] — the NR7302 ZIP-FOTA container (central-directory parser, `HDR1` boot image)
//! - [`safety`] — pre-send safety gates and host-side flash mutex
//! - [`zycast`] / [`transport`] — profile-driven [`zycast::SendPlan`] and [`transport::PacketSink`]
//! - [`sim`] — profile-driven multi-model receiver simulator with virtual NAND
//! - [`observe`] — passive receiver observation helper

pub mod image;
pub mod observe;
pub mod profile;
pub mod protocol;
pub mod registry;
pub mod safety;
pub mod sender;
pub mod sim;
pub mod simulator;
pub mod transport;
pub mod zip_fota;
pub mod zycast;

pub use conwrt_protocols::zycast_receiver::ras_model_id;
pub use profile::{EvidenceGrade, Profile};
pub use protocol::{DEFAULT_DELAY_MS, DEFAULT_GROUP, DEFAULT_LOOPS, DEFAULT_PORT, ImageType};
pub use sender::{SendConfig, SendStats, send};
