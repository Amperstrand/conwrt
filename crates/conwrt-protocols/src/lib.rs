//! # conwrt-protocols
//!
//! Router-recovery protocol integrations for conwrt.
//!
//! **Libraries-first policy**: maintained crates are used wherever they fit
//! (ADR-0001); this crate is the seam that pins versions and records conwrt's
//! policy defaults, not a place to hand-roll protocols. M2 wires XMODEM via
//! the [`xmodem`] crate (MIT, `no_std`-capable) — the transfer method the
//! 1.x README documents as `serial-xmodem` but never implemented (#106).
#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![cfg_attr(docsrs, feature(doc_auto_cfg))]

pub mod blankdl;
pub mod serial_io;
pub mod xmodem_transfer;
pub mod zycast;
/// Generic `no_std` receiver state machine for profile-driven zycast
/// simulation (rollback, multi-file segmentation, chunk discipline).
pub mod zycast_fsm;
/// RE-derived receive state machine + model-ID field reader. Host-side
/// validation infrastructure (tests, the fake-Z-Loader simulator, sender
/// preflights) — allocation-using, so gated to std builds; the no_std
/// core keeps the encode/checksum half firmware needs.
#[cfg(feature = "std")]
pub mod zycast_receiver;
/// Generic `no_std` multi-file zycast packet wire framing (flags, country
/// code, multi-image bitmaps) used by the multi-platform zycast framework.
pub mod zycast_wire;
/// `HDR1` firmware image header (the boot image inside the NR7302's
/// ZIP-FOTA container): parser and the field tooling's CRC patch (`no_std`).
pub mod zyhdr1;
/// `HDR2` firmware image header (EcoNet generation): parser, the receivers'
/// gates and a template builder (`no_std`).
pub mod zyhdr2;
/// `HDR0` (zytrx) firmware image header parser and builder (`no_std`).
pub mod zytrx;

pub use xmodem_transfer::{BlockLength, XmodemError, send_firmware};
