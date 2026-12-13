//! Receiver-side state machine for the zycast multicast stream.
//!
//! This module models what the Zyxel bootloader's "Multiboot" receiver does
//! with an incoming stream, based on:
//!
//! * the reverse-engineered protocol description (Bjørn Mork, 2024),
//! * NR7101 serial-console logs captured during real flashes
//!   ("Received RAS packet ID: 0x3f13", "Roll back to receive previous RAS
//!   packet ID: 0x023f", "Image checking PASS!"),
//! * the NR7302 field flashing guide (receiver must be powered on *after*
//!   the sender starts; the full sequence is repeated until the transfer
//!   completes).
//!
//! ## Modelled receiver semantics
//!
//! * Packets are accepted strictly in ascending, contiguous `packet_id`
//!   order starting at 0 within a file.
//! * A gap (`packet_id > expected`) makes the receiver **roll back** and
//!   wait for the missing packet id; the next sender loop wraps around and
//!   delivers it. In-flight bytes of the current file are discarded.
//! * Packets from a previous loop (`packet_id < expected`) are ignored as
//!   duplicates.
//! * A late-joining receiver (first packet seen has id > 0) behaves like a
//!   gap: it waits for the sender to wrap around to packet 0.
//! * The final file is complete when the accumulated payload length equals
//!   the header's `file_len`.
//! * Chunk-size discipline is enforced: only the final packet of a file may
//!   carry fewer than 1024 payload bytes. Over-long packets hang real
//!   receivers; short packets corrupt the download — both are rejected.
//!
//! The state machine owns **no buffers**: it validates and emits events.
//! Buffering, virtual NAND and flashing are layered on top (see the
//! profile-driven simulator in `conwrt-zycast::sim`), which keeps this
//! module reusable on `no_std` targets and free of device-specific
//! assumptions.

use crate::zycast_wire::{CHUNK_SIZE, Header, ImageType, checksum};
use core::fmt;

/// Why a packet (or transfer) was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    /// Unknown image type bit (not one of the five documented types).
    UnknownImageType(u8),
    /// The packet's image type is not in the transfer's `images` bitmap.
    TypeNotInImages(u8),
    /// Payload longer than the protocol-fixed chunk size.
    OversizedPacket(u32),
    /// Header `packet_len` disagrees with the datagram payload length.
    PacketLengthMismatch {
        /// Length declared in the header.
        header: u32,
        /// Actual payload length in the datagram.
        actual: usize,
    },
    /// A short, non-final packet (would corrupt the download).
    ShortNonFinalPacket(u32),
    /// Header checksum does not match the payload.
    ChecksumMismatch {
        /// Checksum carried in the header.
        expected: u16,
        /// Checksum computed over the payload.
        got: u16,
    },
    /// Received bytes exceed the header's file length.
    LengthOverflow,
    /// File length changed mid-transfer for the same image type.
    FileLengthChanged {
        /// Previously announced file length.
        old: u32,
        /// Newly announced file length.
        new: u32,
    },
    /// Country code changed mid-transfer.
    CountryChanged,
    /// Flags changed mid-transfer.
    FlagsChanged,
    /// Transfer bitmap changed mid-transfer.
    ImagesChanged {
        /// Previously seen transfer bitmap.
        old: u8,
        /// Newly seen transfer bitmap.
        new: u8,
    },
    /// `packet_id` overflowed 32 bits (impossible in practice).
    PacketIdOverflow,
}

impl fmt::Display for RejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownImageType(b) => write!(f, "unknown image type bit {:#04x}", b),
            Self::TypeNotInImages(b) => {
                write!(f, "image type {:#04x} missing from transfer bitmap", b)
            }
            Self::OversizedPacket(n) => write!(f, "packet payload {} > chunk {}", n, CHUNK_SIZE),
            Self::PacketLengthMismatch { header, actual } => {
                write!(
                    f,
                    "header packet_len {} != datagram payload length {}",
                    header, actual
                )
            }
            Self::ShortNonFinalPacket(n) => {
                write!(f, "short non-final packet ({} < {} bytes)", n, CHUNK_SIZE)
            }
            Self::ChecksumMismatch { expected, got } => {
                write!(
                    f,
                    "checksum mismatch: header says {:#06x}, payload computes {:#06x}",
                    expected, got
                )
            }
            Self::LengthOverflow => write!(f, "received bytes exceed file length"),
            Self::FileLengthChanged { old, new } => {
                write!(f, "file length changed mid-transfer ({} -> {})", old, new)
            }
            Self::CountryChanged => write!(f, "country code changed mid-transfer"),
            Self::FlagsChanged => write!(f, "flags changed mid-transfer"),
            Self::ImagesChanged { old, new } => {
                write!(
                    f,
                    "transfer bitmap changed mid-transfer ({:#04x} -> {:#04x})",
                    old, new
                )
            }
            Self::PacketIdOverflow => write!(f, "packet id overflow"),
        }
    }
}

/// Receiver-side configuration. Everything device-specific is injected;
/// nothing in this module assumes a particular Zyxel model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiverConfig {
    /// Maximum accepted payload per packet. Protocol-fixed 1024.
    pub chunk_size: usize,
    /// Image types this receiver will accept (bitmap of [`ImageType`] bits).
    pub allowed_types: u8,
    /// Whether unknown flag bits are rejected (`true` is the safe default).
    pub reject_unknown_flags: bool,
}

impl Default for ReceiverConfig {
    fn default() -> Self {
        Self {
            chunk_size: CHUNK_SIZE,
            allowed_types: ImageType::Ras.bit()
                | ImageType::Backup.bit()
                | ImageType::Rom.bit()
                | ImageType::Romd.bit(),
            // bootbase deliberately NOT accepted by default — flashing a
            // bootloader image is the one unrecoverable mistake this
            // protocol allows.
            reject_unknown_flags: true,
        }
    }
}

impl ReceiverConfig {
    /// Whether a given image type bit is accepted by this receiver.
    pub fn accepts(&self, bit: u8) -> bool {
        (self.allowed_types & bit) != 0
    }
}

/// Events emitted by [`ReceiverStateMachine::feed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxEvent {
    /// First packet of a file accepted; a transfer has started.
    TransferStarted {
        /// Image type of the incoming file.
        image_type: ImageType,
        /// Announced total file length.
        file_len: u32,
        /// Transfer-wide images bitmap.
        images: u8,
    },
    /// A contiguous packet was accepted.
    Packet {
        /// Sequential id of the accepted packet.
        packet_id: u32,
        /// Accepted payload bytes.
        bytes: u32,
    },
    /// A gap was detected; the receiver discarded the partial file and is
    /// waiting for the missing packet id (delivered on the next loop).
    Rollback {
        /// The packet id the receiver is waiting for.
        waiting_for: u32,
        /// The out-of-order id that triggered the rollback.
        got: u32,
    },
    /// A duplicate from a previous loop was ignored.
    Duplicate {
        /// Id of the ignored duplicate packet.
        packet_id: u32,
    },
    /// The file is fully received (byte count == file_len).
    FileComplete {
        /// Image type of the completed file.
        image_type: ImageType,
        /// Total received bytes.
        file_len: u32,
    },
    /// A fatal validation failure for the current transfer.
    Rejected(RejectReason),
}

/// State of the receiver between packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Waiting for the first packet of a file.
    Idle,
    /// Mid-file: `expected_id` is the next sequential packet to accept.
    Receiving {
        image_type: ImageType,
        expected_id: u32,
        received: u32,
    },
}

/// No-alloc, no-std receiver state machine.
pub struct ReceiverStateMachine {
    config: ReceiverConfig,
    phase: Phase,
    /// Country code of the current transfer (must stay stable).
    country: [u8; 2],
    /// Flags of the current transfer (must stay stable).
    flags: u8,
    /// Images bitmap of the current transfer (must stay stable).
    images: u8,
}

impl ReceiverStateMachine {
    /// Build a receiver with the given configuration.
    pub fn new(config: ReceiverConfig) -> Self {
        Self {
            config,
            phase: Phase::Idle,
            country: [0; 2],
            flags: 0,
            images: 0,
        }
    }

    /// The receiver configuration in use.
    pub fn config(&self) -> &ReceiverConfig {
        &self.config
    }

    /// Feed one received packet (raw datagram: header + payload) into the
    /// state machine. Returns the resulting event.
    pub fn feed(&mut self, header: &Header, payload: &[u8]) -> RxEvent {
        // --- per-packet invariants, independent of phase ---
        let Some(image_type) = ImageType::from_bit(header.image_type) else {
            return RxEvent::Rejected(RejectReason::UnknownImageType(header.image_type));
        };
        if (header.images & header.image_type) == 0 {
            return RxEvent::Rejected(RejectReason::TypeNotInImages(header.image_type));
        }
        // Oversized payloads hang real receivers before anything else;
        // check the declared size before cross-checking the datagram.
        if header.packet_len as usize > self.config.chunk_size {
            return RxEvent::Rejected(RejectReason::OversizedPacket(header.packet_len));
        }
        if payload.len() as u32 != header.packet_len {
            return RxEvent::Rejected(RejectReason::PacketLengthMismatch {
                header: header.packet_len,
                actual: payload.len(),
            });
        }
        let computed = checksum(payload);
        if computed != header.checksum {
            return RxEvent::Rejected(RejectReason::ChecksumMismatch {
                expected: header.checksum,
                got: computed,
            });
        }
        if self.config.reject_unknown_flags
            && (header.flags & !crate::zycast_wire::KNOWN_FLAG_MASK) != 0
        {
            return RxEvent::Rejected(RejectReason::FlagsChanged);
        }

        // --- transfer-wide consistency (checked once per transfer) ---
        let starting = matches!(self.phase, Phase::Idle);
        if starting {
            if !self.config.accepts(header.image_type) {
                return RxEvent::Rejected(RejectReason::UnknownImageType(header.image_type));
            }
            self.country = header.country;
            self.flags = header.flags;
            self.images = header.images;
        } else {
            if header.country != self.country {
                return RxEvent::Rejected(RejectReason::CountryChanged);
            }
            if header.flags != self.flags {
                return RxEvent::Rejected(RejectReason::FlagsChanged);
            }
            if header.images != self.images {
                return RxEvent::Rejected(RejectReason::ImagesChanged {
                    old: self.images,
                    new: header.images,
                });
            }
        }

        // --- sequencing ---
        match self.phase {
            Phase::Idle => {
                if header.packet_id != 0 {
                    // Late join or gap: wait for the loop to wrap to id 0.
                    return RxEvent::Rollback {
                        waiting_for: 0,
                        got: header.packet_id,
                    };
                }
                self.phase = Phase::Receiving {
                    image_type,
                    expected_id: 1,
                    received: payload.len() as u32,
                };
                RxEvent::TransferStarted {
                    image_type,
                    file_len: header.file_len,
                    images: header.images,
                }
            }
            Phase::Receiving {
                image_type: active,
                expected_id,
                received,
            } => {
                if image_type != active {
                    // Multi-file transfers send files back to back. The
                    // sender finishes file A (id wrap) before starting
                    // file B; a type switch without a completed file is a
                    // protocol violation the sim surfaces as a rejection.
                    return RxEvent::Rejected(RejectReason::ImagesChanged {
                        old: self.images,
                        new: header.images,
                    });
                }
                if header.packet_id == expected_id {
                    let received = received.saturating_add(payload.len() as u32);
                    if received > header.file_len {
                        return RxEvent::Rejected(RejectReason::LengthOverflow);
                    }
                    let is_final = received == header.file_len;
                    if !is_final && payload.len() < self.config.chunk_size {
                        return RxEvent::Rejected(RejectReason::ShortNonFinalPacket(
                            payload.len() as u32
                        ));
                    }
                    if is_final {
                        let file_len = header.file_len;
                        self.phase = Phase::Idle;
                        self.country = [0; 2];
                        self.flags = 0;
                        self.images = 0;
                        RxEvent::FileComplete {
                            image_type,
                            file_len,
                        }
                    } else {
                        self.phase = Phase::Receiving {
                            image_type,
                            expected_id: expected_id.wrapping_add(1),
                            received,
                        };
                        RxEvent::Packet {
                            packet_id: header.packet_id,
                            bytes: payload.len() as u32,
                        }
                    }
                } else if header.packet_id > expected_id {
                    // Gap: roll back and wait for the missing packet.
                    self.phase = Phase::Idle;
                    RxEvent::Rollback {
                        waiting_for: expected_id,
                        got: header.packet_id,
                    }
                } else {
                    // Duplicate from a previous loop.
                    RxEvent::Duplicate {
                        packet_id: header.packet_id,
                    }
                }
            }
        }
    }

    /// True while a file transfer is in progress.
    pub fn is_receiving(&self) -> bool {
        matches!(self.phase, Phase::Receiving { .. })
    }

    /// The image type currently being received, if any.
    pub fn active_type(&self) -> Option<ImageType> {
        match self.phase {
            Phase::Receiving { image_type, .. } => Some(image_type),
            Phase::Idle => None,
        }
    }

    /// Progress of the active file: (packets accepted, bytes received).
    pub fn progress(&self) -> Option<(u32, u32)> {
        match self.phase {
            Phase::Receiving {
                expected_id,
                received,
                ..
            } => Some((expected_id, received)),
            Phase::Idle => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zycast_wire::{FileSpec, Header, ImageType, Packetizer};

    fn rx() -> ReceiverStateMachine {
        ReceiverStateMachine::new(ReceiverConfig::default())
    }

    fn header_for(id: u32, payload: &[u8], file_len: u32) -> Header {
        Header {
            checksum: checksum(payload),
            packet_id: id,
            packet_len: payload.len() as u32,
            file_len,
            image_type: ImageType::Ras.bit(),
            images: ImageType::Ras.bit(),
            country: *b"FF",
            flags: 0x01,
            reserved: [0; 5],
            ..Header::default()
        }
    }

    #[test]
    fn contiguous_transfer_completes() {
        let mut r = rx();
        let data = vec![0xAB; 3000]; // 3 packets: 1024 + 1024 + 952
        let spec = FileSpec {
            image_type: ImageType::Ras,
            images: ImageType::Ras.bit(),
            file_len: data.len() as u32,
            country: *b"FF",
            flags: 0x01,
        };
        let p = Packetizer::new(&data, spec);
        let mut events = vec![];
        for (h, pl) in p {
            events.push(r.feed(&h, pl));
        }
        assert_eq!(
            events[0],
            RxEvent::TransferStarted {
                image_type: ImageType::Ras,
                file_len: 3000,
                images: 0x04
            }
        );
        assert_eq!(
            events[events.len() - 1],
            RxEvent::FileComplete {
                image_type: ImageType::Ras,
                file_len: 3000
            }
        );
    }

    #[test]
    fn gap_triggers_rollback_then_recovers_on_next_loop() {
        let mut r = rx();
        let fl = 8192u32; // 8 full chunks
        // packets 0..3 accepted (3072 bytes)
        for id in 0..3 {
            let pl = [0u8; 1024];
            let e = r.feed(&header_for(id, &pl, fl), &pl);
            assert!(matches!(
                e,
                RxEvent::Packet { .. } | RxEvent::TransferStarted { .. }
            ));
        }
        // packet 5 arrives: gap at id 3 → rollback, wait for 3
        let pl = [0u8; 1024];
        assert_eq!(
            r.feed(&header_for(5, &pl, fl), &pl),
            RxEvent::Rollback {
                waiting_for: 3,
                got: 5
            }
        );
        // next loop: after the rollback the receiver restarts the file
        // from packet 0 and re-accepts every packet until the file
        // completes again.
        let e = r.feed(&header_for(0, &pl, fl), &pl);
        assert!(matches!(e, RxEvent::TransferStarted { .. }));
        for id in 1..7 {
            let e = r.feed(&header_for(id, &pl, fl), &pl);
            assert!(matches!(e, RxEvent::Packet { .. }), "id {} was {:?}", id, e);
        }
        assert_eq!(
            r.feed(&header_for(7, &pl, fl), &pl),
            RxEvent::FileComplete {
                image_type: ImageType::Ras,
                file_len: fl
            }
        );
    }

    #[test]
    fn late_join_waits_for_wrap() {
        let mut r = rx();
        let pl = [1u8; 1024];
        assert_eq!(
            r.feed(&header_for(42, &pl, 8192), &pl),
            RxEvent::Rollback {
                waiting_for: 0,
                got: 42
            }
        );
        assert_eq!(
            r.feed(&header_for(0, &pl, 8192), &pl),
            RxEvent::TransferStarted {
                image_type: ImageType::Ras,
                file_len: 8192,
                images: 0x04
            }
        );
    }

    #[test]
    fn bad_checksum_rejected() {
        let mut r = rx();
        let pl = [7u8; 1024];
        let mut h = header_for(0, &pl, 2048);
        h.checksum = h.checksum.wrapping_add(1);
        assert_eq!(
            r.feed(&h, &pl),
            RxEvent::Rejected(RejectReason::ChecksumMismatch {
                expected: h.checksum,
                got: checksum(&pl)
            })
        );
    }

    #[test]
    fn oversized_packet_rejected() {
        let mut r = rx();
        // header claims 2000-byte payload but datagram only carries 1000;
        // the length mismatch surfaces as the packet-length violation.
        let pl = [0u8; 1000];
        let mut h = header_for(0, &pl, 2048);
        h.packet_len = 2000;
        h.checksum = checksum(&pl);
        assert_eq!(
            r.feed(&h, &pl),
            RxEvent::Rejected(RejectReason::OversizedPacket(2000))
        );
    }

    #[test]
    fn bootbase_not_accepted_by_default() {
        let mut r = rx();
        let pl = [0u8; 512];
        let h = Header {
            checksum: checksum(&pl),
            packet_id: 0,
            packet_len: 512,
            file_len: 512,
            image_type: ImageType::Bootbase.bit(),
            images: ImageType::Bootbase.bit(),
            ..header_for(0, &pl, 512)
        };
        let e = r.feed(&h, &pl);
        // The type is valid on the wire but not in this receiver's allowlist.
        assert_eq!(
            e,
            RxEvent::Rejected(RejectReason::UnknownImageType(ImageType::Bootbase.bit()))
        );
    }
}
