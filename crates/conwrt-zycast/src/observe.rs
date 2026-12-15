//! Passive receiver observation.
//!
//! The zycast protocol is strictly one-directional: the bootloader
//! receiver sends **no acknowledgements** — its logs go to the serial
//! console only. That makes it impossible to confirm "the receiver got
//! my packets" from the protocol itself.
//!
//! What *is* observable on the wire while a receiver is in its
//! Multiboot listening window:
//!
//! * an **IGMP membership report** when the bootloader joins the
//!   multicast group (capturable with `tcpdump -i eth0 igmp`);
//! * the bootloader's own housekeeping traffic on some models (DHCP
//!   attempts on the TFTP network, ARP);
//! * silence: a powered device that never joins the group is likely not
//!   listening (wrong state, or an ISP-locked unit — see the NR7103
//!   reports).
//!
//! [`observe`] runs a passive listener on the flashing interface and
//! reports whatever UDP activity it sees on the destination port, which
//! is useful for debugging lab setups (a second sender, IP conflicts,
//! IGMP snooping switches). It never sends anything.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// One observation event.
#[derive(Debug, Clone)]
pub struct Observation {
    /// When the event happened (relative to the start of observing).
    pub after: Duration,
    /// What was seen.
    pub what: String,
}

/// Run a passive observer on `0.0.0.0:port` (the zycast destination port)
/// for `duration`, recording any datagram. Returns the observations.
///
/// Note: a multicast *join* (IGMP) is not visible to a plain UDP socket;
/// use `tcpdump -i <iface> igmp` alongside this listener. The listener
/// catches unicast UDP traffic to the port — for example a stray second
/// sender on the LAN.
pub fn observe(port: u16, duration: Duration, cancel: &AtomicBool) -> io::Result<Vec<Observation>> {
    let bind_all = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
    // SO_REUSEADDR here is fine: we are passive and must not interfere
    // with a running sender.
    let socket = UdpSocket::bind(bind_all)?;
    socket.set_read_timeout(Some(Duration::from_millis(250)))?;
    let start = Instant::now();
    let mut out = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        if cancel.load(Ordering::Relaxed) || start.elapsed() >= duration {
            break;
        }
        match socket.recv_from(&mut buf) {
            Ok((n, peer)) => {
                let note = if buf.starts_with(&conwrt_protocols::zycast_wire::MAGIC) {
                    format!(
                        "zycast datagram from {} ({} bytes; a sender is active)",
                        peer, n
                    )
                } else {
                    format!("non-zycast UDP datagram from {} ({} bytes)", peer, n)
                };
                out.push(Observation {
                    after: start.elapsed(),
                    what: note,
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}
