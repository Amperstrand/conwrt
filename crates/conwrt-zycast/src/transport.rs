//! Packet transport: where the sender's datagrams go.
//!
//! The sender is decoupled from the network through the [`PacketSink`]
//! trait so that the *same* sending code can:
//!
//! * push real UDP multicast datagrams ([`UdpSink`]),
//! * record the exact byte stream to a file for byte-exact comparison
//!   against the reference C implementation ([`RecordSink`]),
//! * feed the in-process receiver simulator ([`SimSink`]),
//! * do a dry run with no traffic at all ([`NullSink`]).

use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::path::Path;

/// Where the sender sends its datagrams.
pub trait PacketSink {
    /// Send one complete datagram (header + payload, ≤ 1054 bytes).
    fn send_datagram(&mut self, buf: &[u8]) -> io::Result<()>;
    /// Human-readable description for logs.
    fn describe(&self) -> String;
}

/// Record file format (shared with the C oracle test harness):
/// `[u32 BE length][datagram bytes]` repeated. A short read is EOF.
pub const RECORD_MAGIC: [u8; 8] = *b"ZYCASTR1";

/// Real UDP multicast sender.
///
/// The socket binds `source_port` (default 5634, see the flash mutex
/// documentation in [`crate::safety`]) *exclusively* — a second sender
/// instance fails to bind. `interface` selects the multicast egress
/// interface by its unicast address, mirroring `zycast -i eth1`.
pub struct UdpSink {
    socket: UdpSocket,
    dest: SocketAddrV4,
}

impl UdpSink {
    /// Create the sender socket.
    ///
    /// * `dest` — multicast group and port (typically 225.0.0.0:5631).
    /// * `source_port` — local port to bind; the exclusive bind doubles as
    ///   the flash mutex. Pass 0 for an ephemeral port (mutex is then
    ///   flock-only).
    /// * `interface` — egress interface, selected by its unicast IPv4
    ///   address (e.g. `192.168.1.4`). `None` lets the OS route.
    /// * `multicast_loop` — whether the local host also receives the
    ///   stream (used by the simulator on loopback-capable hosts).
    pub fn new(
        dest: SocketAddrV4,
        source_port: u16,
        interface: Option<Ipv4Addr>,
        multicast_loop: bool,
    ) -> io::Result<Self> {
        use socket2::{Domain, Protocol, Socket, Type};
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        // No SO_REUSEADDR on purpose: the exclusive bind is the mutex.
        let bind_addr: std::net::SocketAddr =
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, source_port).into();
        sock.bind(&bind_addr.into())?;
        if let Some(ip) = interface {
            sock.set_multicast_if_v4(&ip)?;
        }
        if !multicast_loop {
            sock.set_multicast_loop_v4(false)?;
        }
        sock.connect(&dest.into())?;
        Ok(Self {
            socket: sock.into(),
            dest,
        })
    }

    /// The bound local address.
    pub fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.socket.local_addr()
    }
}

impl PacketSink for UdpSink {
    fn send_datagram(&mut self, buf: &[u8]) -> io::Result<()> {
        self.socket.send(buf).map(|_| ())
    }
    fn describe(&self) -> String {
        format!("udp multicast {}", self.dest)
    }
}

/// A recorded datagram stream ([`RECORD_MAGIC`] format).
pub struct RecordSink<W: Write> {
    out: BufWriter<W>,
    count: u64,
}

impl<W: Write> RecordSink<W> {
    /// Create a record sink writing to `w` (a file or a byte buffer).
    pub fn new(mut w: W) -> io::Result<Self> {
        w.write_all(&RECORD_MAGIC)?;
        Ok(Self {
            out: BufWriter::new(w),
            count: 0,
        })
    }

    /// Number of datagrams written so far.
    pub fn datagrams(&self) -> u64 {
        self.count
    }

    /// Flush the underlying writer.
    pub fn finish(mut self) -> io::Result<u64> {
        self.out.flush()?;
        Ok(self.count)
    }
}

impl<W: Write> PacketSink for RecordSink<W> {
    fn send_datagram(&mut self, buf: &[u8]) -> io::Result<()> {
        self.out.write_all(&(buf.len() as u32).to_be_bytes())?;
        self.out.write_all(buf)?;
        self.count += 1;
        Ok(())
    }
    fn describe(&self) -> String {
        "record file (oracle stream)".to_string()
    }
}

/// Dry-run sink: counts datagrams, sends nothing.
#[derive(Default)]
pub struct NullSink {
    count: u64,
    bytes: u64,
}

impl NullSink {
    /// A fresh dry-run sink.
    pub fn new() -> Self {
        Self::default()
    }

    /// Datagrams counted so far.
    pub fn datagrams(&self) -> u64 {
        self.count
    }

    /// Bytes counted so far.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl PacketSink for NullSink {
    fn send_datagram(&mut self, buf: &[u8]) -> io::Result<()> {
        self.count += 1;
        self.bytes += buf.len() as u64;
        Ok(())
    }
    fn describe(&self) -> String {
        "dry run (no packets sent)".to_string()
    }
}

/// The in-process simulator sink: datagrams go straight into a
/// [`crate::sim::ReceiverSim`].
pub struct SimSink<'a> {
    sim: &'a mut crate::sim::ReceiverSim,
}

impl<'a> SimSink<'a> {
    /// Wrap a simulator.
    pub fn new(sim: &'a mut crate::sim::ReceiverSim) -> Self {
        Self { sim }
    }
}

impl PacketSink for SimSink<'_> {
    fn send_datagram(&mut self, buf: &[u8]) -> io::Result<()> {
        self.sim.feed_datagram(buf);
        Ok(())
    }
    fn describe(&self) -> String {
        format!("simulator ({})", self.sim.profile().model)
    }
}

/// Iterate a record file produced by [`RecordSink`] (or the C oracle
/// harness). Yields each datagram in order.
pub struct RecordIter<R: Read> {
    rdr: R,
}

impl<R: Read> RecordIter<R> {
    /// Open a record file for reading.
    pub fn new(mut rdr: R) -> io::Result<Self> {
        let mut magic = [0u8; 8];
        rdr.read_exact(&mut magic)?;
        if magic != RECORD_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad record magic (not a zycast oracle stream)",
            ));
        }
        Ok(Self { rdr })
    }

    /// Next datagram, `None` at EOF.
    pub fn next_datagram(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut len = [0u8; 4];
        match self.rdr.read_exact(&mut len) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        let n = u32::from_be_bytes(len) as usize;
        if n > conwrt_protocols::zycast_wire::MAX_DATAGRAM {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("record length {} exceeds maximum datagram size", n),
            ));
        }
        let mut buf = vec![0u8; n];
        self.rdr.read_exact(&mut buf)?;
        Ok(Some(buf))
    }
}

/// Read all datagrams from a record file.
pub fn read_records(path: &Path) -> io::Result<Vec<Vec<u8>>> {
    let f = File::open(path)?;
    let mut it = RecordIter::new(f)?;
    let mut out = Vec::new();
    while let Some(d) = it.next_datagram()? {
        out.push(d);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_roundtrip() {
        let mut buf: Vec<u8> = Vec::new();
        {
            let mut sink = RecordSink::new(&mut buf).unwrap();
            sink.send_datagram(&[1, 2, 3, 4]).unwrap();
            sink.send_datagram(&[5, 6]).unwrap();
            assert_eq!(sink.finish().unwrap(), 2);
        }
        let mut it = RecordIter::new(&buf[..]).unwrap();
        assert_eq!(it.next_datagram().unwrap().unwrap(), vec![1, 2, 3, 4]);
        assert_eq!(it.next_datagram().unwrap().unwrap(), vec![5, 6]);
        assert!(it.next_datagram().unwrap().is_none());
    }

    #[test]
    fn bad_magic_rejected() {
        let buf = b"NOTZYCAS".to_vec();
        assert!(RecordIter::new(&buf[..]).is_err());
    }

    #[test]
    fn null_sink_counts() {
        let mut s = NullSink::new();
        s.send_datagram(&[0u8; 1054]).unwrap();
        s.send_datagram(&[0u8; 30]).unwrap();
        assert_eq!(s.datagrams(), 2);
        assert_eq!(s.bytes(), 1084);
    }
}
