//! D-Link COVR-C1200 A1 recovery flash over the host kernel's TCP stack.
//!
//! Linux only: the acknowledgement proof reads `/proc/net/tcp`, whose
//! `tx_queue` column is `write_seq - snd_una` — the bytes the peer has NOT
//! acknowledged (kernel `get_tcp4_sock`, identical in 6.6/6.12/6.17).
//!
//! This is the host twin of the field-proven Python uploader, minus its
//! raw sockets: the same paced wire shape (one write of at most 512 bytes,
//! one acknowledgement each — [`conwrt_executor::paced`]), produced through
//! ordinary TCP sockets.
//!
//! # Session rules (decoded from the GPL tcp patch)
//!
//! * One connection at a time: while a session is active, SYNs from new
//!   connections are dropped, so "does a connect succeed?" IS the liveness
//!   probe.
//! * One upload per recovery session; the footer is digest-gated
//!   ([`conwrt_executor::paced::PacedPost`]).
//! * After an accepted upload the server answers the page, then sends its
//!   FIN; the session sits in `FINWT2` until either a 5 s idle timer
//!   recycles it or ANY packet arrives — which flashes. So the upload
//!   socket is never closed by this module: it is held open, untouched,
//!   until the deliberate trigger.
//! * A client RST aborts the server session without flashing and puts it
//!   back in `LISTEN` at once (`tcp_Unthread` is `tcp_reset` in the timer
//!   patch) — the probe's close.
//! * The flash trigger is the connection SHAPE, not a request: a trigger
//!   connection whose request and FIN arrive in ONE segment takes the
//!   server `ESTAB -> LASTACK`, and the kernel's acknowledgement of the
//!   server FIN completes `SCLOSE`. Data and FIN in two segments end in
//!   `CLOSING`/`TIMEWT` and never flash.

use std::fmt;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use conwrt_executor::multipart::{BOUNDARY_PREFIX, Multipart, UPLOAD_FIELD};
use conwrt_executor::paced::{
    AckPatience, AckWaitError, PacedError, PacedIo, PacedPost, PacedVerdict, RunningDigest,
    TRIGGER_GET,
};
use conwrt_executor::post::{HttpIo, retain_verdict_bytes};
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Where `/proc/net/tcp` is read (tests can point this at a fixture file
/// through [`ProcTable::file`]).
const PROC_TCP: &str = "/proc/net/tcp";

/// The factory image's envelope magic (D-Link "SHRS" signed-image header):
/// a recovery upload must be the factory image, never a sysupgrade image
/// (those start with the squashfs magic `hsqs`).
pub const FACTORY_MAGIC: &[u8] = b"SHRS";

/// Smallest image accepted: a recovery image is megabytes; anything tiny
/// is a truncated download.
pub const MIN_IMAGE_BYTES: usize = 64 * 1024;

/// Default pacing: 512-byte writes, one acknowledgement each.
pub const DEFAULT_CHUNK_BYTES: usize = 512;

/// `/proc/net/tcp` state codes (`include/net/tcp_states.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TcpState {
    /// `01`
    Established = 0x01,
    /// `04`
    FinWait1 = 0x04,
    /// `05`
    FinWait2 = 0x05,
    /// `06`
    TimeWait = 0x06,
    /// `07`
    Close = 0x07,
    /// `08`
    CloseWait = 0x08,
    /// `09`
    LastAck = 0x09,
    /// `0A`
    Listen = 0x0a,
    /// `0B`
    Closing = 0x0b,
    /// Any other code the table may carry.
    Other(u8),
}

impl TcpState {
    /// Decode the two-digit hex state column.
    #[must_use]
    pub fn parse(hex: &str) -> Option<Self> {
        Some(match u8::from_str_radix(hex, 16).ok()? {
            0x01 => Self::Established,
            0x04 => Self::FinWait1,
            0x05 => Self::FinWait2,
            0x06 => Self::TimeWait,
            0x07 => Self::Close,
            0x08 => Self::CloseWait,
            0x09 => Self::LastAck,
            0x0a => Self::Listen,
            0x0b => Self::Closing,
            other => Self::Other(other),
        })
    }
}

/// One socket's row in `/proc/net/tcp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcTcpRow {
    /// TCP state.
    pub state: TcpState,
    /// `tx_queue`: bytes written but not yet acknowledged (`write_seq -
    /// snd_una`, FIN included).
    pub tx_queue: u32,
    /// `rx_queue`: bytes received and not yet read by the application.
    pub rx_queue: u32,
}

/// The `/proc` view, injectable for tests.
#[derive(Debug, Clone)]
pub struct ProcTable {
    file: PathBuf,
}

impl Default for ProcTable {
    fn default() -> Self {
        Self {
            file: PathBuf::from(PROC_TCP),
        }
    }
}

impl ProcTable {
    /// Read the table from a different file (tests).
    #[must_use]
    pub fn with_file(file: impl Into<PathBuf>) -> Self {
        Self { file: file.into() }
    }

    /// The row for one connection, identified by both endpoints.
    ///
    /// `None` when the table has no such socket (closed) — the caller
    /// decides what that means for its state.
    pub fn lookup(
        &self,
        local: SocketAddrV4,
        remote: SocketAddrV4,
    ) -> io::Result<Option<ProcTcpRow>> {
        let text = fs::read_to_string(&self.file)?;
        Ok(parse_proc_net_tcp(&text).find(local, remote))
    }
}

/// `/proc/net/tcp` address column: the IPv4 address as its bytes in
/// reverse order, then `:` and the port, all hex (`0100007F:1F90`).
fn proc_addr_key(addr: &SocketAddrV4) -> String {
    let o = addr.ip().octets();
    format!(
        "{:02X}{:02X}{:02X}{:02X}:{:04X}",
        o[3],
        o[2],
        o[1],
        o[0],
        addr.port()
    )
}

/// A parsed `/proc/net/tcp` body: every row with both endpoints as keys.
#[derive(Debug, Default)]
pub struct ProcTcpTable {
    rows: Vec<(String, String, ProcTcpRow)>,
}

impl ProcTcpTable {
    /// The row for one connection, identified by both endpoints.
    #[must_use]
    pub fn find(&self, local: SocketAddrV4, remote: SocketAddrV4) -> Option<ProcTcpRow> {
        let local_key = proc_addr_key(&local);
        let remote_key = proc_addr_key(&remote);
        self.rows
            .iter()
            .find(|(l, r, _)| *l == local_key && *r == remote_key)
            .map(|(_, _, row)| *row)
    }
}

/// Parse a `/proc/net/tcp` body (header line optional).
#[must_use]
pub fn parse_proc_net_tcp(text: &str) -> ProcTcpTable {
    let mut rows = Vec::new();
    for line in text.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let (Some(_sl), Some(local), Some(remote), Some(state), Some(queues)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        let Some((tx, rx)) = queues.split_once(':') else {
            continue;
        };
        let (Ok(tx_queue), Ok(rx_queue)) =
            (u32::from_str_radix(tx, 16), u32::from_str_radix(rx, 16))
        else {
            continue;
        };
        let Some(state) = TcpState::parse(state) else {
            continue;
        };
        rows.push((
            local.to_owned(),
            remote.to_owned(),
            ProcTcpRow {
                state,
                tx_queue,
                rx_queue,
            },
        ));
    }
    ProcTcpTable { rows }
}

/// How the flash trigger is attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TriggerChoice {
    /// Only the coalesced request+FIN connection (TCP_CORK): the proven
    /// `[FP.]` shape.
    LastAck,
    /// Only the page-then-close connection (the server's `FINWT2` path).
    Dance,
    /// [`TriggerChoice::LastAck`], then [`TriggerChoice::Dance`] if the
    /// unit still answers.
    #[default]
    Auto,
}

/// Settings for one recovery session.
#[derive(Debug, Clone)]
pub struct RecoveryConfig {
    /// The bootloader's address (model `recovery_ip`, port 80).
    pub server: SocketAddrV4,
    /// Egress interface (`SO_BINDTODEVICE`); `None` leaves it to routing.
    pub iface: Option<String>,
    /// Client source address on the recovery subnet; `None` leaves it to
    /// routing.
    pub client_ip: Option<Ipv4Addr>,
    /// Pacing unit (at most [`DEFAULT_CHUNK_BYTES`]).
    pub chunk_bytes: usize,
    /// One connection attempt's budget.
    pub connect_timeout: Duration,
    /// Acknowledgement deadline for one paced write.
    pub ack_timeout: Duration,
    /// Acknowledgement deadline for the multipart footer (the server
    /// verifies the image first: 9.4 s on the wire).
    pub final_ack_timeout: Duration,
    /// Deadline for reading the response to EOF.
    pub read_timeout: Duration,
    /// How long to wait for the server to listen again after an upload.
    pub listen_wait: Duration,
    /// How long the unit must stay unreachable after a trigger to count
    /// as flashing.
    pub dark_confirm: Duration,
    /// Trigger ladder.
    pub trigger: TriggerChoice,
    /// Directory for the one-upload session marker (`None` =
    /// `$XDG_STATE_HOME/conwrt` or `~/.local/state/conwrt`).
    pub state_dir: Option<PathBuf>,
}

impl RecoveryConfig {
    /// Defaults measured on the COVR-C1200 A1 (2026-12-18).
    #[must_use]
    pub fn new(server: Ipv4Addr) -> Self {
        Self {
            server: SocketAddrV4::new(server, 80),
            iface: None,
            client_ip: None,
            chunk_bytes: DEFAULT_CHUNK_BYTES,
            connect_timeout: Duration::from_secs(1),
            ack_timeout: Duration::from_secs(10),
            final_ack_timeout: Duration::from_secs(75),
            read_timeout: Duration::from_secs(30),
            listen_wait: Duration::from_secs(30),
            dark_confirm: Duration::from_secs(6),
            trigger: TriggerChoice::Auto,
            state_dir: None,
        }
    }
}

/// Why an image was refused before any byte went on the wire.
#[derive(Debug, thiserror::Error)]
pub enum PreflightError {
    /// The image does not hash to the value the caller pinned.
    #[error("sha256 mismatch: expected {expected}, the image hashes to {actual}")]
    Sha256 {
        /// Pinned value.
        expected: String,
        /// What the image hashes to.
        actual: String,
    },
    /// Not the factory image.
    #[error("not a factory image: expected the {expected} envelope magic, found {found}")]
    Magic {
        /// Magic the model pins, printable.
        expected: String,
        /// What the image starts with, printable.
        found: String,
    },
    /// Too small to be a firmware image.
    #[error("image is only {size} bytes; a recovery image is at least {MIN_IMAGE_BYTES}")]
    TooSmall {
        /// Image size in bytes.
        size: usize,
    },
}

/// Why a recovery flash did not (or not provably) happen.
#[derive(Debug, thiserror::Error)]
pub enum FlashError {
    /// Preflight refused the image.
    #[error(transparent)]
    Preflight(#[from] PreflightError),
    /// A previous run already uploaded to this recovery session.
    #[error(
        "the recovery session at {server} was already used ({since}); power-cycle the unit \
         into recovery mode first, then pass --ack-power-cycled"
    )]
    SessionUsed {
        /// The unit's recovery address.
        server: Ipv4Addr,
        /// When the earlier run started.
        since: String,
    },
    /// Socket failure.
    #[error("{op}: {source}")]
    Io {
        /// What was being done.
        op: String,
        #[source]
        /// The socket error.
        source: io::Error,
    },
    /// The paced upload failed.
    #[error("upload failed: {0:?}")]
    Upload(PacedError),
    /// The server did not accept a connection within the budget.
    #[error("the server did not accept a connection within {waited:?}")]
    NotListening {
        /// Time spent trying.
        waited: Duration,
    },
    /// The server kept accepting connections: no flash started.
    #[error("the server kept answering for {after:?}: nothing started flashing")]
    StillListening {
        /// Time spent probing after the trigger.
        after: Duration,
    },
    /// The session marker could not be managed.
    #[error("session marker {path}: {source}")]
    Marker {
        /// The marker's path.
        path: PathBuf,
        #[source]
        /// The file error.
        source: io::Error,
    },
}

/// SHA-256 as a [`RunningDigest`].
#[derive(Clone)]
pub struct Sha256Running(Sha256);

impl Default for Sha256Running {
    fn default() -> Self {
        Self(Sha256::new())
    }
}

impl RunningDigest for Sha256Running {
    type Digest = [u8; 32];
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn finish(&self) -> [u8; 32] {
        self.0.clone().finalize().into()
    }
}

/// Lowercase hex of a digest.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse a 64-character hex sha256.
pub fn parse_sha256(text: &str) -> Result<[u8; 32], String> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("not a sha256 hex string: {text}"));
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

/// Refuse an image that is not the pinned factory image.
///
/// Nothing here touches the network: a bad image is stopped before the
/// one-upload session is spent.
pub fn preflight(
    image: &[u8],
    expected_sha256: &[u8; 32],
    magic: &[u8],
) -> Result<(), PreflightError> {
    if image.len() < MIN_IMAGE_BYTES {
        return Err(PreflightError::TooSmall { size: image.len() });
    }
    let mut hasher = Sha256::new();
    hasher.update(image);
    let actual: [u8; 32] = hasher.finalize().into();
    if actual != *expected_sha256 {
        return Err(PreflightError::Sha256 {
            expected: hex(expected_sha256),
            actual: hex(&actual),
        });
    }
    if !image.starts_with(magic) {
        return Err(PreflightError::Magic {
            expected: String::from_utf8_lossy(magic).into_owned(),
            found: hex(&image[..magic.len().min(image.len())]),
        });
    }
    Ok(())
}

/// The one-upload session marker: one file per recovery address, written
/// before the POST leaves, cleared only by a confirmed flash or by the
/// operator's `--ack-power-cycled`.
#[derive(Debug, Clone)]
pub struct SessionMarker {
    path: PathBuf,
}

impl SessionMarker {
    /// Marker for `cfg`'s recovery address.
    #[must_use]
    pub fn for_config(cfg: &RecoveryConfig) -> Self {
        Self {
            path: state_dir(cfg).join(format!("recovery-{}.used", cfg.server.ip())),
        }
    }

    /// Marker at an explicit path.
    #[must_use]
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// The marker's path.
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Whether an earlier run already used this session.
    pub fn check(&self, server: Ipv4Addr) -> Result<(), FlashError> {
        match fs::read_to_string(&self.path) {
            Ok(since) => Err(FlashError::SessionUsed {
                server,
                since: since.trim().to_owned(),
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(FlashError::Marker {
                path: self.path.clone(),
                source,
            }),
        }
    }

    /// Record that the session is being used (`phase` says how far the
    /// run got; the file holds it as text).
    pub fn write(&self, phase: &str) -> Result<(), FlashError> {
        let write = || -> io::Result<()> {
            if let Some(parent) = self.path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&self.path, format!("{phase}\n"))
        };
        write().map_err(|source| FlashError::Marker {
            path: self.path.clone(),
            source,
        })
    }

    /// Remove the marker (a confirmed flash consumed the session).
    pub fn clear(&self) -> Result<(), FlashError> {
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(FlashError::Marker {
                path: self.path.clone(),
                source,
            }),
        }
    }
}

/// The state directory for session markers.
fn state_dir(cfg: &RecoveryConfig) -> PathBuf {
    if let Some(dir) = &cfg.state_dir {
        return dir.clone();
    }
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(xdg).join("conwrt");
    }
    let home = std::env::var_os("HOME").unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".local/state/conwrt")
}

/// Gap between `/proc/net/tcp` polls while proving acknowledgement.
const POLL_INTERVAL: Duration = Duration::from_micros(500);

/// Time the trigger's "dance" waits between the server's FIN and its own,
/// so the FIN lands in `FINWT2` and not in `FINWT1` (which would end in
/// `CLOSING`). Covers a delayed ACK even where `TCP_QUICKACK` is ignored.
const FINWT2_GUARD: Duration = Duration::from_millis(300);

/// The dance's request: the start page.
const DANCE_GET: &[u8] = b"GET / HTTP/1.0\r\n\r\n";

/// Acknowledgement statistics over one socket's life.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AckStats {
    /// `wait_acked` calls.
    pub waits: u64,
    /// `/proc/net/tcp` reads.
    pub polls: u64,
    /// Polls spent on the slowest single wait.
    pub slowest_polls: u64,
    /// Wall time spent on the slowest single wait.
    pub slowest: Duration,
}

/// A connected TCP socket that can prove acknowledgement through
/// `/proc/net/tcp`.
pub struct PacedSocket {
    stream: TcpStream,
    local: SocketAddrV4,
    remote: SocketAddrV4,
    proc: ProcTable,
    ack_timeout: Duration,
    final_ack_timeout: Duration,
    read_timeout: Duration,
    response: Vec<u8>,
    stats: AckStats,
}

impl fmt::Debug for PacedSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacedSocket")
            .field("local", &self.local)
            .field("remote", &self.remote)
            .field("stats", &self.stats)
            .finish()
    }
}

/// Narrow a socket address to IPv4 (this module only makes IPv4 sockets).
fn v4(addr: SocketAddr, what: &str) -> Result<SocketAddrV4, FlashError> {
    match addr {
        SocketAddr::V4(v4) => Ok(v4),
        SocketAddr::V6(_) => Err(FlashError::Io {
            op: what.to_owned(),
            source: io::Error::new(io::ErrorKind::InvalidData, "not an IPv4 socket"),
        }),
    }
}

fn io_err(op: &str) -> impl Fn(io::Error) -> FlashError + '_ {
    move |source| FlashError::Io {
        op: op.to_owned(),
        source,
    }
}

impl PacedSocket {
    /// Connect to `cfg.server` with the configured timeouts, source
    /// address and device binding.
    pub async fn connect(cfg: &RecoveryConfig, proc: &ProcTable) -> Result<Self, FlashError> {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
            .map_err(io_err("socket"))?;
        if let Some(iface) = &cfg.iface {
            socket
                .bind_device(Some(iface.as_bytes()))
                .map_err(io_err("bind device"))?;
        }
        if let Some(ip) = cfg.client_ip {
            socket
                .bind(&SocketAddr::from(SocketAddrV4::new(ip, 0)).into())
                .map_err(io_err("bind source address"))?;
        }
        socket
            .connect_timeout(&SocketAddr::from(cfg.server).into(), cfg.connect_timeout)
            .map_err(io_err("connect"))?;
        socket
            .set_nonblocking(true)
            .map_err(io_err("nonblocking"))?;
        let stream = TcpStream::from_std(socket.into()).map_err(io_err("register with tokio"))?;
        let local = v4(
            stream.local_addr().map_err(io_err("local address"))?,
            "local address",
        )?;
        let remote = v4(
            stream.peer_addr().map_err(io_err("peer address"))?,
            "peer address",
        )?;
        Ok(Self {
            stream,
            local,
            remote,
            proc: proc.clone(),
            ack_timeout: cfg.ack_timeout,
            final_ack_timeout: cfg.final_ack_timeout,
            read_timeout: cfg.read_timeout,
            response: Vec::new(),
            stats: AckStats::default(),
        })
    }

    /// Acknowledgement statistics so far.
    #[must_use]
    pub fn stats(&self) -> AckStats {
        self.stats
    }

    /// Response bytes received so far (kept when the read deadline cuts
    /// the response short).
    #[must_use]
    pub fn response_so_far(&self) -> &[u8] {
        &self.response
    }

    /// This connection's `/proc/net/tcp` row, if it still has one.
    pub fn proc_row(&self) -> io::Result<Option<ProcTcpRow>> {
        self.proc.lookup(self.local, self.remote)
    }

    /// `TCP_CORK`: hold output in the write queue until uncorked.
    pub fn set_cork(&self, cork: bool) -> Result<(), FlashError> {
        SockRef::from(&self.stream)
            .set_tcp_cork(cork)
            .map_err(io_err("TCP_CORK"))
    }

    /// `TCP_QUICKACK`: acknowledge the next segments at once.
    pub fn set_quickack(&self) -> Result<(), FlashError> {
        SockRef::from(&self.stream)
            .set_tcp_quickack(true)
            .map_err(io_err("TCP_QUICKACK"))
    }

    /// Send our FIN (`shutdown(WR)`).
    pub async fn shutdown_write(&mut self) -> Result<(), FlashError> {
        self.stream.shutdown().await.map_err(io_err("shutdown"))
    }

    /// Read to EOF (bounded by the read deadline). `Ok(false)` means the
    /// deadline cut the read short; whatever arrived is retained.
    pub async fn read_to_eof(&mut self) -> Result<bool, FlashError> {
        let mut buf = [0u8; 2048];
        loop {
            match tokio::time::timeout(self.read_timeout, self.stream.read(&mut buf)).await {
                Err(_elapsed) => return Ok(false),
                Ok(Err(e)) => {
                    return Err(FlashError::Io {
                        op: String::from("read"),
                        source: e,
                    });
                }
                Ok(Ok(0)) => return Ok(true),
                Ok(Ok(n)) => {
                    retain_verdict_bytes(&mut self.response, &buf[..n]);
                }
            }
        }
    }

    /// Close with an RST (`SO_LINGER` 0): the server aborts its session
    /// without flashing and listens again at once.
    pub fn close_with_rst(self) -> Result<(), FlashError> {
        SockRef::from(&self.stream)
            .set_linger(Some(Duration::ZERO))
            .map_err(io_err("SO_LINGER"))?;
        drop(self.stream);
        Ok(())
    }

    fn deadline(&self, patience: AckPatience) -> Duration {
        match patience {
            AckPatience::Chunk => self.ack_timeout,
            AckPatience::Final => self.final_ack_timeout,
        }
    }

    fn record_wait(&mut self, started: Instant, polls: u64) {
        let elapsed = started.elapsed();
        if elapsed > self.stats.slowest {
            self.stats.slowest = elapsed;
            self.stats.slowest_polls = polls;
        }
    }
}

impl HttpIo for PacedSocket {
    type Error = io::Error;

    async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        tokio::time::timeout(self.ack_timeout, self.stream.write_all(data))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write deadline"))?
    }

    async fn read_response(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        let complete = self.read_to_eof().await.map_err(|e| match e {
            FlashError::Io { source, .. } => source,
            other => io::Error::other(other.to_string()),
        })?;
        out.extend_from_slice(&self.response);
        if !complete {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "response read deadline",
            ));
        }
        Ok(())
    }
}

impl PacedIo for PacedSocket {
    async fn wait_acked(&mut self, patience: AckPatience) -> Result<(), AckWaitError<io::Error>> {
        let deadline = Instant::now() + self.deadline(patience);
        let started = Instant::now();
        let polls_before = self.stats.polls;
        self.stats.waits += 1;
        loop {
            self.stats.polls += 1;
            match self.proc.lookup(self.local, self.remote) {
                Ok(Some(row)) if row.tx_queue == 0 => {
                    self.record_wait(started, self.stats.polls - polls_before);
                    return Ok(());
                }
                Ok(Some(_)) => {}
                Ok(None) => {
                    return Err(AckWaitError::Transport(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "connection left /proc/net/tcp before its bytes were acknowledged",
                    )));
                }
                Err(e) => return Err(AckWaitError::Transport(e)),
            }
            if Instant::now() >= deadline {
                self.record_wait(started, self.stats.polls - polls_before);
                return Err(AckWaitError::TimedOut);
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }
}

/// What one liveness probe found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// A connection completed (the server listens); it was closed with
    /// an RST so the server's session aborts without side effects.
    Listening,
    /// No connection; `why` is the socket error.
    Dark(String),
}

/// One connection attempt to the recovery server.
pub async fn probe(cfg: &RecoveryConfig, proc: &ProcTable) -> Probe {
    match PacedSocket::connect(cfg, proc).await {
        Ok(sock) => {
            // connected: the server listens. The RST is best-effort — a
            // socket that was connected is evidence regardless.
            let _ = sock.close_with_rst();
            Probe::Listening
        }
        Err(e) => Probe::Dark(e.to_string()),
    }
}

/// Wait until the server accepts a connection again (it only listens
/// between sessions). Returns the time spent waiting.
pub async fn wait_listening(
    cfg: &RecoveryConfig,
    proc: &ProcTable,
    budget: Duration,
) -> Result<Duration, FlashError> {
    let started = Instant::now();
    loop {
        if probe(cfg, proc).await == Probe::Listening {
            return Ok(started.elapsed());
        }
        if started.elapsed() >= budget {
            return Err(FlashError::NotListening {
                waited: started.elapsed(),
            });
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Require the unit to stay unreachable for `confirm`: the flash
/// signature (the bootloader stops answering the moment it starts
/// writing). Returns the time from the first failed connect to the
/// verdict.
pub async fn wait_dark(
    cfg: &RecoveryConfig,
    proc: &ProcTable,
    confirm: Duration,
    budget: Duration,
) -> Result<Duration, FlashError> {
    let started = Instant::now();
    let mut dark_since: Option<Instant> = None;
    loop {
        if probe(cfg, proc).await == Probe::Listening {
            dark_since = None;
        } else {
            let since = *dark_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= confirm {
                return Ok(since.elapsed());
            }
        }
        if started.elapsed() >= budget {
            return Err(FlashError::StillListening {
                after: started.elapsed(),
            });
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Which trigger connection was attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerKind {
    /// Request and FIN in one segment (`TCP_CORK`).
    LastAck,
    /// Page, then a FIN into the server's `FINWT2`.
    Dance,
}

/// One trigger attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TriggerAttempt {
    /// Which connection shape.
    pub kind: TriggerKind,
    /// Time the connection lasted.
    pub duration: Duration,
    /// Whether the server closed its side (EOF) as the shape expects.
    pub eof: bool,
}

/// The proven `[FP.]` shape: hold the request with `TCP_CORK`, queue the
/// FIN with `shutdown()`, then uncork — the kernel tacks the FIN onto the
/// unsent request (`tcp_send_fin`, identical from 4.19 to 6.17) and sends
/// both as one segment. The server answers with its FIN and nothing else;
/// the kernel's acknowledgement of that FIN is what starts the flash.
pub async fn trigger_lastack(
    cfg: &RecoveryConfig,
    proc: &ProcTable,
) -> Result<TriggerAttempt, FlashError> {
    let mut sock = PacedSocket::connect(cfg, proc).await?;
    let started = Instant::now();
    sock.set_cork(true)?;
    let write = sock
        .write_all(TRIGGER_GET)
        .await
        .map_err(io_err("trigger write"));
    // Whatever happens to the write, the FIN is still queued and the cork
    // lifted — a corked socket would otherwise never flush.
    let shutdown = sock.shutdown_write().await;
    let uncork = sock.set_cork(false);
    write?;
    shutdown?;
    uncork?;
    let eof = sock.read_to_eof().await?;
    Ok(TriggerAttempt {
        kind: TriggerKind::LastAck,
        duration: started.elapsed(),
        eof,
    })
}

/// The fallback shape: fetch the start page and close after the server's
/// FIN. The server acknowledges the page with a FIN of its own (its
/// pure-ACK quirk), waits for ours in `FINWT2`, and flashes when ANY
/// packet arrives there — ours included.
pub async fn trigger_dance(
    cfg: &RecoveryConfig,
    proc: &ProcTable,
) -> Result<TriggerAttempt, FlashError> {
    let mut sock = PacedSocket::connect(cfg, proc).await?;
    let started = Instant::now();
    sock.set_quickack()?;
    sock.write_all(DANCE_GET)
        .await
        .map_err(io_err("trigger write"))?;
    let eof = sock.read_to_eof().await?;
    if !eof {
        // No FIN from the server: closing normally would send ours into
        // `FINWT1` (-> `CLOSING`, no flash) — abort the session instead.
        let _ = sock.close_with_rst();
        return Ok(TriggerAttempt {
            kind: TriggerKind::Dance,
            duration: started.elapsed(),
            eof: false,
        });
    }
    // Our acknowledgement of the server FIN is on the wire (quickack, and
    // the guard covers a delayed one): the server is in `FINWT2`.
    tokio::time::sleep(FINWT2_GUARD).await;
    // Everything was read, so this close is a FIN, not an RST.
    drop(sock);
    Ok(TriggerAttempt {
        kind: TriggerKind::Dance,
        duration: started.elapsed(),
        eof: true,
    })
}

/// Longest a trigger attempt is watched for the dark confirm.
const DARK_BUDGET_SLACK: Duration = Duration::from_secs(4);

/// Narrative and progress sink for a recovery flash.
pub trait FlashObserver {
    /// A line of narrative ("upload accepted", "trigger sent"...).
    fn note(&mut self, _line: String) {}
    /// Upload progress.
    fn progress(&mut self, _sent: u64, _total: u64) {}
}

/// An observer that records nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct Silent;

impl FlashObserver for Silent {}

/// One upload's result.
#[derive(Debug, Clone)]
pub struct UploadReport {
    /// The server's answer.
    pub verdict: PacedVerdict,
    /// Request bytes handed to the socket, footer included.
    pub wire_bytes: u64,
    /// Time from the first head byte to the classified response.
    pub duration: Duration,
    /// Acknowledgement statistics.
    pub ack_stats: AckStats,
    /// The response deadline cut the response short (the verdict comes
    /// from the bytes that had arrived).
    pub response_truncated: bool,
}

/// How the session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The upload was accepted and the unit stopped answering on the
    /// trigger: the flash is in progress. The unit reboots into the new
    /// image by itself.
    Triggered,
    /// The server answered but did not accept the image; nothing
    /// flashes. Power-cycle into recovery mode before trying again.
    NotArmed(PacedVerdict),
    /// The image was accepted but the unit kept answering after every
    /// trigger attempt. Do NOT re-run against this session without a
    /// power cycle: the marker stays armed.
    ArmedNotTriggered,
}

/// Everything a run learned.
#[derive(Debug, Clone)]
pub struct FlashReport {
    /// The recovery server.
    pub server: SocketAddrV4,
    /// Image size in bytes.
    pub image_len: u64,
    /// Time the upload connection took to establish.
    pub connect: Duration,
    /// The upload, once a connection was made.
    pub upload: Option<UploadReport>,
    /// How long the server took to listen again after the upload.
    pub listening_again: Option<Duration>,
    /// Trigger attempts, in order.
    pub triggers: Vec<TriggerAttempt>,
    /// Time from the first failed connect to the dark verdict.
    pub dark_after: Option<Duration>,
    /// How the session ended.
    pub outcome: Outcome,
    /// Link flaps (`carrier_changes`) on the egress interface over the
    /// run, when the interface exposes it: the flash re-initialises the
    /// link on the measured unit, so a nonzero delta is corroborating
    /// evidence and zero is not proof of failure.
    pub carrier_changes: Option<u64>,
}

impl fmt::Display for FlashReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} <- {} bytes, connect {:?}",
            self.server, self.image_len, self.connect
        )?;
        if let Some(upload) = &self.upload {
            let rate = if upload.duration.as_secs_f64() > 0.0 {
                self.image_len as f64 / upload.duration.as_secs_f64() / 1024.0
            } else {
                0.0
            };
            write!(
                f,
                ", upload {:?} ({rate:.0} KiB/s, {} wire bytes, slowest ack {:?}, verdict {:?}",
                upload.duration, upload.wire_bytes, upload.ack_stats.slowest, upload.verdict
            )?;
            if upload.response_truncated {
                write!(f, " [response cut by the read deadline]")?;
            }
        }
        if let Some(wait) = self.listening_again {
            write!(f, ", listening again after {wait:?}")?;
        }
        for trigger in &self.triggers {
            write!(
                f,
                ", trigger {:?} (eof {}) {:?}",
                trigger.kind, trigger.eof, trigger.duration
            )?;
        }
        if let Some(dark) = self.dark_after {
            write!(f, ", dark for {dark:?}")?;
        }
        write!(f, ": {:?}", self.outcome)?;
        Ok(())
    }
}

/// A fresh multipart boundary (WebKit-shaped, 38 characters).
fn fresh_boundary() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seed = (nanos as u64) ^ (u64::from(std::process::id()) << 48);
    let digest = Sha256::digest(seed.to_le_bytes());
    format!("{}{}", BOUNDARY_PREFIX, hex(&digest[..8]))
}

/// `/sys/class/net/<iface>/carrier_changes`, when the interface has it.
fn carrier_changes(iface: &str) -> Option<u64> {
    fs::read_to_string(format!("/sys/class/net/{iface}/carrier_changes"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Wall time now, as `YYYY-MM-DDTHH:MM:SSZ`.
#[must_use]
pub fn utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let days = secs.div_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let clock = secs.rem_euclid(86_400);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        clock / 3600,
        (clock % 3600) / 60,
        clock % 60
    )
}

/// Howard Hinnant's `civil_from_days`.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

/// Flash `image` to the recovery server in `cfg`.
///
/// The irreversible steps, in order: the session marker (one upload per
/// recovery session), the paced POST, and — only after an accepted upload
/// — the trigger connection. Every earlier failure leaves the unit in
/// recovery mode, untouched.
pub async fn flash(
    image: &[u8],
    expected_sha256: &[u8; 32],
    cfg: &RecoveryConfig,
    observer: &mut dyn FlashObserver,
) -> Result<FlashReport, FlashError> {
    preflight(image, expected_sha256, FACTORY_MAGIC)?;
    let proc = ProcTable::default();
    let carrier_before = cfg.iface.as_deref().and_then(carrier_changes);
    let marker = SessionMarker::for_config(cfg);
    marker.check(*cfg.server.ip())?;
    marker.write(&format!("UPLOAD-STARTED {}", utc_now()))?;

    let mut report = FlashReport {
        server: cfg.server,
        image_len: image.len() as u64,
        connect: Duration::ZERO,
        upload: None,
        listening_again: None,
        triggers: Vec::new(),
        dark_after: None,
        outcome: Outcome::ArmedNotTriggered,
        carrier_changes: None,
    };

    let connect_started = Instant::now();
    let mut sock = PacedSocket::connect(cfg, &proc).await?;
    report.connect = connect_started.elapsed();
    observer.note(format!(
        "connected to {} in {:?}; uploading {} bytes",
        cfg.server,
        report.connect,
        image.len()
    ));

    let boundary = fresh_boundary();
    let host = cfg.server.ip().to_string();
    let mp = Multipart {
        boundary: &boundary,
        field: UPLOAD_FIELD,
        filename: "firmware.bin",
        image_len: image.len() as u64,
    };
    let mut post = PacedPost::new(
        mp,
        &host,
        "/upgrade.cgi",
        Sha256Running::default(),
        *expected_sha256,
    )
    .with_max_chunk(cfg.chunk_bytes);

    let upload_started = Instant::now();
    post.start(&mut sock).await.map_err(FlashError::Upload)?;
    let mut sent = 0usize;
    let mut last_progress = Instant::now();
    observer.progress(0, image.len() as u64);
    while sent < image.len() {
        let take = cfg.chunk_bytes.min(image.len() - sent);
        post.send_chunk(&mut sock, &image[sent..sent + take])
            .await
            .map_err(FlashError::Upload)?;
        sent += take;
        if last_progress.elapsed() >= Duration::from_millis(500) {
            observer.progress(sent as u64, image.len() as u64);
            last_progress = Instant::now();
        }
    }
    observer.progress(sent as u64, image.len() as u64);

    let (verdict, wire_bytes, response_truncated) = match post.finish(&mut sock).await {
        Ok(out) => (out.verdict, out.wire_bytes, false),
        Err(PacedError::Read) => {
            // The footer is acknowledged but the server did not close:
            // classify the bytes that arrived (its pure-ACK quirk
            // normally sends the FIN right after the page).
            let verdict = conwrt_executor::paced::classify_verdict(sock.response_so_far());
            (verdict, post.progress().wire_bytes, true)
        }
        Err(e) => return Err(FlashError::Upload(e)),
    };
    report.upload = Some(UploadReport {
        verdict: verdict.clone(),
        wire_bytes,
        duration: upload_started.elapsed(),
        ack_stats: sock.stats(),
        response_truncated,
    });
    if verdict != PacedVerdict::Armed {
        observer.note(format!("server answered, not armed: {verdict:?}"));
        report.outcome = Outcome::NotArmed(verdict);
        report.carrier_changes = carrier_delta(cfg, carrier_before);
        return Ok(report);
    }
    marker.write(&format!("ARMED {}", utc_now()))?;
    observer.note("upload accepted: the session is armed. Do not power off.".to_string());

    // `sock` stays open and untouched from here on: closing it would send
    // a FIN into the server's FINWT2 — a flash trigger of its own. The
    // trigger below is the deliberate one.
    match wait_listening(cfg, &proc, cfg.listen_wait).await {
        Ok(waited) => {
            report.listening_again = Some(waited);
            observer.note(format!("server listening again after {waited:?}"));
        }
        Err(e) => {
            observer.note(format!("no deliberate trigger possible: {e}"));
            report.carrier_changes = carrier_delta(cfg, carrier_before);
            return Ok(report);
        }
    }

    let ladder: &[TriggerKind] = match cfg.trigger {
        TriggerChoice::LastAck => &[TriggerKind::LastAck],
        TriggerChoice::Dance => &[TriggerKind::Dance],
        TriggerChoice::Auto => &[TriggerKind::LastAck, TriggerKind::Dance],
    };
    for kind in ladder {
        let attempt = match kind {
            TriggerKind::LastAck => trigger_lastack(cfg, &proc).await,
            TriggerKind::Dance => trigger_dance(cfg, &proc).await,
        };
        let attempt = match attempt {
            Ok(attempt) => attempt,
            Err(e) => {
                observer.note(format!("trigger {kind:?} failed: {e}"));
                continue;
            }
        };
        observer.note(format!(
            "trigger {:?} sent ({:?}, server closed: {})",
            attempt.kind, attempt.duration, attempt.eof
        ));
        report.triggers.push(attempt);
        if !attempt.eof {
            continue;
        }
        match wait_dark(
            cfg,
            &proc,
            cfg.dark_confirm,
            cfg.dark_confirm + DARK_BUDGET_SLACK,
        )
        .await
        {
            Ok(dark) => {
                report.dark_after = Some(dark);
                report.outcome = Outcome::Triggered;
                observer.note(format!(
                    "the unit stopped answering {dark:?} after the trigger: flash in progress"
                ));
                marker.clear()?;
                break;
            }
            Err(e) => observer.note(format!("trigger {kind:?} did not take: {e}")),
        }
    }
    drop(sock);
    report.carrier_changes = carrier_delta(cfg, carrier_before);
    Ok(report)
}

fn carrier_delta(cfg: &RecoveryConfig, before: Option<u64>) -> Option<u64> {
    let after = cfg.iface.as_deref().and_then(carrier_changes)?;
    after.checked_sub(before?)
}
