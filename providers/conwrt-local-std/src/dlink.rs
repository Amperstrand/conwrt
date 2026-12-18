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
//!   socket is never closed to tidy up: it is held open, untouched, until
//!   the deliberate trigger, and otherwise aborted with an RST. Every
//!   socket of this module is abortive from [`PacedSocket::connect`] on,
//!   so the close nobody asked for — a killed process, a dropped future —
//!   is that RST and never a FIN.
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
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::pin::Pin;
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

/// The path whose request, sent with its FIN, starts the flash.
pub const TRIGGER_PATH: &str = "/bgb.jpg";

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
    /// Total time a trigger attempt is watched for that confirmation
    /// (the unit went dark about one second after the trigger on the
    /// measured hardware; the link then re-initialises for ~85 s).
    pub trigger_watch: Duration,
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
            trigger_watch: Duration::from_secs(10),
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
    /// No upload was accepted in this recovery session, so there is
    /// nothing a trigger could start.
    #[error(
        "no upload was accepted in the recovery session at {server}: there is nothing to \
         trigger — run a full flash"
    )]
    NothingArmed {
        /// The unit's recovery address.
        server: Ipv4Addr,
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
/// once the unit has accepted the connection, cleared only by a confirmed
/// flash or by the operator's `--ack-power-cycled`.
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

    /// Whether the session holds an accepted image: the marker exists
    /// and its phase is `ARMED`. What
    /// [`trigger_armed`](crate::dlink::trigger_armed) needs; a marker
    /// that only says `UPLOAD-STARTED` is a session whose upload did not
    /// get that far.
    pub fn armed(&self, server: Ipv4Addr) -> Result<(), FlashError> {
        match fs::read_to_string(&self.path) {
            Ok(text) if text.trim_start().starts_with("ARMED") => Ok(()),
            Ok(since) => Err(FlashError::SessionUsed {
                server,
                since: since.trim().to_owned(),
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Err(FlashError::NothingArmed { server })
            }
            Err(source) => Err(FlashError::Marker {
                path: self.path.clone(),
                source,
            }),
        }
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
///
/// Abortive by default: it is created with `SO_LINGER` 0, so a close that
/// is nobody's decision — a dropped future, a panic, a killed process (the
/// kernel closes for it) — is an RST, and the server aborts its session
/// instead of flashing unwatched. A FIN leaves this socket only through
/// [`Self::shutdown_write`] and [`Self::close_with_fin`].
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
    ///
    /// Set up here, before the first byte, so that no later path can
    /// forget it: the socket closes with an RST unless a FIN is asked for
    /// by name (see the type's documentation).
    ///
    /// The connect itself is a blocking call bounded by
    /// `connect_timeout`: the runtime thread is held for at most that
    /// long per attempt, which keeps a probe against a dark unit from
    /// piling up timed waits.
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
        socket
            .set_linger(Some(Duration::ZERO))
            .map_err(io_err("SO_LINGER"))?;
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

    /// Send our FIN (`shutdown(WR)`): the deliberate close trigger. Not
    /// affected by the socket's abortive setting.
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

    /// Close with an RST: the socket was made abortive in
    /// [`Self::connect`], so dropping it is the reset. The server aborts
    /// its session without flashing and listens again at once.
    pub fn close_with_rst(self) {
        drop(self.stream);
    }

    /// Close with our FIN, as a deliberate trigger: lingering is switched
    /// off for this one close, which is what a plain close of a socket
    /// without unsent data has always put on the wire.
    pub fn close_with_fin(self) -> Result<(), FlashError> {
        SockRef::from(&self.stream)
            .set_linger(None)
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
            // connected: the server listens. The reset is the socket's
            // ordinary close — a socket that was connected is evidence
            // regardless.
            sock.close_with_rst();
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
    /// Our FIN on the upload connection itself: a server still holding
    /// it in `FINWT2` closes on any packet.
    Close,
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
    // The kernel's acknowledgement of the server FIN completes `LASTACK`;
    // quickack sends it at once instead of on the delayed-ACK clock (the
    // raw-socket uploader sent it immediately too).
    sock.set_quickack()?;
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
    // No reset behind the trigger that was just sent.
    let _ = sock.close_with_fin();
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
        sock.close_with_rst();
        return Ok(TriggerAttempt {
            kind: TriggerKind::Dance,
            duration: started.elapsed(),
            eof: false,
        });
    }
    // Our acknowledgement of the server FIN is on the wire (quickack, and
    // the guard covers a delayed one): the server is in `FINWT2`.
    tokio::time::sleep(FINWT2_GUARD).await;
    // This close IS the trigger: everything was read, so it is our FIN
    // and not a reset.
    sock.close_with_fin()?;
    Ok(TriggerAttempt {
        kind: TriggerKind::Dance,
        duration: started.elapsed(),
        eof: true,
    })
}

/// The host-side addressing a recovery flash needs, applied with `ip(8)`:
/// the client address on the egress interface and a host route to the
/// recovery server. Nothing here touches the default route.
///
/// A run owns only what it creates. It reads the link first
/// ([`Self::probe`]) and uses what is already there without claiming it:
/// an address, a route or the wanted neighbor entry it finds is left in
/// place, by a setup that fails halfway as by a run that ends.
///
/// The bootloader answers ARP for its recovery address, so a route is
/// normally enough; `neigh_mac` pre-seeds the neighbor entry for links
/// where that answering is not trusted (an unverified path — see the
/// runbook). Another entry found in its place is put back when the run
/// ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkSetup {
    /// Egress interface (for example a WiFi client link to the unit).
    pub iface: String,
    /// The client address the bootloader sees (anything but the server).
    pub client_ip: Ipv4Addr,
    /// The recovery server address.
    pub server: Ipv4Addr,
    /// Static neighbor entry for the server, if wanted.
    pub neigh_mac: Option<String>,
}

/// What the link already carried when the run found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkBefore {
    /// The client address is on the interface.
    pub addr_present: bool,
    /// A host route to the server leaves by the interface.
    pub route_present: bool,
    /// The interface's neighbor entry for the server, if any (read only
    /// when a neighbor entry is wanted).
    pub neigh: Option<NeighborEntry>,
}

impl LinkBefore {
    /// A link that carries nothing of this run's addressing.
    pub const EMPTY: Self = Self {
        addr_present: false,
        route_present: false,
        neigh: None,
    };
}

/// The interface's neighbor entry for the server, as `ip neigh show`
/// prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborEntry {
    /// Its link-layer address; `None` while resolution is pending, after
    /// it failed, or for an entry that never resolves.
    pub lladdr: Option<String>,
    /// How it got into the table.
    pub kind: NeighborKind,
}

/// How a neighbor entry got into the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeighborKind {
    /// Written by hand (`PERMANENT`).
    Permanent,
    /// Never resolved (`NOARP`).
    Noarp,
    /// Learned from the wire (`REACHABLE`, `STALE`, `DELAY`, `PROBE`).
    Learned,
    /// Being resolved, or resolution failed (`INCOMPLETE`, `FAILED`).
    Unresolved,
}

impl NeighborKind {
    /// The `nud` word that puts such an entry back (`None` for an entry
    /// that had no link-layer address): a learned entry returns stale,
    /// which is what an idle cache entry is.
    #[must_use]
    pub const fn restore_state(self) -> Option<&'static str> {
        match self {
            Self::Permanent => Some("permanent"),
            Self::Noarp => Some("noarp"),
            Self::Learned => Some("stale"),
            Self::Unresolved => None,
        }
    }
}

impl NeighborEntry {
    /// Read one line of `ip neigh show`: `<address> [lladdr <mac>] ...
    /// <STATE>`. A line whose last word is not a known state is refused:
    /// an entry this code cannot read is not one it may replace.
    fn parse(line: &str) -> Result<Self, FlashError> {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let kind = match tokens.last().copied() {
            Some("PERMANENT") => NeighborKind::Permanent,
            Some("NOARP") => NeighborKind::Noarp,
            Some("REACHABLE" | "STALE" | "DELAY" | "PROBE") => NeighborKind::Learned,
            Some("INCOMPLETE" | "FAILED") => NeighborKind::Unresolved,
            _ => {
                return Err(FlashError::Io {
                    op: String::from("ip neigh show"),
                    source: io::Error::other(format!(
                        "neighbor entry not understood: {line:?} — remove it, or run without a \
                         neighbor address"
                    )),
                });
            }
        };
        let lladdr = tokens
            .iter()
            .position(|token| *token == "lladdr")
            .and_then(|at| tokens.get(at + 1))
            .map(|mac| (*mac).to_owned());
        Ok(Self { lladdr, kind })
    }

    /// The command that puts the entry back as it was. An entry that had
    /// no link-layer address is deleted: the kernel resolves again.
    fn restore_cmd(&self, server: Ipv4Addr, iface: &str) -> Vec<String> {
        let server = server.to_string();
        let Some(state) = self.kind.restore_state() else {
            return words(["ip", "neigh", "del", &server, "dev", iface]);
        };
        let mut cmd = words(["ip", "neigh", "replace", &server]);
        if let Some(mac) = &self.lladdr {
            cmd.extend([String::from("lladdr"), mac.clone()]);
        }
        cmd.extend(words(["dev", iface, "nud", state]));
        cmd
    }

    /// The entry as the operator would see it in the table.
    fn describe(&self) -> String {
        let state = match self.kind {
            NeighborKind::Permanent => "PERMANENT",
            NeighborKind::Noarp => "NOARP",
            NeighborKind::Learned => "learned",
            NeighborKind::Unresolved => "UNRESOLVED",
        };
        match &self.lladdr {
            Some(mac) => format!("{state} {mac}"),
            None => String::from(state),
        }
    }
}

/// One thing a run does to the link, with what takes it off again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkStep {
    /// The command that does it.
    pub apply: Vec<String>,
    /// The command that undoes it — `None` for what is never undone.
    pub undo: Option<Vec<String>>,
}

/// Everything one run does to the link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkPlan {
    /// In order.
    pub steps: Vec<LinkStep>,
}

impl LinkPlan {
    /// The commands that establish the link, in order.
    #[must_use]
    pub fn apply_cmds(&self) -> Vec<Vec<String>> {
        self.steps.iter().map(|step| step.apply.clone()).collect()
    }

    /// The commands that take off what [`Self::apply_cmds`] changed, in
    /// reverse order.
    #[must_use]
    pub fn undo_cmds(&self) -> Vec<Vec<String>> {
        self.steps
            .iter()
            .rev()
            .filter_map(|step| step.undo.clone())
            .collect()
    }
}

/// What one run put on the link, and what takes it off again. It exists
/// only for a setup that succeeded, and holds the undo commands of the
/// steps that ran — nothing else on the link is touched by it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinkLease {
    /// Oldest first; [`Self::teardown`] runs them the other way round.
    undo: Vec<Vec<String>>,
    /// What the run found in place and used as it was, one line each.
    pub adopted: Vec<String>,
}

impl LinkLease {
    /// The commands [`Self::teardown`] runs, newest first.
    #[must_use]
    pub fn undo_cmds(&self) -> Vec<&[String]> {
        self.undo.iter().rev().map(Vec::as_slice).collect()
    }

    /// Run every undo command, each tried whatever the others did.
    /// Returns each command with its outcome.
    pub async fn teardown(&self) -> Vec<(Vec<String>, Result<(), FlashError>)> {
        let mut outcomes = Vec::new();
        for cmd in self.undo.iter().rev() {
            outcomes.push((cmd.clone(), run_cmd(cmd).await));
        }
        outcomes
    }
}

/// One command runner: the real one, or a test's.
type StepRun<'a> = Pin<Box<dyn Future<Output = Result<(), FlashError>> + 'a>>;

/// Run a plan's commands, keeping the undo command of every step that
/// succeeded. A step that fails runs those (newest first) before its error
/// is returned, which leaves nothing of this run on the link.
async fn run_steps<F>(
    plan: &LinkPlan,
    mut run: F,
    undo: &mut Vec<Vec<String>>,
) -> Result<(), FlashError>
where
    F: FnMut(&[String]) -> StepRun<'_>,
{
    for step in &plan.steps {
        if let Err(e) = run(&step.apply).await {
            for cmd in undo.iter().rev() {
                let _ = run(cmd).await;
            }
            undo.clear();
            return Err(e);
        }
        if let Some(cmd) = &step.undo {
            undo.push(cmd.clone());
        }
    }
    Ok(())
}

impl LinkSetup {
    /// Read the link with read-only `ip` queries.
    pub async fn probe(&self) -> Result<LinkBefore, FlashError> {
        let iface = &self.iface;
        let addr = run_cmd_output(&words([
            "ip",
            "-o",
            "-4",
            "addr",
            "show",
            "dev",
            iface,
            "to",
            &format!("{}/32", self.client_ip),
        ]))
        .await?;
        let route = run_cmd_output(&words([
            "ip",
            "-4",
            "route",
            "show",
            "exact",
            &format!("{}/32", self.server),
            "dev",
            iface,
        ]))
        .await?;
        let neigh = match &self.neigh_mac {
            None => None,
            Some(_) => {
                // `nud all` is not optional: without it `ip neigh show`
                // leaves out NOARP, FAILED and INCOMPLETE entries, and an
                // entry not seen is an entry deleted instead of restored.
                let table = run_cmd_output(&words([
                    "ip",
                    "-4",
                    "-o",
                    "neigh",
                    "show",
                    "to",
                    &self.server.to_string(),
                    "dev",
                    iface,
                    "nud",
                    "all",
                ]))
                .await?;
                match table.lines().find(|line| !line.trim().is_empty()) {
                    None => None,
                    Some(line) => Some(NeighborEntry::parse(line)?),
                }
            }
        };
        Ok(LinkBefore {
            addr_present: !addr.trim().is_empty(),
            route_present: !route.trim().is_empty(),
            neigh,
        })
    }

    /// What this run does to the link, given what it finds there
    /// ([`Self::probe`]). Nothing already in place is added again or
    /// taken off: an address, a route or the wanted neighbor entry is
    /// used as it is, and any other neighbor entry is put back afterwards.
    #[must_use]
    pub fn plan(&self, before: &LinkBefore) -> LinkPlan {
        let iface = &self.iface;
        let mut steps = vec![LinkStep {
            apply: words(["ip", "link", "set", iface, "up"]),
            // the interface is not ours to bring down
            undo: None,
        }];
        if !before.addr_present {
            steps.push(LinkStep {
                apply: words([
                    "ip",
                    "addr",
                    "add",
                    &format!("{}/32", self.client_ip),
                    "dev",
                    iface,
                ]),
                undo: Some(words([
                    "ip",
                    "addr",
                    "del",
                    &format!("{}/32", self.client_ip),
                    "dev",
                    iface,
                ])),
            });
        }
        if !before.route_present {
            steps.push(LinkStep {
                apply: words([
                    "ip",
                    "route",
                    "add",
                    &format!("{}/32", self.server),
                    "dev",
                    iface,
                    "src",
                    &self.client_ip.to_string(),
                ]),
                undo: Some(words([
                    "ip",
                    "route",
                    "del",
                    &format!("{}/32", self.server),
                    "dev",
                    iface,
                ])),
            });
        }
        if let Some(mac) = &self.neigh_mac {
            let wanted = NeighborEntry {
                lladdr: Some(mac.clone()),
                kind: NeighborKind::Permanent,
            };
            if before.neigh.as_ref() != Some(&wanted) {
                steps.push(LinkStep {
                    apply: words([
                        "ip",
                        "neigh",
                        "replace",
                        &self.server.to_string(),
                        "lladdr",
                        mac,
                        "dev",
                        iface,
                        "nud",
                        "permanent",
                    ]),
                    undo: Some(match &before.neigh {
                        Some(entry) => entry.restore_cmd(self.server, iface),
                        None => {
                            words(["ip", "neigh", "del", &self.server.to_string(), "dev", iface])
                        }
                    }),
                });
            }
        }
        LinkPlan { steps }
    }

    /// Read the link, then run the plan made from what it found. Needs
    /// `CAP_NET_ADMIN`. A step that fails takes off what the steps before
    /// it put on before the error is returned.
    pub async fn apply(&self) -> Result<LinkLease, FlashError> {
        let before = self.probe().await?;
        let plan = self.plan(&before);
        let mut lease = LinkLease {
            undo: Vec::new(),
            adopted: self.adopted(&before),
        };
        run_steps(&plan, |cmd| Box::pin(run_cmd(cmd)), &mut lease.undo).await?;
        Ok(lease)
    }

    /// One line for everything the run uses without having put it there.
    fn adopted(&self, before: &LinkBefore) -> Vec<String> {
        let mut lines = Vec::new();
        if before.addr_present {
            lines.push(format!(
                "address {}/32 is already on {}: used, left in place",
                self.client_ip, self.iface
            ));
        }
        if before.route_present {
            lines.push(format!(
                "a host route to {}/32 is already on {}: used, left in place",
                self.server, self.iface
            ));
        }
        if let (Some(mac), Some(entry)) = (&self.neigh_mac, &before.neigh) {
            let wanted = entry.kind == NeighborKind::Permanent
                && entry.lladdr.as_deref() == Some(mac.as_str());
            if wanted {
                lines.push(format!(
                    "the neighbor entry for {} on {} is already PERMANENT {mac}: left in place",
                    self.server, self.iface
                ));
            } else {
                lines.push(format!(
                    "the neighbor entry for {} on {} ({}) is replaced for this run and put back \
                     when it ends",
                    self.server,
                    self.iface,
                    entry.describe()
                ));
            }
        }
        lines
    }
}

fn words<const N: usize>(parts: [&str; N]) -> Vec<String> {
    parts.iter().map(|p| (*p).to_owned()).collect()
}

async fn run_cmd(argv: &[String]) -> Result<(), FlashError> {
    run_cmd_output(argv).await.map(|_| ())
}

/// Run `argv`; its standard output once it has succeeded.
async fn run_cmd_output(argv: &[String]) -> Result<String, FlashError> {
    let output = tokio::process::Command::new(&argv[0])
        .args(&argv[1..])
        .output()
        .await
        .map_err(io_err(&format!("run {}", argv.join(" "))))?;
    if !output.status.success() {
        return Err(FlashError::Io {
            op: argv.join(" "),
            source: io::Error::other(format!(
                "exit {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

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
/// recovery session), written once the unit has accepted the connection,
/// then the paced POST, and — only after an accepted upload — the trigger.
/// Every earlier failure leaves the unit in recovery mode, untouched —
/// and without a marker: a unit that is not listening has spent nothing.
///
/// The upload connection never ends in an unnoticed FIN: in the server's
/// `FINWT2` any packet closes the session and starts the flash, so our
/// FIN on that connection is a trigger like any other — it is sent
/// deliberately (the last rung of the automatic ladder) and observed, or
/// the connection is aborted with an RST instead. That holds for a run
/// that is interrupted, too: every socket of this module is created
/// abortive ([`PacedSocket::connect`]), so the close nobody asked for —
/// a killed process, a dropped future — is the RST, not the FIN.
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
    // A unit that is not listening spends nothing: the marker follows the
    // accepted connection, and a marker that cannot be written aborts it.
    if let Err(e) = marker.write(&format!("UPLOAD-STARTED {}", utc_now())) {
        sock.close_with_rst();
        return Err(e);
    }

    let run = run_flash(
        cfg,
        &proc,
        &mut sock,
        (image, expected_sha256),
        &marker,
        &mut report,
        observer,
    )
    .await;
    // From here on this connection is only ever aborted: a FIN would
    // reach a server whose state we no longer observe. (The socket would
    // abort on its own if this line were never reached.)
    sock.close_with_rst();
    run?;
    report.carrier_changes = carrier_delta(cfg, carrier_before);
    Ok(report)
}

async fn run_flash(
    cfg: &RecoveryConfig,
    proc: &ProcTable,
    sock: &mut PacedSocket,
    pinned: (&[u8], &[u8; 32]),
    marker: &SessionMarker,
    report: &mut FlashReport,
    observer: &mut dyn FlashObserver,
) -> Result<(), FlashError> {
    let (image, expected_sha256) = pinned;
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
    post.start(sock).await.map_err(FlashError::Upload)?;
    let mut sent = 0usize;
    let mut last_progress = Instant::now();
    observer.progress(0, image.len() as u64);
    while sent < image.len() {
        let take = cfg.chunk_bytes.min(image.len() - sent);
        post.send_chunk(sock, &image[sent..sent + take])
            .await
            .map_err(FlashError::Upload)?;
        sent += take;
        if last_progress.elapsed() >= Duration::from_millis(500) {
            observer.progress(sent as u64, image.len() as u64);
            last_progress = Instant::now();
        }
    }
    observer.progress(sent as u64, image.len() as u64);

    let (verdict, wire_bytes, response_truncated) = match post.finish(sock).await {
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
        return Ok(());
    }
    marker.write(&format!("ARMED {}", utc_now()))?;
    observer.note("upload accepted: the session is armed. Do not power off.".to_string());

    // `sock` stays open and untouched until the trigger has been sent: a
    // FIN on it is one of the triggers (the last rung below).
    start_the_flash(cfg, marker, proc, report, observer, Some(sock)).await
}

/// Start the flash on a unit whose session already holds an accepted
/// image — an earlier run that ended [`Outcome::ArmedNotTriggered`].
/// Nothing is uploaded; the session marker must say `ARMED`.
pub async fn trigger_armed(
    cfg: &RecoveryConfig,
    observer: &mut dyn FlashObserver,
) -> Result<FlashReport, FlashError> {
    let proc = ProcTable::default();
    let carrier_before = cfg.iface.as_deref().and_then(carrier_changes);
    let marker = SessionMarker::for_config(cfg);
    marker.armed(*cfg.server.ip())?;
    let mut report = FlashReport {
        server: cfg.server,
        image_len: 0,
        connect: Duration::ZERO,
        upload: None,
        listening_again: None,
        triggers: Vec::new(),
        dark_after: None,
        outcome: Outcome::ArmedNotTriggered,
        carrier_changes: None,
    };
    observer.note(format!(
        "triggering the armed session at {} (nothing is uploaded)",
        cfg.server
    ));
    start_the_flash(cfg, &marker, &proc, &mut report, observer, None).await?;
    report.carrier_changes = carrier_delta(cfg, carrier_before);
    Ok(report)
}

/// Walk the trigger ladder until the unit goes dark.
///
/// Once the server listens again: the shapes `cfg.trigger` names, each
/// on a new connection. If none of them starts the flash and the choice
/// is automatic, the last rung is our FIN on `upload` (the connection
/// the image went through): a server still holding it in `FINWT2`
/// closes on any packet. `upload` is `None` when there is no such
/// connection ([`trigger_armed`]).
///
/// Fills `listening_again`, `triggers`, `dark_after` and `outcome` of
/// `report`, and clears the marker once the flash is confirmed.
async fn start_the_flash(
    cfg: &RecoveryConfig,
    marker: &SessionMarker,
    proc: &ProcTable,
    report: &mut FlashReport,
    observer: &mut dyn FlashObserver,
    upload: Option<&mut PacedSocket>,
) -> Result<(), FlashError> {
    let listening = match wait_listening(cfg, proc, cfg.listen_wait).await {
        Ok(waited) => {
            report.listening_again = Some(waited);
            observer.note(format!("server listening again after {waited:?}"));
            true
        }
        Err(e) => {
            observer.note(format!("no trigger on a new connection possible: {e}"));
            false
        }
    };
    if listening {
        let ladder: &[TriggerKind] = match cfg.trigger {
            TriggerChoice::LastAck => &[TriggerKind::LastAck],
            TriggerChoice::Dance => &[TriggerKind::Dance],
            TriggerChoice::Auto => &[TriggerKind::LastAck, TriggerKind::Dance],
        };
        for kind in ladder {
            let attempt = match kind {
                TriggerKind::LastAck => trigger_lastack(cfg, proc).await,
                TriggerKind::Dance => trigger_dance(cfg, proc).await,
                TriggerKind::Close => continue,
            };
            let attempt = match attempt {
                Ok(attempt) => attempt,
                Err(e) => {
                    observer.note(format!("trigger {kind:?} failed: {e}"));
                    continue;
                }
            };
            if observe_trigger(cfg, proc, attempt, marker, report, observer).await? {
                return Ok(());
            }
        }
    }

    let (TriggerChoice::Auto, Some(sock)) = (cfg.trigger, upload) else {
        return Ok(());
    };
    // Last rung: our FIN on the upload connection.
    let started = Instant::now();
    match sock.shutdown_write().await {
        Ok(()) => {
            let attempt = TriggerAttempt {
                kind: TriggerKind::Close,
                duration: started.elapsed(),
                eof: true,
            };
            observe_trigger(cfg, proc, attempt, marker, report, observer).await?;
        }
        Err(e) => observer.note(format!("trigger {:?} failed: {e}", TriggerKind::Close)),
    }
    Ok(())
}

/// Record one sent trigger and watch for the unit going dark. `true`
/// once the flash is confirmed to have started.
async fn observe_trigger(
    cfg: &RecoveryConfig,
    proc: &ProcTable,
    attempt: TriggerAttempt,
    marker: &SessionMarker,
    report: &mut FlashReport,
    observer: &mut dyn FlashObserver,
) -> Result<bool, FlashError> {
    observer.note(format!(
        "trigger {:?} sent ({:?}, server closed: {})",
        attempt.kind, attempt.duration, attempt.eof
    ));
    report.triggers.push(attempt);
    if !attempt.eof {
        return Ok(false);
    }
    match wait_dark(cfg, proc, cfg.dark_confirm, cfg.trigger_watch).await {
        Ok(dark) => {
            report.dark_after = Some(dark);
            report.outcome = Outcome::Triggered;
            observer.note(format!(
                "the unit stopped answering {dark:?} after the trigger: flash in progress"
            ));
            marker.clear()?;
            Ok(true)
        }
        Err(e) => {
            observer.note(format!("trigger {:?} did not take: {e}", attempt.kind));
            Ok(false)
        }
    }
}

fn carrier_delta(cfg: &RecoveryConfig, before: Option<u64>) -> Option<u64> {
    let after = cfg.iface.as_deref().and_then(carrier_changes)?;
    after.checked_sub(before?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dlink_fake::FakeBootloader;
    use tokio::net::TcpListener;

    /// The kernel's own columns (`/proc/net/tcp` on Linux 6.x).
    const SAMPLE: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\r\n\
                          0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 34829 1 0000000000000000 100 0 0 10 0\r\n\
                          1: 0100007F:8499 0100007F:1F90 01 00000200:00000000 00:00000000 00000000   101        0 34830 1 0000000000000000 20 4 30 10 -1\r\n\
                          2: 0100007F:1F90 0100007F:CAFE 08 00000000:00000100 00:00000000 00000000     0        0 34831 1 0000000000000000 20 4 30 10 -1\r\n";

    /// Everything the flash run said.
    #[derive(Debug, Default)]
    struct Recorder {
        notes: Vec<String>,
        progress: Vec<(u64, u64)>,
    }

    impl FlashObserver for Recorder {
        fn note(&mut self, line: String) {
            self.notes.push(line);
        }
        fn progress(&mut self, sent: u64, total: u64) {
            self.progress.push((sent, total));
        }
    }

    /// A deterministic image of `len` bytes with the factory envelope.
    fn image(len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        out[..4].copy_from_slice(FACTORY_MAGIC);
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for b in &mut out[4..] {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x >> 24) as u8;
        }
        out
    }

    fn sha256(data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }

    fn listener_with_rcvbuf(rcvbuf: usize) -> TcpListener {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).expect("socket");
        socket.set_recv_buffer_size(rcvbuf).expect("rcvbuf");
        socket
            .bind(&SocketAddr::from(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).into())
            .expect("bind");
        socket.listen(4).expect("listen");
        socket.set_nonblocking(true).expect("nonblocking");
        TcpListener::from_std(socket.into()).expect("tokio listener")
    }

    fn has(events: &[String], needle: &str) -> bool {
        events.iter().any(|e| e.contains(needle))
    }

    /// Let the stand-in's session task run until it logs `needle`.
    async fn wait_event(fake: &FakeBootloader, needle: &str) -> Vec<String> {
        let started = Instant::now();
        loop {
            let events = fake.events();
            if has(&events, needle) {
                return events;
            }
            if started.elapsed() > Duration::from_secs(3) {
                panic!("the stand-in never logged {needle:?}: {events:?}");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[test]
    fn proc_parser_reads_the_kernel_format() {
        let table = parse_proc_net_tcp(SAMPLE);
        let http = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0x1f90);
        assert_eq!(
            table.find(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0x8499), http),
            Some(ProcTcpRow {
                state: TcpState::Established,
                tx_queue: 0x200,
                rx_queue: 0
            })
        );
        // the listening row: remote is 0.0.0.0:0
        assert_eq!(
            table
                .find(http, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
                .map(|r| r.state),
            Some(TcpState::Listen)
        );
        // CLOSE_WAIT row: rx holds bytes the application has not read
        let peer = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0xcafe);
        assert_eq!(
            table.find(http, peer),
            Some(ProcTcpRow {
                state: TcpState::CloseWait,
                tx_queue: 0,
                rx_queue: 0x100
            })
        );
        // a connection that is not there
        assert_eq!(
            table.find(
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1),
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2)
            ),
            None
        );
        assert_eq!(TcpState::parse("06"), Some(TcpState::TimeWait));
        assert_eq!(TcpState::parse("0B"), Some(TcpState::Closing));
        assert_eq!(TcpState::parse("09"), Some(TcpState::LastAck));
        assert_eq!(TcpState::parse("ZZ"), None);
        // header-less bodies and junk lines are tolerated
        assert_eq!(parse_proc_net_tcp("junk\n").rows.len(), 0);
    }

    #[tokio::test]
    async fn proc_parser_finds_a_live_listener() {
        let listener = listener_with_rcvbuf(64 * 1024);
        let local = listener.local_addr().expect("addr");
        let SocketAddr::V4(local) = local else {
            panic!("ipv4");
        };
        let row = ProcTable::default()
            .lookup(local, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
            .expect("read /proc/net/tcp")
            .expect("the listener has a row");
        assert_eq!(row.state, TcpState::Listen);
    }

    #[test]
    fn preflight_refuses_everything_but_the_pinned_factory_image() {
        let img = image(128 * 1024);
        let good = sha256(&img);
        assert!(preflight(&img, &good, FACTORY_MAGIC).is_ok());

        let sysupgrade = {
            let mut other = image(128 * 1024);
            other[..4].copy_from_slice(b"hsqs");
            other
        };
        assert!(matches!(
            preflight(&sysupgrade, &sha256(&sysupgrade), FACTORY_MAGIC),
            Err(PreflightError::Magic { .. })
        ));

        let mut wrong = img.clone();
        wrong[4096] ^= 0xff;
        assert!(matches!(
            preflight(&wrong, &good, FACTORY_MAGIC),
            Err(PreflightError::Sha256 { .. })
        ));

        let tiny = image(1024);
        assert!(matches!(
            preflight(&tiny, &sha256(&tiny), FACTORY_MAGIC),
            Err(PreflightError::TooSmall { size: 1024 })
        ));

        // the sysupgrade image is what a recovery flash must never take
        assert!(!sysupgrade.starts_with(FACTORY_MAGIC));
    }

    #[test]
    fn sha256_hex_roundtrip() {
        let digest = sha256(b"conwrt");
        let text = hex(&digest);
        assert_eq!(text.len(), 64);
        assert_eq!(parse_sha256(&text), Ok(digest));
        assert!(parse_sha256("00").is_err());
        assert!(parse_sha256(&"g".repeat(64)).is_err());
        assert!(parse_sha256(&format!("{} ", text.trim())).is_err());
    }

    #[test]
    fn session_marker_is_one_upload_per_address() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = RecoveryConfig {
            state_dir: Some(dir.path().to_path_buf()),
            ..RecoveryConfig::new(Ipv4Addr::new(192, 0, 2, 50))
        };
        let marker = SessionMarker::for_config(&cfg);
        assert_eq!(marker.path(), dir.path().join("recovery-192.0.2.50.used"));
        assert!(marker.check(Ipv4Addr::new(192, 0, 2, 50)).is_ok());

        marker
            .write("UPLOAD-STARTED 2026-12-18T15:00:00Z")
            .expect("write");
        assert!(matches!(
            marker.check(Ipv4Addr::new(192, 0, 2, 50)),
            Err(FlashError::SessionUsed { since, .. }) if since.contains("UPLOAD-STARTED")
        ));
        // another address is another session
        let other = SessionMarker::for_config(&RecoveryConfig {
            state_dir: Some(dir.path().to_path_buf()),
            ..RecoveryConfig::new(Ipv4Addr::new(192, 0, 2, 51))
        });
        assert!(other.check(Ipv4Addr::new(192, 0, 2, 51)).is_ok());

        marker.clear().expect("clear");
        marker.clear().expect("clearing a missing marker is fine");
        assert!(marker.check(Ipv4Addr::new(192, 0, 2, 50)).is_ok());
    }

    #[test]
    fn utc_now_is_well_formed() {
        let now = utc_now();
        assert_eq!(now.len(), 20, "{now}");
        assert!(now.ends_with('Z'), "{now}");
        assert!(now.starts_with("20"), "{now}");
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_000), (2022, 1, 8));
        assert_eq!(civil_from_days(20_819), (2027, 1, 1));
    }

    #[tokio::test]
    async fn wait_acked_sees_the_loopback_acknowledgement() {
        let listener = listener_with_rcvbuf(64 * 1024);
        let mut cfg = RecoveryConfig::new(Ipv4Addr::LOCALHOST);
        cfg.server = v4(listener.local_addr().expect("addr"), "addr").expect("v4");
        let proc = ProcTable::default();
        let mut client = PacedSocket::connect(&cfg, &proc).await.expect("connect");
        let (_server, _) = listener.accept().await.expect("accept");
        client.write_all(&[0u8; 512]).await.expect("write");
        let started = Instant::now();
        client
            .wait_acked(AckPatience::Chunk)
            .await
            .expect("acknowledged");
        assert!(started.elapsed() < Duration::from_secs(1));
        let stats = client.stats();
        assert_eq!(stats.waits, 1);
        assert!(stats.polls >= 1);
        assert_eq!(client.proc_row().expect("row").map(|r| r.tx_queue), Some(0));
    }

    #[tokio::test]
    async fn wait_acked_holds_while_the_peer_has_not_taken_the_bytes() {
        // A peer with a shut receive window acknowledges almost nothing:
        // tx_queue stays above zero, the deadline expires. Once the peer
        // reads, the rest is delivered and acknowledged.
        let listener = listener_with_rcvbuf(2304);
        let mut cfg = RecoveryConfig::new(Ipv4Addr::LOCALHOST);
        cfg.server = v4(listener.local_addr().expect("addr"), "addr").expect("v4");
        cfg.ack_timeout = Duration::from_millis(300);
        let proc = ProcTable::default();
        let mut client = PacedSocket::connect(&cfg, &proc).await.expect("connect");
        let (mut server, _) = listener.accept().await.expect("accept");
        let payload = [0x5au8; 8192];
        client.write_all(&payload).await.expect("write");
        assert!(matches!(
            client.wait_acked(AckPatience::Chunk).await,
            Err(AckWaitError::TimedOut)
        ));
        assert!(
            client
                .proc_row()
                .expect("row")
                .expect("still open")
                .tx_queue
                > 0
        );

        let mut got = 0usize;
        let mut buf = [0u8; 2048];
        while got < payload.len() {
            let n = server.read(&mut buf).await.expect("read");
            assert_eq!(&buf[..n], &payload[got..got + n]);
            got += n;
        }
        client
            .wait_acked(AckPatience::Chunk)
            .await
            .expect("acknowledged once read");
        assert_eq!(client.proc_row().expect("row").map(|r| r.tx_queue), Some(0));
    }

    /// A loopback port with nothing on it.
    fn dead_port() -> u16 {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        probe.local_addr().expect("addr").port()
    }

    #[tokio::test]
    async fn probe_is_a_connection_closed_by_rst() {
        let fake = FakeBootloader::start().expect("fake");
        let cfg = fake.config();
        let proc = ProcTable::default();
        assert_eq!(probe(&cfg, &proc).await, Probe::Listening);
        assert_eq!(
            probe(&cfg, &proc).await,
            Probe::Listening,
            "still listening"
        );
        assert!(!fake.flashed());
        let events = wait_event(&fake, "RST -> SABORT").await;
        assert_eq!(
            events
                .iter()
                .filter(|e| e.contains("RST -> SABORT"))
                .count(),
            2,
            "{events:?}"
        );
        assert!(!has(&events, "FINWT"), "a probe sends nothing: {events:?}");

        let mut dead = RecoveryConfig::new(Ipv4Addr::LOCALHOST);
        dead.server = SocketAddrV4::new(Ipv4Addr::LOCALHOST, dead_port());
        assert!(matches!(probe(&dead, &proc).await, Probe::Dark(_)));
        let dark = wait_dark(
            &dead,
            &proc,
            Duration::from_millis(400),
            Duration::from_secs(5),
        )
        .await
        .expect("nothing listens there");
        assert!(dark >= Duration::from_millis(400));
        assert!(matches!(
            wait_listening(&dead, &proc, Duration::from_millis(700)).await,
            Err(FlashError::NotListening { .. })
        ));
        // a server that keeps answering is never "dark"
        assert!(matches!(
            wait_dark(
                &cfg,
                &proc,
                Duration::from_millis(300),
                Duration::from_millis(900)
            )
            .await,
            Err(FlashError::StillListening { .. })
        ));
    }

    #[tokio::test]
    async fn lastack_trigger_flashes_an_armed_unit() {
        let fake = FakeBootloader::start().expect("fake");
        fake.set_armed(true);
        let attempt = trigger_lastack(&fake.config(), &ProcTable::default())
            .await
            .expect("trigger");
        assert_eq!(attempt.kind, TriggerKind::LastAck);
        assert!(attempt.eof, "the server closed its side");
        let events = wait_event(&fake, "FLASH").await;
        assert!(has(&events, "GET /bgb.jpg (25 bytes)"), "{events:?}");
        assert!(has(&events, "LASTACK"), "{events:?}");
        assert!(has(&events, "SCLOSE via LASTACK"), "{events:?}");
        assert!(fake.flashed(), "{events:?}");
    }

    #[tokio::test]
    async fn a_split_fin_never_flashes() {
        // The must-flag control: the same request with its FIN in a later
        // segment ends in CLOSING, not SCLOSE — which is exactly what an
        // uncorked write + shutdown puts on a real wire.
        let fake = FakeBootloader::start().expect("fake");
        fake.set_armed(true);
        let cfg = fake.config();
        let mut plain = TcpStream::connect(cfg.server).await.expect("connect");
        plain.write_all(TRIGGER_GET).await.expect("write");
        tokio::time::sleep(Duration::from_millis(100)).await;
        plain.shutdown().await.expect("shutdown");
        let mut sink = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), plain.read_to_end(&mut sink))
            .await
            .expect("eof")
            .expect("read");
        let events = fake.events();
        assert!(!fake.flashed(), "{events:?}");
        assert!(
            has(&events, "FIN in its own segment -> FINWT1 -> CLOSING"),
            "{events:?}"
        );
        assert!(!has(&events, "SCLOSE"), "{events:?}");
    }

    #[tokio::test]
    async fn dance_trigger_flashes_an_armed_unit() {
        let fake = FakeBootloader::start().expect("fake");
        fake.set_armed(true);
        let attempt = trigger_dance(&fake.config(), &ProcTable::default())
            .await
            .expect("trigger");
        assert_eq!(attempt.kind, TriggerKind::Dance);
        assert!(attempt.eof);
        let events = wait_event(&fake, "FLASH").await;
        assert!(has(&events, "GET / -> page"), "{events:?}");
        assert!(has(&events, "FINWT2"), "{events:?}");
        assert!(has(&events, "SCLOSE via FINWT2 (client FIN)"), "{events:?}");
        assert!(fake.flashed(), "{events:?}");
    }

    #[tokio::test]
    async fn triggers_write_nothing_to_an_unarmed_unit() {
        let fake = FakeBootloader::start().expect("fake");
        let cfg = fake.config();
        let proc = ProcTable::default();
        assert!(trigger_lastack(&cfg, &proc).await.expect("trigger").eof);
        let events = wait_event(&fake, "sclose: not armed").await;
        assert!(has(&events, "SCLOSE via LASTACK"), "{events:?}");
        // SCLOSE -> LISTEN at once: the next shape gets its own session
        wait_listening(&cfg, &proc, Duration::from_secs(3))
            .await
            .expect("listening again");
        assert!(trigger_dance(&cfg, &proc).await.expect("trigger").eof);
        let events = wait_event(&fake, "SCLOSE via FINWT2 (client FIN)").await;
        assert!(!fake.flashed(), "{events:?}");
        assert_eq!(
            events
                .iter()
                .filter(|e| e.contains("sclose: not armed"))
                .count(),
            2,
            "{events:?}"
        );
        assert!(!has(&events, "FLASH"), "{events:?}");
    }

    #[tokio::test]
    async fn rst_aborts_without_flashing() {
        let fake = FakeBootloader::start().expect("fake");
        fake.set_armed(true);
        let sock = PacedSocket::connect(&fake.config(), &ProcTable::default())
            .await
            .expect("connect");
        // the session is being served when the reset lands
        tokio::time::sleep(Duration::from_millis(50)).await;
        sock.close_with_rst();
        let events = wait_event(&fake, "RST -> SABORT").await;
        assert!(!fake.flashed(), "{events:?}");
        assert!(!has(&events, "FINWT"), "{events:?}");
    }

    #[tokio::test]
    async fn a_dropped_socket_resets_instead_of_closing() {
        // The interrupt path: no code of ours runs, so the reset must be
        // the socket's own doing. On the unit a FIN here would reach a
        // server whose `FINWT2` flashes on any packet.
        let fake = FakeBootloader::start().expect("fake");
        fake.set_armed(true);
        let sock = PacedSocket::connect(&fake.config(), &ProcTable::default())
            .await
            .expect("connect");
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(sock);
        let events = wait_event(&fake, "RST -> SABORT").await;
        assert!(!fake.flashed(), "{events:?}");
        assert!(!has(&events, "FINWT"), "{events:?}");
    }

    #[tokio::test]
    async fn only_the_named_closes_put_a_fin_on_the_wire() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let mut cfg = RecoveryConfig::new(Ipv4Addr::LOCALHOST);
        cfg.server = SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            listener.local_addr().expect("addr").port(),
        );
        let proc = ProcTable::default();

        // The close trigger: `shutdown(WR)` on a socket that stays open,
        // so the EOF the peer sees is that FIN and nothing else.
        let mut sock = PacedSocket::connect(&cfg, &proc).await.expect("connect");
        let (mut peer, _) = listener.accept().await.expect("accept");
        sock.shutdown_write().await.expect("FIN");
        let mut sink = Vec::new();
        peer.read_to_end(&mut sink)
            .await
            .expect("a FIN, not a reset");
        assert!(sink.is_empty());

        // The dance trigger's close.
        let sock = PacedSocket::connect(&cfg, &proc)
            .await
            .expect("connect again");
        let (mut peer, _) = listener.accept().await.expect("accept again");
        sock.close_with_fin().expect("FIN close");
        let mut sink = Vec::new();
        peer.read_to_end(&mut sink)
            .await
            .expect("a FIN, not a reset");
        assert!(sink.is_empty());
    }

    /// A stand-in expecting `img`, with a private state directory.
    fn setup(img: &[u8]) -> (FakeBootloader, RecoveryConfig, tempfile::TempDir) {
        let fake = FakeBootloader::start().expect("fake");
        fake.set_expected_sha256(sha256(img));
        let dir = tempfile::tempdir().expect("state dir");
        let mut cfg = fake.config();
        cfg.state_dir = Some(dir.path().to_path_buf());
        (fake, cfg, dir)
    }

    #[tokio::test]
    async fn flash_uploads_paced_and_flashes_on_lastack() {
        let img = image(256 * 1024);
        let (fake, cfg, _dir) = setup(&img);
        let marker = SessionMarker::for_config(&cfg);
        let mut rec = Recorder::default();

        let report = flash(&img, &sha256(&img), &cfg, &mut rec)
            .await
            .expect("flash");

        assert_eq!(report.outcome, Outcome::Triggered);
        assert_eq!(report.image_len, 262_144);
        let upload = report.upload.as_ref().expect("upload");
        assert_eq!(upload.verdict, PacedVerdict::Armed);
        assert!(!upload.response_truncated);
        assert!(upload.wire_bytes > report.image_len);
        // head, part header, every 512-byte chunk, footer: one wait each
        assert_eq!(upload.ack_stats.waits, 2 + 512 + 1);
        assert!(upload.ack_stats.slowest < Duration::from_secs(1));
        assert_eq!(rec.progress.first(), Some(&(0, 262_144)));
        assert_eq!(rec.progress.last(), Some(&(262_144, 262_144)));
        assert!(report.listening_again.is_some());
        assert_eq!(report.triggers.len(), 1, "{:?}", report.triggers);
        assert_eq!(report.triggers[0].kind, TriggerKind::LastAck);
        assert!(report.triggers[0].eof);
        assert!(report.dark_after.is_some());
        assert!(fake.flashed());
        let events = fake.events();
        assert!(
            has(
                &events,
                "UPLOAD 262144 bytes, well-formed true, accepted true"
            ),
            "{events:?}"
        );
        assert!(has(&events, "SCLOSE via LASTACK"), "{events:?}");
        assert!(has(&events, "FLASH"), "{events:?}");
        // the upload connection was never closed by the client before the
        // deliberate trigger: the server recycled on its idle timer
        assert!(has(&events, "idle timer -> LISTEN"), "{events:?}");
        assert!(!has(&events, "FINWT2 (client FIN)"), "{events:?}");
        assert!(
            !marker.path().exists(),
            "a confirmed flash consumed the session"
        );
        assert!(
            rec.notes.iter().any(|n| n.contains("flash in progress")),
            "{:?}",
            rec.notes
        );
        let shown = report.to_string();
        assert!(shown.contains("Triggered"), "{shown}");
    }

    #[tokio::test]
    async fn flash_refuses_a_bad_image_before_touching_the_network() {
        let img = image(256 * 1024);
        let (fake, cfg, _dir) = setup(&img);
        let marker = SessionMarker::for_config(&cfg);

        let mut wrong = sha256(&img);
        wrong[0] ^= 0x01;
        assert!(matches!(
            flash(&img, &wrong, &cfg, &mut Recorder::default()).await,
            Err(FlashError::Preflight(PreflightError::Sha256 { .. }))
        ));

        let mut sysupgrade = img.clone();
        sysupgrade[..4].copy_from_slice(b"hsqs");
        assert!(matches!(
            flash(
                &sysupgrade,
                &sha256(&sysupgrade),
                &cfg,
                &mut Recorder::default()
            )
            .await,
            Err(FlashError::Preflight(PreflightError::Magic { .. }))
        ));

        let tiny = image(4096);
        assert!(matches!(
            flash(&tiny, &sha256(&tiny), &cfg, &mut Recorder::default()).await,
            Err(FlashError::Preflight(PreflightError::TooSmall { .. }))
        ));

        assert!(fake.events().is_empty(), "no connection was made");
        assert!(
            !marker.path().exists(),
            "nothing was uploaded, no session used"
        );
    }

    #[tokio::test]
    async fn a_unit_that_is_not_listening_leaves_no_session_marker() {
        let img = image(256 * 1024);
        // an address with nothing behind it
        let mut cfg = RecoveryConfig::new(Ipv4Addr::LOCALHOST);
        cfg.server = SocketAddrV4::new(Ipv4Addr::LOCALHOST, dead_port());
        let dir = tempfile::tempdir().expect("state dir");
        cfg.state_dir = Some(dir.path().to_path_buf());
        let marker = SessionMarker::for_config(&cfg);

        assert!(
            flash(&img, &sha256(&img), &cfg, &mut Recorder::default())
                .await
                .is_err()
        );

        assert!(
            !marker.path().exists(),
            "nothing was uploaded, no session spent"
        );
    }

    #[tokio::test]
    async fn flash_reports_a_rejected_upload_and_keeps_the_session_used() {
        let img = image(128 * 1024);
        let (fake, mut cfg, _dir) = setup(&img);
        // the unit expects a different image than the one we send
        let mut other = image(128 * 1024);
        other[4096] ^= 0x5a;
        fake.set_expected_sha256(sha256(&other));
        cfg.trigger = TriggerChoice::Dance;
        let marker = SessionMarker::for_config(&cfg);
        let mut rec = Recorder::default();

        let report = flash(&img, &sha256(&img), &cfg, &mut rec)
            .await
            .expect("no transport failure");
        assert_eq!(
            report.outcome,
            Outcome::NotArmed(PacedVerdict::Invalid {
                pattern: "Firmware Invalid"
            })
        );
        assert!(
            report.triggers.is_empty(),
            "nothing is sent to a unit that refused"
        );
        assert!(report.listening_again.is_none());
        assert!(!fake.flashed());
        let text = std::fs::read_to_string(marker.path()).expect("marker stays");
        assert!(text.contains("UPLOAD-STARTED"), "{text}");
        assert!(!text.contains("ARMED"), "{text}");
        assert!(
            rec.notes.iter().any(|n| n.contains("not armed")),
            "{:?}",
            rec.notes
        );

        // a second upload in the same recovery session is refused locally
        assert!(matches!(
            flash(&img, &sha256(&img), &cfg, &mut Recorder::default()).await,
            Err(FlashError::SessionUsed { .. })
        ));
        assert!(
            fake.events()
                .iter()
                .filter(|e| e.contains("UPLOAD "))
                .count()
                == 1,
            "{:?}",
            fake.events()
        );
    }

    #[tokio::test]
    async fn flash_waits_out_the_window_before_the_trigger() {
        let img = image(128 * 1024);
        let (fake, mut cfg, _dir) = setup(&img);
        // the server holds its session for a while before it listens again
        fake.set_deaf_after_upload(Duration::from_millis(1200));
        cfg.listen_wait = Duration::from_secs(10);

        let report = flash(&img, &sha256(&img), &cfg, &mut Recorder::default())
            .await
            .expect("flash");
        assert_eq!(report.outcome, Outcome::Triggered);
        assert!(
            report.listening_again.expect("listened again") >= Duration::from_millis(1200),
            "{:?}",
            report
        );
        assert!(report.listening_again.unwrap() < Duration::from_secs(4));
        assert!(fake.flashed());
    }

    #[tokio::test]
    async fn ladder_moves_on_when_the_first_shape_does_not_flash() {
        let img = image(128 * 1024);
        let (fake, mut cfg, _dir) = setup(&img);
        // every "GET /bgb.jpg" ends in CLOSING, as a split FIN would
        fake.set_split_fin(true);
        cfg.trigger_watch = Duration::from_millis(600);
        let mut rec = Recorder::default();

        let report = flash(&img, &sha256(&img), &cfg, &mut rec)
            .await
            .expect("flash");
        assert_eq!(report.outcome, Outcome::Triggered);
        assert_eq!(
            report.triggers.iter().map(|t| t.kind).collect::<Vec<_>>(),
            vec![TriggerKind::LastAck, TriggerKind::Dance]
        );
        assert!(report.triggers.iter().all(|t| t.eof));
        assert!(fake.flashed());
        let events = fake.events();
        assert!(
            has(&events, "FIN in its own segment -> FINWT1 -> CLOSING"),
            "{events:?}"
        );
        assert!(has(&events, "SCLOSE via FINWT2 (client FIN)"), "{events:?}");
        assert!(!has(&events, "SCLOSE via LASTACK"), "{events:?}");
        assert!(
            rec.notes.iter().any(|n| n.contains("did not take")),
            "{:?}",
            rec.notes
        );
    }

    #[tokio::test]
    async fn the_upload_connections_own_fin_starts_the_flash_when_the_server_never_listens_again() {
        let img = image(128 * 1024);
        let (fake, mut cfg, _dir) = setup(&img);
        // the server holds its session longer than this run waits for a listener
        fake.set_deaf_after_upload(Duration::from_millis(800));
        cfg.listen_wait = Duration::from_millis(300);
        let mut rec = Recorder::default();

        let report = flash(&img, &sha256(&img), &cfg, &mut rec)
            .await
            .expect("no transport failure");
        assert_eq!(report.outcome, Outcome::Triggered, "{report}");
        assert!(report.listening_again.is_none());
        assert_eq!(
            report.triggers.iter().map(|t| t.kind).collect::<Vec<_>>(),
            vec![TriggerKind::Close]
        );
        assert!(fake.flashed());
        let events = fake.events();
        assert!(has(&events, "SCLOSE via FINWT2 (client FIN)"), "{events:?}");
        assert!(
            SessionMarker::for_config(&cfg)
                .check(*cfg.server.ip())
                .is_ok(),
            "the flash consumed the session"
        );
    }

    #[tokio::test]
    async fn a_single_shape_never_leaves_an_unnoticed_fin_behind() {
        // the operator named one shape: it is the only trigger this run sends
        let img = image(128 * 1024);
        let (fake, mut cfg, _dir) = setup(&img);
        fake.set_deaf_after_upload(Duration::from_millis(800));
        cfg.listen_wait = Duration::from_millis(300);
        cfg.trigger = TriggerChoice::LastAck;
        let marker = SessionMarker::for_config(&cfg);

        let report = flash(&img, &sha256(&img), &cfg, &mut Recorder::default())
            .await
            .expect("no transport failure");
        assert_eq!(report.outcome, Outcome::ArmedNotTriggered, "{report}");
        assert!(report.triggers.is_empty());
        // the upload connection was aborted, not closed: still armed, still listening
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(!fake.flashed(), "{:?}", fake.events());
        let events = fake.events();
        assert!(has(&events, "RST -> SABORT"), "{events:?}");
        assert!(
            std::fs::read_to_string(marker.path())
                .expect("marker")
                .contains("ARMED")
        );
    }

    #[tokio::test]
    async fn an_armed_session_is_finished_without_a_second_upload() {
        // the first run armed the unit but could not send its named trigger
        let img = image(128 * 1024);
        let (fake, mut cfg, _dir) = setup(&img);
        fake.set_deaf_after_upload(Duration::from_millis(800));
        cfg.listen_wait = Duration::from_millis(300);
        cfg.trigger = TriggerChoice::LastAck;
        let first = flash(&img, &sha256(&img), &cfg, &mut Recorder::default())
            .await
            .expect("flash");
        assert_eq!(first.outcome, Outcome::ArmedNotTriggered);
        assert!(!fake.flashed());

        // back once the window has passed: a trigger, nothing else
        cfg.listen_wait = Duration::from_secs(10);
        cfg.trigger = TriggerChoice::Auto;
        let mut rec = Recorder::default();
        let second = trigger_armed(&cfg, &mut rec).await.expect("trigger");
        assert_eq!(second.outcome, Outcome::Triggered);
        assert!(second.upload.is_none(), "nothing was uploaded");
        assert_eq!(second.image_len, 0);
        assert_eq!(second.triggers[0].kind, TriggerKind::LastAck);
        assert!(fake.flashed());
        let uploads = fake
            .events()
            .iter()
            .filter(|e| e.contains("UPLOAD "))
            .count();
        assert_eq!(uploads, 1, "a second upload must never happen");
        // the flash consumed the session
        assert!(
            SessionMarker::for_config(&cfg)
                .check(*cfg.server.ip())
                .is_ok()
        );
    }

    #[tokio::test]
    async fn a_trigger_needs_an_armed_marker() {
        let img = image(64 * 1024);
        let (fake, cfg, _dir) = setup(&img);
        let marker = SessionMarker::for_config(&cfg);

        // no session at all: nothing to trigger
        let err = trigger_armed(&cfg, &mut Recorder::default())
            .await
            .expect_err("no marker");
        assert!(matches!(err, FlashError::NothingArmed { .. }), "{err}");

        // an upload that did not get as far as ARMED is no triggerable session
        marker
            .write("UPLOAD-STARTED 2026-12-18T13:22:33Z")
            .expect("marker");
        let err = trigger_armed(&cfg, &mut Recorder::default())
            .await
            .expect_err("marker says started only");
        assert!(matches!(err, FlashError::SessionUsed { .. }), "{err}");

        assert!(fake.events().is_empty(), "{:?}", fake.events());
        assert!(!fake.flashed());
    }

    #[test]
    fn marker_armed_tells_the_three_states_apart() {
        let dir = tempfile::tempdir().expect("state dir");
        let cfg = RecoveryConfig {
            state_dir: Some(dir.path().to_path_buf()),
            ..RecoveryConfig::new(Ipv4Addr::new(192, 0, 2, 50))
        };
        let marker = SessionMarker::for_config(&cfg);
        let server = Ipv4Addr::new(192, 0, 2, 50);

        assert!(matches!(
            marker.armed(server),
            Err(FlashError::NothingArmed { server: at }) if at == server
        ));
        marker.write("UPLOAD-STARTED x").expect("marker");
        assert!(matches!(
            marker.armed(server),
            Err(FlashError::SessionUsed { since, .. }) if since.contains("UPLOAD-STARTED")
        ));
        marker.write("ARMED x").expect("marker");
        assert!(marker.armed(server).is_ok());
    }

    /// A setup wanting everything, for the link tests.
    fn link_setup(neigh_mac: Option<&str>) -> LinkSetup {
        LinkSetup {
            iface: String::from("wlan9"),
            client_ip: Ipv4Addr::new(192, 0, 2, 10),
            server: Ipv4Addr::new(192, 0, 2, 50),
            neigh_mac: neigh_mac.map(String::from),
        }
    }

    fn joined(cmds: &[Vec<String>]) -> Vec<String> {
        cmds.iter().map(|cmd| cmd.join(" ")).collect()
    }

    fn entry(lladdr: Option<&str>, kind: NeighborKind) -> NeighborEntry {
        NeighborEntry {
            lladdr: lladdr.map(String::from),
            kind,
        }
    }

    #[test]
    fn link_setup_touches_only_its_own_address_and_host_route() {
        let link = link_setup(Some("02:00:00:00:00:01"));
        // A link that carries none of it: everything is added.
        let plan = link.plan(&LinkBefore::EMPTY);
        assert_eq!(
            joined(&plan.apply_cmds()),
            vec![
                "ip link set wlan9 up",
                "ip addr add 192.0.2.10/32 dev wlan9",
                "ip route add 192.0.2.50/32 dev wlan9 src 192.0.2.10",
                "ip neigh replace 192.0.2.50 lladdr 02:00:00:00:00:01 dev wlan9 nud permanent",
            ]
        );
        // ... and exactly that comes off again.
        assert_eq!(
            joined(&plan.undo_cmds()),
            vec![
                "ip neigh del 192.0.2.50 dev wlan9",
                "ip route del 192.0.2.50/32 dev wlan9",
                "ip addr del 192.0.2.10/32 dev wlan9",
            ]
        );
        // no neighbor entry, no neighbor command; the interface stays up
        let bare = link_setup(None).plan(&LinkBefore::EMPTY);
        assert_eq!(bare.apply_cmds().len(), 3);
        assert_eq!(bare.undo_cmds().len(), 2);
        assert!(
            !bare
                .undo_cmds()
                .iter()
                .any(|c| c.contains(&"link".to_owned()))
        );
        let all = plan
            .apply_cmds()
            .into_iter()
            .chain(plan.undo_cmds())
            .chain(bare.undo_cmds());
        for cmd in all {
            assert_eq!(cmd[0], "ip");
            assert!(cmd.contains(&"wlan9".to_owned()), "{cmd:?}");
            // never a default route, never the server's own address removed
            assert!(!cmd.contains(&"default".to_owned()), "{cmd:?}");
        }
    }

    #[test]
    fn what_the_run_finds_in_place_is_neither_added_nor_taken_off() {
        let link = link_setup(None);
        // The must-flag rows: the address, the route or both belong to
        // someone else. A setup failure or the end of the run must not
        // remove them.
        let both = link.plan(&LinkBefore {
            addr_present: true,
            route_present: true,
            neigh: None,
        });
        assert_eq!(joined(&both.apply_cmds()), vec!["ip link set wlan9 up"]);
        assert!(both.undo_cmds().is_empty(), "{both:?}");

        let address = link.plan(&LinkBefore {
            addr_present: true,
            route_present: false,
            neigh: None,
        });
        assert_eq!(
            joined(&address.apply_cmds()),
            vec![
                "ip link set wlan9 up",
                "ip route add 192.0.2.50/32 dev wlan9 src 192.0.2.10",
            ]
        );
        assert_eq!(
            joined(&address.undo_cmds()),
            vec!["ip route del 192.0.2.50/32 dev wlan9"]
        );

        let route = link.plan(&LinkBefore {
            addr_present: false,
            route_present: true,
            neigh: None,
        });
        assert_eq!(
            joined(&route.undo_cmds()),
            vec!["ip addr del 192.0.2.10/32 dev wlan9"]
        );
    }

    #[test]
    fn another_neighbor_entry_is_put_back_as_it_was() {
        let link = link_setup(Some("02:00:00:00:00:01"));
        // the address and the route are in place, so the undo list below
        // is the neighbor entry's alone
        let in_place = |neigh| LinkBefore {
            addr_present: true,
            route_present: true,
            neigh,
        };
        let undo = |neigh| joined(&link.plan(&in_place(neigh)).undo_cmds());
        // every row replaces the entry for the run ...
        let replaced = |neigh| {
            link.plan(&in_place(Some(neigh)))
                .apply_cmds()
                .last()
                .map(|cmd| cmd.join(" "))
        };
        for neigh in [
            entry(Some("02:00:00:00:00:02"), NeighborKind::Learned),
            entry(Some("02:00:00:00:00:03"), NeighborKind::Permanent),
            entry(None, NeighborKind::Noarp),
            entry(None, NeighborKind::Unresolved),
        ] {
            assert_eq!(
                replaced(neigh.clone()).as_deref(),
                Some(
                    "ip neigh replace 192.0.2.50 lladdr 02:00:00:00:00:01 dev wlan9 nud permanent"
                )
            );
        }
        // ... and leaves the table as it found it:
        // learned from the wire: back as an idle cache entry
        assert_eq!(
            undo(Some(entry(
                Some("02:00:00:00:00:02"),
                NeighborKind::Learned
            ))),
            vec!["ip neigh replace 192.0.2.50 lladdr 02:00:00:00:00:02 dev wlan9 nud stale"]
        );
        // written by hand: back by hand
        assert_eq!(
            undo(Some(entry(
                Some("02:00:00:00:00:03"),
                NeighborKind::Permanent
            ))),
            vec!["ip neigh replace 192.0.2.50 lladdr 02:00:00:00:00:03 dev wlan9 nud permanent"]
        );
        // never resolved: back as that
        assert_eq!(
            undo(Some(entry(None, NeighborKind::Noarp))),
            vec!["ip neigh replace 192.0.2.50 dev wlan9 nud noarp"]
        );
        // pending or failed: nothing to put back, the kernel resolves again
        assert_eq!(
            undo(Some(entry(None, NeighborKind::Unresolved))),
            vec!["ip neigh del 192.0.2.50 dev wlan9"]
        );
        // no entry at all: the one this run made is removed
        assert_eq!(undo(None), vec!["ip neigh del 192.0.2.50 dev wlan9"]);
    }

    #[test]
    fn the_wanted_neighbor_entry_is_left_alone() {
        let link = link_setup(Some("02:00:00:00:00:01"));
        let plan = link.plan(&LinkBefore {
            neigh: Some(entry(Some("02:00:00:00:00:01"), NeighborKind::Permanent)),
            ..LinkBefore::EMPTY
        });
        for cmd in plan.apply_cmds().iter().chain(&plan.undo_cmds()) {
            assert!(!cmd.contains(&"neigh".to_owned()), "{cmd:?}");
        }
    }

    #[test]
    fn neighbor_lines_are_read_or_refused() {
        // The shapes `ip neigh show` prints (iproute2 6.1), with the
        // trailing space it leaves.
        let read = |line: &str| NeighborEntry::parse(line).expect("read");
        assert_eq!(
            read("192.0.2.50 lladdr 02:00:00:00:00:02 REACHABLE "),
            entry(Some("02:00:00:00:00:02"), NeighborKind::Learned)
        );
        assert_eq!(
            read("192.0.2.50 dev wlan9 lladdr 02:00:00:00:00:02  used 7/7/6probes 1 STALE "),
            entry(Some("02:00:00:00:00:02"), NeighborKind::Learned)
        );
        assert_eq!(
            read("192.0.2.50 lladdr 02:00:00:00:00:03 PERMANENT "),
            entry(Some("02:00:00:00:00:03"), NeighborKind::Permanent)
        );
        assert_eq!(
            read("192.0.2.50 lladdr 02:00:00:00:00:04 NOARP "),
            entry(Some("02:00:00:00:00:04"), NeighborKind::Noarp)
        );
        assert_eq!(
            read("192.0.2.50 dev wlan9 FAILED "),
            entry(None, NeighborKind::Unresolved)
        );
        // A line that is not understood is refused, never guessed at.
        let refused = NeighborEntry::parse("192.0.2.50 lladdr 02:00:00:00:00:02 SOMEDAY ");
        assert!(refused.is_err(), "{refused:?}");
        assert!(NeighborEntry::parse("").is_err());
    }

    #[tokio::test]
    async fn a_failed_setup_takes_off_only_what_it_had_put_on() {
        let plan = link_setup(Some("02:00:00:00:00:01")).plan(&LinkBefore::EMPTY);
        let mut ran: Vec<String> = Vec::new();
        let mut undo = Vec::new();
        let outcome = run_steps(
            &plan,
            |cmd| {
                let text = cmd.join(" ");
                ran.push(text.clone());
                Box::pin(async move {
                    match text.as_str() {
                        "ip route add 192.0.2.50/32 dev wlan9 src 192.0.2.10" => {
                            Err(FlashError::Io {
                                op: text,
                                source: io::Error::other("exit 2: RTNETLINK answers: File exists"),
                            })
                        }
                        _ => Ok(()),
                    }
                })
            },
            &mut undo,
        )
        .await;
        assert!(outcome.is_err());
        // the steps before the failing one, in reverse, and nothing else:
        // no neighbor was ever replaced, so none is touched
        assert_eq!(
            ran,
            vec![
                "ip link set wlan9 up",
                "ip addr add 192.0.2.10/32 dev wlan9",
                "ip route add 192.0.2.50/32 dev wlan9 src 192.0.2.10",
                "ip addr del 192.0.2.10/32 dev wlan9",
            ]
        );
        assert!(undo.is_empty(), "{undo:?}");

        // A run that succeeds keeps exactly its own undo commands.
        let mut ran: Vec<String> = Vec::new();
        let mut undo = Vec::new();
        run_steps(
            &plan,
            |cmd| {
                ran.push(cmd.join(" "));
                Box::pin(async { Ok(()) })
            },
            &mut undo,
        )
        .await
        .expect("all steps");
        assert_eq!(ran.len(), 4);
        let lease = LinkLease {
            undo,
            adopted: Vec::new(),
        };
        assert_eq!(
            lease
                .undo_cmds()
                .iter()
                .map(|cmd| cmd.join(" "))
                .collect::<Vec<_>>(),
            vec![
                "ip neigh del 192.0.2.50 dev wlan9",
                "ip route del 192.0.2.50/32 dev wlan9",
                "ip addr del 192.0.2.10/32 dev wlan9",
            ]
        );
    }

    /// The real `ip(8)`, against what the command strings above only
    /// promise. Ignored by default: it needs root, and an interface named
    /// in `CONWRT_LINK_IFACE` whose name starts with `conwrt-test-` —
    /// which nobody has outside a throwaway network namespace:
    ///
    /// ```sh
    /// ip netns add conwrt-link
    /// ip netns exec conwrt-link ip link add conwrt-test-0 type dummy
    /// ip netns exec conwrt-link cargo test -p conwrt-local-std real_ip -- --ignored
    /// ip netns del conwrt-link
    /// ```
    #[tokio::test]
    #[ignore = "needs root and a throwaway interface (see the test)"]
    async fn real_ip_leaves_the_link_as_it_found_it() {
        let Ok(iface) = std::env::var("CONWRT_LINK_IFACE") else {
            return;
        };
        assert!(iface.starts_with("conwrt-test-"), "refusing {iface:?}");
        async fn ip(args: &[&str]) {
            let argv: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
            run_cmd(&argv)
                .await
                .unwrap_or_else(|e| panic!("{}: {e}", argv.join(" ")));
        }
        let mut setup = link_setup(Some("02:00:00:00:00:01"));
        setup.iface = iface.clone();
        let wanted = entry(Some("02:00:00:00:00:01"), NeighborKind::Permanent);
        let addressed = LinkBefore {
            addr_present: true,
            route_present: true,
            neigh: None,
        };

        // 1. a link with nothing of it on: everything is this run's.
        let lease = setup.apply().await.expect("apply");
        assert!(lease.adopted.is_empty(), "{:?}", lease.adopted);
        assert_eq!(
            setup.probe().await.expect("probe"),
            LinkBefore {
                neigh: Some(wanted.clone()),
                ..addressed
            }
        );
        for (cmd, outcome) in lease.teardown().await {
            outcome.unwrap_or_else(|e| panic!("{}: {e}", cmd.join(" ")));
        }
        assert_eq!(setup.probe().await.expect("probe"), LinkBefore::EMPTY);

        // 2. addressing that was put there by hand: used, never removed.
        ip(&["ip", "addr", "add", "192.0.2.10/32", "dev", &iface]).await;
        ip(&[
            "ip",
            "route",
            "add",
            "192.0.2.50/32",
            "dev",
            &iface,
            "src",
            "192.0.2.10",
        ])
        .await;
        ip(&[
            "ip",
            "neigh",
            "replace",
            "192.0.2.50",
            "lladdr",
            "02:00:00:00:00:01",
            "dev",
            &iface,
            "nud",
            "permanent",
        ])
        .await;
        let lease = setup.apply().await.expect("apply");
        assert!(lease.undo_cmds().is_empty(), "{:?}", lease.adopted);
        assert_eq!(lease.adopted.len(), 3, "{:?}", lease.adopted);
        assert!(lease.teardown().await.is_empty());
        assert_eq!(
            setup.probe().await.expect("probe"),
            LinkBefore {
                neigh: Some(wanted.clone()),
                ..addressed
            }
        );

        // 3. another entry written by hand: replaced for the run, back as
        // it was afterwards. The NOARP row is the one that found the
        // probe reading too little: `ip neigh show` hides such entries
        // unless it is asked for `nud all`.
        for (mac, kind, state) in [
            ("02:00:00:00:00:03", NeighborKind::Permanent, "permanent"),
            ("02:00:00:00:00:04", NeighborKind::Noarp, "noarp"),
        ] {
            ip(&[
                "ip",
                "neigh",
                "replace",
                "192.0.2.50",
                "lladdr",
                mac,
                "dev",
                &iface,
                "nud",
                state,
            ])
            .await;
            let lease = setup.apply().await.expect("apply");
            assert_eq!(
                setup.probe().await.expect("probe").neigh,
                Some(wanted.clone()),
                "this run's entry while the run lasts"
            );
            for (cmd, outcome) in lease.teardown().await {
                outcome.unwrap_or_else(|e| panic!("{}: {e}", cmd.join(" ")));
            }
            assert_eq!(
                setup.probe().await.expect("probe").neigh,
                Some(entry(Some(mac), kind)),
                "the hand-written entry afterwards"
            );
            ip(&["ip", "neigh", "del", "192.0.2.50", "dev", &iface]).await;
        }
        ip(&["ip", "route", "del", "192.0.2.50/32", "dev", &iface]).await;
        ip(&["ip", "addr", "del", "192.0.2.10/32", "dev", &iface]).await;

        // 4. a setup that fails part-way takes off what it had put on.
        let mut bad = link_setup(Some("not-a-link-layer-address"));
        bad.iface = iface.clone();
        let refused = bad.apply().await.expect_err("not a link-layer address");
        assert!(refused.to_string().contains("neigh"), "{refused}");
        assert_eq!(bad.probe().await.expect("probe"), LinkBefore::EMPTY);
    }

    #[test]
    fn trigger_request_is_the_declared_path_in_one_line() {
        assert_eq!(
            TRIGGER_GET,
            format!("GET {TRIGGER_PATH} HTTP/1.0\r\n\r\n").as_bytes()
        );
        assert_eq!(DANCE_GET, b"GET / HTTP/1.0\r\n\r\n");
    }
}
