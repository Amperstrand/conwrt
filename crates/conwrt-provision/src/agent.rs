//! The device-side client core: fetch → verify → open → apply →
//! checks → (cancel the deadman) → ack → state. Transport-agnostic:
//! the caller supplies the transport (HTTP in production, a directory
//! in tests), everything else is plain functions over bytes and files.
//!
//! Fail-closed: nothing is applied unsigned, an epoch that is not
//! strictly newer than the applied one is a healthy `NoChange`, and a
//! failed check makes the ack say so — never a silent success. A
//! deadman-armed payload is only a success once its cancel handshake
//! is confirmed by the device (an unconfirmed cancel is a pending
//! revert, never a success — the same contract as the SSH executor).

use std::fs;
use std::io::Write;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::envelope::{Envelope, EnvelopeError, Payload, PayloadCheck};
use crate::keys::{KeyError, clean_mac, hex, parse_key32};

/// Connect timeout for one HTTP round trip.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Read/write timeout for one individual socket operation.
const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// TOTAL wall-clock budget for one HTTP round trip. Per-read timeouts
/// alone cannot bound a slow-dripping server (a byte per window keeps
/// every individual read inside its timeout while the round trip never
/// ends) — the loop below checks elapsed time against this budget.
const TOTAL_TIMEOUT: Duration = Duration::from_secs(60);

/// Why a fetch or ack could not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// TCP connect/write/read failure or timeout.
    Io(String),
    /// A non-200 status line.
    Status(u16),
    /// The response could not be parsed.
    Parse(String),
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(s) => write!(f, "transport failed: {s}"),
            Self::Status(code) => write!(f, "unexpected HTTP status {code}"),
            Self::Parse(s) => write!(f, "unparseable response: {s}"),
        }
    }
}

impl std::error::Error for TransportError {}

/// How one cycle ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The payload applied, every check passed, and any deadman was
    /// confirmed cancelled.
    Applied {
        /// The epoch that was applied.
        epoch: u64,
        /// How many verification checks passed.
        checks_passed: usize,
    },
    /// Checks ran and named failures, or the deadman cancel was not
    /// confirmed (a pending revert): the epoch did NOT complete.
    CheckFailures {
        /// The epoch that was attempted.
        epoch: u64,
        /// The descriptions of the checks that failed (or the cancel).
        failed: Vec<String>,
    },
    /// Already at this epoch or newer: nothing to do.
    NoChange {
        /// The epoch the server offered.
        epoch: u64,
        /// The epoch the agent has applied.
        applied: u64,
    },
    /// The envelope was fetched but refused (nothing ran).
    Refused(EnvelopeError),
    /// A retriable ack was delivered this cycle (the apply itself had
    /// already succeeded on an earlier one).
    AckRecovered {
        /// The epoch whose ack finally landed.
        epoch: u64,
    },
    /// A deadman window from an earlier apply is still armed: applying
    /// now would cancel a pending rollback and snapshot the modified
    /// state. Nothing ran; the next cycle (after the window fires or is
    /// cancelled) re-offers the same epoch.
    RollbackPending {
        /// The epoch the server offered (not applied).
        epoch: u64,
    },
}

/// The agent's persisted state: the last epoch it applied, with the
/// envelope digest it came from, and an ack that was applied-and-verified
/// but not yet acknowledged server-side (retried on later cycles).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AgentState {
    /// The epoch of the last applied payload.
    pub applied_epoch: u64,
    /// SHA-256 of the last applied envelope, hex.
    pub envelope_digest: String,
    /// When the last ack was sent, unix seconds.
    pub last_ack_unix: u64,
    /// An applied-and-verified ack that could not be delivered: sent
    /// on the next cycle instead of re-running the payload.
    pub pending_ack: Option<Ack>,
}

impl AgentState {
    /// Fresh state for a device that has applied nothing.
    #[must_use]
    pub fn fresh() -> Self {
        Self::default()
    }
}

/// The ack the device posts after a cycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ack {
    /// The device, mac12.
    pub device: String,
    /// The epoch the ack is about.
    pub epoch: u64,
    /// Per-check results, in payload order.
    pub checks: Vec<AckCheck>,
    /// Whether the payload script itself ran without error.
    pub applied: bool,
    /// Whether the deadman cancel was confirmed (only meaningful when
    /// the payload armed one; an unconfirmed cancel is a pending
    /// revert, not a success).
    #[serde(default)]
    pub deadman_cancelled: bool,
    /// When the ack was sent, unix seconds.
    pub sent_unix: u64,
}

/// One check result in an ack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckCheck {
    /// What the check proves (copied from the payload).
    pub description: String,
    /// Exit 0?
    pub pass: bool,
}

/// What the agent needs to run.
#[derive(Debug, Clone)]
pub struct Agent {
    /// This device's mac12 — the envelope must name it.
    pub mac12: String,
    /// The AEAD key, raw.
    pub device_key: [u8; 32],
    /// The fleet public key, raw.
    pub fleet_pub: [u8; 32],
    /// The deadman state root this agent interacts with. The production
    /// default matches the payload scripts' baked path
    /// (`/tmp/conwrt-deadman`); tests point it at an isolated scratch
    /// root so parallel cycles never see another test's arming.
    pub deadman_root: PathBuf,
}

/// Load the agent's keypair from its config files.
pub fn load_agent(
    mac: &str,
    device_key_path: &Path,
    fleet_pub_path: &Path,
) -> Result<Agent, KeyError> {
    let mac12 = clean_mac(mac);
    if !crate::keys::mac_is_valid(&mac12) {
        return Err(KeyError::Mac(mac.to_string()));
    }
    let key_text = fs::read_to_string(device_key_path)
        .map_err(|_| KeyError::KeyFile(device_key_path.display().to_string()))?;
    let device_key = parse_key32(key_text.trim())?;
    let pub_text = fs::read_to_string(fleet_pub_path)
        .map_err(|_| KeyError::KeyFile(fleet_pub_path.display().to_string()))?;
    let fleet_pub = parse_key32(pub_text.trim())?;
    Ok(Agent {
        mac12,
        device_key,
        fleet_pub,
        deadman_root: PathBuf::from(conwrt_core::plan::DEADMAN_DIR),
    })
}

/// Read the state file. Absent = a first run (fresh state); present but
/// unreadable or malformed is an ERROR, not fresh state — silently
/// treating corruption as epoch 0 would re-apply older desired state.
pub fn load_state(path: &Path) -> Result<AgentState, String> {
    match fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(AgentState::fresh()),
        Err(e) => Err(format!("{}: {e}", path.display())),
        Ok(text) => serde_json::from_str(&text).map_err(|e| {
            format!(
                "{}: malformed agent state ({e}) — refusing to treat it as fresh; \
                     inspect or delete it deliberately",
                path.display()
            )
        }),
    }
}

/// Persist the state file atomically: a temp file in the same
/// directory, then rename — a crash mid-write can never truncate the
/// previous applied epoch away.
pub fn save_state(path: &Path, state: &AgentState) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    // a pid-unique temp: two agents sharing a state file can never
    // fight over one temp, and any interrupted save's leftovers are
    // inert garbage (the rename is the commitment)
    let temp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&temp);
    let bytes = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    write_private(&temp, &bytes).map_err(|e| format!("{}: {e}", temp.display()))?;
    fs::rename(&temp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(())
}

/// Write `bytes` to a NEW file with mode 0600 (created before any data
/// is written — the payload's plaintext is never briefly world-readable
/// under a default umask, and a pre-existing file is an error, not
/// something to overwrite).
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    fn create(path: &Path) -> std::io::Result<std::fs::File> {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        options.open(path)
    }
    #[cfg(not(unix))]
    fn create(path: &Path) -> std::io::Result<std::fs::File> {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
    }
    let mut file = create(path)?;
    file.write_all(bytes)
}

/// Verify and open an envelope for this agent, checking the epoch
/// against the applied state. On success the payload is ready to apply.
pub fn accept(
    agent: &Agent,
    state: &AgentState,
    envelope_bytes: &[u8],
) -> Result<Payload, EnvelopeError> {
    let envelope: Envelope = serde_json::from_slice(envelope_bytes)
        .map_err(|e| EnvelopeError::Payload(e.to_string()))?;
    let payload = envelope.open(&agent.mac12, &agent.device_key, &agent.fleet_pub)?;
    if payload.epoch <= state.applied_epoch {
        return Err(EnvelopeError::Stale {
            envelope: payload.epoch,
            applied: state.applied_epoch,
        });
    }
    Ok(payload)
}

/// Apply a payload: run the script through `sh -s` with the script on
/// stdin — the SAME invocation shape the SSH executor uses, which the
/// deadman's revert script verifies before killing a runaway apply
/// (`^sh -s`, Codex #597's process-ownership guard). No file is staged:
/// the plaintext never touches disk. The payload's artifact fetches
/// reference `CONWRT_PROVISION_SERVER` (the transport's base URL), so
/// they resolve to the SAME server that delivered the envelope.
pub fn apply_payload(
    _agent: &Agent,
    payload: &Payload,
    server_base: &str,
) -> (bool, Vec<AckCheck>) {
    use std::io::Write as _;
    let script_ok = (|| -> Option<bool> {
        let mut child = Command::new("sh")
            .arg("-s")
            .env("CONWRT_PROVISION_SERVER", server_base)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| eprintln!("conwrt-provision: cannot run the script: {e}"))
            .ok()?;
        {
            let mut stdin = child.stdin.take().expect("piped stdin");
            let _ = stdin.write_all(payload.script.as_bytes());
        }
        Some(child.wait().is_ok_and(|status| status.success()))
    })()
    .unwrap_or(false);
    let checks = payload
        .checks
        .iter()
        .map(
            |PayloadCheck {
                 description,
                 command,
             }| AckCheck {
                description: description.clone(),
                pass: script_ok
                    && Command::new("sh")
                        .arg("-c")
                        .arg(command)
                        .status()
                        .is_ok_and(|status| status.success()),
            },
        )
        .collect();
    (script_ok, checks)
}

/// Is the device BUSY with a deadman lifecycle — a live window (the
/// `armed` atom exists) or a rollback still in flight? While either
/// holds, a new apply must not run: re-arming would cancel a pending
/// rollback and snapshot the already-modified state (the revert would
/// restore the failure, not the original), and applying DURING a
/// rollback races the restore.
///
/// The revert script removes `armed` as its very first step and writes
/// `fired` right after; `done` lands when the restore is complete. So:
/// busy = `armed` exists, OR (`fired` exists AND `done` does not).
/// Payloads sealed before the `done` marker existed cannot write it —
/// for those, a `fired` older than [`REVERT_GRACE_SECS`] counts as
/// finished (a revert's work is seconds; a wedged one is an operator
/// matter, and blocking the agent forever is the worse failure).
pub fn deadman_busy(agent: &Agent) -> bool {
    let current = &agent.deadman_root.join("current");
    if current.join("armed").exists() {
        return true;
    }
    if current.join("done").exists() {
        return false;
    }
    match current.join("fired").metadata().and_then(|m| m.modified()) {
        Ok(fired_at) => {
            let age = std::time::SystemTime::now()
                .duration_since(fired_at)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            age < REVERT_GRACE_SECS
        }
        Err(_) => false,
    }
}

/// How long a `fired` marker without `done` still counts as busy (the
/// old-payload compatibility bound; a revert's own work is seconds).
pub const REVERT_GRACE_SECS: u64 = 120;

/// Cancel an armed deadman: the atomic handshake. `true` only when the
/// device CONFIRMED the cancel (`deadman-cancelled` echoed — the mv
/// won, or the cancel already existed in this generation); an armed
/// window that already started rolling back fails here.
pub fn cancel_deadman(agent: &Agent) -> bool {
    // the same atomic handshake, rendered against this agent's root
    let command = format!(
        "(mv {}/current/armed {}/current/cancel 2>/dev/null \
         || [ -e {}/current/cancel ]) && echo deadman-cancelled",
        agent.deadman_root.display(),
        agent.deadman_root.display(),
        agent.deadman_root.display()
    );
    let output = Command::new("sh").arg("-c").arg(command).output();
    matches!(&output, Ok(out) if out.status.success() && String::from_utf8_lossy(&out.stdout).contains("deadman-cancelled"))
}

/// Run one full cycle against a transport. Reads and writes the state
/// at `state_path`; a pending ack from an earlier cycle is retried
/// BEFORE anything else (the payload already ran — re-running it is
/// exactly what the pending flag exists to avoid).
pub fn run_cycle(
    agent: &Agent,
    state_path: &Path,
    transport: &mut dyn Transport,
) -> Result<Outcome, CycleError> {
    let mut state = load_state(state_path).map_err(CycleError::State)?;

    // 1. deliver any pending ack first (a still-failing ack is not an
    // error to the cycle: the next cycle retries it)
    let mut recovered_ack: Option<u64> = None;
    if let Some(pending) = state.pending_ack.clone()
        && transport.send_ack(&agent.mac12, &pending).is_ok()
    {
        recovered_ack = Some(pending.epoch);
        state.pending_ack = None;
        state.last_ack_unix = now_unix();
        save_state(state_path, &state).map_err(CycleError::State)?;
    }

    // 2. fetch, verify, open
    let fetched = transport
        .fetch_envelope(&agent.mac12)
        .map_err(CycleError::Transport)?;
    let payload = match accept(agent, &state, &fetched) {
        Ok(payload) => payload,
        Err(EnvelopeError::Stale { envelope, applied }) => {
            return Ok(match recovered_ack {
                // nothing new to apply, but an earlier ack finally
                // landed: say so instead of a bare no-op
                Some(epoch) => Outcome::AckRecovered { epoch },
                None => Outcome::NoChange {
                    epoch: envelope,
                    applied,
                },
            });
        }
        Err(e) => return Ok(Outcome::Refused(e)),
    };

    // 3. a live deadman window or an in-flight rollback owns the
    // device: applying ANYTHING now races the revert — a non-deadman
    // payload that touches a snapshotted config could pass its checks
    // and be persisted, only for the outstanding rollback to overwrite
    // it (the device would sit divergent from its recorded state).
    // Wait for the window to fire or be cancelled, or the revert to
    // finish, first.
    if deadman_busy(agent) {
        return Ok(Outcome::RollbackPending {
            epoch: payload.epoch,
        });
    }

    // 4. apply + checks
    let server_base = transport.base_url();
    let (applied, checks) = apply_payload(agent, &payload, &server_base);
    let all_passed = checks.iter().all(|check| check.pass);

    // 5. the deadman cancel — ONLY after the management path is proven
    // through the POST-apply state (AGENTS reachability gate): the
    // checks read uci values, so a network change that severed the
    // provisioning path can still pass them; cancelling recovery then
    // would strand the device. The probe is a fresh fetch through the
    // new state — failure leaves the deadman armed to revert.
    let deadman_cancelled = if applied && all_passed && payload.deadman {
        let path_verified = transport.fetch_envelope(&agent.mac12).is_ok();
        if path_verified {
            cancel_deadman(agent)
        } else {
            eprintln!(
                "conwrt-provision: the management path did not verify after apply — \
                 recovery stays armed"
            );
            false
        }
    } else {
        !payload.deadman
    };
    let mut failed: Vec<String> = checks
        .iter()
        .filter(|check| !check.pass)
        .map(|check| check.description.clone())
        .collect();
    if applied && all_passed && payload.deadman && !deadman_cancelled {
        failed.push(
            "the management path did not verify or the cancel was not confirmed — \
             recovery stays armed"
                .into(),
        );
    }

    let complete = applied && all_passed && deadman_cancelled;
    let checks_passed = checks.len();
    let ack = Ack {
        device: agent.mac12.clone(),
        epoch: payload.epoch,
        checks,
        applied,
        deadman_cancelled,
        sent_unix: now_unix(),
    };

    // 6. persist the epoch with the ack as PENDING (state first: if
    // the ack POST dies, the epoch must still be recorded so the
    // payload never re-runs; the ack is retried by step 1)
    if complete {
        state.applied_epoch = payload.epoch;
        state.envelope_digest = hex(&sha256(&fetched));
        state.pending_ack = Some(ack.clone());
    }
    save_state(state_path, &state).map_err(CycleError::State)?;

    // 7. send the ack (clearing the pending flag on success)
    if transport.send_ack(&agent.mac12, &ack).is_ok() && complete {
        if let Ok(mut next) = load_state(state_path) {
            if next.pending_ack.as_ref() == Some(&ack) {
                next.pending_ack = None;
                next.last_ack_unix = ack.sent_unix;
                save_state(state_path, &next).map_err(CycleError::State)?;
            }
        }
    }

    if complete {
        Ok(Outcome::Applied {
            epoch: payload.epoch,
            checks_passed,
        })
    } else if failed.is_empty() {
        // the script itself failed
        Ok(Outcome::CheckFailures {
            epoch: payload.epoch,
            failed: vec!["the apply script failed".into()],
        })
    } else {
        Ok(Outcome::CheckFailures {
            epoch: payload.epoch,
            failed,
        })
    }
}

/// Why a cycle could not complete at all (transport, state I/O or a
/// corrupt state — refusals are healthy `Outcome::Refused`, not this).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CycleError {
    /// Fetch/ack transport failure.
    Transport(TransportError),
    /// The state file could not be read or written (a malformed state
    /// is a hard stop: treating it as fresh would re-apply old state).
    State(String),
}

impl std::fmt::Display for CycleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "{e}"),
            Self::State(s) => write!(f, "agent state: {s}"),
        }
    }
}

impl std::error::Error for CycleError {}

/// The transport the agent talks to.
pub trait Transport {
    /// Fetch this device's envelope bytes (404 → `Status`).
    fn fetch_envelope(&mut self, mac12: &str) -> Result<Vec<u8>, TransportError>;
    /// Post the ack.
    fn send_ack(&mut self, mac12: &str, ack: &Ack) -> Result<(), TransportError>;
    /// The server's base URL (`scheme://host:port` — HTTP today). The
    /// apply script uses it to fetch the payload's artifacts from the
    /// SAME server that delivered the envelope.
    fn base_url(&self) -> String;
}

impl Transport for HttpTransport {
    fn base_url(&self) -> String {
        format!("http://{}", self.server)
    }

    fn fetch_envelope(&mut self, mac12: &str) -> Result<Vec<u8>, TransportError> {
        let path = format!("/device/{mac12}/envelope");
        let response = self.round_trip("GET", &path, None)?;
        match response.status {
            200 => Ok(response.body),
            404 => Err(TransportError::Status(404)),
            other => Err(TransportError::Status(other)),
        }
    }

    fn send_ack(&mut self, mac12: &str, ack: &Ack) -> Result<(), TransportError> {
        let path = format!("/device/{mac12}/ack");
        let body = serde_json::to_vec(ack).expect("ack serializes");
        let response = self.round_trip("POST", &path, Some(&body))?;
        match response.status {
            200 | 204 => Ok(()),
            other => Err(TransportError::Status(other)),
        }
    }
}

/// Minimal HTTP/1.1 client over `std::net` — no TLS: the signature is
/// the authenticity layer, the AEAD the confidentiality layer, and the
/// provisioning VLAN is isolated (see docs/PROVISION-V1.md). Every
/// connect/read/write is bounded: a stalling server is a transport
/// error the poll loop recovers from, never a stuck agent.
#[derive(Debug, Clone)]
pub struct HttpTransport {
    server: SocketAddr,
}

impl HttpTransport {
    /// The server to talk to.
    pub fn new(server: SocketAddr) -> Self {
        Self { server }
    }

    fn round_trip(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, TransportError> {
        let mut stream = TcpStream::connect_timeout(&self.server, CONNECT_TIMEOUT)
            .map_err(|e| TransportError::Io(format!("connect {}: {e}", self.server)))?;
        stream
            .set_read_timeout(Some(IO_TIMEOUT))
            .map_err(|e| TransportError::Io(e.to_string()))?;
        stream
            .set_write_timeout(Some(IO_TIMEOUT))
            .map_err(|e| TransportError::Io(e.to_string()))?;
        use std::io::{Read, Write};
        let mut request =
            format!("{method} {path} HTTP/1.1\r\nHost: conwrt-provision\r\nConnection: close\r\n");
        if let Some(body) = body {
            request.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .and_then(|_| match body {
                Some(body) => stream.write_all(body),
                None => Ok(()),
            })
            .map_err(|e| TransportError::Io(e.to_string()))?;
        let started = std::time::Instant::now();
        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            if started.elapsed() > TOTAL_TIMEOUT {
                return Err(TransportError::Io(format!(
                    "the response exceeded the {TOTAL_TIMEOUT:?} budget (a slow-dripping server)"
                )));
            }
            let read = stream
                .read(&mut chunk)
                .map_err(|e| TransportError::Io(e.to_string()))?;
            if read == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..read]);
        }
        HttpResponse::parse(&raw)
    }
}

/// A parsed HTTP response (status + body).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// The numeric status.
    pub status: u16,
    /// The body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    fn parse(raw: &[u8]) -> Result<Self, TransportError> {
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| TransportError::Parse("no header terminator".into()))?;
        let head = String::from_utf8_lossy(&raw[..split]).to_string();
        let body = raw[split + 4..].to_vec();
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| TransportError::Parse(format!("no status line: {head:?}")))?;
        // honor Content-Length: the server may keep the connection
        // semantics we asked to close, but a length is a length
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length:").map(str::trim))
            .and_then(|v| v.parse::<usize>().ok());
        let body = match length {
            Some(length) if length <= body.len() => body[..length].to_vec(),
            _ => body,
        };
        Ok(Self { status, body })
    }
}

/// Unix seconds now.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// SHA-256, hex (the digest the state records).
fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

/// Resolve `host:port` to the first socket address.
pub fn resolve(address: &str) -> Result<SocketAddr, TransportError> {
    address
        .to_socket_addrs()
        .map_err(|e| TransportError::Io(format!("{address}: {e}")))?
        .next()
        .ok_or_else(|| TransportError::Io(format!("{address}: no address")))
}
