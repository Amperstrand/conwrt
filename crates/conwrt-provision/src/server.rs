//! The serving store: minimal HTTP/1.1 over `std::net`, one thread per
//! connection. Serves **ciphertext only** — no device key, no fleet
//! seed, nothing secret is needed or held here (envelopes are built
//! where the keys live). The ack ledger records what devices report and,
//! what only this side can know, where each ack was posted from and when
//! it arrived (#1359).
//!
//! Two routes, both validated against a strict mac12 shape (no path
//! traversal, no directory listing):
//!
//! ```text
//! GET  /device/<mac12>/envelope   → 200 + the envelope JSON, or 404
//! POST /device/<mac12>/ack        → 204, the ack appended to the ledger
//! ```

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::thread;

#[cfg(target_has_atomic = "64")]
use std::sync::atomic::AtomicU64;
#[cfg(not(target_has_atomic = "64"))]
use std::sync::atomic::AtomicUsize;

use crate::agent::Ack;
use serde::{Deserialize, Serialize};

/// One device's ack as the server records it: what the device posted —
/// `Ack`, unchanged on the wire — and the two things only the server can
/// know, where the POST came from and when it arrived (#1359).
///
/// provision.v1 names a device by its `mac12`, so an operator rarely needs
/// its address — until the SSH oracle does (`conwrt profile check` on its
/// own channel), and after a reboot a unit can come back on another lease.
/// The ack is unauthenticated telemetry by design, so the server is the only
/// party that knows where it came from.
///
/// On disk the ack's own fields sit at the top level with `received_unix`
/// and `source` beside them. Both take a default, so a ledger written before
/// this still reads; a reader that predates them ignores the two.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckRecord {
    /// The ack, exactly as the device posted it.
    #[serde(flatten)]
    pub ack: Ack,
    /// When the server received the ack, unix seconds.
    #[serde(default)]
    pub received_unix: u64,
    /// The IP address the ack was posted from; `None` when the peer
    /// address was not available.
    #[serde(default)]
    pub source: Option<String>,
}

/// The store layout: `envelopes/<mac12>.json` and `acks/<mac12>.json`.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    /// A store rooted at `root` (created on demand).
    pub fn new(root: &Path) -> std::io::Result<Self> {
        fs::create_dir_all(root.join("envelopes"))?;
        fs::create_dir_all(root.join("acks"))?;
        fs::create_dir_all(root.join("artifacts"))?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    /// Write one device's envelope (the sealed JSON). A device polling
    /// during a rebuild reads either the previous envelope or the new one,
    /// never a truncated file.
    pub fn put_envelope(&self, mac12: &str, bytes: &[u8]) -> std::io::Result<()> {
        write_atomically(
            &self.root.join("envelopes").join(format!("{mac12}.json")),
            bytes,
        )
    }

    /// Read one device's envelope.
    pub fn get_envelope(&self, mac12: &str) -> Option<Vec<u8>> {
        fs::read(self.root.join("envelopes").join(format!("{mac12}.json"))).ok()
    }

    /// Record the latest ack for a device, exactly as posted — no server
    /// fields. The ledger a server writes goes through
    /// [`Self::record_ack`]; this is for seeding one where no server ran.
    pub fn put_ack(&self, mac12: &str, ack: &Ack) -> std::io::Result<()> {
        let bytes = serde_json::to_vec_pretty(ack).expect("ack serializes");
        write_atomically(
            &self.root.join("acks").join(format!("{mac12}.json")),
            &bytes,
        )
    }

    /// Record the latest ack for a device as it arrived: the ack beside
    /// the address it was posted from and the time the server received
    /// it (#1359). `source` is `None` when the peer address was not
    /// available — recorded as such, never guessed.
    pub fn record_ack(
        &self,
        mac12: &str,
        ack: &Ack,
        source: Option<&str>,
        received_unix: u64,
    ) -> std::io::Result<()> {
        let record = AckRecord {
            ack: ack.clone(),
            received_unix,
            source: source.map(str::to_owned),
        };
        let bytes = serde_json::to_vec_pretty(&record).expect("ack record serializes");
        write_atomically(
            &self.root.join("acks").join(format!("{mac12}.json")),
            &bytes,
        )
    }

    /// Place a content-addressed artifact into the store. The name is
    /// its sha256 — the envelope references it by that digest, and the
    /// device-side script verifies the same digest after fetching, so
    /// the artifact's integrity flows from the fleet signature over
    /// the envelope (the bytes themselves are public CI output).
    pub fn put_artifact(&self, sha256: &str, bytes: &[u8]) -> std::io::Result<()> {
        fs::create_dir_all(self.root.join("artifacts"))?;
        fs::write(self.root.join("artifacts").join(sha256), bytes)
    }

    /// Read an artifact by digest (the serve route's backing).
    pub fn get_artifact(&self, sha256: &str) -> Option<Vec<u8>> {
        fs::read(self.root.join("artifacts").join(sha256)).ok()
    }

    /// Read a device's latest ack.
    pub fn get_ack(&self, mac12: &str) -> Option<Ack> {
        let bytes = fs::read(self.root.join("acks").join(format!("{mac12}.json"))).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    /// The latest ack for a device with what the server added beside it
    /// (#1359). A ledger written before the server recorded those reads
    /// with `received_unix` 0 and `source` `None`.
    pub fn get_ack_record(&self, mac12: &str) -> Option<AckRecord> {
        let bytes = fs::read(self.root.join("acks").join(format!("{mac12}.json"))).ok()?;
        serde_json::from_slice(&bytes).ok()
    }
}

/// Write `bytes` to `path` whole: a reader sees the previous file or the
/// new one, never a partial one. `fs::write` truncates the target first,
/// so a write that fails part-way (a full disk, a process killed between
/// builds) leaves no valid file — for an envelope that is a store with no
/// desired state for that device. The bytes go to a temporary file in the
/// same directory, which is renamed over `path` only once it is complete;
/// a failed write removes the temporary file and leaves `path` as it was.
fn write_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomically_with(path, |file| file.write_all(bytes))
}

/// Counts the temporary files this process has made. The server serves
/// each connection on its own thread, so the pid alone does not make a
/// temporary name unique: two overlapping posts for one device shared one
/// staging file.
///
/// 64-bit where the target has 64-bit atomics, pointer-wide where it has
/// none: 32-bit MIPS (OpenWrt's `mipsel_24kc` and `mips_24kc`, the targets
/// the device agent is cross-built for — `scripts/cross-mipsel.sh`,
/// checked by `scripts/cross-check-mips.sh`) has no `AtomicU64` at all,
/// and this module compiles with the crate the agent links. A counter
/// that only names a temporary file needs to advance, never a width:
/// `create_new` refuses a number still in use and the next one is taken.
#[cfg(target_has_atomic = "64")]
static TEMPORARY_SEQ: AtomicU64 = AtomicU64::new(0);
#[cfg(not(target_has_atomic = "64"))]
static TEMPORARY_SEQ: AtomicUsize = AtomicUsize::new(0);

/// [`write_atomically`] with the writing done by `fill`.
fn write_atomically_with(
    path: &Path,
    fill: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    // A temporary file of its own for this write, created and never
    // truncated: `create_new` refuses a name that exists (one left behind
    // by an earlier process with this number), and the next number is
    // taken instead.
    let (tmp, file) = loop {
        let n = TEMPORARY_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".{name}.{}.{n}.tmp", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let written = (|| {
        let mut file = file;
        fill(&mut file)?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written
}

/// A bound provisioning server: `bind` first (the caller can report the
/// address), then `serve_forever` (the accept loop, one thread per
/// connection).
#[derive(Debug)]
pub struct Server {
    listener: TcpListener,
    store: Store,
}

impl Server {
    /// Bind the listener and take ownership of the store.
    pub fn bind(store: Store, bind: SocketAddr) -> std::io::Result<Self> {
        Ok(Self {
            listener: TcpListener::bind(bind)?,
            store,
        })
    }

    /// The address actually bound (port 0 picks an ephemeral one).
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// The accept loop: serves until the listener errors. Ctrl-C ends
    /// the process; there is no in-band shutdown to get wrong.
    pub fn serve_forever(self) -> std::io::Result<()> {
        for stream in self.listener.incoming() {
            let Ok(stream) = stream else { continue };
            let store = self.store.clone();
            thread::spawn(move || {
                let _ = handle(store, stream);
            });
        }
        Ok(())
    }
}

/// Bind + serve on a background thread (tests, embedded use). Returns
/// the bound address.
pub fn serve_background(store: Store, bind: SocketAddr) -> std::io::Result<SocketAddr> {
    let server = Server::bind(store, bind)?;
    let bound = server.local_addr()?;
    thread::spawn(move || {
        let _ = server.serve_forever();
    });
    Ok(bound)
}

/// One connection: read the request, route it, answer.
fn handle(store: Store, mut stream: TcpStream) -> std::io::Result<()> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    // read until the header terminator arrived (bodies are small and
    // Content-Length-delimited; the loop bounds the read)
    loop {
        if raw.windows(4).any(|w| w == b"\r\n\r\n") || raw.len() > 64 * 1024 {
            if let Some(need) = body_needed(&raw) {
                if raw.len() >= need {
                    break;
                }
            } else {
                break;
            }
        }
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..read]);
    }
    let text = String::from_utf8_lossy(&raw);
    // #1359: only the server knows where an ack was posted from — the IP of
    // the peer that made this connection. None when the socket will not
    // say: recorded as unknown, never guessed from the device's claim.
    let source = stream.peer_addr().ok().map(|addr| addr.ip().to_string());
    let mut lines = text.lines();
    let request_line = lines.next().unwrap_or_default().to_string();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();
    let mac = device_of(path).or_else(|| artifact_of(path));
    let route = route_of(path);
    let answer = match (method, route, mac.as_deref()) {
        ("GET", "envelope", Some(mac12)) if crate::keys::mac_is_valid(mac12) => {
            match store.get_envelope(mac12) {
                Some(bytes) => reply(200, "application/json", &bytes),
                None => reply(404, "text/plain", b"no envelope for this device\n"),
            }
        }
        // content-addressed artifacts (public CI output; integrity flows
        // from the fleet-signed digest inside the envelope, not from
        // confidentiality here)
        ("GET", "artifact", Some(sha)) if is_sha256(sha) => match store.get_artifact(sha) {
            Some(bytes) => reply(200, "application/octet-stream", &bytes),
            None => reply(404, "text/plain", b"no such artifact\n"),
        },
        ("POST", "ack", Some(mac12)) if crate::keys::mac_is_valid(mac12) => {
            match post_body(&raw).and_then(|body| serde_json::from_slice::<Ack>(&body).ok()) {
                Some(ack) if ack.device == mac12 => {
                    // the ack beside where it came from and when it arrived
                    // — the two things only this side can know (#1359)
                    match store.record_ack(mac12, &ack, source.as_deref(), crate::agent::now_unix())
                    {
                        Ok(()) => reply(204, "text/plain", b""),
                        // the ledger was NOT updated: tell the device so it
                        // keeps the ack pending and retries — a 204 here
                        // would silently lose the only record of progress
                        Err(e) => {
                            eprintln!("ack store write failed for {mac12}: {e}");
                            reply(500, "text/plain", b"ack not recorded\n")
                        }
                    }
                }
                _ => reply(400, "text/plain", b"malformed ack\n"),
            }
        }
        _ => reply(404, "text/plain", b"unknown route\n"),
    };
    stream.write_all(&answer)?;
    Ok(())
}

/// Extract the POST body (after the header terminator).
fn post_body(raw: &[u8]) -> Option<Vec<u8>> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some(raw[split + 4..].to_vec())
}

/// How many total bytes the request needs (header + Content-Length).
fn body_needed(raw: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(raw);
    let split = text.find("\r\n\r\n")? + 4;
    let length = text
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length:").map(str::trim))
        .and_then(|v| v.parse::<usize>().ok())?;
    Some(split + length)
}

/// `envelope` or `ack` from `/device/<mac12>/<route>`; `artifact` from
/// `/artifact/<sha256>` (everything after the prefix is the digest —
/// one segment, and nothing may follow it: [`is_sha256`] gates the whole
/// remainder).
fn route_of(path: &str) -> &str {
    if path.starts_with("/artifact/") {
        return "artifact";
    }
    path.rsplit('/').next().unwrap_or_default()
}

/// The artifact path argument (a 64-hex sha256 — path-traversal safe by
/// construction).
fn artifact_of(path: &str) -> Option<String> {
    let rest = path.strip_prefix("/artifact/")?;
    Some(rest.to_string())
}

/// Strict sha256 shape.
fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.chars().all(|c| c.is_ascii_hexdigit())
}

/// `<mac12>` from `/device/<mac12>/<route>`, path-traversal safe.
fn device_of(path: &str) -> Option<String> {
    let rest = path.strip_prefix("/device/")?;
    let mac = rest.split('/').next()?;
    Some(mac.to_string())
}

/// Build a minimal HTTP/1.1 response.
fn reply(status: u16, content_type: &str, body: &[u8]) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Error",
    };
    let mut head = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\n");
    if status != 204 {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_parse_and_traversal_is_rejected() {
        assert_eq!(
            device_of("/device/aabbccddeeff/envelope").as_deref(),
            Some("aabbccddeeff")
        );
        assert_eq!(route_of("/device/aabbccddeeff/envelope"), "envelope");
        assert_eq!(route_of("/device/aabbccddeeff/ack"), "ack");
        assert_eq!(
            device_of("/device/../secrets/envelope").as_deref(),
            Some("..")
        );
        // the handler validates mac12 shape: ".." fails the gate
        assert!(!crate::keys::mac_is_valid(".."));
        assert_eq!(device_of("/other/path"), None);
    }

    #[test]
    fn replies_are_well_formed() {
        let ok = reply(200, "application/json", b"{}");
        let text = String::from_utf8_lossy(&ok);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("Content-Length: 2\r\n"));
        let empty = reply(204, "text/plain", b"");
        assert!(String::from_utf8_lossy(&empty).starts_with("HTTP/1.1 204 No Content\r\n"));
    }

    // A write that fails part-way leaves the previous file, whole, and
    // no temporary file behind; a write that completes replaces it whole.
    #[test]
    fn a_failed_write_leaves_the_previous_file_and_no_temporary() {
        let dir =
            std::env::temp_dir().join(format!("conwrt-provision-store-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("aabbccddeeff.json");
        write_atomically(&path, b"the previous envelope").unwrap();

        let failed = write_atomically_with(&path, |file| {
            file.write_all(b"the new envel")?;
            Err(io::Error::other("the disk filled up"))
        });
        assert!(failed.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"the previous envelope");
        let left: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, [std::ffi::OsString::from("aabbccddeeff.json")]);

        write_atomically(&path, b"the new envelope").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"the new envelope");
        let left: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, [std::ffi::OsString::from("aabbccddeeff.json")]);
        fs::remove_dir_all(&dir).unwrap();
    }

    // Two connections are served on two threads, so two ack posts for one
    // device can overlap. Both used to write through the same temporary
    // file (its name carried the pid only): the second truncated the
    // first's staging file, one renamed the shared inode into the ledger
    // while the other was still writing it, and the other's rename then
    // failed. Each write now has a temporary file of its own: every
    // overlapping write succeeds, a reader alongside sees one whole file
    // or another, and no temporary file is left.
    #[test]
    fn overlapping_writes_of_one_file_each_land_whole() {
        let dir = std::env::temp_dir().join(format!(
            "conwrt-provision-store-{}-overlap",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ack.json");

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader = {
            let path = path.clone();
            let stop = stop.clone();
            thread::spawn(move || {
                let mut seen = 0;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    if let Ok(s) = fs::read_to_string(&path) {
                        let whole = s.starts_with("{\"writer\":") && s.ends_with('}');
                        assert!(whole, "a partial file was published: {s:?}");
                        seen += 1;
                    }
                }
                seen
            })
        };
        let writers: Vec<_> = (0..8)
            .map(|w| {
                let path = path.clone();
                thread::spawn(move || {
                    (0..200).all(|i| {
                        write_atomically(&path, format!("{{\"writer\":{w},\"i\":{i}}}").as_bytes())
                            .is_ok()
                    })
                })
            })
            .collect();
        let all_ok: Vec<bool> = writers.into_iter().map(|w| w.join().unwrap()).collect();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let seen = reader.join().unwrap();
        assert!(seen > 0, "the reader never saw the file");
        assert!(
            all_ok.iter().all(|ok| *ok),
            "an overlapping write failed: {all_ok:?}"
        );
        let left: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, [std::ffi::OsString::from("ack.json")]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_store_replaces_an_envelope_whole() {
        let dir =
            std::env::temp_dir().join(format!("conwrt-provision-replace-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = Store::new(&dir).unwrap();
        store
            .put_envelope("aabbccddeeff", b"{\"epoch\":1}")
            .unwrap();
        store
            .put_envelope("aabbccddeeff", b"{\"epoch\":2}")
            .unwrap();
        assert_eq!(
            store.get_envelope("aabbccddeeff").unwrap(),
            b"{\"epoch\":2}"
        );
        let left: Vec<_> = fs::read_dir(dir.join("envelopes"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, [std::ffi::OsString::from("aabbccddeeff.json")]);
        fs::remove_dir_all(&dir).unwrap();
    }
}
