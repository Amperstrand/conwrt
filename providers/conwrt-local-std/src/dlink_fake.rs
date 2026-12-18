//! Test-only stand-in for the C1200 A1 recovery server: the GPL tcp
//! patch's session state machine over kernel sockets, on loopback.
//!
//! What it models faithfully: one connection at a time (no listener while
//! a session is active), the request routes (`GET /bgb.jpg` ignored without
//! a state change, the page, the one upload), `LASTACK` vs `CLOSING` after
//! a trigger request, `FINWT2` flashing on any client packet, `SCLOSE`
//! flashing only when a prior upload was accepted, RST aborting without
//! flashing, and the idle timer that returns a session to `LISTEN`.
//!
//! What it cannot see: segment boundaries. The server reads TCP flags; a
//! kernel socket only exposes bytes. The stand-in reads the kernel's view
//! of ITS socket in `/proc/net/tcp` instead: a FIN already received when
//! the request is consumed (`CLOSE_WAIT`) stands for "same segment", and
//! the server-side `FIN_WAIT2` for "our FIN was acknowledged". On loopback
//! a plain `write()` + `shutdown()` pair lands within microseconds, so the
//! split shape is only distinguishable when the client delays its FIN;
//! tests that mean a split delay it explicitly.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::dlink::{ProcTable, RecoveryConfig, TcpState};

/// Longest the stand-in waits for a state the kernel must reach.
const STATE_DEADLINE: Duration = Duration::from_secs(3);

/// Largest request body accepted (the fake refuses more).
const MAX_BODY: usize = 32 * 1024 * 1024;

/// The page the dance fetches (synthetic, shaped like the start page).
pub const START_PAGE: &[u8] = b"HTTP/1.0 200 OK\r\nContent-type: text/html\r\n\r\n<!DOCTYPE html><html><head><title>D-Link Router Recovery Mode</title></head><body><form enctype=multipart/form-data method=post action='upgrade.cgi'><center class=\"file\"><table><tr><td>Firmware Image</td><td><input id=\"firmware\" type=\"file\" size=\"30\" maxlength=\"128\" name=\"firmware\"></td><td><input type=\"submit\" name=\"btn\" id=\"upload\" value=\"Upload\" /></td></tr></table></center></form></div></body></html>";

/// The success page (synthetic, carries the acceptance phrase).
pub const SUCCESS_PAGE: &[u8] = b"HTTP/1.0 200 OK\r\nContent-type: text/html\r\n\r\n<!DOCTYPE html><html><head><title>Update Firmware</title></head><body><center><div id=result><center class=warning><span>Upgrade successfully!</span></center></div><hr/></center></body></html>";

/// The rejection page (synthetic, carries the shipped phrase).
pub const INVALID_PAGE: &[u8] = b"HTTP/1.0 200 OK\r\nContent-type: text/html\r\n\r\n<!DOCTYPE html><html><head><title>D-Link Router Recovery Mode - Firmware Invalid</title></head><body><center class=warning>Firmware Invalid</center></body></html>";

/// State shared with the accept task.
struct Shared {
    port: u16,
    armed: AtomicBool,
    flashed: AtomicBool,
    expected: Mutex<Option<[u8; 32]>>,
    events: Mutex<Vec<String>>,
    /// Milliseconds; see [`FakeBootloader::set_deaf_after_upload`].
    deaf_after_upload_ms: AtomicU64,
    /// Test knob: act as if every trigger FIN arrived in its own segment.
    split_fin: AtomicBool,
    stop: watch::Sender<bool>,
}

/// The recovery server stand-in.
pub struct FakeBootloader {
    shared: Arc<Shared>,
}

impl Drop for FakeBootloader {
    fn drop(&mut self) {
        let _ = self.shared.stop.send(true);
    }
}

fn bind_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(4)?;
    TcpListener::from_std(socket.into())
}

/// This socket's kernel TCP state (`None` once the kernel dropped it).
fn kernel_state(sock: &TcpStream) -> io::Result<Option<TcpState>> {
    // once LASTACK completes the kernel drops the connection and the
    // socket loses its peer: that IS "no row"
    let (Ok(local), Ok(remote)) = (sock.local_addr(), sock.peer_addr()) else {
        return Ok(None);
    };
    let (local, remote) = match (local, remote) {
        (SocketAddr::V4(local), SocketAddr::V4(remote)) => (local, remote),
        _ => return Ok(None),
    };
    Ok(ProcTable::default()
        .lookup(local, remote)?
        .map(|row| row.state))
}

/// Wait for one of `wanted`, or for the kernel to drop the socket
/// (`Ok(None)`); `Err` names the last state seen at the deadline.
async fn await_state(sock: &TcpStream, wanted: &[TcpState]) -> io::Result<Option<TcpState>> {
    let started = std::time::Instant::now();
    loop {
        let last = match kernel_state(sock) {
            Ok(Some(state)) if wanted.contains(&state) => return Ok(Some(state)),
            Ok(None) => return Ok(None),
            Ok(Some(state)) => Some(state),
            Err(e) => return Err(e),
        };
        if started.elapsed() >= STATE_DEADLINE {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("still {last:?}, wanted {wanted:?}"),
            ));
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// How a session hands the port back to `LISTEN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recycle {
    /// `SCLOSE`, `SABORT` or an expired `FINWT2`: back in `LISTEN` at
    /// once (`tcp_Unthread` is `tcp_reset`).
    Now,
    /// `CLOSING`/`TIMEWT`: the idle timer has to fire first.
    After(Duration),
}

impl Shared {
    fn deaf(&self) -> Duration {
        Duration::from_millis(self.deaf_after_upload_ms.load(Ordering::SeqCst))
    }

    fn note(&self, event: impl Into<String>) {
        self.events.lock().expect("events mutex").push(event.into());
    }

    /// `SCLOSE`: flash only if an upload was accepted.
    fn sclose(&self, how: &str) -> Recycle {
        self.note(format!("SCLOSE via {how}"));
        if self.armed.load(Ordering::SeqCst) {
            self.flashed.store(true, Ordering::SeqCst);
            self.note("FLASH");
        } else {
            self.note("sclose: not armed, nothing written");
        }
        Recycle::Now
    }

    /// Read to EOF, the way the server drains a session it has closed.
    async fn drain(&self, sock: &mut TcpStream) -> Recycle {
        let mut sink = [0u8; 256];
        match sock.read(&mut sink).await {
            Ok(0) => {}
            Ok(_) => {}
            Err(_) => self.note("RST -> SABORT"),
        }
        Recycle::Now
    }

    /// One session, start to end. The listener is gone for the duration.
    async fn handle(&self, mut sock: TcpStream) -> Recycle {
        let mut first = [0u8; 4096];
        let n = match sock.read(&mut first).await {
            Ok(0) => {
                // FIN without data: Process_Data(0) -> FINWT1, then the
                // packet's FIN -> CLOSING. Never SCLOSE.
                self.note("FIN only -> CLOSING");
                let _ = sock.shutdown().await;
                self.drain(&mut sock).await;
                return Recycle::After(self.deaf());
            }
            Ok(n) => n,
            Err(_) => {
                self.note("RST -> SABORT");
                return Recycle::Now;
            }
        };
        if first.starts_with(b"GET /bgb.jpg ") {
            self.trigger_request(&mut sock, &first[..n]).await
        } else if first.starts_with(b"GET / ") {
            self.page(&mut sock).await
        } else if first.starts_with(b"POST /upgrade.cgi ") {
            self.upload(&mut sock, &first[..n]).await
        } else {
            // unknown bytes on an established session: the server closes
            self.note("unexpected request -> FINWT1");
            let _ = sock.shutdown().await;
            self.drain(&mut sock).await;
            Recycle::After(self.deaf())
        }
    }

    /// `GET /bgb.jpg`: ignored without a state change. What happens next
    /// depends only on whether the client's FIN travelled with it.
    async fn trigger_request(&self, sock: &mut TcpStream, request: &[u8]) -> Recycle {
        self.note(format!("GET /bgb.jpg ({} bytes)", request.len()));
        let coalesced = !self.split_fin.load(Ordering::SeqCst)
            && matches!(kernel_state(sock), Ok(Some(TcpState::CloseWait)));
        if coalesced {
            // same segment: ESTAB -> LASTACK, server FIN
            self.note("LASTACK");
            let _ = sock.shutdown().await;
            // LASTACK + client ACK == seqnum + 1 -> CLOSED -> SCLOSE
            return match await_state(sock, &[]).await {
                Ok(None) => self.sclose("LASTACK"),
                Ok(Some(state)) => {
                    self.note(format!("LASTACK: no ACK (still {state:?})"));
                    Recycle::Now
                }
                Err(e) => {
                    self.note(format!("LASTACK: no ACK ({e})"));
                    Recycle::Now
                }
            };
        }
        // separate FIN: nothing is sent; when it arrives the session
        // goes FINWT1 -> CLOSING -> TIMEWT
        self.note("GET answered by nothing; waiting for a separate FIN");
        let mut sink = [0u8; 64];
        match sock.read(&mut sink).await {
            Ok(0) => {
                self.note("FIN in its own segment -> FINWT1 -> CLOSING");
                let _ = sock.shutdown().await;
                self.drain(sock).await;
                Recycle::After(self.deaf())
            }
            Ok(_) => {
                self.note("data after the trigger request");
                Recycle::Now
            }
            Err(_) => {
                self.note("RST -> SABORT");
                Recycle::Now
            }
        }
    }

    /// `GET /`: the page, then (pure-ACK quirk) the server's FIN. A client
    /// FIN after our FIN was acknowledged lands in `FINWT2` -> flash.
    async fn page(&self, sock: &mut TcpStream) -> Recycle {
        self.note("GET / -> page");
        if sock.write_all(START_PAGE).await.is_err() {
            self.note("RST -> SABORT");
            return Recycle::Now;
        }
        // the client's ACK of the page arrives: FINWT1, server FIN
        let _ = sock.shutdown().await;
        self.note("FINWT1");
        match await_state(sock, &[TcpState::FinWait2]).await {
            Ok(Some(TcpState::FinWait2)) => self.note("FINWT2"),
            other => {
                // the client's FIN met ours in FINWT1: CLOSING, never SCLOSE
                self.note(format!("never reached FINWT2 ({other:?})"));
                return Recycle::After(self.deaf());
            }
        }
        // FINWT2 + any packet -> SCLOSE
        let mut sink = [0u8; 64];
        match sock.read(&mut sink).await {
            Ok(0) => self.sclose("FINWT2 (client FIN)"),
            Ok(_) => self.sclose("FINWT2 (client data)"),
            Err(_) => {
                self.note("RST -> SABORT");
                Recycle::Now
            }
        }
    }

    /// `POST /upgrade.cgi`: one upload, verified by sha256 against the
    /// value the test pinned.
    async fn upload(&self, sock: &mut TcpStream, head: &[u8]) -> Recycle {
        let Some(body_at) = find(head, b"\r\n\r\n") else {
            self.note("upload: no request head");
            return Recycle::Now;
        };
        let mut request = head.to_vec();
        let content_length = match content_length(&request[..body_at]) {
            Some(n) if n <= MAX_BODY => n,
            _ => {
                self.note("upload: unusable Content-Length");
                return Recycle::Now;
            }
        };
        let total = body_at + 4 + content_length;
        while request.len() < total {
            let mut buf = [0u8; 8192];
            match sock.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => request.extend_from_slice(&buf[..n]),
                Err(_) => {
                    self.note("RST -> SABORT");
                    return Recycle::Now;
                }
            }
        }
        let body = &request[body_at + 4..];
        let (file, well_formed) = split_multipart(body);
        let digest: [u8; 32] = Sha256::digest(file).into();
        let pinned = *self.expected.lock().expect("expected mutex");
        let accepted = well_formed && pinned == Some(digest);
        self.note(format!(
            "UPLOAD {} bytes, well-formed {well_formed}, accepted {accepted}",
            file.len()
        ));
        let page = if accepted {
            self.armed.store(true, Ordering::SeqCst);
            SUCCESS_PAGE
        } else {
            INVALID_PAGE
        };
        if sock.write_all(page).await.is_err() {
            self.note("RST -> SABORT");
            return Recycle::Now;
        }
        // The client's ACK of the page (pure ACK) makes the server close:
        // FINWT1, server FIN. Loopback delivers that ACK within the
        // delay; the state wait below is the real condition.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = sock.shutdown().await;
        self.note("FINWT1");
        match await_state(sock, &[TcpState::FinWait2]).await {
            Ok(Some(TcpState::FinWait2)) => self.note("FINWT2"),
            other => {
                self.note(format!("never reached FINWT2 ({other:?})"));
                return Recycle::After(self.deaf());
            }
        }
        // FINWT2: the idle timer recycles the session (no flash) unless
        // the client sends something first.
        let mut buf = [0u8; 64];
        tokio::select! {
            read = sock.read(&mut buf) => match read {
                Ok(0) => self.sclose("FINWT2 (client FIN)"),
                Ok(_) => self.sclose("FINWT2 (client data)"),
                Err(_) => {
                    self.note("RST -> SABORT");
                    Recycle::Now
                }
            },
            _ = tokio::time::sleep(self.deaf()) => {
                self.note("idle timer -> LISTEN");
                Recycle::Now
            }
        }
    }

    fn relisten(&self) -> TcpListener {
        bind_listener(SocketAddr::from(([127, 0, 0, 1], self.port))).expect("re-listen")
    }

    /// The next session. The listener stays put while the queue holds
    /// connections a peer already reset (liveness probes): the real server
    /// never sees those as sessions, and dropping a listener with live
    /// connections queued behind one would reset them too.
    async fn accept(&self, listener: &TcpListener) -> io::Result<TcpStream> {
        loop {
            let (sock, _peer) = listener.accept().await?;
            // the kernel dropped a reset connection's TCP state already
            match kernel_state(&sock) {
                Ok(None) => self.note("RST -> SABORT (before accept)"),
                _ => return Ok(sock),
            }
        }
    }

    async fn run(self: Arc<Self>, listener: TcpListener, mut stopped: watch::Receiver<bool>) {
        let mut listener = Some(listener);
        loop {
            let active = match listener.take() {
                Some(active) => active,
                None => {
                    tokio::select! {
                        _ = stopped.changed() => return,
                        _ = tokio::time::sleep(self.deaf()) => {}
                    }
                    listener = Some(self.relisten());
                    continue;
                }
            };
            let sock = tokio::select! {
                _ = stopped.changed() => return,
                accepted = self.accept(&active) => match accepted {
                    Ok(sock) => sock,
                    Err(e) => {
                        self.note(format!("accept failed: {e}"));
                        return;
                    }
                },
            };
            self.note("LISTEN -> SYN");
            // one connection at a time: nothing listens while it lasts
            drop(active);
            let tail = self.handle(sock).await;
            if self.flashed.load(Ordering::SeqCst) {
                // The unit is writing flash and then reboots: nothing
                // listens on the recovery address again.
                self.note("flash in progress: gone from the wire");
                let _ = stopped.changed().await;
                return;
            }
            let deaf = match tail {
                Recycle::Now => Duration::ZERO,
                Recycle::After(deaf) => {
                    self.note("session tail before LISTEN");
                    deaf
                }
            };
            if !deaf.is_zero() {
                tokio::select! {
                    _ = stopped.changed() => return,
                    _ = tokio::time::sleep(deaf) => {}
                }
            }
            listener = Some(self.relisten());
        }
    }
}

/// First occurrence of `needle` in `hay`.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// `Content-Length` of a request head.
fn content_length(head: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(head);
    text.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse().ok())
            .flatten()
    })
}

/// The file bytes of a WebKit-framed multipart body, and whether the
/// framing is well formed (part header, then file, then the trailer).
fn split_multipart(body: &[u8]) -> (&[u8], bool) {
    let Some(file_at) = find(body, b"\r\n\r\n") else {
        return (body, false);
    };
    let file = &body[file_at + 4..];
    let Some(trailer_at) = find(file, b"\r\n--") else {
        return (file, false);
    };
    let (file, trailer) = file.split_at(trailer_at);
    (file, trailer.ends_with(b"--\r\n") && trailer.len() < 80)
}

impl FakeBootloader {
    /// Start a server on a loopback port.
    pub fn start() -> io::Result<Self> {
        let listener = bind_listener(SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let port = listener.local_addr()?.port();
        let (stop, stopped) = watch::channel(false);
        let shared = Arc::new(Shared {
            port,
            armed: AtomicBool::new(false),
            flashed: AtomicBool::new(false),
            expected: Mutex::new(None),
            events: Mutex::new(Vec::new()),
            deaf_after_upload_ms: AtomicU64::new(300),
            split_fin: AtomicBool::new(false),
            stop,
        });
        tokio::spawn(Arc::clone(&shared).run(listener, stopped));
        Ok(Self { shared })
    }

    /// Client settings for this server, with test-friendly timeouts.
    pub fn config(&self) -> RecoveryConfig {
        let mut cfg = RecoveryConfig::new(std::net::Ipv4Addr::LOCALHOST);
        cfg.server = std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, self.shared.port);
        cfg.listen_wait = Duration::from_secs(10);
        cfg.dark_confirm = Duration::from_millis(600);
        cfg
    }

    /// The image sha256 the upload must match.
    pub fn set_expected_sha256(&self, digest: [u8; 32]) {
        *self.shared.expected.lock().expect("expected mutex") = Some(digest);
    }

    /// Make every trigger request end in `CLOSING` instead of `LASTACK`,
    /// whatever the kernel saw (to exercise the trigger ladder).
    pub fn set_split_fin(&self, split: bool) {
        self.shared.split_fin.store(split, Ordering::SeqCst);
    }

    /// Pretend an upload was accepted earlier (`image_ok = 1`).
    pub fn set_armed(&self, armed: bool) {
        self.shared.armed.store(armed, Ordering::SeqCst);
    }

    /// Whether the flash started.
    pub fn flashed(&self) -> bool {
        self.shared.flashed.load(Ordering::SeqCst)
    }

    /// How long the server stays out of `LISTEN` after a session.
    pub fn set_deaf_after_upload(&self, deaf: Duration) {
        self.shared
            .deaf_after_upload_ms
            .store(deaf.as_millis() as u64, Ordering::SeqCst);
    }

    /// The session log so far.
    pub fn events(&self) -> Vec<String> {
        self.shared.events.lock().expect("events mutex").clone()
    }
}
