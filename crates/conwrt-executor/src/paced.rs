//! ACK-paced recovery POST for tiny TCP stacks (D-Link COVR-C1200 A1 class).
//!
//! Some bootloader HTTP servers run a miniature TCP stack that advertises a
//! fixed 1024-byte window but only makes progress when the sender keeps ONE
//! small segment in flight. The field-proven wire shape (COVR-C1200 A1,
//! 2026-12-18: 15.99 MB in 96-98 s over an 802.11 link) is a write of at
//! most 512 bytes, then a wait for its acknowledgement, then the next.
//! [`crate::post::RecoveryPost`] streams without pacing; [`PacedPost`] is
//! the same request - the same [`Multipart`] framing, byte-compatible with
//! the proven Python uploader - pushed one acknowledged write at a time
//! through a [`PacedIo`] transport that can PROVE acknowledgement.
//!
//! # Safety gate
//!
//! A recovery session accepts exactly ONE upload. A second POST is answered
//! with the rejection page and the session has to be re-armed by a power
//! cycle - so the multipart footer, the bytes that complete the request and
//! start the server's image check, is released only when the whole image
//! has been fed AND its running digest equals the expected value:
//! [`PacedPost::finish`] refuses otherwise, having written nothing.
//!
//! # Flash trigger - a connection shape, not a request
//!
//! This stack does not flash on an endpoint. Decoded from D-Link's GPL
//! (`qca-legacy-uboot`, `patches/102-add-tcp.patch`): once an upload is
//! accepted (`image_ok = 1`) the flash starts when the server's session
//! reaches its `SCLOSE` state, which happens in exactly two ways:
//!
//! * `LASTACK` + an ACK of the server's FIN - i.e. the client sent its FIN
//!   in the SAME segment as data (`[FP.]`), or
//! * `FINWT2` + any packet.
//!
//! It does NOT happen for data and FIN in two separate segments (the client
//! goes `ESTAB -> FINWT1 -> CLOSING -> TIMEWT`, never `SCLOSE`), which is
//! what an unpaced kernel `write()` + `shutdown()` pair puts on the wire.
//! [`TRIGGER_GET`] names the request the server ignores without changing
//! state (`GET /bgb.jpg`), so the transport only has to coalesce it with a
//! FIN. The transport side (TCP_CORK, liveness, the fallback ladder) lives
//! in the host provider, not in this `no_std` crate.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Debug;

use crate::multipart::Multipart;
use crate::post::{HttpIo, body_after_headers};

/// Pacing unit: the largest single write a [`PacedPost`] will hand its
/// transport (512 bytes = half the server's 1024-byte window; one ACK
/// each).
pub const DEFAULT_CHUNK_BYTES: usize = 512;

/// The trigger request: a path the server answers without changing state
/// (`GET /bgb.jpg` returns before writing a response). Sent on a NEW
/// connection after an [`PacedVerdict::Armed`] upload, coalesced with the
/// client FIN, it takes the server `ESTAB -> LASTACK -> SCLOSE` - the
/// flash-start transition.
pub const TRIGGER_GET: &[u8] = b"GET /bgb.jpg HTTP/1.0\r\n\r\n";

/// Acceptance phrase of the success page (1355 bytes on the COVR-C1200 A1).
pub const SUCCESS_PATTERN: &str = "Upgrade successfully!";

/// Rejection phrases, in match order: the shipped binary's rejection page
/// (942 bytes, observed on hardware), then the GPL error pages
/// (`updateerror_big` / `updateerror_img_type` / `updateerror_product` all
/// begin "Update failure"; `updateerror_crc` says "Checksum validation
/// failed").
pub const REJECT_PATTERNS: [&str; 3] = [
    "Firmware Invalid",
    "Update failure",
    "Checksum validation failed",
];

/// Longest response prefix kept in [`PacedVerdict::Unexpected`].
const SNIPPET_BYTES: usize = 120;

/// Response bytes shown as hex when nothing printable answered.
const HEX_BYTES: usize = 32;

/// How long the transport must keep proving acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckPatience {
    /// A body chunk: the server acknowledges each segment as it
    /// processes it.
    Chunk,
    /// The multipart footer: the server verifies the image BEFORE it
    /// acknowledges (C1200 A1: a 9.4 s block on the wire).
    Final,
}

/// Why [`PacedIo::wait_acked`] gave up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckWaitError<E> {
    /// The deadline passed with bytes still unacknowledged.
    TimedOut,
    /// The transport failed while proving acknowledgement.
    Transport(E),
}

/// A byte transport that can prove the peer acknowledged everything
/// written so far (AFIT per ADR-0002, same shape as [`HttpIo`]).
///
/// Implementations MUST bound the wait with a deadline (the host twin uses
/// 10 s for a chunk and 75 s for the footer) and MUST treat a vanished
/// connection as a failure, never as "acknowledged".
#[allow(async_fn_in_trait)]
pub trait PacedIo: HttpIo {
    /// Block until every byte written through [`HttpIo::write_all`] has
    /// been acknowledged by the peer, or fail.
    ///
    /// # Errors
    /// [`AckWaitError::TimedOut`] at the deadline; a transport failure
    /// otherwise. Either leaves the one-upload session burned.
    async fn wait_acked(&mut self, patience: AckPatience) -> Result<(), AckWaitError<Self::Error>>;
}

/// An incremental digest over the image bytes as they are fed (the host
/// twin passes SHA-256; tests pass a cheap fake).
pub trait RunningDigest {
    /// Final digest value.
    type Digest: PartialEq + Debug;

    /// Fold `data` into the running digest.
    fn update(&mut self, data: &[u8]);

    /// The digest of everything folded in so far.
    fn finish(&self) -> Self::Digest;
}

/// Bytes on the wire so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    /// Image bytes handed to the transport.
    pub image_sent: u64,
    /// Image size the framing announces.
    pub image_len: u64,
    /// Request bytes handed to the transport since [`PacedPost::start`].
    pub wire_bytes: u64,
}

/// Whether the footer may be released.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// The whole image is on the wire and its digest matches: the footer
    /// completes a well-formed request.
    Ready,
    /// Fewer image bytes than the framing announces were fed.
    Incomplete {
        /// Image bytes fed so far.
        image_sent: u64,
        /// Image size announced in the request head.
        image_len: u64,
    },
    /// The image fed does not hash to the expected value.
    DigestMismatch,
    /// The request bytes on the wire are not head + multipart header +
    /// image: the framing desynced.
    WireMismatch {
        /// Bytes handed to the transport.
        wire: u64,
        /// What head + multipart header + image should add up to.
        expected: u64,
    },
}

/// Why a paced post did not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacedError {
    /// Transport failure while writing (`op` names the stage: `"head"`,
    /// `"body"` or `"footer"`).
    Write {
        /// Stage that failed.
        op: &'static str,
    },
    /// No acknowledgement before the deadline. `image_sent` is how far the
    /// upload got: the session is burned past this point.
    AckTimedOut {
        /// Stage that was waiting.
        op: &'static str,
        /// Image bytes already on the wire.
        image_sent: u64,
    },
    /// The transport failed while proving acknowledgement.
    AckFailed {
        /// Stage that was waiting.
        op: &'static str,
    },
    /// Transport failure reading the verdict.
    Read,
    /// The framing overhead overflows the announced image size - refused
    /// before any wire bytes.
    FramingOverflow,
    /// [`start`](PacedPost::start) called twice.
    AlreadyStarted,
    /// A chunk method called before [`start`](PacedPost::start): raw
    /// image bytes would go on the wire without a request head.
    NotStarted,
    /// A write method called after [`finish`](PacedPost::finish): the
    /// one-upload session is closed.
    AlreadyFinished,
    /// A chunk larger than the pacing unit.
    ChunkTooLarge {
        /// Largest write this post allows.
        max_chunk: usize,
        /// Size of the rejected chunk.
        chunk: usize,
    },
    /// An empty chunk - a zero-length write is no data.
    EmptyChunk,
    /// A chunk that would push the body past the announced image size.
    ImageOverrun {
        /// Image size announced in the request head.
        image_len: u64,
        /// Image bytes already on the wire.
        sent: u64,
        /// Size of the rejected chunk.
        chunk: usize,
    },
    /// [`finish`](PacedPost::finish) refused: the gate did not read
    /// [`Gate::Ready`], and nothing was written.
    GateRefused(Gate),
}

/// The server's answer to a completed upload - classified strictly.
///
/// Unlike [`crate::post::Verdict::AcceptedHtml`] ("any HTML is
/// acceptance", the lenient 1.x rule) only the success phrase arms the
/// trigger: the bootloader's own start page is HTML too, and a trigger on
/// top of it would close an unarmed session for nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacedVerdict {
    /// The success page: the session is armed, the next `SCLOSE` writes
    /// flash.
    Armed,
    /// A rejection page; `pattern` says which one matched.
    Invalid {
        /// The rejection phrase that matched.
        pattern: &'static str,
    },
    /// Something else answered (a different HTTP server, the start page
    /// on a wrong endpoint...).
    Unexpected {
        /// First response bytes, printable only.
        snippet: String,
    },
    /// The connection closed with no response.
    NoResponse,
}

/// Result of a finished paced post.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacedOutcome {
    /// Image bytes that reached the body.
    pub uploaded: u64,
    /// Request bytes handed to the transport, footer included.
    pub wire_bytes: u64,
    /// The server's answer.
    pub verdict: PacedVerdict,
}

/// Classify a raw response: body only (response headers skipped), success
/// before rejection, and only a non-empty unmatched body is
/// [`PacedVerdict::Unexpected`].
#[must_use]
pub fn classify_verdict(raw: &[u8]) -> PacedVerdict {
    let text = String::from_utf8_lossy(raw);
    let body = body_after_headers(&text);
    if body.contains(SUCCESS_PATTERN) {
        return PacedVerdict::Armed;
    }
    if let Some(pattern) = REJECT_PATTERNS
        .into_iter()
        .find(|pattern| body.contains(pattern))
    {
        return PacedVerdict::Invalid { pattern };
    }
    if body.trim().is_empty() {
        return PacedVerdict::NoResponse;
    }
    let snippet: String = body
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(SNIPPET_BYTES)
        .collect();
    if !snippet.is_empty() {
        return PacedVerdict::Unexpected { snippet };
    }
    // nothing printable (binary garbage): show the raw bytes instead
    let hex: String = raw
        .iter()
        .take(HEX_BYTES)
        .map(|b| format!("{b:02x}"))
        .collect();
    PacedVerdict::Unexpected { snippet: hex }
}

/// The recovery POST, paced one acknowledged write at a time.
///
/// Wire order (each step waits for its acknowledgement before the next):
/// request head -> multipart header -> image chunks (at most
/// [`DEFAULT_CHUNK_BYTES`]) -> gate -> multipart footer -> response.
pub struct PacedPost<'a, D: RunningDigest> {
    mp: Multipart<'a>,
    host: &'a str,
    endpoint: &'a str,
    digest: D,
    expected: D::Digest,
    max_chunk: usize,
    started: bool,
    finished: bool,
    image_sent: u64,
    wire: u64,
}

impl<'a, D: RunningDigest> PacedPost<'a, D> {
    /// New post over a prepared [`Multipart`] framing. `expected` is the
    /// digest the image must hash to (the model JSON's `sha256` on the
    /// host); [`finish`](Self::finish) compares the running digest
    /// against it before the footer is released.
    #[must_use]
    pub fn new(
        mp: Multipart<'a>,
        host: &'a str,
        endpoint: &'a str,
        digest: D,
        expected: D::Digest,
    ) -> Self {
        Self {
            mp,
            host,
            endpoint,
            digest,
            expected,
            max_chunk: DEFAULT_CHUNK_BYTES,
            started: false,
            finished: false,
            image_sent: 0,
            wire: 0,
        }
    }

    /// Lower the pacing unit (0 or a value above [`DEFAULT_CHUNK_BYTES`]
    /// leaves the default: the proven wire shape is never widened).
    #[must_use]
    pub fn with_max_chunk(mut self, max_chunk: usize) -> Self {
        if max_chunk != 0 {
            self.max_chunk = max_chunk.min(DEFAULT_CHUNK_BYTES);
        }
        self
    }

    /// Largest single write this post hands its transport.
    #[must_use]
    pub fn max_chunk(&self) -> usize {
        self.max_chunk
    }

    /// Whether the first request byte has been handed to a transport (the
    /// point of no return for the one-upload session).
    #[must_use]
    pub fn committed(&self) -> bool {
        self.started
    }

    /// `Content-Length` of the body; `None` on framing overflow.
    #[must_use]
    pub fn content_len(&self) -> Option<u64> {
        self.mp.content_len()
    }

    /// The request head exactly as it goes on the wire: the proven
    /// uploader's header order (`Content-Length` before `Content-Type`,
    /// `Connection: Keep-Alive`).
    #[must_use]
    pub fn request_head(&self) -> String {
        format!(
            "POST {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Content-Length: {}\r\n\
             Content-Type: {}\r\n\
             Connection: Keep-Alive\r\n\
             \r\n",
            self.endpoint,
            self.host,
            self.mp.content_len().unwrap_or(u64::MAX),
            self.mp.content_type()
        )
    }

    /// Bytes that must be on the wire before the footer: request head +
    /// multipart header + image. `None` on framing overflow.
    #[must_use]
    pub fn wire_before_trailer(&self) -> Option<u64> {
        (self.request_head().len() as u64)
            .checked_add(self.mp.header().len() as u64)?
            .checked_add(self.mp.image_len)
    }

    /// Every byte of the request, footer included. `None` on framing
    /// overflow.
    #[must_use]
    pub fn total_wire_bytes(&self) -> Option<u64> {
        self.wire_before_trailer()?
            .checked_add(self.mp.footer().len() as u64)
    }

    /// Current progress.
    #[must_use]
    pub fn progress(&self) -> Progress {
        Progress {
            image_sent: self.image_sent,
            image_len: self.mp.image_len,
            wire_bytes: self.wire,
        }
    }

    /// Write the request head and the multipart header, each one
    /// acknowledged write.
    ///
    /// # Errors
    /// [`PacedError::FramingOverflow`] and the order violations come
    /// before the first byte; write and acknowledgement failures after it
    /// (the one-upload session is burned either way).
    pub async fn start<I: PacedIo>(&mut self, io: &mut I) -> Result<(), PacedError> {
        if self.started {
            return Err(PacedError::AlreadyStarted);
        }
        if self.total_wire_bytes().is_none() {
            return Err(PacedError::FramingOverflow);
        }
        // committed BEFORE the first write: a half-landed head is a burned
        // one-upload session too (same rule as `RecoveryPost::start`).
        self.started = true;
        let head = self.request_head();
        io.write_all(head.as_bytes())
            .await
            .map_err(|_| PacedError::Write { op: "head" })?;
        self.wire += head.len() as u64;
        io.wait_acked(AckPatience::Chunk)
            .await
            .map_err(|e| ack_error(e, "head", 0))?;
        let header = self.mp.header();
        io.write_all(&header)
            .await
            .map_err(|_| PacedError::Write { op: "head" })?;
        self.wire += header.len() as u64;
        io.wait_acked(AckPatience::Chunk)
            .await
            .map_err(|e| ack_error(e, "head", 0))?;
        Ok(())
    }

    /// Write one image chunk (non-empty, at most
    /// [`max_chunk`](Self::max_chunk) bytes, within the announced image
    /// size) and wait for its acknowledgement.
    ///
    /// # Errors
    /// Order violations and bad chunks change nothing: the digest and
    /// the counters move only once the chunk is on the wire.
    pub async fn send_chunk<I: PacedIo>(
        &mut self,
        io: &mut I,
        chunk: &[u8],
    ) -> Result<Progress, PacedError> {
        if self.finished {
            return Err(PacedError::AlreadyFinished);
        }
        if !self.started {
            return Err(PacedError::NotStarted);
        }
        if chunk.is_empty() {
            return Err(PacedError::EmptyChunk);
        }
        if chunk.len() > self.max_chunk {
            return Err(PacedError::ChunkTooLarge {
                max_chunk: self.max_chunk,
                chunk: chunk.len(),
            });
        }
        let Some(end) = self.image_sent.checked_add(chunk.len() as u64) else {
            return Err(PacedError::ImageOverrun {
                image_len: self.mp.image_len,
                sent: self.image_sent,
                chunk: chunk.len(),
            });
        };
        if end > self.mp.image_len {
            return Err(PacedError::ImageOverrun {
                image_len: self.mp.image_len,
                sent: self.image_sent,
                chunk: chunk.len(),
            });
        }
        io.write_all(chunk)
            .await
            .map_err(|_| PacedError::Write { op: "body" })?;
        // counted BEFORE the wait: a timeout here must report the chunk
        // as sent (it is on the wire, acknowledged or not).
        self.digest.update(chunk);
        self.image_sent = end;
        self.wire += chunk.len() as u64;
        io.wait_acked(AckPatience::Chunk)
            .await
            .map_err(|e| ack_error(e, "body", self.image_sent))?;
        Ok(self.progress())
    }

    /// Whether the footer may be released.
    #[must_use]
    pub fn gate(&self) -> Gate {
        if self.image_sent != self.mp.image_len {
            return Gate::Incomplete {
                image_sent: self.image_sent,
                image_len: self.mp.image_len,
            };
        }
        if self.digest.finish() != self.expected {
            return Gate::DigestMismatch;
        }
        match self.wire_before_trailer() {
            Some(expected) if self.wire == expected => Gate::Ready,
            Some(expected) => Gate::WireMismatch {
                wire: self.wire,
                expected,
            },
            None => Gate::WireMismatch {
                wire: self.wire,
                expected: 0,
            },
        }
    }

    /// Write the multipart footer - ONLY when [`gate`](Self::gate) reads
    /// [`Gate::Ready`] - wait for its acknowledgement, read the response
    /// to EOF and classify it.
    ///
    /// # Errors
    /// [`PacedError::GateRefused`] writes nothing and leaves the post
    /// open (more chunks can still be fed); every other failure after
    /// the first byte closes it.
    #[must_use = "the verdict decides whether a flash trigger may follow"]
    pub async fn finish<I: PacedIo>(&mut self, io: &mut I) -> Result<PacedOutcome, PacedError> {
        if self.finished {
            return Err(PacedError::AlreadyFinished);
        }
        if !self.started {
            return Err(PacedError::NotStarted);
        }
        match self.gate() {
            Gate::Ready => {}
            other => return Err(PacedError::GateRefused(other)),
        }
        self.finished = true;
        let footer = self.mp.footer();
        io.write_all(&footer)
            .await
            .map_err(|_| PacedError::Write { op: "footer" })?;
        self.wire += footer.len() as u64;
        io.wait_acked(AckPatience::Final)
            .await
            .map_err(|e| ack_error(e, "footer", self.image_sent))?;
        let mut raw = Vec::new();
        io.read_response(&mut raw)
            .await
            .map_err(|_| PacedError::Read)?;
        Ok(PacedOutcome {
            uploaded: self.image_sent,
            wire_bytes: self.wire,
            verdict: classify_verdict(&raw),
        })
    }
}

/// Map a wait failure at stage `op` onto [`PacedError`]; `image_sent`
/// is the progress to report on a timeout.
fn ack_error<E>(e: AckWaitError<E>, op: &'static str, image_sent: u64) -> PacedError {
    match e {
        AckWaitError::TimedOut => PacedError::AckTimedOut { op, image_sent },
        AckWaitError::Transport(_) => PacedError::AckFailed { op },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multipart::UPLOAD_FIELD;
    use crate::post::retain_verdict_bytes;

    const BOUNDARY: &str = "----WebKitFormBoundary0123456789abcdef";
    const HOST: &str = "192.0.2.50";
    const ENDPOINT: &str = "/upgrade.cgi";
    const IMAGE_LEN: u64 = 1500;

    /// Synthetic stand-ins for the server pages (shape only: status line,
    /// text/html, the phrase the classifier keys on).
    const SUCCESS_PAGE: &str = "HTTP/1.0 200 OK\r\nContent-type: text/html\r\n\r\n<html><body><div><span>Upgrade successfully!</span></div></body></html>";
    const START_PAGE: &str = "HTTP/1.0 200 OK\r\nContent-type: text/html\r\n\r\n<!DOCTYPE html><html><head><title>D-Link Router Recovery Mode</title></head><body><form enctype=multipart/form-data method=post action='upgrade.cgi'><input type=\"file\" name=\"firmware\"><input type=\"submit\" value=\"Upload\"></form></body></html>";

    /// A cheap stand-in for SHA-256: 64-bit FNV-1a.
    struct Fnv(u64);

    impl Fnv {
        fn of(data: &[u8]) -> u64 {
            let mut digest = Fnv(0xcbf2_9ce4_8422_2325);
            digest.update(data);
            digest.finish()
        }
    }

    impl RunningDigest for Fnv {
        type Digest = u64;
        fn update(&mut self, data: &[u8]) {
            for b in data {
                self.0 = (self.0 ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3);
            }
        }
        fn finish(&self) -> u64 {
            self.0
        }
    }

    /// The scripted transport: everything written, one entry per
    /// `wait_acked` call, a failure injectable per call index.
    struct ScriptIo {
        written: Vec<u8>,
        waits: Vec<AckPatience>,
        /// Result of the n-th `wait_acked` call; `None` entries and calls
        /// past the end succeed.
        wait_results: Vec<Option<AckWaitError<()>>>,
        /// Writes longer than this fail (0 disables).
        fail_writes_above: usize,
        response: Vec<u8>,
    }

    impl ScriptIo {
        fn new(response: &[u8]) -> Self {
            Self {
                written: Vec::new(),
                waits: Vec::new(),
                wait_results: Vec::new(),
                fail_writes_above: 0,
                response: response.to_vec(),
            }
        }

        fn waits(&self) -> String {
            self.waits
                .iter()
                .map(|p| match p {
                    AckPatience::Chunk => "c",
                    AckPatience::Final => "F",
                })
                .collect()
        }
    }

    impl HttpIo for ScriptIo {
        type Error = ();
        async fn write_all(&mut self, data: &[u8]) -> Result<(), ()> {
            if self.fail_writes_above != 0 && data.len() > self.fail_writes_above {
                return Err(());
            }
            self.written.extend_from_slice(data);
            Ok(())
        }
        async fn read_response(&mut self, out: &mut Vec<u8>) -> Result<(), ()> {
            retain_verdict_bytes(out, &self.response);
            Ok(())
        }
    }

    impl PacedIo for ScriptIo {
        async fn wait_acked(&mut self, patience: AckPatience) -> Result<(), AckWaitError<()>> {
            self.waits.push(patience);
            match self.wait_results.get(self.waits.len() - 1) {
                Some(Some(e)) => Err(*e),
                _ => Ok(()),
            }
        }
    }

    fn multipart() -> Multipart<'static> {
        Multipart {
            boundary: BOUNDARY,
            field: UPLOAD_FIELD,
            filename: "firmware.bin",
            image_len: IMAGE_LEN,
        }
    }

    fn image() -> Vec<u8> {
        (0..IMAGE_LEN).map(|i| (i % 251) as u8).collect()
    }

    fn new_post(expected: u64) -> PacedPost<'static, Fnv> {
        PacedPost::new(
            multipart(),
            HOST,
            ENDPOINT,
            Fnv(0xcbf2_9ce4_8422_2325),
            expected,
        )
    }

    /// Started post with the whole image fed and acknowledged.
    async fn fed_post(io: &mut ScriptIo, expected: u64) -> PacedPost<'static, Fnv> {
        let mut post = new_post(expected);
        post.start(io).await.expect("head");
        for chunk in image().chunks(post.max_chunk()) {
            post.send_chunk(io, chunk).await.expect("chunk");
        }
        post
    }

    #[test]
    fn head_matches_the_proven_uploader() {
        // Field order and values as captured from the Python uploader:
        // Content-Length before Content-Type, Connection: Keep-Alive.
        let head = new_post(0).request_head();
        assert_eq!(
            head,
            "POST /upgrade.cgi HTTP/1.1\r\n\
             Host: 192.0.2.50\r\n\
             Content-Length: 1704\r\n\
             Content-Type: multipart/form-data; boundary=----WebKitFormBoundary0123456789abcdef\r\n\
             Connection: Keep-Alive\r\n\
             \r\n"
        );
    }

    #[test]
    fn head_length_pins_the_field_proven_size() {
        // 184 bytes on the wire for the 15,992,609-byte factory image
        // (8-digit Content-Length) addressed to the 12-character recovery
        // address; the documentation address here is 2 characters shorter.
        let mp = Multipart {
            boundary: BOUNDARY,
            field: UPLOAD_FIELD,
            filename: "firmware.bin",
            image_len: 15_992_609,
        };
        let post = PacedPost::new(mp, HOST, ENDPOINT, Fnv(0), 0);
        assert_eq!(post.request_head().len(), 184 - 2);
    }

    #[tokio::test]
    async fn wire_bytes_equal_head_plus_content_len() {
        let mut io = ScriptIo::new(SUCCESS_PAGE.as_bytes());
        let mut post = fed_post(&mut io, Fnv::of(&image())).await;
        let expected_head = post.request_head();
        let mp = multipart();
        let content_len = mp.content_len().expect("sane size");

        assert_eq!(post.gate(), Gate::Ready);
        assert_eq!(
            post.wire_before_trailer(),
            Some(expected_head.len() as u64 + content_len - mp.footer().len() as u64)
        );
        let out = post.finish(&mut io).await.expect("finish");
        assert_eq!(out.uploaded, IMAGE_LEN);
        assert_eq!(
            out.wire_bytes,
            expected_head.len() as u64 + content_len,
            "request bytes = head + Content-Length exactly"
        );
        assert_eq!(out.wire_bytes as usize, io.written.len());
        assert_eq!(post.total_wire_bytes(), Some(out.wire_bytes));
        // body_after the head is exactly the multipart framing
        let body = &io.written[expected_head.len()..];
        assert_eq!(&body[..mp.header().len()], &mp.header()[..]);
        assert_eq!(
            &body[mp.header().len()..mp.header().len() + IMAGE_LEN as usize],
            &image()[..]
        );
        assert_eq!(&body[body.len() - mp.footer().len()..], &mp.footer()[..]);
    }

    #[tokio::test]
    async fn one_ack_wait_per_write_and_final_patience_for_footer() {
        let mut io = ScriptIo::new(SUCCESS_PAGE.as_bytes());
        let mut post = fed_post(&mut io, Fnv::of(&image())).await;
        // head, multipart header, three image chunks (512, 512, 476)
        assert_eq!(io.waits(), "ccccc");
        post.finish(&mut io).await.expect("finish");
        assert_eq!(io.waits(), "cccccF");
    }

    #[tokio::test]
    async fn footer_is_held_on_a_short_read() {
        let mut io = ScriptIo::new(SUCCESS_PAGE.as_bytes());
        let mut post = new_post(Fnv::of(&image()));
        post.start(&mut io).await.expect("head");
        let img = image();
        post.send_chunk(&mut io, &img[..512]).await.expect("c1");
        post.send_chunk(&mut io, &img[512..1024]).await.expect("c2");
        let before = io.written.len();

        assert_eq!(
            post.gate(),
            Gate::Incomplete {
                image_sent: 1024,
                image_len: IMAGE_LEN
            }
        );
        assert_eq!(
            post.finish(&mut io).await,
            Err(PacedError::GateRefused(Gate::Incomplete {
                image_sent: 1024,
                image_len: IMAGE_LEN
            }))
        );
        assert_eq!(io.written.len(), before, "the footer never left");
        assert_eq!(
            io.waits(),
            "cccc",
            "no wait, no read: finish refused up front"
        );

        // the post stays open: feeding the rest completes it normally
        post.send_chunk(&mut io, &img[1024..]).await.expect("c3");
        let out = post.finish(&mut io).await.expect("finish");
        assert_eq!(out.verdict, PacedVerdict::Armed);
    }

    #[tokio::test]
    async fn footer_is_held_on_a_digest_mismatch() {
        let mut io = ScriptIo::new(SUCCESS_PAGE.as_bytes());
        let mut post = fed_post(&mut io, Fnv::of(b"a different image")).await;
        let before = io.written.len();
        assert_eq!(post.gate(), Gate::DigestMismatch);
        assert_eq!(
            post.finish(&mut io).await,
            Err(PacedError::GateRefused(Gate::DigestMismatch))
        );
        assert_eq!(io.written.len(), before, "the footer never left");
        assert!(io.written.ends_with(&image()[..]), "image bytes intact");
    }

    #[tokio::test]
    async fn ack_timeout_mid_body_reports_how_far_the_upload_got() {
        let mut io = ScriptIo::new(SUCCESS_PAGE.as_bytes());
        // wait #4 (0-based 3) = the second image chunk's ACK
        io.wait_results = vec![None, None, None, Some(AckWaitError::TimedOut)];
        let mut post = new_post(Fnv::of(&image()));
        post.start(&mut io).await.expect("head");
        let img = image();
        post.send_chunk(&mut io, &img[..512]).await.expect("c1");
        assert_eq!(
            post.send_chunk(&mut io, &img[512..1024]).await,
            Err(PacedError::AckTimedOut {
                op: "body",
                image_sent: 1024
            })
        );
        assert_eq!(post.progress().image_sent, 1024, "the chunk IS on the wire");
        assert_eq!(io.waits(), "cccc");
    }

    #[tokio::test]
    async fn transport_failure_while_waiting_is_not_a_timeout() {
        let mut io = ScriptIo::new(SUCCESS_PAGE.as_bytes());
        io.wait_results = vec![Some(AckWaitError::Transport(()))];
        let mut post = new_post(Fnv::of(&image()));
        assert_eq!(
            post.start(&mut io).await,
            Err(PacedError::AckFailed { op: "head" })
        );
        assert!(post.committed());
    }

    #[tokio::test]
    async fn footer_timeout_is_reported_after_the_footer_left() {
        // The server verifies the image before it ACKs the footer; a wait
        // that still expires is reported at the footer stage, with the
        // footer already on the wire (the upload itself is complete).
        let mut io = ScriptIo::new(SUCCESS_PAGE.as_bytes());
        let mut post = fed_post(&mut io, Fnv::of(&image())).await;
        io.wait_results = vec![Some(AckWaitError::TimedOut)];
        io.waits.clear();
        assert_eq!(
            post.finish(&mut io).await,
            Err(PacedError::AckTimedOut {
                op: "footer",
                image_sent: IMAGE_LEN
            })
        );
        assert_eq!(io.waits(), "F");
        assert!(io.written.ends_with(&multipart().footer()[..]));
    }

    #[tokio::test]
    async fn oversize_chunk_is_refused_before_the_digest_moves() {
        let mut io = ScriptIo::new(SUCCESS_PAGE.as_bytes());
        let mut post = new_post(Fnv::of(&image()));
        post.start(&mut io).await.expect("head");
        let img = image();
        let before = io.written.len();
        assert_eq!(
            post.send_chunk(&mut io, &img[..513]).await,
            Err(PacedError::ChunkTooLarge {
                max_chunk: 512,
                chunk: 513
            })
        );
        assert_eq!(io.written.len(), before, "nothing left");
        assert_eq!(io.waits(), "cc");
        // the refused bytes were not digested: the honest feed still arms
        for chunk in img.chunks(512) {
            post.send_chunk(&mut io, chunk).await.expect("chunk");
        }
        assert_eq!(
            post.finish(&mut io).await.expect("finish").verdict,
            PacedVerdict::Armed
        );
    }

    #[tokio::test]
    async fn chunk_limit_can_only_be_lowered() {
        let mut io = ScriptIo::new(SUCCESS_PAGE.as_bytes());
        let mut post = new_post(Fnv::of(&image())).with_max_chunk(64);
        assert_eq!(post.max_chunk(), 64);
        post.start(&mut io).await.expect("head");
        assert_eq!(
            post.send_chunk(&mut io, &image()[..65]).await,
            Err(PacedError::ChunkTooLarge {
                max_chunk: 64,
                chunk: 65
            })
        );
        post.send_chunk(&mut io, &image()[..64])
            .await
            .expect("within the lowered limit");
        assert_eq!(
            new_post(0).with_max_chunk(4096).max_chunk(),
            512,
            "never widened"
        );
        assert_eq!(
            new_post(0).with_max_chunk(0).max_chunk(),
            512,
            "0 keeps the default"
        );
    }

    #[tokio::test]
    async fn empty_and_overrunning_chunks_are_refused() {
        let mut io = ScriptIo::new(SUCCESS_PAGE.as_bytes());
        let mut post = fed_post(&mut io, Fnv::of(&image())).await;
        let before = io.written.len();
        assert_eq!(
            post.send_chunk(&mut io, b"").await,
            Err(PacedError::EmptyChunk)
        );
        assert_eq!(
            post.send_chunk(&mut io, b"x").await,
            Err(PacedError::ImageOverrun {
                image_len: IMAGE_LEN,
                sent: IMAGE_LEN,
                chunk: 1
            })
        );
        assert_eq!(io.written.len(), before);
        assert_eq!(post.gate(), Gate::Ready, "refusals changed nothing");
    }

    #[tokio::test]
    async fn order_violations_write_nothing() {
        let mut io = ScriptIo::new(SUCCESS_PAGE.as_bytes());
        let mut post = new_post(Fnv::of(&image()));
        assert_eq!(
            post.send_chunk(&mut io, b"x").await,
            Err(PacedError::NotStarted)
        );
        assert_eq!(post.finish(&mut io).await, Err(PacedError::NotStarted));
        assert!(io.written.is_empty());

        post.start(&mut io).await.expect("head");
        assert_eq!(post.start(&mut io).await, Err(PacedError::AlreadyStarted));

        let mut done = fed_post(
            &mut ScriptIo::new(SUCCESS_PAGE.as_bytes()),
            Fnv::of(&image()),
        )
        .await;
        let mut io2 = ScriptIo::new(SUCCESS_PAGE.as_bytes());
        done.finish(&mut io2).await.expect("finish");
        assert_eq!(
            done.send_chunk(&mut io2, b"x").await,
            Err(PacedError::AlreadyFinished)
        );
        assert_eq!(
            done.finish(&mut io2).await,
            Err(PacedError::AlreadyFinished)
        );
        assert_eq!(done.start(&mut io2).await, Err(PacedError::AlreadyStarted));
    }

    #[tokio::test]
    async fn write_failures_name_their_stage() {
        let mut post = new_post(Fnv::of(&image()));
        let mut io = ScriptIo::new(b"");
        io.fail_writes_above = 10;
        assert_eq!(
            post.start(&mut io).await,
            Err(PacedError::Write { op: "head" })
        );
        assert_eq!(post.start(&mut io).await, Err(PacedError::AlreadyStarted));

        let mut io = ScriptIo::new(b"");
        io.fail_writes_above = 400;
        let mut post = new_post(Fnv::of(&image()));
        post.start(&mut io).await.expect("head is under the limit");
        assert_eq!(
            post.send_chunk(&mut io, &image()[..512]).await,
            Err(PacedError::Write { op: "body" })
        );
        assert_eq!(
            post.progress().image_sent,
            0,
            "a failed write is not a sent chunk"
        );
    }

    #[test]
    fn wire_mismatch_is_a_refused_gate() {
        // Internal invariant: a transport whose byte accounting is out of
        // line with the framing (here: a `wire` counter one byte high)
        // never passes. The public API cannot produce this state.
        let mut forged = fed_state();
        let expected = forged.wire;
        forged.wire += 1;
        assert_eq!(
            forged.gate(),
            Gate::WireMismatch {
                wire: expected + 1,
                expected
            }
        );
        assert_eq!(fed_state().gate(), Gate::Ready);
    }

    /// A post whose counters read "complete", built without a transport.
    fn fed_state() -> PacedPost<'static, Fnv> {
        let img = image();
        let mut post = new_post(Fnv::of(&img));
        post.started = true;
        post.digest.update(&img);
        post.image_sent = IMAGE_LEN;
        post.wire = post.wire_before_trailer().expect("sane sizes");
        post
    }

    /// Must-flag table for the classifier. A miss on row 1 leaves an
    /// armed session un-triggered (a silent no-flash); a false hit on rows
    /// 4-7 closes an unarmed session or reports success for a page the
    /// server draws for anyone.
    #[test]
    fn classification_table() {
        assert_eq!(
            classify_verdict(SUCCESS_PAGE.as_bytes()),
            PacedVerdict::Armed
        );
        assert_eq!(
            classify_verdict(b"HTTP/1.0 200 OK\r\nContent-type: text/html\r\n\r\n<html><title>D-Link Router Recovery Mode - Firmware Invalid</title></html>"),
            PacedVerdict::Invalid {
                pattern: "Firmware Invalid"
            }
        );
        assert_eq!(
            classify_verdict(b"HTTP/1.0 200 OK\r\n\r\nUpdate failure! Because your update image is too long ! Please select a small one."),
            PacedVerdict::Invalid {
                pattern: "Update failure"
            }
        );
        assert_eq!(
            classify_verdict(b"HTTP/1.0 200 OK\r\n\r\nChecksum validation failed! You should translate image again!"),
            PacedVerdict::Invalid {
                pattern: "Checksum validation failed"
            }
        );
        // must stay silent: the start page is HTML but is NOT acceptance
        assert_eq!(
            classify_verdict(START_PAGE.as_bytes()),
            PacedVerdict::Unexpected {
                snippet: START_PAGE
                    .split("\r\n\r\n")
                    .nth(1)
                    .expect("body")
                    .chars()
                    .take(120)
                    .collect()
            }
        );
        // a bare HTTP status line is not a verdict either
        assert_eq!(
            classify_verdict(b"HTTP/1.0 200 OK\r\n"),
            PacedVerdict::Unexpected {
                snippet: String::from("HTTP/1.0 200 OK")
            }
        );
        assert_eq!(classify_verdict(b""), PacedVerdict::NoResponse);
        assert_eq!(
            classify_verdict(b"\r\n\r\n  \r\n"),
            PacedVerdict::NoResponse
        );
        // non-printable garbage is "something answered", shown as hex
        assert_eq!(
            classify_verdict(b"\x00\x01\xff"),
            PacedVerdict::Unexpected {
                snippet: String::from("0001ff")
            }
        );
    }

    #[test]
    fn success_wins_over_a_rejection_phrase_in_the_same_page() {
        // The success page carries the WARNING list; order of matching is
        // a policy, and it is: acceptance phrase first.
        let both = format!("{SUCCESS_PAGE}<li>Firmware Invalid</li>");
        assert_eq!(classify_verdict(both.as_bytes()), PacedVerdict::Armed);
    }

    #[test]
    fn unexpected_snippet_is_printable_and_bounded() {
        let long: String = core::iter::repeat_n('x', 500).collect();
        let raw = format!("HTTP/1.0 200 OK\r\n\r\n{long}\n\t\u{7f}");
        match classify_verdict(raw.as_bytes()) {
            PacedVerdict::Unexpected { snippet } => {
                assert_eq!(snippet.len(), 120);
                assert!(snippet.chars().all(|c| c.is_ascii_graphic() || c == ' '));
            }
            other => panic!("expected Unexpected, got {other:?}"),
        }
    }

    #[test]
    fn trigger_request_is_the_ignored_path_in_one_write() {
        assert_eq!(TRIGGER_GET, b"GET /bgb.jpg HTTP/1.0\r\n\r\n");
        assert!(TRIGGER_GET.len() <= DEFAULT_CHUNK_BYTES);
        assert_eq!(DEFAULT_CHUNK_BYTES, 512);
    }
}
