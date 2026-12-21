# ADR 0015: The D-Link tinytcp recovery loader is driven with kernel sockets, not an HTTP client

Status: proposed (lands with the implementing PR; the trigger shapes stay
gated on a first hardware run of `conwrt recovery-flash`)
Reversible: yes — the hand-written part is one uploader behind
`conwrt-executor::paced`; the orchestration around it does not care how the
bytes leave

## Context

ADR-0001 principle 7 ("libraries-first") asks for a recorded justification
wherever Rust protocol code is hand-rolled. The recovery flash of the D-Link
COVR-C1200 A1 (`docs/DLINK-C1200-RECOVERY-FLASH.md`) is such a case.

What decides whether this loader writes an image is not HTTP but TCP:

- the upload must be **paced per acknowledgement** — one 512-byte segment,
  then wait until the kernel reports the peer's ACK (the server's window
  is 1024 bytes and its stack stalls under a modern sender);
- the write is **started by a segment shape**: a request whose FIN rides in
  the same segment (`TCP_CORK`, then `shutdown`) reaches `SCLOSE`; the same
  request sent as data-then-FIN ends in `CLOSING` and never flashes;
- one connection must be **kept open on purpose** while another is closed
  on purpose, and the first must end in an RST if the flash is not to
  start by accident.

An HTTP client library (reqwest, ureq, hyper) does not expose any of this:
it owns connection lifetime, buffers and coalesces writes, and has no
notion of when a given byte was acknowledged. Raw sockets would allow all
of it but need `unsafe` and root, and the workspace is `unsafe_code =
"forbid"`.

## Decision

Drive the loader with **kernel TCP sockets** — `socket2` for the socket
options (`TCP_CORK`, `TCP_QUICKACK`, `SO_LINGER`, `SO_BINDTODEVICE`) and
`tokio` for the I/O — and read the acknowledgement from `/proc/net/tcp`
(`tx_queue == 0` for the connection's row). The HTTP that is needed is a
single multipart POST; its wire format is produced by our own encoder,
`conwrt-executor::paced`, which is `no_std` and byte-level tested.

Crates are used wherever they fit (`socket2`, `tokio`, `sha2`,
`thiserror`). The hand-written surface is the uploader and the trigger
connections, nothing else.

Fitness test, in the XMODEM precedent's spirit: a loopback stand-in of the
GPL server's session rules (`providers/conwrt-local-std/src/dlink_fake.rs`,
written line by line from `102-add-tcp.patch`) that the whole flash is run
against in unit tests.

## Consequences

- The implementation is Linux-only (`/proc/net/tcp`, `TCP_CORK`), behind
  `#[cfg(target_os = "linux")]`.
- No library features come along: no proxy, no TLS, no redirects. None is
  wanted — the peer is a bootloader on a point-to-point link.
- Correctness rests on two things that must be named whenever the code is
  cited: the stand-in's fidelity to the GPL patch, and a hardware run.
  The upload path is hardware-proven (by the raw-socket uploader this
  port follows); the kernel-socket trigger is not yet.

## Alternatives considered

- **reqwest / ureq / hyper**: cannot express acknowledgement-gated writes
  or FIN placement; driving them through a custom transport would leave
  the same socket code in place with less control.
- **raw sockets (AF_PACKET)**: the reference uploader's approach; needs
  `unsafe` and a hand-written TCP state machine, which the workspace
  forbids and nobody should maintain.
- **Python uploader only**: it stays as the reference and the fallback,
  but the runtime core is Rust-first (ADR-0001).

## Open questions

- Does the kernel-socket `lastack` trigger behave on the unit exactly as
  on loopback (delayed ACK, link flap timing)? First hardware run.
- Do the `dance` and upload-connection-FIN shapes start the write in an
  armed session on the unit, as the patch says? Rehearsals covered an
  unarmed session only.
