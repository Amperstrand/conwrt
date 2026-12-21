# zycast — Zyxel multicast bootloader protocol: reference and operations handbook

This document generalizes the original NR7101-specific notes into the
framework-wide reference. Sources: the protocol description reverse
engineered by Bjørn Mork (OpenWrt `firmware-utils` `zycast.c`, 2024),
serial-console captures from real NR7101 flashes, and the NR7302 field
flashing guide.

## 1. Wire protocol

UDP datagrams to multicast **225.0.0.0:5631**; source address and port are
arbitrary. Each datagram = 30-byte header + payload:

| off | size | field | notes |
| --- | --- | --- | --- |
| 0 | 4 | magic | `7a 79 78 00` (`"zyx\0"`) |
| 4 | 2 | checksum | one's-complement sum of payload bytes |
| 6 | 4 | packet id | sequential from 0 per file, u32 BE |
| 10 | 4 | packet length | payload bytes (≤ 1024) |
| 14 | 4 | file length | total bytes of this file |
| 18 | 2 | unused bits | upper half of the image bitmap |
| 20 | 1 | image type | single bit (this packet's file) |
| 21 | 1 | images | bitmap of all types in the transfer |
| 22 | 2 | country | two uppercase ASCII chars |
| 23 | 1 | flags | post-transfer actions |
| 24 | 5 | reserved | unused by observed implementations |

Image types: `bootbase` 0x01 (bootloader — **never send**), `rom` 0x02,
`ras` 0x04 (firmware), `romd` 0x08, `backup` 0x10.
Flags: `set-debug` 0x01, `erase-rom` 0x02, `erase-romd` 0x04 (destructive).

**Invariants pinned by the oracle tests** (byte-identical to `zycast.c`):

* chunk payload is **exactly 1024 bytes** except the final packet
  (smaller corrupts the download, larger hangs the receiver),
* checksum = `((sum >> 16) + sum) as u16` over payload bytes,
* the transfer-wide `images` bitmap is constant across all packets,
* packet ids restart at 0 for each file.

## 2. Receiver behaviour (modelled in `zycast_receiver.rs`, calibrated to hardware logs)

* The bootloader enters "Multiboot Listening…" during power-on and joins
  the multicast group — **start the sender first, then power the device**
  (field-proven on NR7302; the whole run can take 1–2 hours).
* No acknowledgement is ever sent; diagnostics are serial-console only
  (`conwrt zycast observe` + `tcpdump … igmp` watch the wire).
* Sequencing: packets are accepted in contiguous order from id 0; a gap
  triggers *rollback* ("Roll back to receive previous RAS packet ID") and
  the file restarts on the sender's next loop; a late-joining receiver
  waits for the wrap to id 0. Loss and late join therefore cost nothing
  but time — as long as the sender keeps looping.
* After a complete file: "Image checking PASS!" (HDR0 CRCs), then the
  flash write. On the NR7101 the `ras` image is written to **both**
  Kernel (0x140000) and Kernel2 (0x2140000), 0x20000-byte erase blocks,
  factory bad blocks skipped with relocation ("bad block: 440000, try
  next: 460000").
* Flash offsets are **hardcoded per bootloader build** — they do not
  follow the device's partition table. This is why every profile carries
  its own write map and why unverified maps are never guessed.
* Bootloader families differ: `Multiboot client 1.6` (DX5401-B1) receives
  the stream but **rejects unsigned images at signature verification** —
  the profile's `signature_gate` blocks sending.

## 3. Safety model (conwrt generalization)

Gates (all must pass; see `safety.rs`): profile-evidence, signature,
image-type, bootbase (never), image-header (`HDR0` + both CRCs),
model-id (image ≡ profile; mismatch is fatal), size, erase-flags,
flash-mutex. Overrides are explicit CLI flags; `bootbase` has no override.

**Flash mutex**: earlier single-device tooling bound a mutex port the
sender itself never used (ephemeral source port), so concurrent senders
could both proceed. The conwrt sender **binds its own source port
exclusively** (default 5634) — the bind *is* the mutex — with an advisory
`flock` as backup for ephemeral-port runs.

**Loop policy**: conwrt's sender is **bounded by default** (15 loops; the
stream ends by itself). `--loops N` picks another count and `--forever`
opts into an unbounded stream (Ctrl-C to stop). Bounded is the default on
purpose: the bootloader listens on EVERY boot, so an unbounded sender is a
reflash loop (the 2026-09 incident class, `docs/zycast.md` §1b). Keep the
count high enough (15 is the bench-proven figure): too few loops risk a
receiver that powered on late never seeing a complete sequence. The
sender also requires an explicit `--interface`; without one it refuses
rather than letting the OS default route decide where the firmware goes.

**Write window**: after the stream the bootloader writes the kernel for
minutes. Do not power-cycle the device during that window (`docs/zycast.md`
§1b: a power cut there wedges the unit); one boot cycle after it engages
the new image.

## 4. Operating procedure (per-model)

1. `conwrt zycast profiles` — pick the model, read its evidence grade.
2. Back up **both** firmware partitions over SSH (`mtd`/`nanddump`) — a
   zycast flash overwrites them with no undo. If the device still runs
   stock firmware and you have no root on it, a partition dump is not
   possible: download the vendor firmware for the exact model instead,
   check its header (`conwrt analyze image`: right board id and model id,
   CRCs OK) and keep it as the rollback artifact. The same zycast channel
   that installed OpenWrt takes the vendor image back.
3. Build/obtain a `HDR0` image for the exact model
   (`conwrt zytrx build --profile <model>`), verify
   (`conwrt zycast validate --profile <model> <image>`), rehearse
   (`conwrt zycast simulate --profile <model>`). The NR7102 takes an `HDR2`
   image instead (`conwrt hdr2 build`); the NR7302 takes a ZIP-FOTA archive
   that conwrt reads and checks but does not build
   (`docs/zycast/issues/007-nr7302-zip-fota-hdr1.md`).
4. Isolated L2 network (switch, no other hosts), host static IP (the
   NR7302 guide uses 192.168.1.4/24).
5. Start the sender, *then* power the device:
   `sudo conwrt zycast send --profile <model> --interface <ip> <image>`.
6. Watch the serial console if you have one; on success the device
   reboots — stop the sender (Ctrl-C) before flashing anything else.
7. ISP-locked units (NR7103/SN23 reports) may have multicast disabled —
   check the profile grade and the serial console before trusting a
   silent run.

## 5. Verification

`cargo test --workspace` runs the unit suite, the profile matrix and the
oracle tests; the oracle tests compile the unmodified upstream C tools
and assert byte-exact wire equivalence in both directions (see
`tests/oracle_compat.rs` and `tests/oracle/record_shim.c`).
