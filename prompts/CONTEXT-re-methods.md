# RE method notes — context file

Companion to the re-01..re-06 prompts: concrete techniques that repeatedly
paid off, with pointers to the prompts that use them.

## Static analysis shortcuts

- **Handler tables first.** Embedded web servers dispatch from
  {fnptr, name} tables in .data with fixed stride. Find one known form
  name, walk the table, get the full handler inventory with addresses in
  minutes (`grep` the binary for goform-ish strings; the table sits next
  to them).
- **Sink strings before disasm.** `"cmd prefix%*s"` strings with `%s`
  inside a command-looking literal mark `snprintf+system` sinks; the
  prefix length is your payload budget once you read the buffer size
  from the `memset`/`sub sp` around the call.
- **Charset gates are tiny.** Read the validation function itself —
  typically 4–5 blocked characters applied dispatcher-wide, then
  per-handler format checks (digits-only, enum strcmp) that kill the
  *other* parameters. Enumerate every parameter of every handler.
- **PIC string references**: embedded ARM builds often use
  `ldr rX, [pc, #imm]` + `add rX, pc, rX` literal pools rather than
  movw/movt — xref scanners must follow that pattern (movw/movt-only
  scanners find nothing).
- **qemu-user executes the firmware's own binaries** (`qemu-arm -L
  <rootfs> <rootfs>/bin/busybox ...`) — settle behavioral questions
  (flag parsing, applet availability) without hardware. Run unknown
  binaries in a container.

## Known-plaintext delta RE (see re-05)

- Verify every parse level against owned images: declared sizes vs
  actual, per-block CRC pairs vs actual blocks, decoded copy-ranges vs
  both sides.
- Consecutive deltas often cross-verify through their CRC fields (delta
  N's target CRCs == delta N+1's source CRCs) — free integrity without
  intermediate images.
- Raw-byte scatter search (32-byte windows mapped piecewise-linearly)
  distinguishes "custom codec" from "raw bytes in a surprising order"
  in minutes.

## Live lab (see re-02/re-03)

- Observable ladder: form text → ICMP (bounded) → HTTP callback server →
  config-store readback oracle. Two independent channels before anything
  clever.
- The config-readback oracle (`nv set key=$(cmd)` + config-get) turns a
  blind channel into a shell — single-line values only (word splitting).
- Reboot-recovery behavior differs per mechanism: record whether state
  survives (nvram keys do, /tmp does not) before you rely on retries.

## Documentation cadence that survives context loss

- Append-only worklog with one-line verdicts per experiment; commit at
  every phase boundary; end each session with next-step briefs precise
  to the exact next command.
- Publish methodology prompts (like these) as the generalizable residue
  of each project; keep payloads/addresses in the private repo and point
  to it.

## OTA delta format RE (see re-05)

Multi-layer containers are the norm for embedded OTA:
- The outer package (ZIP or custom magic) wraps per-partition containers
- Partition containers wrap either block-level diffs (custom formats with
  CRC-verified block maps) or file-level patches (often bsdiff + LZMA)
- Update scripts (shell) are embedded and reveal daemon inventories,
  partition layouts, and factory defaults
- The diff format decoder ships in the product itself — find the update
  daemon/binary and its debug strings name every header field

Key technique: the debug/log strings in the update binary contain the
entire header field vocabulary (state=0 through state=6 in ZTE's ZFUSDK
named every writeUnitHeader field). Read the binary's log formats before
fighting the binary format.

## Vendor package triage (see zycast-01)

A vendor upgrade package answers identity questions in minutes, with no
device and no risk. For Zyxel's `zytrx` containers:

- **Checksum before parsing.** `md5sum` against the vendor's release note
  first; a redirect page saved as a `.bin` parses as nothing and wastes an
  hour.
- **The magic on disk is text, the value is not.** `30 52 44 48` ("0RDH") is
  the u32 `0x30524448` stored big-endian. ASCII "HDR0" is the byte-swapped
  form, which no receiver accepts; "HDR2" is another generation entirely
  (656-byte header, little-endian integers). Do not generalise one to the
  other.
- **CRC convention:** zlib's CRC-32 with the final XOR undone. The header CRC
  (at +0x174) covers the header with its own field zeroed; the image CRC (at
  +0x0c) runs to `len_t`, past `len_p` when a block follows the payload.
  Tool: `scripts/zyimage_generations.py`.
- **`fw_encrypt` (+0x84) = 1** marks an OpenSSL `Salted__` payload. It cannot
  be unpacked without the device key; read chip id, board id, model id and
  version from the header (they are clear text) and stop.
- **Read the model id (+0x11c) three ways** — big-endian, little-endian, and
  the NR7101 bootloader's per-byte digit gate — before deciding which reading
  a receiver compares. The vendor builders do not agree.
- **The receiver binary names its own gates.** `strings` on the multicast
  daemon (the stock rootfs ships it as `zyMultiboot`) lists every check it
  prints: signature of the packet, image magic, model id, two CRCs, and any
  refusal. Same principle as the OTA section above: read the log formats
  before fighting the binary format.
- **Where the receiver lives decides what a flash is worth.** A receiver in
  the bootloader (runs on every boot) is a rescue path. A daemon started by
  an rc script inside the stock firmware is an install path only: it needs a
  bootable stock system, arms late, and generally writes one slot.
- **Keep the artifacts out of the repo.** Tests that need real packages pick
  them by MD5 from a directory named in an environment variable and skip
  otherwise (`tests/test_zyimage_generations.py`).

## Bootloader decode (see re-07; LTE3316 campaign)

- **The ARP probe is the cheapest architectural answer in RE**: a raw-socket
  who-has loop during a power-on tells you in 10 seconds whether the
  bootloader's automatic boot path processes frames at all — the
  serial-free question — before any disassembly or any flash. A bootloader
  that never answers ARP will never answer anything you send, whatever
  receiver code its binary contains.
- **A reference wire implementation is a generation, not a spec**: decode
  the receiver's parser from its binary. The LTE3316 spoke an older
  zycast dialect (image type at packet byte 19 vs the reference's 20; a
  single-fold non-complemented checksum) — both differences silent, both
  found only by reading the receiver's own code.
- **PIC MIPS GOT resolution is the expensive part of bootloader RE**:
  per-function `gp = disp + $t9`, stale stored pointers corrected at boot
  by a segment delta, and runtime-resolved zero slots. Pin one known
  function (a decoded checksum) to calibrate the delta before trusting
  any slot; expect some doors to be statically undecodable and say so.
- **Ghidra headless + small Java scripts = batch decompilation**: import
  at a base address, force-disassemble the non-erased runs, create
  functions at prologue-scanned starts, decompile to per-function .c
  files, then grep the C. Ghidra 12 has no Jython — write .java.
- **Two-way format validation**: a builder that reproduces a known-good
  artifact byte-for-byte (the LTE3316's stock RAS header), plus a parser
  simulation that assembles the builder's output and rejects the mutants.
  Round-tripping with your own simulation proves nothing; the byte-exact
  reproduction of the real artifact is the anchor.
- **Start RE from the boot entry, not the feature strings**: the entry
  function's call graph bounds everything the device does without
  serial. The LTE3316's receiver decoded beautifully — and was serial-
  menu-gated; the boot main (decoded last) had the answer.
