# LTE3316-M604 bootloader RE — the zycast root cause (2026-12-21 Ghidra session)

Scope: the banked Bootloader.bin (MitraStar/AMIT bootbase, "U-Boot 1.1.3"
banner, Z-Loader Multiboot client embedded), full Ghidra decompilation
(282 functions, artifacts in `re/` + `/tmp/opencode/lte3316/decomp/`).

## Memory map (runtime)

- bootbase loaded at **0x81E00000**; file offset X = 0x81E00000 + X
- code part 1: file 0x00000-0x1FFFF (0x81E00000+)
- strings + code part 2: file 0x20000+ (string base 0x81E20000)
- GOT slots: file 0x284xx-0x287xx; per-function `gp = disp + entry` (PIC)
- receiver control block: 0x81E086C0-C9 (packet counter, state, arming flag)

## THE ROOT CAUSE of the failed 2026-12-20 zycast attempt

The Multiboot packet processor (file 0x24490) decodes the **image type
from packet byte 19** — the conwrt/zycast.c reference wire puts it at
**byte 20** (bytes 18-19 are "unused" = 0 there). With the conwrt sender:

- every packet armed the receiver ("Receive first multiboot packet"),
- then hit the type switch with type=0 → **"get unknow file flag"** →
  rejected; after 2001 bad packets the receiver gives up (state 2).
- All silently (serial-only output). 108,255 packets, zero effect.

The conwrt wire is the *newer generation* dialect (NR7101/LTE5388-class
receivers read byte 20). This bootloader is the older MitraStar dialect.

## The receiver (as decoded)

- **Arming**: ANY first packet with (byte20|byte21) != 0 arms it — no boot
  flag, no serial, no debug flag needed. The listen window = the boot
  countdown (6 × 1 s), which EXTENDS while the receiver is active.
- Type switch (byte 19): 0x01→bootbase(0), 0x02→rom(3), 0x04→RAS(1),
  0x08→romd(2), 0x20→(5), 0x80→(7) — the last two are the "RAS2" paths.
- Per-packet checksum (DECODED from file 0x24464): sum all payload bytes
  into u32, fold ONCE ((sum>>16)+sum), truncate to u16, **NO complement** —
  bit-identical to zycast.c's chksum and conwrt-protocols' checksum().
  (The first v2-sender draft wrongly complemented; fixed + re-validated.)
- Chunks: stored at recv_buf + packet_id*1024; recv_buf = RAM/2 +
  0x80100000 (128 MB unit → 0x84100000).
- Size cap: file_len ≤ 0x3200000 (50 MB).
- Completion: all chunks present → captures country (22-23) + the
  SetDebug flag bit (byte 24 & 1) → state 1 → the boot processes it
  (write + apply flags).
- **No signature gate observed** in the receive path; the write path
  reuses the flash-boot validation (magic 0RDH/1RDH/2RDH + header CRC
  ~CRC32 + uImage magic/hcrc — the routine at file 0x1440-0x1798,
  fully decoded earlier; see mk_ras.py in this recipe).

## The corrected sender

`re/zycast-v2-sender.py` — identical to the reference wire except the
type byte at 19 (kept at 20-21 too: the validity gate needs them nonzero
and the completion compare uses byte20<<8|byte21).

`re/zycast-receiver-sim.py` — the receiver's state machine from the
decompilation, with the two-way self-test: the corrected sender's packets
assemble BYTE-EXACT; the old conwrt layout reproduces the hardware's
silent rejection; checksum mutants are caught.

## Open items (hardware-gated)

- The checksum variant confirmation (the receive path never reached the
  checksum gate in the v1 attempt — the type gate failed first)
- The write-target map (RAS slot 1 / slot 2 / both) and the sequence the
  receiver stamps on write
- The post-completion processing detail (the GOT indirection past the
  countdown's state-1 call was not fully resolved)

## The write path (decoded 2026-12-21 during the live retry, file 0x23f00-0x24080)

The receiver's write logic — the last open item:

1. Read BOTH slot RAS headers (0x300000 + 0x3600000)
2. Compare their imageSequence fields (header +0x124)
3. Write target = the slot with the LOWER sequence (the inactive one)
4. The received image's sequence is PATCHED to max+1 at +0x124, and the
   header CRC at +0x174 is RECOMPUTED by the receiver after the patch
   (self-consistent: the payload's own seq/crc32_h values are advisory)
5. printf("Write partition %d imageSequence %d") → the flash write

Also decoded during the retry: the IP layer (frame handler at file
0x3f78) EXPLICITLY whitelists destination 225.0.0.0 (the 0xE1000000
compare) — the multicast is accepted by design; requires a valid IP
header checksum and no fragmentation.

The full chain: multicast accepted → UDP 5631 → receiver (byte-19 type,
single-fold checksum) → chunk assembly → write to the inactive slot
with max+1 sequence → boot picks the highest sequence.

## THE DEFINITIVE FINDING (2026-12-21, the boot main at file 0x2000C)

The automatic boot path decoded end-to-end:
  Z-LOADER banner → init → bootdelay = **1 second hardcoded** (the env's 5 is
  unused) → printf("Hit ESC key to stop autoboot:") → ONE loop iteration:
  printf("%2d"), delay(1s), **kbhit()/getc() — the SERIAL keyboard only** →
  boot from flash (slot selection by imageSequence). **NO network calls
  anywhere in the automatic boot.**

The "wait multiboot..." receiver function (file 0x26334), the ARP responder,
the TFTP paths, and the AT commands are ALL serial-menu-gated on this
generation (the 2019 MitraStar bootbase). The NR7101-class Z-Loaders
auto-listen at every boot; this one does not — that is why every remote
avenue (three zycast dialects incl. broadcast, the ARP probe across all
boot windows, the reset-hold MRD restore — which worked, 3-blink-confirm)
went into a void: the network never runs without serial.

**Conclusion: serial is the only recovery door. Everything is prepared for
it (the console driver, the tftpd on 192.168.1.3 with the validated image,
the AT-command map with the no-password atnr TFTP flash, the full bank).**
