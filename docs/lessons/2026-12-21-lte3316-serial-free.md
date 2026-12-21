# Lessons: the LTE3316-M604 serial-free campaign (2026-12-20/21)

The mission: flash OpenWrt onto a new Zyxel LTE CPE (MT7620A, 128 MB NAND,
MitraStar bootbase) without opening the case or wiring serial — banked,
reverse-engineered, flashed, and when it went dark, recovered if possible.
Two sessions: the flash + the brick (2026-12-20), then eight hours of
decompilation + three live recovery experiments (2026-12-21).

Outcome: the device is serial-gated (recovery prepared, awaiting the
console). The campaign produced the full bootloader RE, a validated zycast
dialect fix, and the lessons below. Evidence: the conwrt lane
`recipes/zyxel/lte3316-m604/` (public, identifier-free) and the bench
session record (private).

The binding rules live in AGENTS.md (escape-hatch discipline, the onboarding
playbook); this is the narrative and the extraction.

## The story in one paragraph

Banked all 11 partitions (MD5-verified, two copies), decoded the "0RDH" RAS
image format byte-for-byte, flashed an initramfs kernel to the *erased*
slot-2 with a bumped imageSequence — the flash verified byte-exact and the
boot selection flipped exactly as designed — and the kernel hung pre-network.
The dual-image fallback did not engage because it only catches *validation*
failures, and our image validated perfectly. Three remote recovery attempts
(corrected-dialect zycast ×2, broadcast ×1) went into a void; the final
decompile of the boot main explained why: this bootloader generation never
runs the network in the automatic boot path. Every network door (multiboot
receiver, ARP responder, TFTP, AT commands) is serial-menu-gated.

## Lessons

### L1 — The dual-image fallback is asymmetric: it protects the header, not the kernel

The design reasoning was: "write the inactive slot; if the bootloader
rejects the image it falls back to the good slot." That is true — for
*validation* failures (bad magic, bad CRC). A kernel that hangs *after* a
successful handoff is invisible to the bootloader: it validates, jumps, and
never knows. The fallback we designed never had a chance to fire. **A
fallback that only covers half the failure modes is not a fallback — write
down which half before relying on it.**

Corollary: the first flash to any new board must carry a kernel that cannot
hang the boot. An initramfs with every new driver demoted to a module
(NAND driver `=m`, no GPIO hogs, no switch guesses) degrades every
first-contact failure into "boots with a dead device node" instead of
"boots into nothing." The v1 image carried the brand-new NAND driver
built-in at `subsys_initcall` — the single most likely crash vector, armed
at the earliest possible phase.

### L2 — Serial-free recovery requires the network in the AUTOMATIC boot path. Verify that on the healthy device, before any write.

This is the campaign's central lesson. Every remote recovery (zycast,
TFTP, BOOTP, even ARP visibility) shares one prerequisite: the bootloader
must process a frame during boot *without a serial console attached*. The
NR7101-class Z-Loaders do (auto-listen every boot — the precedent that
lured us in). This 2019 MitraStar bootbase does not: the boot main is
banner → 1-second hardcoded ESC countdown (serial keyboard only) → flash
boot, with zero network calls. The multiboot receiver exists, is fully
decoded, and works — behind the serial menu.

**The test is 10 minutes on the healthy device, before any flash**: run an
ARP probe (the most basic possible network interaction — a broadcast L2
frame answered directly by the bootloader's frame handler) through a
power-on. ARP reply in the boot window ⇒ the network runs automatically ⇒
serial-free recovery paths exist. Silence ⇒ plan serial from the start —
no amount of protocol RE creates a door the boot path doesn't open.

The probe script is in the recipe (`re/`): a 250 ms who-has loop with
reply logging. Build the observation channel *before* the experiment, not
after the brick.

### L3 — Family precedent does not transfer across bootloader generations

The zycast compatibility matrix graded models by receiver presence. The
LTE3316's receiver is real and decoded — but "has a receiver" and "the
receiver is reachable without serial" are different facts. The matrix (and
any similar table) needs a **listen-window arming** column: `auto` (every
boot), `serial-gated` (menu-only), `unknown`. The boot main decode — one
function — determines it. NR7101/LTE5388-class: auto. This generation:
serial-gated. The lesson generalizes: *any* "this works on model X"
claim needs the generation, not just the vendor, pinned.

### L4 — A reference implementation is a generation, not a spec

The conwrt zycast sender is wire-derived from the hardware-proven
zycast.c, validated on NR7101-class hardware. This bootloader speaks an
older dialect of the same protocol with two incompatibilities, both
silent:

- the image type is decoded from **packet byte 19** (the reference puts
  it at byte 20, bytes 18–19 zero) → every packet hits "get unknow file
  flag" on the default case;
- the checksum is the single-fold sum without the one's complement
  (matching the reference *function*, but our first corrected-sender
  draft complemented anyway — caught by simulation, not by review).

**When porting a wire protocol to new hardware, decode the receiver's
parser from its binary, don't trust the reference layout.** The receiver
simulation (the decoded state machine as an executable test) caught the
second bug and reproduced the hardware's silent rejection of the first —
two-way validation (good input passes byte-exact, the old layout and
mutants fail) turned guesswork into a pinned contract.

### L5 — RE depth is not the same as RE coverage

Eight hours and 300 decompiled functions found the two wire bugs, the
write path, the IP-layer multicast whitelist, the reset-hold handler, and
finally the boot main — the answer to the campaign's real question. But
the question was askable in the first hour: *what does the automatic boot
actually call?* The GOT-indirection maze (PIC `gp` relocations, runtime
bases, two-segment load addresses) made the "interesting" functions
reachable first and the boot main last. **Start the RE from the boot
entry, not the feature strings** — the entry function's call graph
bounds everything the device will ever do without serial. Feature code
you decode may be unreachable dead weight on your unit's path.

### L6 — The escape-hatch rule was right, and cutting it under "continue" pressure cost the campaign its ending

AGENTS.md: "fewer than two verified doors means STOP: attach the console
first." The session had one verified door (stock telnet) and one unwired
(serial). The flash proceeded anyway under the operator's explicit
"continue until installed" directive — with the slot-1-fallback reasoning
of L1 substituting for the second door. The substitution failed exactly
at the uncovered failure mode. The playbook (P4: RAM-only before
persistence, P9: different-agent review, owner-timed boot trials) was on
disk, read at session start, and cut. None of its findings would have
been novel — all three v1 suspects (NAND at initcall, GPIO hogs, portmap)
are the standard first-boot-risk list. **The operator's directive to
continue does not upgrade an unverified door; it just moves who pays.**

## The serial-free pre-flight (for future sessions)

Before any boot-changing write on a new device, in order:

1. **Bank** — every partition, MD5 per partition, two copies, manifest
   with stated scope gaps. (Done here; it is the one thing that makes the
   serial recovery calm instead of desperate.)
2. **ARP-probe the healthy boot** — power-cycle with the probe running.
   Reply ⇒ network runs automatically (L2) ⇒ serial-free paths may exist.
   Silence ⇒ wire serial *now*, while the device is healthy enough to
   test the console (a console first proven on a bricked unit is a rumor
   — the AGENTS.md hatch rule).
3. **Decode the boot main** — the automatic path's call list, from the
   entry, not the strings (L5). Confirm which doors are automatic.
4. **First image = non-hangable** — initramfs, new drivers as modules, no
   hogs, all-ports-LAN. Flash the *inactive* slot, sequence bumped. Know
   that this protects against driver crashes, not against kernel hangs
   (L1) — the remaining hang risk needs the serial door from step 2.
5. **Instrument every experiment** — wire capture + ARP probe running
   *before* the power cycle; the observation channel is what converts
   "nothing happened" into evidence.

## Footguns

| Shape | What it looks like | Instead |
|---|---|---|
| "Slot-2 is my fallback" | The dual-image boot validates the header, then jumps; a hung kernel never triggers the fallback | Write down the failure modes the fallback covers (validation only) — and carry a non-hangable first image |
| "zycast works on Zyxel" | The receiver exists in the binary; the *automatic boot* never calls it | The listen-window arming column: decode the boot main's call list before any stream |
| The reference wire format | Byte offsets and checksums from zycast.c/conwrt, hardware-proven on one generation | Decode the receiver's parser from its binary; pin it with a two-way simulation |
| `~sum` checksum | "One's-complement sum" is ambiguous: with or without the final complement? | The receiver's fold loop, decoded — here: single fold, no complement |
| Flashing with the new NAND driver built-in | First hardware contact of new driver code at `subsys_initcall` — a crash there is a full brick | Driver `=m` in the first image; `insmod` from the running initramfs |
| ARP probe after the brick | Zero replies — but is the network down, or the port, or the whole path? | Probe on the healthy device first: the result separates "no network in boot" from "my port is wrong" |
| Three experiments, one hypothesis each | Each attempt burns ~35 min (stream + window + cycle) | The ARP probe (10 s) + the boot-main decode (static) answer before any stream does |
| A stuck box after a valid flash | No LED change, no frames, no console — indistinguishable hung-kernel vs booted-but-network-dead | The LEDs only tell you the bootloader ran (POST flashes) and the modem registered; GPIO state persists — they say nothing about the kernel |
| Long-hold reset = deeper reset | The handler samples 5×1 s, restores the MRD, blinks 3× — the slot sequences (the actual brick) are untouched | Read what the restore function resets before expecting it to change boot behavior |

## What worked (keep doing)

- **Bank first** — the full 11-partition bank with manifests made every
  subsequent decision reversible.
- **Byte-exact format reproduction** — `mk_ras.py` reproducing the stock
  RAS header byte-for-byte (two-way proof against the banked image) is
  the reason the flash itself was never in question.
- **The receiver simulation** — the decoded state machine as an
  executable contract caught the checksum bug pre-hardware and reproduced
  the hardware's silent rejection exactly.
- **The ARP probe as the primitive instrument** — 30 lines of raw socket,
  answering the deepest architectural question (does the boot path run
  the network?) in ten seconds.
- **Reset-hold as a decode target** — the user's "power light blinked 3
  times" was matched to code within minutes (the 5×1 s sampler + the
  3-blink confirm at file 0x2354C), converting a mysterious observation
  into a known action.
- **The systematic escalation** — multicast → broadcast → port sweep →
  button modes → boot-main decode: every remote avenue exhausted *in a
  diagnosable order* before declaring serial the only door.


## The forward-looking half

The lessons above are what the campaign paid for. The design answer —
which bootloader safety mechanisms catch which failure mode, and what
conwrt does at each layer (vendor bootloader grading, chosen-bootloader
requirements, baked-in userspace halves): `docs/BOOTLOADER-SAFETY-DESIGN.md`.
