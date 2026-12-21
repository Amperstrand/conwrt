# RE prompt 07 — bootloader deep decode (banked-image RE without hardware)

Use when a bootloader image is banked (from a dump or a vendor package) and
the question is *how the device actually boots* — what the automatic path
does, which recovery doors exist and what arms them, what wire format the
receiver accepts. Everything here is offline: the only hardware action the
prompt requires is *reading* the banked image.

Read [CONTEXT-re-methods.md](CONTEXT-re-methods.md) and
[CONTEXT-footguns.md](CONTEXT-footguns.md) first. The campaign that
distilled this: the Zyxel LTE3316-M604 (2026-12-20/21, evidence in
`recipes/zyxel/lte3316-m604/re/`); the boot-main-decode technique is what
finally explained a brick that three live-recovery attempts could not.

## The order of questions (cheapest first)

1. **What is the image?** Identify the loader family from its banner and
   behavior strings before touching disassembly (`Z-LOADER V`, `U-Boot`,
   `Hit ESC key`, `Multiboot`). Family tells you which known mechanisms
   might exist; the decode tells you which actually do.
2. **Does the automatic boot path run the network?** This is the question
   that decides whether serial-free recovery is even possible — answer it
   BEFORE any flash. Two ways, in order of cost:
   - **Behavioral (10 minutes, on a healthy unit)**: an ARP probe through
     a power-on. A bootloader that answers ARP during its boot window
     processes L2 frames; one that does not never will, no matter what
     receiver code it contains. This single test would have saved the
     LTE3316 campaign its brick.
   - **Static**: decode the boot main's call list (below). The answer is
     the set of functions between power-on and the kernel jump.
3. **What does the receiver actually parse?** If a wire protocol is
   involved (zycast, TFTP, a web uploader), decode the *receiver's* parser
   from its binary — a reference implementation is a generation, not a
   spec (the LTE3316's image-type byte lives at offset 19 where the
   reference puts 20; its checksum folds once without complementing).
4. **What are the write targets and the selection state?** Where upgrades
   land, which slot wins, what sequence stamps get written — the variables
   that a brick or a recovery will actually move.

## The static-analysis toolbox (MIPS bootloaders)

- **strings first, always.** `strings -n 5` over the whole image; grep for
  banners, menu texts, error prints, magic words. Every interesting
  behavior in a bootloader leaves a print statement behind.
- **Magic constants as instruction immediates.** The wire magic (e.g.
  `0RDH` = 0x30524448) appears in `lui`/`ori` pairs, not as data — scan
  for `lui rt, 0x3052` followed by `ori rt, rt, 0x4448`. The site you find
  is the validator.
- **Function starts by prologue scan.** MIPS functions open with
  `addiu $sp, $sp, -N` + `sw $ra, N($sp)`. Scan backwards from any
  interesting instruction (a magic compare, a string reference) for the
  pattern; that bounds the function.
- **String references via the offset arithmetic.** PIC MIPS references
  strings as `base + offset` where the offset is a 16-bit immediate in an
  `addiu` — search all `addiu` instructions for the offset of a known
  string, then check each hit's context for a base load that matches a
  plausible segment.
- **The GOT maze (PIC `gp` relocations).** This is the hard part and the
  one that costs the most time:
  - each function computes `gp = disp + $t9` where `$t9` holds its own
    entry address (set by the caller's `jalr`) — so GOT slots live at
    `entry + disp + offset`;
  - the *disp* differs per function; read it from the function's own
    `lui $gp, imm; addiu $gp, $gp, imm2` prologue pair;
  - the file's stored pointer values may be **stale by a segment delta**
    (the LTE3316's two-segment load relocated every part-2 pointer by
    +0x20000 at boot). Spot-check a resolved pointer against a *known*
    function (the checksum you just decoded) before trusting the table;
  - runtime-resolved slots hold zeros in the file — some doors (the
    LTE3316's restore function) are simply not statically decodable.
    Say so and stop.
- **Ghidra headless for batch decompilation.** Import the image as
  `MIPS:LE:32:default` at a base address; auto-analysis finds only the
  first code region on segmented images — write small Java scripts that
  (1) linear-disassemble the non-erased runs, (2) create functions at
  prologue-scanned starts, (3) decompile everything to per-function `.c`
  files. 300+ functions in minutes; grep the C instead of reading asm.
  (Ghidra 12 dropped Jython — use `.java` scripts, not Python.)
- **Byte-swap chains in decompiler output.** MIPS LE loads of BE wire
  fields show up as shift/mask/or chains — learn to read them as
  "byteswapped u32 at offset N" instead of tracing the bits.

## The two-way format validation (the discipline that catches dialects)

When you decode a header or packet format, build BOTH sides:

1. a **builder** that emits the format, and
2. a **simulation** of the decoded parser.

Then prove three things: the builder's output of a *known-good* artifact
reproduces it **byte-for-byte** (the LTE3316's `mk_ras.py` rebuilt the
banked stock header exactly); the simulation **assembles** the builder's
packets byte-exact; and the **mutants fail** (the old reference wire
layout, a corrupted checksum). A builder that only round-trips with its
own simulation proves nothing about the hardware; the byte-exact
reproduction of a real artifact is the anchor.

## The empirical escalation ladder (when static answers run out)

Each rung answers before the next runs — never spend a hardware attempt
on a question a cheaper rung can settle:

1. **The ARP probe** (10 s per boot) — does the bootloader process L2
   frames at all? Also the port sweep instrument: which jacks reach the
   CPU.
2. **The wire capture** (continuous) — what does the device emit? Zero
   frames across a full boot window is itself the answer.
3. **The LED contract** — boot POST flashes (bootloader alive), steady
   power (state handed to the kernel), peripheral LEDs (~30 s = the
   self-registering modem). LEDs say *nothing* about the kernel's fate —
   GPIO state persists — but they timestamp the boot phases.
4. **Button modes** (decode them first!) — the reset-hold handler told us
   exactly what the 3 blinks meant and what the restore touched (the MRD,
   not the slot sequences). A decoded button mode is an experiment with a
   known outcome; an undecoded one is a shot in the dark.
5. **The one-shot protocol attempt** — only after the dialect is pinned
   by the two-way validation, with the instruments running, and with the
   write-window doctrine (bounded loops, one power cycle, hands off).

## What this prompt is not

It is not the flash runbook (that is the per-model recipe); not the bank
procedure (the onboarding playbook); not the serial work (serial-01..06).
It is the decode discipline that makes all of those safe: know what the
device will do *before* you ask it to do something.

## Deliverables of a re-07 session

- a family classification with evidence (which strings, which call graph)
- the boot-main call list — automatic path vs serial-gated doors
- every decoded format, with the builder + simulation and the byte-exact
  proof
- the write-target map and the selection state (what a brick moves, what
  a restore moves)
- the explicitly-not-decodable list (runtime-resolved doors, physical
  unknowns) — an honest gap is a deliverable, a silent one is a trap
