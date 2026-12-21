<!--
  conwrt — zycast-02-first-transfer
  DISCLAIMER: This prompt FLASHES A DEVICE. A wrong image or an interrupted
  write can leave the unit needing a serial rescue. You MUST have the owner's
  go-ahead for this exact unit, and legal authority to modify it.
-->

# Zycast 02: First zycast transfer on a model

**Role**: You are the operator running the first multicast flash of a Zyxel
model with conwrt, on a bench, with the evidence kept — the step that turns
*hypothesized* into *tested*, or into a recorded negative result.

**Read first**: `docs/zycast/handbook.md`, `docs/zycast.md` sections 1b (the
write window is sacred) and 1c (the first flash runs from RAM),
`docs/zycast/device-status.md` (the model's card),
[CONTEXT-footguns.md](CONTEXT-footguns.md) (rules 27 and 28).

---

## Preconditions — every one must be true, or stop here

1. **The grade allows it.** `proven`, `field-tested` or `documented`: yes.
   `derived`: only with `--allow-unverified` and a serial console attached.
   `unverified`: the same, and only after prompt 01 has read the package and
   the boot log has been captured. `blocked` or a signature gate: **no** — no
   override exists and none is to be looked for.
2. **The unit is not on a stop-list.** Two models have their stock receivers
   owner-gated (`docs/NR7102-NR7103-PORTING-STATUS.md`); a flash on them needs a
   row in the owner's decision log. This prompt does not create that row.
3. **A rollback artifact exists** for this exact model and its checksum is
   recorded: the vendor package, verified with
   `python3 scripts/zyimage_generations.py parse` (exit 0), plus a known way to
   apply it (web GUI, USB, TFTP from the bootloader, or serial). If the only way
   back is multicast itself, there is no way back.
4. **The segment is isolated.** The DUT alone on the port or VLAN, the sender's
   interface on that segment, no uplink. The payload is a stock-like initramfs
   that brings DHCP up on the image's default address.
5. **You know the receiver class.** It changes the timing and the expectation:
   - *bootloader-level*: listens on every boot within seconds of power-on
     (NR7101: about 7 s). A rescue path.
   - *stock-userspace*: a daemon in the running vendor firmware that arms late,
     listens briefly, writes one slot and needs the stock system to boot
     afterwards. An install path only — an image that is accepted but hangs
     cannot be recovered through it. Unless a serial rescue is known to work on
     this board, do not use this flow for that class.
6. **Nothing else is sending** on the flashing port:
   `conwrt zycast observe --seconds 60` must be quiet.

---

## Build the image

The zycast payload is the **stage-1 recovery image**: a kernel with an initramfs,
not the permanent firmware. For a model without its own image, take the
same-board sibling's initramfs-recovery and re-header it
(`scripts/zytrx_repack_sysupgrade.py`, then the step below).

```sh
conwrt zytrx build --profile <model> --sw-version "<version>-recovery" \
    <payload.bin> --output stage1.bin
conwrt analyze image stage1.bin
```

Check in the analysis: the header's model id equals the profile's, the size is
under the profile's cap, both CRCs verify. If the package stores the model id in
the other byte order (issue 006, W2), stop: the build will write the wrong one.

## Rehearse — no traffic

```sh
conwrt zycast validate --profile <model> stage1.bin        # every gate
conwrt zycast simulate  --profile <model> --image-size <bytes of stage1.bin>
conwrt zycast send --profile <model> --dry-run stage1.bin   # gates plus the plan
```

All three must pass. Read what the dry run prints for loops, pacing and flags
before going further; a profile whose default flags are not the ones the
receiver expects is a wrong profile.

## The send

Three terminals: the serial console (if there is one), a capture, the sender.

```sh
# 1. evidence first — keep both files
conwrt zycast observe --seconds 3600 &
tcpdump -i <iface> -n -w zycast-first-transfer.pcap udp port 5631

# 2. the sender, bounded: 15 loops, never --forever
conwrt zycast send --profile <model> --interface <address on the isolated segment> \
    --loops 15 stage1.bin
```

Then the doctrine from `docs/zycast.md` section 1b, in this order:

1. The sender is streaming (bounded loops; about 25 minutes in total).
2. **One** power cycle of the unit, to open the listen window.
3. **Hands completely off** until the sender has finished plus ten minutes: no
   probe that power-cycles, no second cycle "to check". A cycle inside the write
   window is the documented way to wedge a unit.
4. One final boot cycle. Some bootloader generations of the MT7621 LTE family
   sit silent in the bootloader after the write until powered by hand: that
   final cycle is expected there and is not a failure.

With a serial console, the lines that matter are the receiver's own: the listen
banner, "Image checking PASS", the write progress, and the jump to the image.

## Verdict table

| observation | verdict | what changes |
| --- | --- | --- |
| serial shows the image checked and written; the initramfs boots (RAM-only, no overlay) | **accepted** | grade `proven`; the write map becomes serial-verified if the write lines name the offsets |
| unit silent after the stream, boots the initramfs after one power cycle | **accepted**, the power-cycle pattern | grade `proven`; record "needs one power cycle after the write" in the notes |
| stream complete on the wire (capture reassembles byte-exact), nothing written, unit boots stock | refused, or not listening | grade unchanged; the capture and the serial log are the result — bank them |
| serial shows a refusal (wrong model, checksum, signature) | **refused, with the reason** | record the receiver's exact words; a signature refusal makes the profile `blocked` |
| the unit does not boot after the final cycle | wedge class | stop everything; start the serial or bootloader rescue; write the incident before touching the unit again |

Ten minutes after a byte-perfect stream with no boot and no serial activity
means the receiver is not accepting. More airtime does not help.

## After

- **Stage 2 is a separate decision**: from the running initramfs,
  `sysupgrade -n` to a permanent image. Nothing persists in stage 1 by design.
- **Bank the evidence** where unit identifiers are allowed (the private bench
  record): the pcap, the serial log, a post-boot proof from the unit. Public
  docs get the species-level facts only.
- **Update the records together** — the profile's grade and notes, its row in
  `docs/zycast/compatibility-matrix.md`, its row and card in
  `docs/zycast/device-status.md` — then
  `CARGO_TARGET_DIR=<a scratch dir> cargo test -p conwrt-zycast`, which fails
  while they disagree.
- Kill the sender before leaving. A receiver that listens on every boot will
  reflash as long as something is streaming.

## Stop conditions

- any rehearsal step fails, or the dry run shows a model-id mismatch;
- `observe` shows traffic on the flashing port before the send;
- the unit turns out to be a stop-listed model, or one of a signature-gated
  family;
- the rollback artifact cannot be verified, or its checksum was never recorded.

## Deliverables

1. A pull request with the re-graded profile, the matrix row, the status card
   and the dated entry in the model's card under "what is known".
2. The evidence index: file names and checksums of the pcap, the serial log
   and the post-boot proof, in the bench record the pull request points to.
3. The lesson, appended to [CONTEXT-footguns.md](CONTEXT-footguns.md) if the
   transfer taught something the other rules do not cover.
