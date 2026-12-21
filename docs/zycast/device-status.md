# Zyxel zycast device status: what is tested, what is hypothesized, and the next step

Status date: 2026-12-21. Scope: every model in the profile registry
(`crates/conwrt-zycast/profiles/`), which is what `conwrt zycast profiles` lists.
Companion records: `compatibility-matrix.md` (one line per model, kept in step with
the profiles by a test), `issues/006-image-format-generations.md` (why the vendor
images differ and what that means for a multicast flash), `nr7102-nr7103-brick-review.md`
(the write paths of the two owner-gated units, reviewed 2026-12-21),
`docs/NR7102-NR7103-PORTING-STATUS.md` (the campaign state of those units).
Everything here is species-level: no unit identifiers, no bench addresses.

---

## 0. How to read this

"Tested like the NR7101" means three separate things, and a model can have one
without the others. Each row below is graded on all three:

| axis | question | values |
| --- | --- | --- |
| **Receiver evidence** | what has actually been *seen* on this model | **tested** (a zycast flash accepted on real hardware) · **tested-negative** (a transfer tried, refused or not accepted) · **field** (third parties flash it with the reference tool) · **decoded** (the receiver binary was read, nothing accepted) · **documented** (an authoritative source says it works) · **hypothesized** (nothing on this model) |
| **Write map** | do we know which flash offsets a transfer rewrites | **serial-verified** · **inferred** (same board or same family) · **unknown** |
| **conwrt** | what `conwrt zycast` does with the profile today | see the table |

The grade column is the profile's `evidence.grade` and is pinned to the registry by
`crates/conwrt-zycast/tests/matrix_sync.rs`.

Two kinds of receiver exist and they are not interchangeable:

- **Bootloader-level** (NR7101, and the MT7621 LTE family by inference): the
  receiver lives in the bootloader and runs on every boot. It is a *rescue path*:
  it works when the installed firmware is dead.
- **Stock-userspace** (NR7102, NR7103): the receiver is a daemon inside the
  running vendor firmware, started late in boot. It is an *install path only*: it
  needs a bootable stock system, it writes one slot, and an image that is accepted
  but hangs cannot be recovered through it.

The profile's `receiver` block carries what was measured of such a daemon: when it
arms after power-on, how long it waits for a first packet, and what it does after an
accepted transfer. A profile without the block passes the receiver gate with its default
line, "assumed bootloader-level: the profile records no receiver, so whether its window
opens on every boot is not stated here". The gate says only what the profile carries: the sentence it
used to print ("it listens on every boot") is a measured fact for the NR7101 and an inference
for its MT7621 siblings, and nothing for any other model. A third state that separates a
captured receiver from an inferred one needs the profile to say which it is; that is still
open (#1308).

## 1. Status at a glance

<!-- status-table-start -->
| model | grade | platform | receiver evidence | write map | like the NR7101? | conwrt today | next step | prompt |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| NR7101 | proven | MT7621AT, plain `0RDH` package | tested (flash proven on hardware; receiver serial-verified) | serial-verified: Kernel + Kernel2 | it is the baseline | `send` by default; simulator on | nothing for zycast | — |
| LTE3316-M604 | unverified | MT7620A, MitraStar bootbase (2019) | decoded: the receiver, write path, and wire dialect from the banked bootloader; the automatic boot NEVER runs the network (the boot main's call graph) — every door is serial-menu-gated | decoded: firmware_now@0x300000 + firmware@0x3600000, inactive-slot write with max+1 sequence | NO — serial-gated by design on this generation (the NR7101-class auto-listen does not transfer) | the sender+receiver simulation validated; the framework `send` is WRONG for the dialect (byte 19) — the corrected sender is in the recipe; sending requires serial | serial recovery per recipes/zyxel/lte3316-m604/recovery-kit/; no-serial PRs welcome | prompts/re-07-bootloader-decode.md |
| LTE5388-M804 | proven | MT7621A, plain `0RDH` package | tested (zycast flash accepted 2026-12-13, then a permanent OpenWrt install) | inferred (same board as LTE5398-M904) | yes at the flash level; no serial capture of the receiver | `send` by default; simulator on | optional: dump the bootloader from the running unit to confirm the family | `prompts/zycast-01-offline-evidence.md` (dump variant) |
| LTE5398-M904 | documented | MT7621AT, plain `0RDH` package (read 2026-12-21) | documented by the OpenWrt port author; never exercised by this project | inferred (family) | expected to be; not shown | `send` by default; simulator on | the cheapest model to turn into "tested": serial header known (J5, 57600 8N1) | `prompts/zycast-02-first-transfer.md` |
| LTE7480-M804 | documented | MT7621A, plain `0RDH` package (read 2026-12-21) | documented by a community port; thread not archived | unknown | probably not the same bootloader chain; unknown | `send` by default (model id from the vendor package); simulator off | a human archives the install thread; then dump the bootloader for the write map | `prompts/zycast-01-offline-evidence.md` |
| NR7302 | field-tested | Qualcomm SDX65 on a soldered Quectel RG520F-EB module; a ZIP-FOTA container with an HDR1 boot image (read off the field tooling's script 2026-12-21; no image measured) | field (third-party guide, reference tool, 1–2 h; a second account in the same repository says its unit never opened the window) | unknown (the tooling names six archive members; which partitions they land on is not published) | no: other container; the boot chain is unknown (no bootloader read, nothing published names the loader) | `send` by default at 20 ms pacing (no model id: `--allow-unknown-model`); only the archive passes the gates, and the tooling's deflated archive gets a structural check only; `analyze image` prints the member table; the simulator refuses (the receiver is not modelled) | a serial capture of a boot and one transfer (does the window open, what does the receiver print); then, from a unit on the guide's image, the bootloader dump and `/proc/mtd` | `prompts/zycast-01-offline-evidence.md` (dump variant) |
| LTE3301-PLUS | derived | MT7621A, plain `0RDH` package (read 2026-12-21) | hypothesized (listed in the upstream zytrx table) | inferred (DTS) | expected to be; not shown | `send` with `--allow-unverified`; simulator on | the upstream commit names the vendor web GUI, not zycast; a first transfer is optional and needs a unit with a serial console | `prompts/zycast-02-first-transfer.md` |
| LTE7490-M904 | derived | MT7621A, plain `0RDH` package (read 2026-12-21) | hypothesized (listed in the upstream zytrx table) | inferred (DTS) | expected to be; not shown | `send` with `--allow-unverified`; simulator on | same as LTE3301-PLUS | `prompts/zycast-02-first-transfer.md` |
| NR7102 | derived | EcoNet EN7565, `HDR2` package | tested on hardware, but through the stock-userspace daemon (bench record, seven transfers of 2026-12-13/14) | Kernel@0x140000 only (stock daemon; the partition layout is the model's `/proc/mtd`) | no: other container, other receiver class | `hdr2 check` and `hdr2 build`; the profile carries the receiver's window (arms at 55 s, waits 3 s, parks), the layout and a 30 MiB cap, so the simulator places the window and the plan refuses a stream too short to reach it; simulator on; `send` is held until `--release-hold` | a first send on a unit needs a named row in the owner's decision log | `docs/NR7102-NR7103-PORTING-STATUS.md` |
| NR7103 | blocked | MediaTek MT6890, encrypted `0RDH` package | decoded (receiver binary read); tested-negative once (the vendor's encrypted package did not flash) | unknown (the daemon hands the file to `/sbin/sysupgrade`) | no | refuses (blocked); the profile carries the receiver class: a 10 s window, an arm time no capture confirms, one transfer per power cycle | the arm time, then the plain-image design question (#1271); hardware is owner-gated | `docs/NR7102-NR7103-PORTING-STATUS.md` |
| NR5101 | unverified | MT7621A, encrypted package (`fw_encrypt` 1) | hypothesized (nothing captured) | unknown | unknown: same SoC, newer package generation | `send` with `--allow-unverified`; simulator off; since 2026-12-21 a conwrt-built image carries the model id in the vendor's byte order | capture the boot log at power-on (bootloader-level or userspace receiver?); then dump the bootloader | `prompts/serial-02-bootloader-explore.md` |
| WSM20 | unverified | MT7621A (Multy M1), zloader 2.x | hypothesized (no zycast evidence at all) | inferred (DTS only) | no evidence either way | `send` with `--allow-unverified` and `--allow-unknown-model`; the simulator refuses: the profile records no write target, so nothing is known of where its receiver writes | parse the vendor package, then dump the bootloader | `prompts/zycast-01-offline-evidence.md` |
| EX5601-T0 | unverified | MT7986A (Filogic 830), zloader chain; Multiboot 1.6 suspected | hypothesized gate: its sibling DX5401-B1 was refused | unknown | no | refuses (signature gate; no override) | decode the Multiboot 1.6 signature check from a bootloader dump; use the upstream install path meanwhile | `prompts/re-04-bootloader-reflash-lab.md` |
| DX5401-B1 | blocked | Multiboot 1.6 | tested-negative (third party, serial-captured: "Verifying Digital Signature") | unknown | no | refuses (blocked) | nothing for zycast unless the signed format is decoded | `prompts/re-04-bootloader-reflash-lab.md` |
| EX5700 | blocked | MT7986A (Filogic 830), BL2/FIP chain | not a zycast device (no receiver on this chain) | unknown | no | refuses (blocked) | use the upstream install path | — |
<!-- status-table-end -->

Two more models are named by that repository's root README, which says most of its findings
could also be applied to them: the **NR7301**
and the **NR7303**. Neither has a profile. The model-id rule predicts `0x07030001`
and `0x07030003`; neither has been read off an image, so they stay predictions.

## 2. What is known and unknown, per model

### NR7101 — the baseline (tested)

- Known: the bootloader's receiver ("Z-LOADER V1.30", "Multiboot Listening") runs
  on every boot with a window of about 7 s; the transfer is verified by two CRCs and
  the model id; both kernel slots are written; bad blocks are skipped. Serial logs
  and the working procedure are in `docs/zycast.md` and the handbook.
- Known (2026-12-20): the fingerprints were run on a real Bootloader partition dump
  of this model (the 512 KiB donor image that `docs/zycast/re-findings.md` is based
  on): `conwrt analyze bootloader` names the family through "Multiboot Listening".
  The other string, "Z-LOADER V1.30", is what the console prints from the format
  `Z-LOADER V%d.%02d | %s %s`; it never occurs in a dump. No other family's strings
  have been checked against a dump.
- Known (2026-12-21, OBSERVED): two vendor packages, V1.00(ABUV.11)C0 and
  V1.00(ABUV.8)C0, parse: the plain generation, both CRCs verified, each MD5
  equal to the one in the release note of its zip. `chipid` MT7621A,
  `boardid` NR7101, model id `0x07010001` in digit order; `fw_encrypt` 0; a
  uImage kernel 3.10.14 payload with no block after it. Their kernel configs
  say `RALINK_MT7621`, 256 MB of RAM and NAND with UBI; their root file
  systems carry no userspace multicast receiver.
- Unknown: nothing that blocks a flash.
- conwrt: full support (profile, simulator, sender).

### LTE5388-M804 — tested, without the serial proof

- Known: the vendor package is the plain generation (380-byte big-endian header,
  uImage "OpenWrt Linux-3.10.14", both CRCs verify); a zycast transfer of a
  re-headered recovery image was accepted on a real unit on 2026-12-13 and the unit
  then ran a permanent OpenWrt install
  (`lte5388-m804-report.md`, `docs/lte5388-m804/LTE5388-M804-BRINGUP.md`).
- Unknown: the receiver's own output. The write map is the LTE5398-M904's, taken
  from the device tree and corroborated by the outcome, not read off the wire.
- Next step (optional, read-only): from the running unit,
  `dd if=/dev/mtd0ro bs=64k count=8 of=bootloader.bin` then
  `conwrt analyze bootloader bootloader.bin` — that turns the inferred family into
  an identified one.

### LTE5398-M904 — documented, the cheapest next "tested"

- Known: upstream OpenWrt support; the port author's statement that it is flashed
  "the same way the NR7101 can"; the serial header (J5, 57600 8N1) and the
  bootloader's TFTP address; the full partition layout from the DTS.
- Known (2026-12-21, OBSERVED): the vendor package V1.00(ABQV.6)C0 parses: the
  plain generation, both CRCs verified, MD5 equal to the one in the release note
  of the same zip. `chipid` MT7621A, `boardid` LTE5398-M904, model id
  `0x05030908` in digit order; a uImage kernel 3.10.14 payload of 23,181,740
  bytes and no block after it. The root file system carries no userspace
  multicast receiver (DERIVED: the receiver is the bootloader's).
- Unknown: no conwrt transfer has been run; no serial capture of a receive.
- Next step: a first transfer with the console attached, following
  `prompts/zycast-02-first-transfer.md`. It is the lowest-risk candidate because the
  serial console and a TFTP fallback both exist.

### LTE7480-M804 — documented, thin

- Known: a community port installs it in two stages (an initramfs image by the web
  GUI or by "the tool").
- Known (2026-12-21, OBSERVED): the vendor package V1.00(ABRA.9)C0 parses: the
  plain generation, both CRCs verified, MD5 equal to the one in the release note
  of the same zip. `chipid` MT7621A, `boardid` LTE7480-M804; a uImage kernel
  3.10.14 payload of 14,821,152 bytes and no block after it. Its root file system
  carries no userspace multicast receiver. The model id in the package is
  `0x07040801` (`07 04 08 01`), where the rule gives `0x07040800`: the first
  package that disagrees with the rule. The profile takes the package's value as
  its `model_id` (decided 2026-12-21, when the owner left the call to the
  evidence): a built image carries the vendor's bytes, and the send gate
  compares against them instead of accepting any model with
  `--allow-unknown-model`. Which reading the receiver uses is still unknown.
- Unknown: the write map, the bootloader family, whether "the tool" is zycast.
- Next step: archive the thread (it sits behind an anti-bot wall); then dump the
  bootloader from a unit.

### NR7302 — field-tested with the reference tool

- Known: a third-party guide flashes it with the OpenWrt reference `zycast` tool at
  20 ms pacing for 1–2 hours on an isolated switch; the LED pattern that means
  success. The image is a ZIP archive of six FOTA members with an HDR1 boot image
  (`docs/zycast/issues/007-nr7302-zip-fota-hdr1.md`), REPORTED from that
  repository's build script: no NR7302 image has been read by this project.
- Unknown: the chip id and the model id (the rule and the build script's own
  expectation both point at `0x07030002`; never read off an image), the write map,
  the bootloader, what the receiver checks, and where it lives. A second
  first-person account in the same repository says its unit never opened the zycast window.
  conwrt therefore has no simulator
  for it and no size cap.
- Next step: a serial capture of a boot and of one transfer, on a unit that has
  been confirmed to take the guide's image. That one read-only step says whether
  the window opens on this unit, what the receiver prints, and whether it names
  the checks it applies. Then, from a unit on the guide's image, dump the
  bootloader partition and `/proc/mtd` and run `conwrt analyze bootloader` on the
  dump: with the partition list that gives the geometry.

### LTE3301-PLUS and LTE7490-M904 — derived

- Known: upstream OpenWrt support; both are in the upstream zytrx table with model
  ids `0x03030001` and `0x07040900`; DTS geometry.
- Known (2026-12-21, OBSERVED): the LTE7490-M904's vendor package
  V1.00(ABQY.7)C0 parses: the plain generation, both CRCs verified, MD5 equal to
  the one in the release note of the same zip. `chipid` MT7621A, `boardid`
  LTE7490-M904, model id `0x07040900` in digit order; a uImage kernel 3.10.14
  payload of 14,856,016 bytes and no block after it. Its root file system
  carries no userspace multicast receiver (DERIVED: the bootloader's).
- Known (2026-12-21, OBSERVED): the LTE3301-PLUS's vendor package
  V1.00(ABQU.9)C0 parses the same way, MD5 equal to the release note's:
  `chipid` MT7621A, `boardid` LTE3301-PLUS, model id `0x03030001` in digit
  order; a uImage kernel 3.10.14 payload of 20,103,472 bytes; no userspace
  multicast receiver in its root file system (DERIVED: the bootloader's).
- Unknown: any zycast transfer on these models.
- Known (2026-12-21): the upstream commits that added the two models document
  the installation through the vendor's web GUI, the initramfs-recovery image
  first, and do not name zycast. So the grade stays `derived`, and zycast is
  the rescue path for them, not the install path. Both commits place the serial
  console at 57600 8N1 on the populated header J5.
- Next step: a first transfer is optional until a unit is at hand; with the
  console attached, following `prompts/zycast-02-first-transfer.md`.

### NR7102 — tested on hardware, but not the way the NR7101 is

- Known (vendor package V1.00(ABYD.2)C0, parsed offline): chip id `en7565`, board
  id `NR7102`, model id `0x07010002`; a 656-byte little-endian header with the
  on-disk magic `HDR2`; a plain LZMA payload; no encryption.
- Known (stock firmware, decoded): the receiver is a userspace daemon,
  `usr/sbin/zyMultiboot`, started by rcS late in boot. It arms only once
  `/proc/uptime` passes 55 s and then listens once, for 3 s, so the sender must
  already be streaming when the window opens; after a complete transfer it writes
  **only the Kernel partition** with `mtd`, prints PASS or FAIL, and then parks
  until the unit is power-cycled. Flags must be `0x00`: `0x01` is a persistent
  engineering write on this model, which is why the profile's default flags are
  now empty. The bench record counts seven accepted transfers for the
  2026-12-13/14 campaign.
- Known (2026-12-20, static, from a Bootloader partition dump): the bootloader
  is ZyXEL's zloader with a `Multiboot client version: 2.0`, reached by the serial
  command `ATMB`. Its boot-time check of Kernel and Kernel2 is an `HDR2` check
  (magic, length, image CRC, and an RSA step only when a hardware strap bit is
  set). Its multicast client is not an `HDR2` route: the function that validates
  and writes its downloads wants the older big-endian header, so by static reading
  it rejects the vendor's own package. `docs/zycast/re-findings.md`, section 7.
- Known (2026-12-21, fingerprint): the bootloader family is
  `zloader-2.0-multiboot`, a record that matches only when both `ZyXEL zloader`
  and `Multiboot client version: 2.0` occur. The partition is an `ECNT`
  container whose two stages are LZMA-alone streams, so
  `conwrt analyze bootloader` decompresses them and matches there; a plain
  search of the dump finds neither string. The family names the bootloader
  that boots the result, not the receiver that writes it: the receiver is the
  stock daemon above.
- Known (2026-12-21, static, corrected the same day): which image boots. The
  boot path is the bootloader's own function, not its `linux` console command
  as first written (that command is a second way to boot by hand). It boots
  `Kernel` whenever that image passes the check above and moves to `Kernel2`
  only when it does not. The check reads no reset-cause register and no boot
  counter. A byte of the bootloader partition at flash offset 0xFFB6 (0x00 on
  the stock partition) would switch the boot to an unchecked path. So a
  `Kernel` image that passes the check and hangs is booted again on every reset,
  with no stock system left to receive a rollback.
  `docs/zycast/nr7102-nr7103-brick-review.md`.
- Known (2026-12-21, static): what the bootloader does around the boot, and no
  rescue path without a serial console. Its multicast client's wait runs at
  every boot for five countdown steps with the interface at 192.168.1.1, but
  no path delivers a datagram to its packet handler, so by static reading it
  receives nothing there or under `ATMB`. When both images fail the check the
  bootloader halts in a loop whose one exit is the serial port. Its
  `TC Rescue Page` is served only after the console command `httpd`. Nothing
  from the bootloader has been captured on a unit. `docs/zycast/re-findings.md`,
  section 7.3.
- conwrt today: `conwrt hdr2 check` verifies an `HDR2` image against exactly
  what the daemon and the bootloader's boot path check (magic, header CRC, image
  CRC over `[656, len_t)`, file length, model digits, partition size, LZMA
  header), and `conwrt hdr2 build` derives an image from a stock header that
  verifies by itself. `analyze image` and the send gates recognise the format
  and its model id, so `--allow-raw` is no longer needed. A consistent header is
  not a bootable kernel: nothing sends without `--allow-unverified`.
- Known (2026-12-21, the receiver contract, read off the model's `/proc/mtd`):
  the partition layout of the model — bootloader 512 KiB, Config 512 KiB, Factory
  256 KiB, `Kernel` and `Kernel2` 30 MiB each, `wwan` 1 MiB, `data` 16 MiB,
  `rom-d` 1 MiB, `reserve` 512 KiB, `romfile` 256 KiB, `reservearea` 2304 KiB,
  erase block 128 KiB. The profile carries it, the write map (`ras` to `Kernel`
  only), the 30 MiB size cap, the receiver's timing and the `HDR2` generation.
  So the simulator runs on this profile and places the daemon's window on the
  sender's clock, and `send` refuses a stream that ends before it: at the 10 ms
  pacing, the default 15 loops cover the window from about 370 KiB of image
  upward, and a 30 MiB vendor image needs one loop.
- The profile carries a **send hold**: the stock receiver is on the campaign
  stop-list, so `send` and `validate` refuse until `--release-hold` is passed.
  `--allow-unverified` does not lift it. The flag is for whoever holds the row
  the hold names; nothing in conwrt can check that.
- Next step: a first send on a unit is the owner's decision. A session that has
  that decision starts the sender first, then power-cycles the unit, and keeps
  the rollback artifacts of the brick review at hand.

### NR7103 — decoded, blocked

- Known (public package V1.00(ACCZ.1)C0): chip id `mt6890`, model id `0x07010003`;
  the payload is encrypted (`fw_encrypt` = 1) and a 720-byte block follows it (a
  25-byte binary prefix and 684 base64 characters that decode to 512 opaque bytes).
- Known (banked stock rootfs, decoded): the receiver is a userspace daemon,
  `sbin/zyMultiboot`, started by `etc/rc3.d/S00zymtbtd.sh` on a normal boot. Its
  strings name what it enforces: the `zyx` packet signature, the `0RDH` magic, the
  model id, the header CRC and the image CRC. It refuses encrypted images outright
  ("Multiboot doesn't support encrypted firmware now! Stop upgrade.") and then hands
  the file to `/sbin/sysupgrade`. It contains no signature verification; the RSA and
  AES gate is on the web-upgrade path (`zcmd`, `chkinfo`, `/etc/pubKey.pem`).
- Consequence: the vendor's own public package, being encrypted, is refused by the
  stock receiver as shipped. That is consistent with the one multicast send of it
  that did not flash. The package is still the rollback artifact for the web and
  USB paths — just not for multicast.
- Unknown: whether a *plain* image with the right model id would be accepted (never
  tried; the unit is owner-gated).
- Known (2026-12-20, decoded to the instructions): the daemon listens once per
  boot, for 10 s, and exits when nothing arrives, so the boot continues. After an
  accepted transfer it strips the 380-byte header, touches
  `/xnvfile/.upgraded_halt` and runs `/sbin/sysupgrade`. That takes a gzip tar
  whose member names select the partitions to write, not a plain OpenWrt sysupgrade
  image (`docs/zycast/issues/006-image-format-generations.md`, section 3). The
  stock package is encrypted, so its own member list has not been read.
- Corrected 2026-12-21 (the 2026-12-20 note said the launcher skips the daemon
  from then on): the boot after an accepted transfer is not a normal one.
  `S00zymtbtd.sh` is the first script of run level 3; it deletes the halt file,
  shows the success pattern and then blocks in a foreground loop until the unit is
  power-cycled. Nothing later in that boot runs. After the power cycle the file is
  gone and the daemon listens again — whatever the transfer did or did not write.
- The write paths of both units and what is left if a result does not boot:
  `docs/zycast/nr7102-nr7103-brick-review.md`.
- Known (2026-12-21, the receiver contract): the profile carries the receiver
  class — a daemon with a 10 s window that takes one transfer per power cycle —
  and no arm time, because no capture on file confirms one. That is why the
  simulator refuses this profile even if the grade were lifted: it cannot place
  the window.
- Next step: the arm time, and the plain-image design question (#1271), then
  the owner's decision; hardware is owner-gated. The correction to the earlier
  platform write-up is in `docs/NR7103-PLATFORM-RESEARCH.md` (dated note of
  2026-12-20).

### NR5101 — hypothesized, with two concrete obstacles

- Known (public package V1.00(ABVC.6)C1): MT7621A, model id `0x05010001`, kernel
  4.4.198. The package is encrypted (`Salted__` payload, `fw_encrypt` = 1) with a
  370-byte block after the payload (a 20-byte prefix and base64 that decodes to 256
  opaque bytes). And this builder stores the model id
  **little-endian** (bytes `01 00 01 05`), unlike every other vendor image seen.
- Unknown: everything about the receiver. Is it in the bootloader (like the NR7101)
  or a userspace daemon (like the NR7103)? Does it refuse encrypted images too?
  Would it accept a plain one? Nothing has been captured.
- What follows: a conwrt-built image carries the model id in the order of the
  vendor package since 2026-12-21 (profile field `model_id_order`, `reversed` for
  the NR5101). Before that it carried it big-endian (`05 01 00 01`). Which reading
  the receiver uses is unknown, so the first step is still a capture, not a send.
- Next step: serial console at power-on (baud unknown: try 57600 and 115200) and look
  for the receiver's banner; with stock root, `ls /sbin/zyMultiboot /usr/sbin/zyMultiboot`
  and `cat /proc/mtd`, then dump the bootloader. The per-profile byte order for
  `zytrx build` is in place since 2026-12-21 (issue 006, W2).

### WSM20 — hypothesized

- Known: MT7621A, a zloader 2.x bootloader (the family record lists no multicast
  receiver for it), DTS partition layout, upstream OpenWrt support.
- Unknown: whether any multicast receiver exists; the write map (the DTS is not the
  bootloader's map); the model id (the rule does not apply to the name).
- Next step: `python3 scripts/zyimage_generations.py parse` on the vendor package;
  read the upstream install instructions; dump the bootloader.

### EX5601-T0 and DX5401-B1 — the signed family

- Known: the bootloader family "Multiboot client version: 1.6" receives the stream
  and rejects unsigned images at "Verifying Digital Signature". This is captured on
  a DX5401-B1 by a third party; for the EX5601-T0 it is inferred from the shared
  family and the `zloader` partition in its stock DTS. conwrt treats both as gated
  and has no override for it.
- Unknown: the signature format and whether anything but the vendor can produce an
  acceptable image.
- Next step: decode the check from a bootloader dump before anything else; until
  then these are not zycast candidates and OpenWrt goes in by the upstream
  install path.

### EX5700 — not a zycast device

- Known: Telenor variant on the MT7986A / Filogic 830 platform with a BL2/FIP boot
  chain and no zloader partition. It is the counter-example to "Zyxel means zycast".
- Next step: none for zycast.

## 3. The ladder from hypothesized to tested

Each rung changes what the profile may claim. Do them in order; a rung that is
skipped leaves the model at the lower grade.

| rung | needs | what you do | what it establishes | risk |
| --- | --- | --- | --- | --- |
| 1. Offline | the vendor package | `python3 scripts/zyimage_generations.py parse <vendor.bin>`; put chip id, model id and byte order into the profile's `zytrx` block | identity and container generation; whether the package is encrypted | none |
| 2. Fingerprint | a unit with root or serial (read-only) | dump the bootloader partition; `conwrt analyze bootloader <dump>`; with `/proc/mtd`, fill `partitions` and the write map | the bootloader family; the simulator becomes usable | none |
| 3. Listen window | a serial console | capture the boot log at power-on; for a userspace receiver, capture the daemon's start | where the receiver lives and when it arms | none without a send |
| 4. First transfer | everything above, a rollback artifact, an isolated segment | `conwrt zycast validate` → `simulate` → `observe` → `send --dry-run` → `send` | **tested**: grade `proven` with the capture, serial log and post-boot proof banked | the family's brick class |

Rung 1 is free of hardware and is the one to do for every model that has a public
package; `prompts/zycast-01-offline-evidence.md` is the brief. Rung 4 is
`prompts/zycast-02-first-transfer.md`; it must not be run on the NR7102 or the NR7103
without a row in the owner's decision log.

## 4. The commands, per situation

```sh
# what conwrt knows today
conwrt zycast profiles

# a vendor package, offline (both CRCs, identity, generation, encryption)
python3 scripts/zyimage_generations.py parse V1.00\(ABVC.6\)C1.bin
python3 scripts/zyimage_generations.py model-id NR5101 WSM20

# a plain-generation package, unpacked (kernel config, initramfs)
python3 scripts/zyfw_unpack.py 100ABSQ4C0.bin out/

# a bootloader dump
conwrt analyze bootloader bootloader.bin

# build and check an image for a model of the plain generation
conwrt zytrx build --profile lte5398-m904 --sw-version "9.99(TEST.0)" payload.bin --output recovery.bin
conwrt analyze image recovery.bin

# the NR7102 generation: check an HDR2 image, or build one from a stock header
conwrt hdr2 check --profile NR7102 100ABYD2C0.bin
conwrt hdr2 build --template 100ABYD2C0.bin --sw-version "9.99(ABYD.2)conwrt" payload.bin

# the NR7302 generation: read and check a ZIP-FOTA archive. conwrt builds none;
# the field tooling does (docs/zycast/issues/007-nr7302-zip-fota-hdr1.md)
conwrt analyze image 100ACHA4b5_F0_custom_for_router.bin
conwrt zycast validate --profile nr7302 --allow-unknown-model 100ACHA4b5_F0_custom_for_router.bin

# the archive parser against an independent Python build of the same recipe
# (no hardware, no vendor image; not a validator for a file from elsewhere)
python3 scripts/nr7302_container.py

# the gates, without traffic
conwrt zycast validate --profile lte5398-m904 recovery.bin
conwrt zycast send --profile lte5398-m904 --dry-run recovery.bin

# the receiver simulator: a synthetic image of the given size, no traffic
conwrt zycast simulate --profile lte5398-m904 --image-size 8000000

# a receiver that arms late: the hold names itself; the simulator places the window;
# the dry run states the start rule and whether the loops reach the window
conwrt zycast validate --profile NR7102 --allow-unverified recovery.hdr2.bin
conwrt zycast simulate --profile NR7102 --allow-unverified
conwrt zycast simulate --profile NR7102 --allow-unverified --loops 15
conwrt zycast send --profile NR7102 --allow-unverified --release-hold --dry-run --interface 192.0.2.1 recovery.hdr2.bin

# passive: is anything else sending on the flashing port?
conwrt zycast observe --seconds 60
```

`zytrx build` writes the 380-byte big-endian header of the plain generation; since
2026-12-21 it writes the model id in the byte order of the profile
(`zytrx.model_id_order`: `reversed` for the NR5101, digit order for every other
model), and the model-id gate compares the file's bytes in that order. `hdr2 build`
derives the NR7102's 656-byte little-endian header from a
stock header: only the lengths, both CRCs, the model id and the version are set,
because the stock header carries fields conwrt does not model (the kernel load
address, the product code). A template that does not verify by itself, that
belongs to an encrypted image, or that carries another board's id than the
profile is refused.

Each builder refuses a profile of another generation and names the one to use:
`zytrx build` sends the NR7102 to `hdr2 build`, `hdr2 build` sends the
plain-generation models back, and both refuse the NR7302 by naming the field
tooling that builds its archive. The same holds for a send between the plain and
the `HDR2` generations: an image of the other generation fails the
`image-header` gate, unless `--allow-raw` carries the operator's own judgement.

**A ZIP-FOTA archive (the NR7302).** Under the NR7302's profile only the archive
passes the `image-header` gate, and no override changes that: a bare `HDR1` boot
image and an image of another generation are refused by name, because the
reference tooling sends the archive and nothing is recorded of what the receiver
does with anything else. Only an archive of exactly the tooling's six members, each stored
or deflated, is read as this container, and only with no byte outside its members, its
central directory and its end record; any other is refused as an image the tooling does
not build. The tooling packs the archive's members deflated. A
deflated `sdxlemur-boot.img` cannot be read without decompressing it, so the gate
is then a warning and a structural check (the central directory, every member's
local header and data span, the six names, the manifest), not a verification of
the header's CRCs; an archive with stored
members is verified down to both `HDR1` CRCs and passes. The manifest's MD5
values are not checked by the CLI (the tooling deflates every member, so a real
image holds no plain bytes to hash), and a stored manifest that names a member the
archive does not hold — with the names — or no image at all fails the gate, whatever
the state of the boot image: the tooling writes the manifest from the same partition list
it zips, so such a container is never one it built, and nothing is known of what the
receiver does with a name that has no data (#1307, closed 2026-12-21). A deflated manifest
is not deep-checked and passes as such. The
simulator refuses the
model: it has no model of the receiver.

A profile may carry a **send hold** (`zycast.send_hold`): `send` and `validate`
refuse until `--release-hold`, which turns the hold into a warning. No other
override lifts it, and `simulate` never applies it, because no packet leaves the
host. The NR7102 carries one: its stock receiver is on the campaign stop-list.

**A receiver that arms late.** The profile's `receiver` block says when the daemon
arms after power-on, how long it waits for a first packet and what it does after a
write. For a receiver with a measured arm time, `send` refuses a bounded stream
that ends before the window and names the loop count that would cover it; the dry
run prints the start rule — start the sender first, then power the unit on. The
`receiver` gate is a warning, never a pass-or-fail: a userspace receiver is an
install path and not a rescue path. `simulate` runs such a receiver on a virtual
clock and reports `receiver.window` — whether the stream reached the window and
when the receiver took its first packet. `--loops N` rehearses a bounded stream;
the command exits non-zero when those loops end too early.

## 5. Corrections made on 2026-12-20

The research session of 2026-12-20 moved several models; these records changed with
it, and each change says what was wrong before:

- `zyxel-nr7102.json` said MT7621A and the NR7101's bootloader family. Both were
  assumptions; the vendor package says otherwise.
- `zyxel-nr7103.json` said "no zytrx model id is known" and "vendor firmware not
  published". The public package exists and carries the id.
- `zyxel-nr5101.json` assumed the NR7101's bootloader family. Nothing supports that;
  the family is now `unknown`.
- `zyxel-lte5388-m804.json` was still `derived` although the flash had been accepted
  the same day; it is `proven` now.
- `docs/NR7103-PLATFORM-RESEARCH.md` said the multicast path enforces the RSA and
  AES gate. It does not; a dated note is appended there.
- A later pass the same day: the LTE7480-M804's model id was listed as measured,
  sourced to a profile that holds none. It is the rule's prediction. (The
  profile has carried a model id only since the vendor package was read:
  `0x07040801`, the package's bytes, not the rule's prediction.)
  The NR7103's block after the payload was called "not decodable"; it decodes to
  512 bytes once its 25-byte prefix is split with the header's +0x88 field.

## 6. Open questions, as GitHub issues

Each issue carries what is known, what is not, and the commands that produced the
facts, so that a session that starts from the issue alone can work on it.
Species-level only: nothing in them identifies a unit.

| issue | question | what it takes |
| --- | --- | --- |
| #1267 | the NR7102's `HDR2` image: conwrt cannot build or validate it | done 2026-12-21 without hardware (`conwrt hdr2 check`, `hdr2 build`); a first send on a unit needs the owner's go |
| #1268 | `zytrx build` writes the model id in digit order whatever the model, and a dummy `kernelChksum` | done 2026-12-21 without hardware: profile field `model_id_order` (`reversed` for the NR5101), honoured by `zytrx build` and the model-id gate; the tools say `kernelChksum` is a dummy |
| #1269 | a contract for userspace receivers (NR7102, NR7103) in the simulator and the send gates | done 2026-12-21 without hardware: the profile contract (`receiver`, `image_format`, `send_hold`), the window model in the simulator, a plan that refuses a stream too short to reach the window, and the NR7102's partition layout and send hold |
| #1270 | the NR5101's receiver: nothing is known; capture the boot log and read the stock daemon | a serial console, listening only |
| #1271 | would the NR7103's daemon accept a plain image? Design first; the owner decides before any transfer | no hardware until then |
| #1272 | the Multiboot 1.6 signature check (DX5401-B1, EX5601-T0) | a bootloader dump |
| #1273 | the offline evidence round: two real dumps fingerprinted (the NR7101's, and the NR7102's statically on 2026-12-21 as `zloader-2.0-multiboot`), ten packages never parsed | a unit for `dd` and `/proc/mtd`, read-only; the packages need nothing but the download |
| #1274 | first transfers: LTE5398-M904, then LTE3301-PLUS and LTE7490-M904 | a bench unit with a serial console |
| #1307 | the NR7302's ZIP-FOTA manifest that names a member the archive does not hold still passes the `image-header` gate (pinned) | done 2026-12-21 without hardware: the gate fails on it, with the names. What the receiver does with such a name stays unknown |
| #1308 | the `receiver` gate passes every profile without a `receiver` block as "it listens on every boot", the NR7302 included | the smaller change done 2026-12-21: the default line says only what the profile carries. The third state is still open: it needs the profile to say whether a receiver was captured or inferred |
| #1309 | `simulate` fails at the model-id gate on its own synthetic image for every profile without a model id | done 2026-12-21: the model-id gate is evaluated as allowed for the simulator's own image where the profile has no id, the report says so, and a CLI journey pins it. Still open inside it: the WSM20's simulation writes nothing (`no write target for image type 'ras' in profile`), so either its profile lacks the target or this table's "simulator on" is wrong |
| #1310 | the NR7102's receiver warning reads "once per bootand accepts nothing more" | done 2026-12-21: one line and an assertion |
| #1321 | `simulate` on the WSM20 wrote nothing: one "no write target" rejection per file, in a report that ran to the datagram cap, while this table said "simulator on" | done 2026-12-21 without hardware: the simulator refuses once, on that ground, and the row says so. The write target itself is still unknown, and is not guessed — it takes a unit for `dd` and a serial console |

## Sources

- Vendor packages parsed offline on 2026-12-20 (MD5 in `tests/test_zyimage_generations.py`):
  NR5101 V1.00(ABVC.6)C1, LTE5388-M804 1.00(ABSQ.4)C0, NR7102 V1.00(ABYD.2)C0 from
  `https://download.zyxel.com/<model>/firmware/`; NR7103 V1.00(ACCZ.1)C0 from the
  campaign's banked copy.
- NR7103 stock rootfs and the NR7102 stock receiver: the private bench record; the
  facts above are the species-level extract.
- `docs/zycast/lte5388-m804-report.md`, `docs/lte5388-m804/LTE5388-M804-BRINGUP.md`
  (LTE5388-M804), `docs/zycast/issues/001`–`004` (earlier findings),
  `docs/NR7102-NR7103-PORTING-STATUS.md`, `docs/NR7103-PLATFORM-RESEARCH.md`.
- The sources listed per row in `compatibility-matrix.md`.
