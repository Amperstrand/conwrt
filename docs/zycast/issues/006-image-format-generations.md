# 006 — Vendor image generations: what "signed" does and does not mean for zycast

Status: OPEN (research integrated 2026-12-20; W1 and W3 done 2026-12-21). The work items in
section 6 are
tracked as GitHub issues #1267 to #1274. Predecessors: issue 001 (NR7101
bootloader write map), issue 002 (bootloader dump request), issue 003 (NR5101), issue
004 (EX5700). Per-model consequences: `docs/zycast/device-status.md`. The
generations of this issue are header generations of one ZyXEL format; the
NR7302's ZIP-FOTA archive around an `HDR1` boot image is another kind of image
and has its own record, `007-nr7302-zip-fota-hdr1.md` (2026-12-21).

## 1. The finding

"Zyxel firmware is a 380-byte `0RDH` header around a uImage, and the bootloader
flashes it if the CRCs and the model id pass" is true for the NR7101 and its MT7621
LTE siblings. It is not a property of Zyxel firmware. Four public vendor packages
were parsed offline on 2026-12-20 and they fall into three generations that look
alike and are not:

| model, version | MD5 | on-disk magic | header | payload | after the payload | `fw_encrypt` |
| --- | --- | --- | --- | --- | --- | --- |
| LTE5388-M804 1.00(ABSQ.4)C0 | `181854aa26948eb96e764817843ec2b1` | `30 52 44 48` | 380 B, big-endian | uImage "OpenWrt Linux-3.10.14" (hcrc and dcrc verify) around an LZMA-alone stream | nothing | 0 |
| NR7102 V1.00(ABYD.2)C0 | `596ef2320bba4b0452c497368512830a` | `48 44 52 32` ("HDR2") | 656 B, **little-endian** | bare LZMA-alone stream | nothing | 0 |
| NR5101 V1.00(ABVC.6)C1 | `78a2a82d03ed31e49f8b26cde9c1cfda` | `30 52 44 48` | 380 B, big-endian | OpenSSL `Salted__` container | 370 bytes: a 20-byte prefix and 344 base64 characters that decode to 256 opaque bytes | 1 |
| NR7103 V1.00(ACCZ.1)C0 | `155cdb07d95bf3b634c8a559274be3b0` | `30 52 44 48` | 380 B, big-endian | OpenSSL `Salted__` container | 720 bytes: a 25-byte prefix and 684 base64 characters that decode to 512 opaque bytes | 1 |

What is the same in all four:

- Both CRC fields are zlib's CRC-32 with the final XOR undone
  (`zlib.crc32(data) ^ 0xFFFFFFFF`). The header CRC at +0x174 covers the header
  with its own field zeroed; the image CRC at +0x0c covers `[len_h, len_t)`, which
  **includes** the block after the payload when there is one.
- The model id follows one rule: the four digits of the model number, one decimal
  digit per byte (NR7101 → `0x07010001`, LTE5388-M804 → `0x05030808`). Twelve
  anchors agree: four from the upstream zytrx table (NR7101, LTE3301-PLUS,
  LTE5398-M904, LTE7490-M904), four from the vendor packages above, and four
  more read on 2026-12-21 (the LTE5398-M904's, the LTE7490-M904's, the
  LTE3301-PLUS's and the NR7101's own packages, the last in two versions), all
  in digit order. One package disagrees: the
  LTE7480-M804's V1.00(ABRA.9)C0 carries `07 04 08 01` where the rule gives
  `07 04 08 00`. The package is the fact for that model; the rule stays until a
  second example shows a pattern, and `zyimage_generations.py model-id
  LTE7480-M804` says `RULE BROKEN`. The profile takes the package's value as
  its `model_id` (decided 2026-12-21): a built image carries the vendor's
  bytes, and the send gate compares against them.
- The rule describes the four bytes of the `HDR0` and `HDR2` headers only. A
  public copy of the vendor's build tree for the EX5601-T0 (V5.70(ACDZ.0)C0)
  packs a different record into its upgrade image: 256 bytes of `zyfwinfo`
  with the product name, two firmware versions, a checksum each for the kernel
  and the root file system, and a four-character model id, `4A01` there. No
  rule built from a model's digits applies to that. No package of that kind
  has been read.
- The field offsets are the same in both header generations; only the magic, the
  integer byte order and the header length differ. The 276 bytes beyond +0x17c of
  an `HDR2` header are zero. The table below the differences lists them.
- The block after the payload is described by the header: +0x88 gives the length
  of its base64 text, line breaks included, so the prefix is `tail length − +0x88`.
  The NR7103's prefix ends in two bytes that are base64 characters (`78 53`); a
  character-class guess splits that block two bytes early and then cannot decode
  it.

What differs:

- **Byte order of the model id.** The NR5101 builder stores it little-endian
  (`01 00 01 05`); every other image seen stores the four digit bytes in order
  (`07 01 00 01` for the NR7101). The NR7101
  bootloader's gate reads the four bytes as four digits in file order, which would
  turn the NR5101's own package into "1005" — so that model's receiver must read the
  field differently. A receiver's model-id check cannot be assumed from its
  sibling's.
- **Encryption.** `fw_encrypt` = 1 marks an encrypted payload. Such a package
  cannot be unpacked without the device key; identity is read from the header only.
- **Header generation.** `HDR2` is little-endian and 656 bytes long.
  `conwrt hdr2 check` and `conwrt hdr2 build` handle it (2026-12-21); `zytrx
  build` builds only the 380-byte generation, and `analyze image` and the send
  gates recognise both.
- **`kernelChksum`** (+0x16c): no tested formula reproduces the vendor values
  (`0x0a00ebb2`, `0xdcd063bb`, `0x84643e91`, `0xf9dbd300`), and no receiver
  examined reads the field (W5 below). A conwrt image can keep the dummy.
- **The model id is four digit bytes, not an integer.** The NR7102's header stores
  every integer little-endian and still carries `07 01 00 02` in digit order. The
  NR5101's reversed bytes are therefore a builder's choice, not a consequence of
  its header's byte order.

### The header, field by field

Read off the NR7102 (`HDR2`) and the LTE5388-M804 (`0RDH`) packages. The field
names in code font are the upstream `zytrx.c` struct's. That struct calls +0x60 to
+0x104 one field, `code`; the vendor images keep four things there, named here.

| offset | size | field | NR7102 `HDR2` | LTE5388-M804 `0RDH` |
| --- | --- | --- | --- | --- |
| +0x00 | 4 | magic | `48 44 52 32` | `30 52 44 48` |
| +0x04 | 4 | `len_h` | 656 | 380 |
| +0x08 | 4 | `len_t` | 17,799,910 | 22,666,371 |
| +0x0c | 4 | `crc32_p`, over `[len_h, len_t)` | `0x75968e26` | `0xb0b80ad7` |
| +0x10 | 32 | `verInt` | `5.0.0.0` | `5.0.0.0` |
| +0x30 | 32 | `verExt` | a new line | a new line |
| +0x50 | 4 | `len_p`, the payload length | 17,799,254 | 22,665,991 |
| +0x60 | 32 | build code | `3 6035 122 0` | `3 6035 122 0` |
| +0x80 | 4 | load address | `0x80002000` | 0 |
| +0x84 | 4 | `fw_encrypt` | 0 | 0 |
| +0x88 | 4 | length of the base64 text after the payload | 0 | 0 |
| +0x8c | 120 | zero | zero | zero |
| +0x104 | 8 | `chipid` | `en7565` | `MT7621A` |
| +0x10c | 16 | `boardid` | `NR7102` | `LTE5388-M804` |
| +0x11c | 4 | `modelid`, one digit per byte | `07 01 00 02` | `05 03 08 08` |
| +0x128 | 32 | `swVersionInt` | `1.00(ABYD.2)C0` | `V1.00(ABSQ.4)C0` |
| +0x148 | 32 | `swVersionExt` | the same | the same |
| +0x16c | 4 | `kernelChksum` | `0xdcd063bb` | `0x0a00ebb2` |
| +0x174 | 4 | `crc32_h`, over the header with this field zeroed | `0x25fa5375` | `0xfea91f27` |
| +0x17c | 276 | zero; outside the 380-byte header | zero | — |

Everything else in the header (the upstream padding fields) is zero in all three
packages. Beyond its own identity, lengths and CRCs, the NR5101 differs in three
fields: `fw_encrypt` 1, +0x88 = 350, and the reversed model id.

## 2. What a signed package does not prove

The natural inference — "the vendor package is encrypted and carries an RSA-sized
block, therefore the multicast receiver checks a signature" — is false for the one
receiver that has been read. The NR7103's stock multicast receiver is a userspace
daemon, `sbin/zyMultiboot`. Its strings show five checks: the `zyx` packet
signature, the `0RDH` magic, the model id, the header CRC and the image CRC — and a
refusal of encrypted images ("Multiboot doesn't support encrypted firmware now!
Stop upgrade."). It has no signature verification; the RSA and AES gate is on the
web-upgrade path (`zcmd`, `chkinfo`, `/etc/pubKey.pem`).

Two consequences:

1. The NR7103's own public package is refused by its own multicast receiver as
   shipped. That matches the one multicast send of it that did not flash. The
   package remains the rollback artifact for the web and USB paths.
2. A model's gates must be read from its receiver, or captured on its serial
   console. The vendor package shows what the *web* path accepts, not what the
   *multicast* path does.

## 3. Where the receivers live

| class | models | runs | what it is good for |
| --- | --- | --- | --- |
| bootloader-level | NR7101 (proven); MT7621 LTE family by inference | in the bootloader, on every boot (NR7101: about 7 s) | a rescue path: works with dead firmware |
| stock-userspace | NR7102 (`usr/sbin/zyMultiboot`), NR7103 (`sbin/zyMultiboot`) | a daemon in the running vendor firmware, started late in boot | an install path only: needs a bootable stock system; one slot is written; no recovery from an image that is accepted but hangs |
| signed | DX5401-B1 (captured), EX5601-T0 (inferred) | "Multiboot client version: 1.6" | nothing for an unsigned image: refused at "Verifying Digital Signature" |
| bootloader-level, a second kind | NR7102 (the bootloader's own client, decoded statically from a partition dump; never captured) | the serial command `ATMB` | not a route for a vendor-format image: its validator wants the older big-endian header (W1) |

The NR7102's daemon writes only the Kernel partition with `mtd` and then parks until
a power cycle; flags must be `0x00` (`0x01` is a persistent engineering write on that
model). The NR7103's hands the file to `/sbin/sysupgrade`, where the `fwtool`
signature and metadata checks are conditional on `REQUIRE_IMAGE_SIGNATURE` and
`REQUIRE_IMAGE_METADATA`, which its scripts never set, and there is no `ucert`
binary.

Both stock-userspace daemons were decoded to the instruction level on 2026-12-20.
They arm late and listen **once** per boot:

| daemon | when it arms | the window | after a complete, accepted transfer |
| --- | --- | --- | --- |
| NR7102 `usr/sbin/zyMultiboot` | `rcS` starts it last; it loops on `sleep 2` until `/proc/uptime` passes 55 s | one `select`, 3 s ("Waiting %d secs"); nothing received → `exit 1` and the boot continues | `mtd write /tmp/tclinux.bin Kernel` (a RAS2 image goes to `Kernel2`), prints PASS or FAIL, then parks |
| NR7103 `sbin/zyMultiboot` | `etc/rc3.d/S00zymtbtd.sh` on a normal boot | one `select`, 10 s, or `atoi(argv[2])` when the daemon is started with a second argument; nothing received → exit and the boot continues | strips the 380-byte header into `/tmp/sysupgrade.bin`, touches `/xnvfile/.upgraded_halt`, runs `/sbin/sysupgrade` |

So the sender must already be streaming when the window opens, and a second attempt
needs a reboot. On the NR7103 the boot after an accepted transfer is not a normal
one (corrected 2026-12-21): the launcher deletes the halt file, shows the success
pattern and then blocks until the unit is power-cycled; the daemon listens again
on the boot after that.

What `/sbin/sysupgrade` accepts on the NR7103 is not a plain OpenWrt sysupgrade
image. `platform_check_image` only tests for the gzip magic, and both upgrade paths
(`do_upgrade_ab`, `do_upgrade`) take a **gzip tar whose member names select the
partitions**: `boot*.img`, `*.squashfs`, `lk*.img`, `tee*.img`, `modem*.img`,
`mcupm*`, `sspm*`, `medmcu*`, `preloader_*.bin`, among others, each extracted with
`tar -xzf … -O | dd of=<partition>`. A multicast payload for the NR7103 is therefore
such a tar wrapped in a plain 380-byte header, which is the design question of
#1271.

## 4. Corrections to the 2026-12-20 session report

The research session's report reached the repository as notes; its claims were
re-checked against the four packages before anything was written into a profile.
These did not survive:

| the report said | what the artifacts show |
| --- | --- |
| an "`0RDH` mixed-endian variant" | the magic is the canonical `0x30524448` stored big-endian in all three `0RDH` images. What is mixed is the NR5101's model-id field |
| "signature gating is firmware-generation, not SoC" (NR5101 blocked as structurally impossible) | the NR5101 receiver has never been captured. An encrypted and signed package proves a gate on the web path only. Grade stays `unverified` |
| "model id = last four digits of the model name" | the four digits of the model *number*. LTE5388-M804 is `0x05030808`, not "8804" |
| "370-byte signature block, base64 → 256 B = RSA-2048" | the size is right; the decoded bytes are opaque, not a DER object. The NR7103's block decodes too (512 bytes) once its 25-byte prefix is split with the header's +0x88 field. Nothing here verifies a signature |
| "the LTE7480-M804's model id 0x07040800 is known" | a prediction from the rule: no package has been read and the profile has no model id. Read on 2026-12-21: the package carries `07 04 08 01`, so the prediction was wrong for this model; the profile took the package's value the same day |
| NR7102 "same bootloader family as the NR7101" (the old profile) | EcoNet EN7565, `HDR2` container, userspace receiver |
| NR7103 "no model id known, vendor firmware not published" (the old profile) | `0x07010003`, read off the public package |
| LTE5388-M804 "acceptance unconfirmed" (the old matrix row) | accepted 2026-12-13; permanent install done |

## 5. Tooling

- `scripts/zyimage_generations.py parse <image.bin>` — generation, both CRCs,
  identity, the three readings of the model-id bytes, payload class, the block after
  the payload. Exit 0 only when both CRCs verify.
  `model-id <MODEL>` — the rule, and whether the value was measured or is a
  prediction.
- `tests/test_zyimage_generations.py` — synthetic images of all three generations.
  With `CONWRT_ZY_IMAGES=<dir>` pointing at the four vendor files it also checks the
  table in section 1 (picked by MD5; skipped otherwise).
- `scripts/zyfw_unpack.py` — its image CRC now runs to `len_t`, so an encrypted
  package no longer reports a false mismatch. It unpacks the plain generation only.
- `crates/conwrt-zycast/tests/matrix_sync.rs` — the compatibility matrix and the
  status table cannot drift from the profiles again.
- None of these read the NR7302's image: a ZIP archive of FOTA partitions around
  a 380-byte `HDR1` boot image, known from the field tooling's build script and
  from no vendor file. That kind is recorded in
  `007-nr7302-zip-fota-hdr1.md` (2026-12-21), with the tools that read it
  (`conwrt analyze image`, `scripts/nr7302_container.py`).

## 6. Work items (open)

- **W1 — `HDR2` in conwrt** (#1267). **Done 2026-12-21, no hardware.**
  `conwrt hdr2 check` evaluates an image against exactly the gates below, one
  result per gate, and exits non-zero when a receiver would refuse it.
  `conwrt hdr2 build` wraps a payload in a header derived from a stock header
  that verifies by itself: it sets the lengths, both CRCs, the model id and the
  version, zeroes the signature block and the tail length, and keeps everything
  else from the template (the kernel load address, the product code, `chipid`,
  `boardid`), because those fields are not modelled. `analyze image` and the
  send gates classify the format and read its model id. The oracle is the public
  NR7102 package and cuts of two banked stock slots: all three parse and pass
  every gate, and a flipped payload byte fails only the image CRC. What this
  does not do: prove that a built image boots. The NR7102 profile still needs
  `--allow-unverified` and the stock receiver stays on the campaign stop-list.
  The earlier text of this item follows.
  Teach `zytrx build`, `analyze image` and the
  image gates the 656-byte little-endian generation, with the NR7102 package as the
  oracle. Until then the NR7102 profile can only send raw images behind two
  overrides. Another lane is working on this model (#1233); #1267 is the shared
  record.
  Known offline (2026-12-20): what an `HDR2` image has to satisfy on the NR7102.
  The stock daemon checks the model id, the `HDR2` magic, the header CRC over
  656 bytes, the image CRC over `[656, end of file)` and the `zyx` signature; it
  never reads `kernelChksum`, `chipid`, `boardid` or `fw_encrypt`. The boot-time
  check of Kernel and Kernel2 (`docs/zycast/re-findings.md`, section 7.1) checks
  the magic, the total length and the image CRC of the compressed payload, and then
  — only when a hardware strap bit is set — an RSA signature in header bytes
  `[0x17c, 0x290)`, which are zero in the vendor package. The bootloader's own
  multicast client is not an `HDR2` route: the function that validates and writes
  its downloads (shared with `ATUR`) accepts a 380- or 256-byte big-endian header
  only (`re-findings.md`, section 7.2).
- **W2 — model-id byte order per profile** (#1268). **Done 2026-12-21, no
  hardware.** `zytrx build` always wrote digit order. The profile now carries
  `zytrx.model_id_order` (`digits`, the default; `reversed` for the NR5101),
  and `zytrx build` and the model-id gate use it. A built NR5101 image carries
  `01 00 01 05`, the bytes of its vendor package; the NR5101's digits in NR7101
  order are refused, with a message that names the order. Every other profile
  keeps digit order, as before, and `analyze image` reads the field both ways
  and notes a profile of the other order. What this does not do: say which
  reading the NR5101's receiver uses (#1270). The earlier text of this item
  follows.
  A profile field is needed for builders that store it the other way
  (NR5101), before any NR5101 image is built.
- **W3 — a contract for stock-userspace receivers** (#1269). **Done
  2026-12-21, no hardware.** The profile carries `receiver` (class, arm time,
  wait, what follows a write), `image_format` and an optional `send_hold`. For
  a receiver with a measured arm time the plan refuses a stream that ends before
  the window, the simulator places the window on the sender's clock and reports
  whether the stream reached it, and the receiver's check at completion is the
  one of its generation. The NR7102 profile carries its window (55 s, 3 s, one
  write to `Kernel`, then a park), its partition layout and a send hold that
  names the campaign stop-list. The NR7103 carries its class and its 10 s
  window; with no measured arm time the simulator refuses it rather than guess.
  Measured off the stock firmware (table in section 3): one window per boot, 3 s
  on the NR7102 after 55 s of uptime, 10 s on the NR7103 from runlevel 3.
- **W4 — the Multiboot 1.6 signature format** (DX5401-B1, EX5601-T0) (#1272).
  Decode it from a bootloader dump before considering any transfer.
- **W5 — `kernelChksum`** (#1268). Unknown formula; find out whether any receiver
  checks it before spending time on it.
  Answered 2026-12-20: none of the receivers read does. The NR7101 bootloader
  never loads +0x16c; the NR7102 daemon, the NR7103 daemon and the NR7102
  bootloader have no access to the field either. On the hardware side, the donor
  NR7101's Kernel and Kernel2 slots both hold conwrt-built images whose
  `kernelChksum` is the dummy `0x12345678` (`swVersionInt`
  `9.99(ABUV.9)OpenWrt-recovery` in Kernel2, header CRC valid), and Kernel2 is
  written by the bootloader's receiver (`re-findings.md`, section 3). The dummy
  is safe to send.
  The formula itself stays unknown and no longer matters. On the NR7102 the value
  is a function of the kernel binary alone: the vendor package and the banked
  copy of the same release have byte-identical kernels (6,909,872 bytes, a raw
  MIPS `vmlinux.bin` with an appended device tree) and different root file
  systems, and share `0xdcd063bb`; the banked Kernel2 is another kernel build
  with another value, `0x7a90498f`. The value is not a CRC of those bytes: with
  two kernels of equal length as test vectors, the linearity of a CRC rules out
  every CRC-32 polynomial tried (the standard one and eight others, either bit
  order, any init and final XOR) over the whole kernel, the kernel without its
  device tree, and padded or truncated variants. Nor is it a byte or word sum,
  an Adler-32, or any four consecutive bytes of an MD5, SHA-1 or SHA-2 digest of
  them. It is probably computed over a build artifact that is not in the image.
  Since 2026-12-21 `conwrt zytrx info` and `conwrt analyze image` print the
  field with a note that it is a dummy and that no receiver read so far loads
  it.
- Outside this document: the NR5101's receiver (#1270), the NR7103 plain-image
  question (#1271), the offline evidence round (#1273), the next first transfers
  (#1274). `docs/zycast/device-status.md` section 6 lists them all.
- Not a work item: unpacking an encrypted package without the device key. Read the
  identity from the header instead.

## Sources

- Vendor packages: `https://download.zyxel.com/{LTE5388-M804,NR7102,NR5101}/firmware/`
  (file names in the table above; the NR5101 release note carries its MD5); the
  NR7103 package from the campaign's banked copy.
- Upstream `zytrx.c` board table (in-repo oracle copy:
  `crates/conwrt-zycast/tests/oracle/zytrx.c`).
- NR7103 stock rootfs (banked): `sbin/zyMultiboot`, `sbin/sysupgrade`,
  `lib/upgrade/fwtool.sh`, `etc/rc3.d/S00zymtbtd.sh`.
- NR7102 stock receiver: the private bench record (decode of `usr/sbin/zyMultiboot`
  and a transfer campaign); species-level facts only are quoted here.
- NR7102 bootloader and the two NR7102 kernel partitions, and the NR7101 donor's
  two kernel-slot heads (banked, read-only): decompressed and decoded statically
  on 2026-12-20; `docs/zycast/re-findings.md`, section 7, carries the bootloader
  gates.
