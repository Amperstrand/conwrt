# Zyxel zycast compatibility matrix

One row per model in the embedded profile registry (`crates/conwrt-zycast/profiles/`).
The table is written by hand and kept in step with the profiles by
`crates/conwrt-zycast/tests/matrix_sync.rs`: the **grade**, **bootloader family**,
**size cap**, **signature gate** and **simulator** cells are read from the registry and
must match it exactly, so editing a profile without editing its row fails the test.
The other cells are evidence prose. What is known and unknown for each model, and the
next step for it, is in `device-status.md`; why the vendor images differ is in
`issues/006-image-format-generations.md`, and the NR7302's container in
`issues/007-nr7302-zip-fota-hdr1.md`.

Grades: **proven** > **field-tested** > **documented** > **derived** > **unverified** >
**blocked** (`EvidenceGrade` in `crates/conwrt-zycast/src/profile.rs`). The first three
send by default; `derived` and `unverified` need `--allow-unverified`; `blocked`
refuses. A signature gate has no override.

- **signature gate**: `yes` means conwrt refuses unsigned images for the model with no
  override. Whether that is observed or inferred is in the notes.
- **image format**: a profile takes the plain `HDR0` generation unless it says
  otherwise; a row whose model takes another one says so in its notes (NR7102: `HDR2`;
  NR7302: the ZIP-FOTA container). `conwrt zycast validate` refuses an image of any
  other generation for that model. `--allow-raw` turns the refusal of a bare image of
  another generation into a warning, as for any raw file; the ZIP-FOTA archive under
  an `HDR0` or `HDR2` profile, and anything but the archive under the NR7302's, is
  refused with no override.
- **simulator**: `✔` means the profile carries flash geometry AND a write
  target for a supported image type, so `conwrt zycast simulate` can run to
  completion once the gates allow the profile at all. Geometry alone is not
  enough: a profile with no write target refuses every file (#1321).
- **receiver class**: on the NR7101 the receiver is in the bootloader and listens
  on every boot. On the NR7102 and the NR7103 it is a daemon in the stock
  firmware that listens once per boot: an install path that needs a bootable
  stock system, not a rescue path. The profile's `receiver` block carries its
  timing, and `conwrt zycast send` refuses a stream that ends before the
  receiver's window opens.

| model | grade | bootloader family | zycast `ras` | write map known | size cap | signature gate | OpenWrt | simulator | notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| DX5401-B1 | blocked | multiboot-1.6-signed | transfer works, **flash refused** | — | unknown | yes | no | ✖ | third-party serial capture: "Multiboot client version: 1.6" receives the stream and rejects it at "Verifying Digital Signature"; the gate is observed on this model |
| EX5601-T0 | unverified | multiboot-1.6-signed | ? | — | 0x4000000 | yes | upstream (mediatek/filogic) | ✖ | the gate is SUSPECTED here, not observed: taken from the sibling DX5401-B1's capture and the shared family; the stock DTS has a `zloader` partition; use the upstream install path |
| EX5700 | blocked | atf-bl2-fip | ✖ (no receiver on this chain) | — | unknown | yes | upstream (mediatek/filogic) | ✖ | Telenor variant on MT7986A: BL2/FIP chain, no zloader partition — the counter-example to "Zyxel = zycast". The gate flag only makes the refusal unconditional; the family record says there is no receiver to verify anything. Not a zycast candidate |
| LTE3301-PLUS | derived | zloader-1.30-multiboot | ✔ (inferred) | family layout (DTS) | 0x1ec0000 | no | upstream (ramips/mt7621) | ✔ | model id 0x03030001 from the upstream zytrx.c board table, confirmed by the vendor package read 2026-12-21 (plain generation, digit order); DTS layout differs slightly (kernel2 lower-case, no rom-d); no transfer recorded |
| LTE5388-M804 | proven | unknown-multiboot | ✔ (zycast flash accepted 2026-12-13) | family layout (same board as LTE5398-M904; not read off the wire) | 0x1ec0000 | no | none upstream; LTE5398-M904 images re-headered | ✔ | stock → zycast → initramfs → sysupgrade completed on a real unit (`lte5388-m804-report.md`, `docs/lte5388-m804/`); no serial capture of the receiver; vendor image: MT7621A, model id 0x05030808, plain uImage generation |
| LTE3316-M604 | unverified | unknown-multiboot | ✔ (inferred: receiver + write path + dialect fully decoded from the banked bootloader 2026-12-21) | ras→firmware_now@0x300000 + firmware@0x3600000 (decoded; not read off the wire) | 0x3200000 | no | none upstream; custom build (mainline mt7620 lacks NAND) | ✔ | DIALECT WARNING: this receiver decodes the image type from packet byte 19 (the reference puts it at 20) and folds the checksum once without complementing — the conwrt framework sender is REJECTED silently; use recipes/zyxel/lte3316-m604/re/zycast-v2-sender.py. SERIAL-GATED: the boot main never runs the network on this MitraStar bootbase — the receiver is serial-menu-reachable only (the 2026-12-20 stream: 108k packets, zero effect; root cause docs/lessons/2026-12-21-lte3316-serial-free.md). Recovery via serial (recovery-kit/); PRs for a no-serial approach welcome |
| LTE5398-M904 | documented | zloader-1.30-multiboot | ✔ (bmork: "same way the NR7101 can") | family layout (unverified for this model) | 0x1ec0000 | no | upstream (PR #13594) | ✔ | model id 0x05030908, confirmed by the vendor package read 2026-12-21 (plain generation, digit order); TFTP bootloader IP 10.10.10.13; serial 57600 8N1 @ J5; not exercised over zycast by this project |
| LTE7480-M804 | documented | unknown-multiboot | ✔ (eko.one.pl thread 25161: initramfs via GUI or the tool) | unknown | unknown | no | external port (eko thread) | ✖ | outdoor Telenor unit; thread behind anti-bot — details from indexed snippets; no geometry; vendor package read 2026-12-21: plain generation, MT7621A, model id bytes 07 04 08 01 where the rule gives 07 04 08 00; the profile takes the package's value as its model id (decided 2026-12-21) |
| LTE7490-M904 | derived | zloader-1.30-multiboot | ✔ (inferred) | family layout (DTS) | 0x1ec0000 | no | upstream (ramips/mt7621) | ✔ | model id 0x07040900 from the upstream zytrx.c board table, confirmed by the vendor package read 2026-12-21 (plain generation, digit order); no transfer recorded |
| NR5101 | unverified | unknown | ? | unknown | unknown | no | no | ✖ | MT7621A like the NR7101, but a newer vendor package generation: encrypted, with a block after the payload, and the model id stored little-endian (0x05010001 as bytes 01 00 01 05); the receiver has never been captured; nothing is known about its write targets or flags |
| NR7101 | proven | zloader-1.30-multiboot | ✔ | Kernel@0x140000 + Kernel2@0x2140000 (serial-verified, dual write) | 0x1ec0000 | no | upstream (ramips/mt7621) | ✔ | baseline; Z-LOADER V1.30; bad block 0x440000 skipped on hardware; writes BOTH partitions; a bootloader-level receiver on every boot; vendor packages V1.00(ABUV.11)C0 and V1.00(ABUV.8)C0 read 2026-12-21 (plain generation, digit order) |
| NR7102 | derived | zloader-2.0-multiboot | ✔ (receiver proven on hardware; the conwrt path is held) | Kernel@0x140000 only (stock daemon, single write; layout read off the model's `/proc/mtd`) | 0x1e00000 | no | no | ✔ | NOT an NR7101: EcoNet EN7565, vendor container "HDR2" (656-byte little-endian header, plain LZMA). The receiver is a userspace daemon in the stock firmware (`usr/sbin/zyMultiboot`) that arms 55 s after power-on, listens once for 3 s and parks after a write: an install path, not a rescue path, and the bootloader boots `Kernel` again on every reset. `conwrt hdr2 check` and `hdr2 build` cover the format; the plan refuses a stream that ends before the window; a send is held until a named row in the owner's decision log exists (`--release-hold`); flags must be 0x00 |
| NR7103 | blocked | unknown | ✖ (receiver decoded; nothing ever accepted) | unknown | unknown | no | no | ✖ | MT6890, Airoha boot ROM — not the NR7101 chain. Vendor package encrypted (`fw_encrypt` 1). The stock userspace daemon `sbin/zyMultiboot` checks the magic, the model id and both CRCs, has NO signature check, and refuses encrypted images, including the vendor's own package. Owner-gated |
| NR7302 | field-tested | sdx65-fota-zip | ✔ (field procedure) | unknown | unknown | no | no | ✖ | xpla guide: `zycast -t 20 -f`, 1–2 h, isolated switch; the repository's root README says most of its findings could also be applied to NR7301/NR7303; no serial capture, no geometry; the model id has never been read off an image. Image format read off the field tooling on 2026-12-21 (REPORTED, not measured on an image): a ZIP-FOTA container, a ZIP archive of FOTA partitions around a `sdxlemur-boot.img` with an HDR1 header; the tooling deflates, so an image it builds gets a structural check only and needs `--allow-unknown-model` (`issues/007-nr7302-zip-fota-hdr1.md`). The family is identified by that image format, not by bootloader strings, and a second account in the repository says its unit never entered the window |
| WSM20 | unverified | zloader-2.x | ? | unknown (DTS layout only) | 0x2800000 | no | upstream (ramips/mt7621) | ✖ | Multy M1; no zycast evidence at all; DTS ≠ bootloader map; the family record lists no multicast receiver |

The NR7302 repository's root README says most of its findings could also be applied to the
NR7301 and NR7303; they have no profile and no measured model id. The field tooling keeps the OEM boot image's
header and rewrites only its two CRCs, so it carries no model identity of its own
that could be read for either of them.

## Bootloader families (`crates/conwrt-zycast/profiles/fingerprints.json`)

The first token of the receiver and signature-gate cells is pinned to the family
records by the same test.

| family | receiver | signature gate | identified by | evidence |
| --- | --- | --- | --- | --- |
| zloader-1.30-multiboot | ✔ | no | "Z-LOADER V1.30", "Multiboot Listening", "Image checking PASS" | NR7101 serial capture (forum thread 168033); **auto-listens every boot, ~7 s** |
| multiboot-1.6-signed | ✔ | yes | "Multiboot client version: 1.6", "Found the DIGITAL SIGN HEADER", "Verifying Digital Signature" | DX5401-B1 serial capture (EX5601 thread, post 113); **auto-listens** |
| zloader-2.0-multiboot | ✔ | no (its boot check has an RSA step that runs only when a hardware strap bit is set; nothing of it was seen on a console) | "ZyXEL zloader" and "Multiboot client version: 2.0" — both must occur, and they sit inside the LZMA-alone stages of the `ECNT` partition, so `analyze bootloader` matches them after decompressing | NR7102 Bootloader partition, statically decoded (`re-findings.md`, section 7); no serial capture; **serial-gated (`ATMB`)** |
| zloader-2.x | ✖ (none found so far) | no (nothing to verify) | "ZyXEL zloader v2.02" | NBG6716 patchwork; investigate before use |
| atf-bl2-fip | ✖ | no (no receiver) | "BL2", "FIP", "u-boot-env" — all three must occur; they are three bytes each and match compressed data by chance | EX5700-Telenor DTS |
| sdx65-fota-zip | ✔ (one field success; a second account in the repository never entered the window) | no (a user-built modified image flashed in the field; REPORTED) | "fotaconfig.xml", "sdxlemur-boot.img" — both must occur, as member names of the image the tooling builds ("HDR1" itself occurs only when the boot image is stored, and the tooling deflates it); they are markers of the accepted image, not bootloader strings, so this row identifies a family by its image format | NR7302 field tooling (`rebuild_firmware.sh`) and the xpla field report; no bootloader dump, no serial capture (`issues/007-nr7302-zip-fota-hdr1.md`) |

The listen-arming of a receiver (auto at every boot vs serial-menu-gated) is
carried in the evidence column — it is the serial-free gate, not a family
fingerprint: the LTE3316-M604's receiver decodes perfectly and is serial-gated
(the `mitrastar-bootbase-2019` behavior class, below the table).

**The listen-arming column is the serial-free gate** (2026-12-21, the LTE3316
campaign): a receiver that exists in the binary but is only reachable from the
serial menu is *not* a serial-free recovery path. The NR7101-class precedent
(auto-listen) does not transfer across generations — verify the boot main's
call list on the actual unit; the ARP-probe test on a healthy device is the
10-minute version (`docs/lessons/2026-12-21-lte3316-serial-free.md`).

Not in the database, used by profiles as free text: `unknown-multiboot` (a multicast
receiver is known to exist, the bootloader strings were never captured) and `unknown`.
The stock-userspace receivers of the NR7102 and the NR7103 are not bootloader families at
all: they live in the vendor firmware and are described in `device-status.md`; the
NR7102's row names the bootloader that boots the result, not the receiver that writes it.

## Sources

- https://github.com/openwrt/firmware-utils/blob/master/src/zycast.c (protocol description, Bjørn Mork 2024)
- https://github.com/openwrt/firmware-utils/blob/master/src/zytrx.c (HDR0 format + model ids)
- https://forum.openwrt.org/t/method-to-flash-any-nr7101/168033 (NR7101 flash method + serial logs)
- https://forum.openwrt.org/t/openwrt-support-for-zyxel-lte5398-m904/140157 (LTE5398 hardware + install)
- https://github.com/davidohne/Zyxel_NR7302 (NR7302 zycasting guide by Chris/xpla@lteforum.at)
- https://github.com/davidohne/Zyxel_NR7302/blob/main/firmware/rebuild_firmware.sh (NR7302 image format: the ZIP-FOTA container and its HDR1 boot image)
- https://eko.one.pl/forum/viewtopic.php?id=25161 (LTE7480-M804 external OpenWrt port)
- https://forum.openwrt.org/t/adding-openwrt-support-for-zyxel-ex5601-t0/155914/113 (DX5401-B1 signature rejection)
- https://gist.github.com/theodric/c8f280ead3b5ae1b4b1d6c4cf2d9420e (NR7103 ISP-lock reports)
- https://download.zyxel.com/LTE5388-M804/firmware/ (vendor images: zytrx identity and board evidence for the LTE5388-M804)
- https://download.zyxel.com/NR7102/firmware/NR7102_V1.00(ABYD.2)C0.zip and https://download.zyxel.com/NR5101/firmware/NR5101_V1.00(ABVC.6)C1.zip (vendor images parsed 2026-12-20)
- OpenWrt DTS files under target/linux/{ramips,mediatek}/ (partition layouts)
