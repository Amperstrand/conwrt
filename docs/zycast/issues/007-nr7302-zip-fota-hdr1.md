# 007 — The NR7302's zycast image: a ZIP-FOTA container around an HDR1 boot image

Status: OPEN (integrated 2026-12-21). Nothing about the NR7302's image has been measured by this
project: every structural claim below is **REPORTED**, read off the field tooling that a third
party used to flash real units. Per-model status and next step: `docs/zycast/device-status.md`.
The other container generations: issue 006.

Sources: the `davidohne/Zyxel_NR7302` repository: `firmware/rebuild_firmware.sh` (the tooling),
`firmware/README.md`, `zycasting/README.md` (the field procedure, by Chris / xpla@lteforum.at),
`edl/README.md`. Local copies were read line by line; what each document does and does not say
is recorded in section 7.

## 1. The finding

1. What zycast carries for the NR7302 (Qualcomm SDX65) is not a bare zytrx file but a **ZIP
   archive** of FOTA partitions: a manifest, five partition images, and a boot image that
   itself carries an **HDR1** header. A fourth container generation, after the plain and HDR2
   ones of issue 006.
2. **HDR1 is a hybrid of the known generations**: the 380-byte header of HDR0; its two
   CRC-32 fields stored little-endian, as in HDR2 (the only integers the tooling touches);
   the model id at the family offset 284, read as four BCD digits; and the family CRC scheme
   (raw-register CRC-32s at offsets 12 and 372).
3. **The model id is probably `0x07030002`**: the tooling compares the four bytes at
   offset 284, nibble-packed, against an expectation of `0x7302` (a mismatch is a warning),
   and that expectation matches the bytes the rule of issue 006 predicts. A hypothesis until
   an image is read; the profile keeps `model_id: null`.
4. **The zycast window is unit- or firmware-dependent**: one field success and one field
   failure to trigger it, in two first-person accounts of the same repository.
5. **What the receiver checks is unknown.** No bootloader dump, no serial capture and no stock
   rootfs of this model exists.

## 2. The container

The field guide transmits `100ACHA4b5_F0_custom_for_router.bin`, which is the output file name
of `rebuild_firmware.sh`. The tooling packs six members with `ZIP_DEFLATED`:

| member | what the tooling does with it | what is known about it |
| --- | --- | --- |
| `oemapp.ubi` | copies it unchanged | the OEM application partition; a squashfs inside UBI (the EDL guide) |
| `sdxlemur-sysfs.ubi` | copies it unchanged | a UBI image by name; not inspected |
| `sdxlemur-boot.img` | keeps the OEM file's first 380 bytes and rewrites the two CRC-32s | the boot image, with an HDR1 header (section 3) |
| `NON-HLOS.ubi` | copies it unchanged | a Qualcomm modem partition by name; not inspected |
| `multifota.bin` | copies it unchanged | not inspected |
| `fotaconfig.xml` | rewrites the `<newmd5>` of each `<image>` it lists that is a member of the archive | the manifest (below) |

`fotaconfig.xml` is the vendor's file. The tooling parses it, keeps it as it is, and rewrites
only the `<newmd5>` of each `<partition>` element whose `<image>` names a member. The root
element, the number of entries and their order are the vendor file's, which the tooling does
not show: the `<fota>` document with one `<partition>` per member that this repository's
script builds is its own choice, not a fact about the vendor's file. The tooling's validator
reports an `<image>` that is not in the archive as an error, but returns success regardless,
and the build completes. **An image the tooling built can therefore carry a manifest that
names a member the archive does not hold**, if the vendor's file lists a partition outside the
six; no image has been read, so that case is neither confirmed nor ruled out. The archive
itself is `zipfile.ZipFile(out, 'w', ZIP_DEFLATED)` and `zf.writestr(name, data)` for the six
names, in the order `FILES_TO_INCLUDE` lists them: every member deflated, no extra field, no
comment, each record written right after the last. **What the receiver does with the manifest
is not published**: whether it
reads it, checks the MD5 values, or writes the partitions in the order listed is not stated
anywhere in the repository.

The platform is Qualcomm **SDX65 ("olympic")** on a soldered Quectel RG520F-EB module, 32-bit
ARM, NAND. EDL (9008) is reached with a hardware short (`USB_BOOT` to `VDD_EXT` before
power-on); the EDL guide is read-only: a way to recover the passwords and Wi-Fi keys when the
zycast window does not open on a unit. It flashes nothing.

## 3. The HDR1 header

| field | offset | size | encoding | status |
| --- | --- | --- | --- | --- |
| magic | 0 | 4 | `48 44 52 31` ("HDR1" readable: LE storage, like HDR2) | pinned by the tooling |
| crc32_p | 12 | 4 | LE, raw-register CRC-32 of everything after the header | pinned by the tooling |
| modelid | 284 | 4 | four bytes the tooling nibble-packs: `07 03 00 02` gives `0x7302` | offset and packing pinned by the tooling; the value derived from the rule of issue 006 |
| crc32_h | 372 | 4 | LE, raw-register CRC-32 of the 380 header bytes with the field zeroed | pinned by the tooling |
| header length | — | 380 | same as HDR0 | pinned by the tooling |
| chipid, boardid, swVersion | 260, 268, 296 | 8, 16, … | the family offsets | **derived, not read**: no NR7302 image exists |

"Pinned by the tooling" means the tooling reads or writes the field at that offset and in that
form. It does not mean an NR7302 image was read here. The tooling never builds a header: it
copies the OEM file's and rewrites the two CRC-32s (`patch_hdr1_preserve`: the payload is
everything from offset `0x17C` on). So what a real image carries in its identity fields is
not known, and the strings in this repository's synthetic images (`NR7302`, `SDX65`) are
stand-ins for the tests.

`conwrt_protocols::zyhdr1::Hdr1Header::parse` enforces the magic, the 380-byte length and
both CRC-32s, and reads the model id without comparing it (section 5).

## 4. The CRC convention in the field tooling, and what it does and does not show

The tooling's validator prints two warnings on every image the tooling itself builds, and its
guide says so: "Validation will show two WARNings, which is normal: Header-CRC incorrect and
Image-CRC incorrect". The mechanism:

- the **builder** stores `zlib.crc32(x) ^ 0xFFFFFFFF`: the raw CRC register, the convention of
  every generation this project has measured (issue 006);
- the **validator** compares the stored value against `binascii.crc32(x)` directly, the
  complemented form, so it can never match its own output.

The images that flashed in the field therefore carried raw-register CRC-32s: by file name, the
guide sends this tooling's output. Whether the receiver checks either CRC is not known (finding
5); "it flashed" is consistent with "it does not check".

Two facts of the same repository disagree and are recorded as they stand: the script's banner
says "Do NOT flash the generated firmware onto any router" and its confirmation prompt says
flashing "will destroy the router", while the guide's step 15 says "Flash the router via
Zycast".

A builder must not mix conventions: the ZIP's own member CRC-32s are the standard complemented
form, the two header CRC-32s are raw-register.

## 5. The model id

The tooling compares against `EXPECTED_MODEL_ID = 0x7302` (a mismatch is a warning, not a
stop) and packs the four bytes at offset 284 nibble-wise: `07 03 00 02` gives `0x7302`. Read
big-endian, the same bytes are `0x07030002`, which is what the rule of issue 006 predicts
for the name NR7302. (The packing does not check
that each byte is a BCD digit, so a byte above 15 would overlap its neighbour.) Two lines of
evidence, one hypothesis: the profile keeps `model_id: null` until an image is read.

## 6. The zycast window, and where the receiver lives

The guide's author's unit entered the window and took a modified image (one to two hours, the
LED sequence in the guide). A second first-person account in the same repository, the EDL
guide, says its unit never did: "the zycast multicast timing window never triggered (I swept
the whole boot-time range and always missed it)". Its writer is not named, so whether these
are two people is inference. Why the window opens on one unit and never on another is not
known (firmware version, hardware revision, timing). The guide's procedure: the sender runs
*before* the unit is powered on, at 20 ms between packets (`-t 20`), on a switch that carries
nothing else (recommended), with the host at a static address.

Where the receiver lives is **unknown**. No bootloader, serial capture or stock rootfs of this
model has been examined, and nothing in the repository names the loader: whether a Zyxel zloader
is present at all is not known. The profile has no `receiver` block, so the receiver gate
prints its default line for this model: "assumed bootloader-level: the profile records no
receiver, so whether its window opens on every boot is not stated here". Nothing is recorded either
way here, and the line the gate used to print ("it listens on every boot") claimed a window
that one account never saw. The sentence now says only what the profile carries (#1308); a
third state that separates a captured receiver from an inferred one is still open, since it
needs the profile to say which it is.

## 7. Corrections to the 2026-12-21 sandbox report

An agent session reached these findings independently and left them as notes. Each claim was
re-checked against the repository above before anything was written here. These did not
survive:

| the report said | what the sources show |
| --- | --- |
| the manifest is "the manifest the bootloader follows"; "the bootloader flashes partitions exactly as the manifest lists them" | nothing published says what the receiver does with the manifest; the tooling only rewrites its MD5 values |
| the NR7302's receiver "spans a second bootloader family: Qualcomm's primary loader, not zloader" | no bootloader of this model exists in the project. Where the receiver lives is unknown |
| a Python script "reimplements `rebuild_firmware.sh` byte for byte: an HDR1 `sdxlemur-boot.img`" | the tooling builds no header. It keeps the OEM one and rewrites two CRC-32s; only those writes, the member list and the manifest layout are reproduced |
| of the NR7101 kernel, "big-endian MIPS32 disassembly at the entry point decodes a clean NOP sled, consistent with the BE header" | the first 1,024 bytes of the decompressed kernel are zeros, and a zero word is `nop` in either byte order. The byte order comes from the uImage header |
| the NR7101 kernel has "no `5631`" | an ASCII search. As a binary word the port number occurs 268 times (big-endian 16-bit) in 18 MB by chance. The absence says nothing; the receiver's *names* being absent does (section 8) |
| "all gates passed" for a synthetic image | with both overrides, on a deflated container, which is a structural check: the header gate warns there |

## 8. The NR7101 kernel, reproduced

The report's kernel analysis concerns the NR7101, not the NR7302, and was repeated here with the
tools this repository already has (no new script):

```
python3 scripts/zyimage_generations.py parse 100ABUV7C0.bin
python3 scripts/zyfw_unpack.py 100ABUV7C0.bin <outdir>      # writes kernel_image.bin
conwrt analyze image 100ABUV7C0.bin
```

The package is `NR7101_V1.00(ABUV.7)C0.zip` from `https://download.zyxel.com/NR7101/firmware/`
(the image's MD5 is `ef0912e0c2bc9d3c7fc3f108e9885d4c`). The ZIP and the image both parse, both
CRC-32s verify, the identity is `MT7621A` / `NR7101` / `0x07010001` / `1.00(ABUV.7)C0` with
`kernelChksum 0x9485bfa9`; the payload is a uImage "OpenWrt Linux-3.10.14" (hcrc and dcrc
verify, load and entry `0x80001000`, built 2022-11-29) around an LZMA stream that decompresses
to 18,307,392 bytes, banner `Linux version 3.10.14 (aaron@TWPCMT02126-02) … #1 SMP`.

A byte search over the decompressed kernel finds `MT7621` (8), `console=ttyS` and `mtdparts`,
and none of `zycast`, `zloader`, `rasimage`, `Multiboot`, `225.0.0.0`, `u-boot`. So the kernel
does not carry the receiver's names. This corroborates what the NR7101's serial capture shows
directly (the bootloader prints `Z-LOADER V1.30` and `Multiboot Listening`, per
`docs/zycast/compatibility-matrix.md`); it is not evidence on its own, since code can serve a
protocol under no name.

## 9. What landed in conwrt

- `crates/conwrt-protocols/src/zyhdr1.rs`: `Hdr1Header`, `parse`, `patch_crcs`, the header CRC.
- `crates/conwrt-zycast/src/zip_fota.rs`: a central-directory parser with no decompressor.
  A buffer is this container only with exactly the tooling's six members, each STORED or
  DEFLATED: an archive that lacks one, carries another, holds an empty member or compresses
  a member any other way is refused, as an archive the tooling does not build. STORED
  members are deep-verified (ZIP CRC-32 and the nested HDR1 header, both CRC-32s);
  DEFLATED members get the archive's layout check only, and the limitation is carried in the
  result (`BootImageStatus::{Verified, Corrupt, Compressed}`). That layout is checked for
  every member alike, and it is the shape the tooling's `zipfile` writes, nothing wider: one
  disk, each name held once (a member appended twice is refused), no extra field, comment
  or set flag on an entry, no entry whose attributes say its member is not a plain file, each
  local header where its directory entry says, its own and agreeing with it on CRC-32 and
  sizes, each data span complete and not empty (a deflated member with no compressed bytes
  is empty), and every byte of the file inside a member, the central directory or the end
  record, in that order, with no archive comment and nothing that reads as a ZIP64 locator
  before the end record. An archive written after other bytes — a second archive in front
  of the real one — is refused too. The `<image>` names are taken from a stored manifest by
  a byte scan for the element, not an XML parse. A damaged archive is an error
  (`ImageError::ZipFota`), never "raw", and so is a stored member whose ZIP CRC-32 fails,
  the manifest included: a container is refused as a whole, not passed with a verified boot
  image in front of the damage.
- `image.rs`: `ImageKind::Hdr1` and `ImageKind::ZipFota`. A bare HDR1 file is classified as
  what it is, so it no longer passes as "raw" behind `--allow-raw`.
- `profile.rs`: `ImageFormat::ZipFota` (profile spelling `"zip_fota"`). `conwrt zytrx build`
  and `conwrt hdr2 build` refuse such a profile: conwrt does not build this container.
- `safety.rs`, pinned by tests:
  - under a ZIP-FOTA profile only the archive passes the image-header gate. A bare image of any
    generation, a raw file or a ZIP that is not this container fails it, and `--allow-raw` does
    not apply. A bare uImage is refused there with both overrides given: that refusal stands
    above the `--allow-raw` arms;
  - a compressed boot image is a warning (a structural check); a corrupt one, or one of another
    generation, is a failure;
  - the archive under any other profile's generation fails, with or without overrides;
  - a bare HDR1 image under an HDR0 or HDR2 profile is a generation mismatch;
  - a stored manifest that names members the archive does not hold fails the image-header gate,
    with the names, and no override carries it, whatever the state of the boot image (a
    compressed boot image on its own is a warning; it does not carry an inconsistent manifest
    past the gate). The tooling's own validator reports such a manifest as an error, and
    what the receiver does with a name that has no data is not known. (#1307, closed
    2026-12-21.) A stored manifest that names no image at all fails it on the same rule, in
    the same place — the manifest is judged before the boot image's state — and the names in
    the failure are bounded: eight, each by its first 80 characters. The gate's text says
    whether the manifest was read: a compressed one is named as not read, in the warning
    beside a compressed boot image as in the pass beside a stored one.
- `sim.rs`: the simulator refuses the generation (nothing is known of the receiver to model),
  and that is its first refusal. The gates run first, but where the profile has no model id
  the model-id gate is evaluated as allowed for the simulator's own image — the synthetic
  image carries `0x00000000`, and no packet leaves the host — and the report says so
  (#1309). A real send still needs `--allow-unknown-model`.
- `conwrt analyze image`: prints the member table, the boot image's header and the manifest
  check.
- `crates/conwrt-zycast/profiles/zyxel-nr7302.json` (`image_format`, `sdx65-fota-zip`, the
  notes) and `fingerprints.json` (the family, with image-side markers: no console dump exists).
- `scripts/nr7302_container.py` and `tests/test_nr7302_container.py`: the differential static
  test. The Python side follows the tooling's member list, manifest layout and two CRC writes;
  the Rust side reads the same files through the CLI; every value both can see must match.

Two things are **pinned, not endorsed**:

1. The profile's `model_id` is empty, so a container passes only with `--allow-unknown-model`.
2. A deflated container, which is what the tooling writes, is never deep-verified: neither
   its boot image's header nor its manifest is read, and the warning says so.

Three former limits are closed (2026-12-21), the first with #1307:

1. A manifest that names a member the archive does not hold fails the image-header gate, with
   the names. What the receiver does with such a manifest is still not known; the refusal
   does not wait on it. The manifest is the vendor's file (section 2), and the tooling's
   build completes even when its own validator reports a name without a member, so an image
   built from a vendor file that lists more than the six fails this gate too. That is a
   known false-refusal case, recorded on #1307 and left to the owner: no vendor file has
   been read.
2. A stored manifest whose ZIP CRC-32 did not verify read as not deep-checked, and so
   passed; it is refused like any other stored member.
3. An archive comment carrying the end record's signature was misread by the scan, which
   takes the last signature in its window as Python's `zipfile` does. An archive with a
   comment is refused outright now: the tooling writes none.

The manifest's MD5 values stay with the script: the tooling deflates every member, so a real
image has no plain bytes for the CLI to hash.

## 10. Open questions

1. An NR7302 image, read here, would move sections 2, 3 and 5 from REPORTED to OBSERVED, and
   show what the identity fields of a real header hold. No vendor package could be obtained
   (operator-only device; the vendor's download server answers every file name with a redirect
   page).
2. What does the receiver check: either CRC-32, the manifest's MD5 values, the model id, a
   digital signature? A serial capture of one transfer answers most of it.
3. Where does the receiver live, and why does the window open on one unit and never on another?
4. Do the NR7301 and NR7303 take the same container? The repository's root README says most of
   its findings "could also be applied" to them; nothing else is known.
5. Is `multifota.bin` a fixed platform blob or per-image? It matters only for building an image
   from scratch.

## Sources

- `https://github.com/davidohne/Zyxel_NR7302` (root README), `firmware/rebuild_firmware.sh`,
  `firmware/README.md`, `zycasting/README.md`, `edl/README.md` (all read 2026-12-21, at
  `ea075891fd07`; the tooling's `build_zip`, `update_fotaconfig` and
  `validate_zip_firmware` were read in full there, and the script last changed 2025-04-17).
- `https://github.com/openwrt/firmware-utils/blob/master/src/zycast.c` (the sender the guide
  compiles).
- `https://download.zyxel.com/NR7101/firmware/NR7101_V1.00(ABUV.7)C0.zip` (section 8).
