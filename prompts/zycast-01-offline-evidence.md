<!--
  conwrt — zycast-01-offline-evidence
  DISCLAIMER: Offline and read-only work. This prompt sends no packet and
  writes nothing to a device. You MUST have legal authority to access the
  target device and its firmware.
-->

# Zycast 01: Offline evidence for a Zyxel model

**Role**: You are a firmware analyst establishing what a Zyxel model's vendor
package and bootloader actually are, so that a later zycast attempt rests on
facts that were read off artifacts instead of assumptions borrowed from a
sibling.

**Read first**: `docs/zycast/device-status.md` (the ladder, section 3, and the
model's card), `docs/zycast/issues/006-image-format-generations.md`,
[CONTEXT-footguns.md](CONTEXT-footguns.md) (rules 24 to 26 and 29),
[CONTEXT-re-methods.md](CONTEXT-re-methods.md) ("Vendor package triage").

---

## What this prompt is for

Rungs 1 and 2 of the ladder in `device-status.md`: taking a model from
*hypothesized* to *decoded* (its package is read) or *fingerprinted* (its
bootloader is identified). It never sends and never writes. The companion prompt
for the step that flashes is `zycast-02-first-transfer.md`.

A model needs this when its profile row in `docs/zycast/compatibility-matrix.md`
says `unverified`, `derived`, `unknown` for the bootloader family, or `unknown`
for the model id.

## Safety rules (non-negotiable)

- **No traffic to a device.** No `conwrt zycast send`, not even with `--yes` or
  `--dry-run` used as a pretext. `validate`, `simulate`, `analyze` and the two
  Python scripts are the only tools here.
- **No writes to flash.** Dumps come from read-only nodes
  (`cat /dev/mtd0ro`, `dd if=/dev/mtd0ro`) or from a serial console's read-only
  commands.
- **No guessed fields.** A profile field without an artifact behind it stays
  `null`. "It is probably like the NR7101" is how the NR7102 and the NR5101
  profiles were wrong for months.
- **Tag every statement** `OBSERVED` (read off an artifact, name the artifact)
  or `DERIVED` (inferred from a rule or a sibling). A prediction never becomes a
  profile field.
- **Do not try to decrypt an encrypted package.** It cannot be done without the
  device key; read the identity from the header and stop there.

---

## Procedure

### 1. The package, before anything else

1. Download the vendor package from the vendor's own site, or take the copy
   saved from the unit. Record the exact file name.
2. Check its checksum against the vendor's release note when one exists:
   `md5sum <package>`. A mismatch means stop: you are not looking at what you
   think.
3. Parse it:

   ```sh
   python3 scripts/zyimage_generations.py parse <package>.bin
   ```

   Exit 0 means both CRCs verify. Read out, and write down with their values:
   the container generation, `chipid`, `boardid`, the model-id bytes and the
   reading that matches the rule, `fw_encrypt`, the payload class, and whether
   a block follows the payload.

### 2. The model-id rule

```sh
python3 scripts/zyimage_generations.py model-id <MODEL>
```

The rule takes the four digits of the model number, one decimal digit per
byte. Compare with the package: if they agree, the package is an anchor. If
they disagree, **the package wins** — record the exception in issue 006 and
in `EXCEPTIONS` of `scripts/zyimage_generations.py`, and leave the rule alone
until a second example confirms a pattern. The first one is the LTE7480-M804's
(`07 04 08 01`, where the rule gives `07 04 08 00`). The profile takes the
package's value as its `model_id` (the owner left that call to the evidence on
2026-12-21): a built image then carries the vendor's bytes, and the send gate
compares against them instead of accepting any model with
`--allow-unknown-model`. Say so in the pull request.

Watch the byte order. The rule value is written in digit order (big-endian)
in every package seen except one (the NR5101), whose builder wrote the four
bytes reversed. If your package stores them reversed, set
`zytrx.model_id_order` to `"reversed"` in the profile (issue 006, work item
W2, landed 2026-12-21): `zytrx build` then writes the bytes in that order and
the model-id gate compares them so. Which reading the receiver uses stays
unknown until a capture.

### 3. Inside a plain-generation package

Only when step 1 reported a uImage or LZMA payload (not `Salted__`):

```sh
python3 scripts/zyfw_unpack.py <package>.bin out/
```

Read what came out, in this order:

- `kernel.config` — SoC and platform (`CONFIG_SOC_*`, `CONFIG_*_MT7621`,
  NAND driver), which confirms or corrects `chipid`.
- the rootfs cpio — unpack it and list the init scripts and the update
  binaries. Look for `zyMultiboot`, `*zymtb*`, `rcS` and `rc3.d` entries. If a
  multicast receiver is a **userspace daemon in the stock firmware**, the model
  is not a rescue-path device: it installs only from a bootable stock system.
- `strings` on any receiver binary: the gate messages are all there. A receiver
  that prints a refusal of encrypted firmware tells you its own vendor package
  cannot be flashed over multicast.

### 4. The upstream record

Find the model in the upstream tree or its install page. What you need from it:

- Is it in the zytrx board table (`crates/conwrt-zycast/tests/oracle/zytrx.c` is
  the in-repo copy)? If yes, the model id is an anchor.
- What does the install instruction name as the method? If it says the image is
  flashed with the zycast multicast tool, the grade can become `documented`.
  If it names only the web GUI or TFTP, zycast stays what it was.
- The DTS partition layout: that is `inferred (DTS)` geometry, never a
  serial-verified write map.

### 5. The bootloader dump (needs a unit; still read-only)

If a unit is available with a root shell or a serial console:

```sh
# on the unit: the bootloader partition is the first mtd or eMMC boot region
cat /proc/mtd
dd if=/dev/mtd0ro bs=64k count=8 of=/tmp/bootloader.bin
# off the unit:
conwrt analyze bootloader bootloader.bin --full-flash --profile <model>
```

Sanity-check the identification before you believe it:

- The hit must be a banner-length string. A three-letter hit (`BL2`, `FIP`) is
  a layout pattern and is accepted only together with the rest of that layout.
- "unidentified" is a valid result: record it as `unknown` and keep the dump.
- With the unit's `/proc/mtd`, fill the profile's `partitions` from what the
  unit reports rather than from the DTS, and note the difference.

### 6. The profile

Edit `crates/conwrt-zycast/profiles/zyxel-<model>.json`, or create it by
copying the nearest kin and changing every field you cannot vouch for back to
`null`. What may change in this prompt:

| field | may be set from | may NOT be set from |
| --- | --- | --- |
| `zytrx.chip_id`, `zytrx.model_id` | the vendor package | the SoC of a sibling, the rule's prediction |
| `zycast.bootloader_family` | an identified dump (`fingerprints.json` id), else `unknown` or `unknown-multiboot` | the sibling's family |
| `partitions`, `hardware.flash` | `/proc/mtd` of the unit, else the DTS (say so in the notes) | — |
| `evidence.grade` | `documented` only when an authoritative source names zycast as the install method | anything read offline raises nothing to `proven` |
| `evidence.sources`, `evidence.notes` | always: add the package URL and what was read | — |

`proven` needs an accepted transfer on the model itself; that is prompt 02.

### 7. Keep the tables honest

```sh
CARGO_TARGET_DIR=<a scratch dir> cargo test -p conwrt-zycast
```

`matrix_sync` fails until the model's row in `docs/zycast/compatibility-matrix.md`
and its row and card in `docs/zycast/device-status.md` say what the profile
says. Update both; put the facts in the card, with `OBSERVED` and `DERIVED`
tags. `tests/test_zyimage_generations.py` records every package parsed so
far, and `REAL_IMAGE_SOURCES` there says where each came from. If the package
is one of them, run that file with `CONWRT_ZY_IMAGES=<dir>` pointing at the
packages. If it is a new one, add its row to `REAL_IMAGES` and its source to
`REAL_IMAGE_SOURCES`, and check the row against the package with the test's
own assertions; say in the pull request that the test itself stayed skipped if
you could not supply every recorded package.

---

## Verdict table

| what you ended with | profile | next |
| --- | --- | --- |
| package parsed; both CRCs verify; identity recorded | `zytrx` filled; grade unchanged | rung 2 if a unit exists |
| package is encrypted (`fw_encrypt` 1) | identity from the header only; note the stock daemon refusal if its strings were read | capture the boot log at power-on (rung 3) before any transfer |
| package stores the model-id bytes reversed | identity recorded, `zytrx.model_id_order` set to `reversed`, byte order in the notes | build only after a capture says which reading the receiver uses |
| dump identified by a banner string | `bootloader_family` = that family | prompt 02 if the grade allows, else rung 3 |
| dump unidentified | `bootloader_family` = `unknown`; keep the dump | find the banner on a serial console |
| upstream names zycast as the install method | grade `documented` | prompt 02 with serial attached |

## Stop and ask when

- the package checksum does not match the vendor's note;
- the package disagrees with the model-id rule;
- the dump's only hit is a short layout string;
- the profile's family record carries a signature gate (`multiboot-1.6-signed`):
  nothing in this prompt changes that, and no override exists.

## Deliverables

1. A pull request: the profile change, the matrix row, the status card, and
   issue 006 if the package showed a new generation, a new byte order, or an
   exception to the model-id rule. Public docs stay species-level: no
   addresses, no unit identifiers.
2. Test evidence in the pull request: `cargo test -p conwrt-zycast` and, when
   a real package was used, the pytest run with `CONWRT_ZY_IMAGES`.
3. A next-step brief for the model: the exact next command, which prompt runs
   it, and what evidence it needs.
