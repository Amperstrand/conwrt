# Zyxel NR7103 — Platform & Storage Research Notes

Species-level research notes for the NR7103 (5G outdoor CPE), built from a
complete root-level flash dump of bench unit `nr7103-f496` (SN
S220Z28010396, stock `V1.00(ACCZ.2)R0`, never reflashed). Operational state
and the access-path documentation live in conwrt-bench
(`registry/devices/nr7103-f496.yaml` +
`data/bench/nr7103-20261214/ROOT-ACHIEVED.md`); sensitive analysis lives in
the private zyxel_research repo. This document is the hardware/platform
reference for the OpenWrt bringup.

**The banked backup** (53 partitions, 1.3 GB, SHA256SUMS + INDEX.md):
`x280:~/.cache/nr7103-root-dump/` — includes the extracted rootfs tree
(`rootfs-a/`), uncompressed kernel (`boot_a.vmlinux`) and DTB
(`boot_a.dtb`).

## 1. Platform identity (from the firmware's own build metadata)

```
DISTRIB_ID='OpenWrt'
DISTRIB_RELEASE='19.07.7'
DISTRIB_REVISION='r0+2716-2fa5f8eab'
DISTRIB_TARGET='mt6890/evb6890v1_64_cpe'
DISTRIB_ARCH='aarch64_cortex-a55_neon-vfpv4'
DISTRIB_DESCRIPTION='OpenWrt 19.07.7 r11306-c4a6851c72'
```

- **The stock firmware is an OpenWrt 19.07.7 fork** built on the MediaTek
  `mt6890/evb6890v1_64_cpe` EVB-CPE target, with the Zyxel "OPAL" layer
  (zcmd/DAL/ZCFG, zhttpd web stack) on top. `/etc/preinit` + busybox +
  `/lib/functions/uci-defaults.sh` — a real OpenWrt userland.
- SoC: **MediaTek MT6890** (Dimensity-class, aarch64, Cortex-A55). The
  vendor kernel is `4.19.190` (built 2024-03-13 with OpenWrt GCC 7.5).
  5G modem: MediaTek CCCI-interface (`ccci_fsd`/`ccci_mdinit`,
  `md1img`/`md1dsp` partitions). WiFi: MT7603E (2.4 GHz; EEPROM in `nvcfg`)
  + the `ra0`/`rai0` proprietary driver interface.
- **"OpenWrt on the NR7103" is therefore not a from-scratch port** — it is
  building our own image on the vendor's own target. The vendor tree is not
  public; the GPL request (serviceprovider.zyxel.com per the firmware's
  FOSS notice) is the unlock for the full build tree (mt6890 target +
  device makefiles). The `mt6890/evb6890v1_64_cpe` target does NOT exist on
  downloads.openwrt.org (verified 404) — the vendor built locally.

## 2. Storage architecture

- **eMMC 3.87 GB, GPT, 51 partitions, A/B slots.** No MTD layer — block
  devices only (`/dev/block/<name>` symlinks → `/dev/mmcblk0pN`).
- Full partition map: see the dump's `INDEX.md` (all 50+ names verified
  against `/proc/partitions` and the GPT).
- Key partitions:

| Name | Size | Role |
|---|---|---|
| `lk_a`/`lk_b` | 2 MB | MediaTek **LK bootloader** (with **fastboot**) |
| `boot_a`/`boot_b` | 64 MB | Android bootimg: gzip kernel (7.7 MB → 24 MB vmlinux, load 0x40080000), **no ramdisk**, DTB (113 KB) in the tail |
| `rootfs_a`/`rootfs_b` | 128 MB | squashfs 4.0 xz, 32.7 MB used (103 MB unpacked, 7242 files) + zero padding |
| `rootfs_sig_a`/`_b` | 1 MB | signature sidecar (content under analysis) |
| `nvcfg` | 32 MB | ext4: WiFi EEPROM (`mt7603e.eeprom.bin`) |
| `nvdata` | 32 MB | ext4: `APCFG`/`AllMap`/`AllFile` (7 MB — the ZCFG/modem store), `md`/`md_cmn` (modem NVRAM), `RestoreFlag` |
| `xdata` | 32 MB | ext4: `zcfg_config.json` (live ZCFG store), `zcfg_tr98/tr181_map.json`, CA/SMS, ztr69 dat files |
| `xmrd` | 512 B | the MRD (manufacturing data) |
| `expdb`, `proinfo`, `seccfg`, `protect1/2`, `tee_a/b`, `dpm_a/b`, `spmfw`, `sspm`, `mcupm`, `medmcu`, `mcf1/2`, `loader_ext`, `pi_img`, `para`, `misc`, `boot_para`, `flashinfo` | small | the standard MTK partition set (modem/power/TrustZone/calibration/boot-control) |
| `md1img_a/b`, `md1dsp_a/b` | 160/20 MB | the 5G modem firmware images (A/B) |
| `user_data` | 2.5 GB | ext4 `/data` (the runtime/user partition; mostly unused) |

- `para` reads as all zeros in the banked dump. `misc` is not empty
  (corrected 2026-12-21): past its first 2048 bytes it holds an A/B boot
  control block — `00 41 42 30` as a magic, four bytes the stock scripts
  neither read nor write (zero on the banked unit), then for each slot one
  byte each of priority, tries, success and an upgrade-type flag, slot A
  first. The stock upgrade scripts read and write that block (section 4);
  how the bootloader weighs its fields is not decoded.

## 3. Boot flow

```
LK (lk_a) → Android bootimg in boot_a (gzip kernel + DTB, no ramdisk)
  → kernel 4.19.190 (cmdline from DTB: console=ttyS0,921600n1
    init=/etc/preinit root=<slot rootfs> rootwait
    androidboot.selinux=permissive androidboot.hardware=mt6890)
  → squashfs rootfs mounted at /rom → overlayfs with a TMPFS upperdir
  → /etc is tmpfs (regenerated every boot from /rom defaults + the
    persistent ZCFG stores)
```

**Serial console: `ttyS0 @ 921600 8N1`** (from the DTB bootargs — the
bringup console; locate the UART pads on the PCB before first
experimental boot).

## 4. Flash & unbrick ladder (ranked, all banked-equipment-backed)

1. **Root shell dd** (running system): any partition via
   `/dev/block/<name>`; read-back verification mandatory.
2. **LK fastboot** (bootloader level, no OS): the banked LK contains
   `fastboot_init`/`[Fastboot Mode]`/`reboot-bootloader`/`max-download-size`
   — entered via the boot-mode mechanism (misc/boot flag or the standard
   MTK entry). A bootloader-level reflash path for a bricked system.
3. **Serial console** (ttyS0 921600): observation + LK interaction.
4. The web upgrade + the multicast zyMultiboot receiver (arms +40 s after
   PoE) both enforce the vendor's RSA+AES image gates — not usable for
   custom images; irrelevant given 1–2.

   > **Correction, 2026-12-20** (the receiver binary was read; see
   > `docs/zycast/issues/006-image-format-generations.md`). Only the web
   > upgrade enforces the RSA+AES gate (`zcmd`, `chkinfo`,
   > `/etc/pubKey.pem`). The multicast receiver, `sbin/zyMultiboot`, has no
   > signature check. Its strings show five gates — the `zyx` packet
   > signature, the `0RDH` magic, the model id, the header CRC and the image
   > CRC — and one refusal: an encrypted image ("Multiboot doesn't support
   > encrypted firmware now! Stop upgrade.", taken from `fw_encrypt` at
   > +0x84). It then hands the file to `/sbin/sysupgrade`, whose `fwtool`
   > signature and metadata checks are conditional on `REQUIRE_IMAGE_SIGNATURE`
   > and `REQUIRE_IMAGE_METADATA`, which the stock scripts never set (there is
   > no `ucert` binary). So the stock package, being encrypted, is refused by
   > this receiver — consistent with the multicast send of it that did not
   > flash — and whether a plain image with the right model id would be
    > accepted is untested. The ladder's ranking stands: this is a userspace
    > daemon that needs a bootable stock system, and the unit is owner-gated.

    > **Second pass, 2026-12-20** (the daemon, its launcher and the sysupgrade
    > scripts were decoded). The daemon listens **once** per boot, for 10 s, and
    > exits when nothing arrives. After an accepted transfer it strips the
    > 380-byte header into `/tmp/sysupgrade.bin`, touches
    > `/xnvfile/.upgraded_halt` and runs `/sbin/sysupgrade`; on the next boot the
    > launcher deletes the halt file, shows the success pattern and then blocks
    > until the unit is power-cycled (corrected 2026-12-21), and the daemon
    > listens again on the boot after that.
    > `sysupgrade` there takes a gzip tar whose member names select the
    > partitions (`boot*.img`, `*.squashfs`, `lk*.img`, `tee*.img`, `modem*.img`
    > and others), each extracted to its partition with `tar -xzf … -O | dd`; a
    > plain OpenWrt sysupgrade image is not that. So a multicast payload for this
    > model would be such a tar in a plain 380-byte header with the right model id
    > — a design question for the owner before any transfer (#1271).
    >
    > **Third pass, 2026-12-21** (the A/B policy of the stock upgrade path, read
    > from the stock scripts; nothing was run). The stock unit's `misc` carries
    > the A/B boot control block, so `sysupgrade` takes its A/B path:
    >
    > - It picks the running slot by the block's priorities and writes **the
    >   other slot only**. Each tar member goes to that slot's partition after
    >   the whole target partition is zero-filled; every partition of that slot
    >   the tar does not replace (the bootloader, TEE, modem and the rest) is
    >   copied from the running slot. `boot_para` is cleared afterwards.
    > - It then writes the block so that the new slot has the higher priority,
    >   three tries and success clear, and the running slot a priority one step
    >   lower. The running slot is never written.
    > - A stock boot marks its own slot successful once its daemons are up
    >   (`etc/init.d/zmtk_boot_done`). An image without that step never does.
    >   The banked unit's block has both slots marked successful, A one step
    >   ahead of B.
    > - The bootloader carries the code for the scheme and for a rootfs
    >   signature check. The `lk` partition holds two 32-bit ARM images, `lk`
    >   and `aee_lk`, each followed by the vendor's certificate chain, then the
    >   device tree. The A/B messages ("[LK_AB] …", "bootslot=a") and the
    >   rootfs-signature verifier's ("ROOTFS_SIG_VFY Success", from
    >   `sboot/rootfs_sig_vfy.c`) are in **both** images; only `lk` also has
    >   "load rootfs_sig" and the boot-mode message (corrected 2026-12-21:
    >   an earlier version put all of them in `aee_lk` alone). Neither scheme
    >   is decoded: which of the two images reads the block at boot, whether
    >   three failed boots really send the unit back to the old slot, and
    >   whether the rootfs check runs on a retail unit, are not known.
    >
    > What that means for a multicast image (#1271): the write is confined to
    > the inactive slot, the gentlest write this platform has. But a custom
    > image would sit in a slot that is never marked successful, next to a
    > rootfs-signature check it cannot satisfy, and the fallback is untested.
    > Decision, 2026-12-21: the multicast path stays a last door for a unit
    > without ssh or a web page, not an install path. While root is available,
    > the inactive slot is written over ssh with the same partition set and
    > the same slot flags, read back, and the boot-slot trial comes first. No
    > build for the multicast path until the trial answers the fallback
    > question.

Recovery material: the full partition backup (53 files, SHA256-verified)
restores any partition byte-for-byte via paths 1 or 2.

## 5. OpenWrt bringup assessment (summary — full doc in conwrt-bench)

Two viable paths, per `conwrt-bench/data/bench/nr7103-20261214/
OPENWRT-FEASIBILITY.md`:

- **Vendor-tree path (fastest)**: obtain the GPL sources (the
  `mt6890/evb6890v1_64_cpe` target + Zyxel device makefiles — owner-gated
  request to serviceprovider.zyxel.com), build our own image from the same
  tree, write to the **inactive A/B slot** (boot_b + rootfs_b) and switch.
  The stock system already *is* OpenWrt 19.07.7, so compatibility risk is
  minimal. Est. 1–3 weeks to a self-built image once sources land.
- **Modern-kernel path (longer)**: mainline/OpenWrt on MT6890 — depends on
  Dimensity mainlining (active in phone-SoC land, partial per part) and
  LK/fastboot boot-image compatibility. Not the critical path.

NR7102 (different platform — EcoNet EN7565 MIPS, no signature gate on its
image path): rides the OpenWrt `econet`/en7580-MIPS community work; see
`conwrt-bench/data/bench/nr7102-20261213/econet-en7565-upstream-research.md`.

## 6. Related firmware inventory (banked)

- Our unit's running firmware: `V1.00(ACCZ.2)R0` (Telia/GET-customized,
  install state) — full flash dump banked.
- Public generic: `V1.00(ACCZ.1)C0` (banked zip from the earlier campaign).
  The vendor advisory line continues to `ACCZ.3`/`ACCZ.4` (the 2024-09
  buffer-overflow fix) — availability being tracked in the private repo.
- Firmware image format (vendor upgrade packages): zytrx 380-byte header +
  OpenSSL "Salted__"-encrypted payload + RSA-signature tail — the gates
  behind flash paths 4. Not relevant to the root/fastboot paths.
  Correction, 2026-12-20: the public `V1.00(ACCZ.1)C0` package was parsed
  offline (MD5 `155cdb07d95bf3b634c8a559274be3b0`): chipid `mt6890`, model id
  `0x07010003`, `fw_encrypt` = 1, and 720 bytes after the payload: a 25-byte
  binary prefix and 684 base64 characters that decode to 512 opaque bytes.
  Calling that block an "RSA-signature tail" was an inference from its size;
  nothing verifies it, and the multicast receiver does not look at it. Tool:
  `scripts/zyimage_generations.py`.

## 7. Kernel-module inventory (bringup reference)

138 modules in `/lib/modules/4.19.190/` on the stock rootfs. Notables:
- `rlt_wifi.ko` — the MediaTek Ralink-lineage WiFi driver (MT7603E-class;
  EEPROM in `nvcfg`). The proprietary driver interface (`ra0`/`rai0`,
  `iwpriv` LED controls) — the main obstacle for a mainline-kernel port;
  the vendor path keeps it as-is.
- `hw_nat.ko` + the ebtables/tc/connmark/netfilter set — standard OpenWrt
  networking stack.
- The 5G modem CCCI driver is built-in (not a module) — modem bringup rides
  the vendor kernel path.
- The full module list is in the banked rootfs tree (see below).

## 8. The binary corpus (for future research)

The banked dump includes the full extracted rootfs tree
(`x280:~/.cache/nr7103-root-dump/rootfs-a/`, 7242 files): the device's own
`bin/zhttpd` (aarch64 PIE), `bin/zcmd`, `sbin/zyMultiboot`, the whole
Zyxel OPAL userland, `/web` (the vue SPA), and the default configs — the
reference corpus for any firmware-level analysis of this model, replacing
the sibling-binary surrogates used until now. (Sensitive analysis of these
binaries lives in the private research repo, not here.)

## 9. LK boot-mode mechanism (from the banked lk_a)

The LK reads the **`misc` partition** for the boot mode ("Boot mode:%s is
selected!" — in the `lk` image only) and the A/B slot logic also consults
it ("[LK_AB] open misc fail" — in both `lk` and `aee_lk`; see the third
pass in section 4).
Modes: `normal`, `recovery`, `factory`, `fastboot`. Entering fastboot from
the running system (root) = write the Android-style bootloader boot
message to `misc` + reboot. Caveat: fastboot is a USB protocol — the
NR7103's enclosure has no USB port, so the fastboot door needs the PCB's
USB pads (case opening) OR the serial LK console (`ttyS0` 921600, the MTK
LK command line) as the practical unbrick path. The primary flash path
remains root dd + read-back verification.

## 10. DTB decode summary (banked `boot_a.dts`, decompiled)

4× Cortex-A55. The mainline-relevant hardware blocks (with the compatible
strings the Dimensity-family mainline drivers know):
- **Ethernet: `mediatek,mt753x` switch + `mediatek,eth-mac` +
  `mediatek,leopard-ethsys`** — the MT753x DSA switch is mainline-
  supported; the ethsys block is the Dimensity-generation MAC.
- **eMMC: 2× `mediatek,mt6880-mmc`** (MSDC at 0x11230000 / 0x11240000) —
  the standard MTK MSDC driver family.
- Modem: `mediatek,md_ccif4` ×2 (the CCCI/CCIF modem channel).
- 4× `mediatek,mt6880-pcie`, 3× `mediatek,mt6873-uart`, `mt6765-spi`,
  6× `mediatek,i2c`, the mt6330 PMIC, LVTS thermal, the GPU/VPU blocks.
SoC compatibles mix mt6880/mt6873/mt6890 — the Dimensity interop
generation; the MT6893 mainlining campaign (per the survey) covers the
same block family. Full DTS in the dump dir for the bringup.
