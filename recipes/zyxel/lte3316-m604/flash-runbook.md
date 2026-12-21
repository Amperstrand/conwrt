# Zyxel LTE3316-M604 — stock → OpenWrt flash runbook

Status: **SERIAL-GATED (2026-12-21, the definitive decode)** — the automatic
boot path (file 0x2000C) never runs the network on this MitraStar bootbase
generation; every network door (multiboot, ARP, TFTP, AT commands) is
serial-menu-gated. The full post-mortem with the serial-free pre-flight:
`docs/lessons/2026-12-21-lte3316-serial-free.md`; the design
answer (which safety mechanism catches which failure mode):
`docs/BOOTLOADER-SAFETY-DESIGN.md`.

Validated facts marked [V], expectations marked [E].

## LESSONS (paid for 2026-12-20 — the slot-2 brick)

1. **The dual-image fallback only catches VALIDATION failures.** A kernel
   that hangs *after* a successful U-Boot handoff is invisible to the
   bootloader: no slot flip, no watchdog re-arm, no auto-TFTP. "Slot-1 is
   my fallback" covers bad magic/CRC — nothing else. The first flash of a
   new port MUST be a RAM boot (menu option 1) or carried with the serial
   door already attached — the AGENTS.md escape-hatch rule, verbatim.
2. **A brand-new NAND driver at subsys_initcall is a boot-critical
   dependency.** The first hardware contact of mt7620_nand.c on this board
   happened INSIDE the first boot. Build it as a module for the first
   bring-up image; insmod from a running system where a crash is observable
   and recoverable.
3. **The bootloader has NO boot counter** (the "3"-threshold in the boot
   code is a menu argument, not a retry count). Power-cycling does NOT
   revert slot selection. Verified by 5.5-min frozen-link watch (0 carrier
   changes, 0 packets) and static analysis.
4. **U-Boot network defaults: device 192.168.1.1, server 192.168.1.3** —
   stage the TFTP server + a .3 alias on the host BEFORE the serial
   session, so menu option 1/2 is a 30-second recovery.

## The device

- SoC MediaTek MT7620A (mipsel_24kc), 128 MB RAM, 128 MB parallel NAND (MT7620
  NFC controller — needs the community driver, openwrt-devel 2026-12-08
  "[PATCH 1/3] ramips: mt7620: add MediaTek MT7620 NAND controller driver";
  NOT in mainline at port time).
- 2.4 GHz MT7620 wmac + 5 GHz MT7612E (PCIe); Quectel EP06 LTE Cat-6 modem
  on USB (2c7c:0306, QMI); SLIC/VoLTE hardware.
- Stock: ZCFG-era firmware (kernel 3.10.14, 2021 builds), web UI on 80/443,
  **telnetd on 23 with a root login** [V] (root/1234 observed on the
  V2.00(ABMP.4)C0-family firmware).

## Doors (as found)

| Door | State |
|---|---|
| telnet 23 → BusyBox ash root | [V] proven, used for banking + flash |
| Web UI 80/443 (admin/1234 or stronger) | [E] standard ZCFG login, not needed |
| U-Boot serial menu (baud 115200, bootdelay 5) | [E] menu strings + TFTP options in the bootloader image; needs the UART header wired |
| U-Boot env (fw_printenv/fw_setenv from stock) | [V] readable from stock Linux |
| Second firmware slot (mtd7, ERASED on stock) | [V] present, empty — the safe flash target |

## The boot chain (reverse-engineered, [V] unless noted)

1. U-Boot 1.1.3 (Ralink/Zyxel build, 2019) reads a 380-byte (0x17C) **RAS
   header** at each slot base: slot 1 = 0x300000, slot 2 = 0x3600000.
2. Validates: magic in {"0RDH","1RDH","2RDH"}; header checksum
   `~CRC32(header[0:0x17C] with the field@0x174 zeroed) == field@0x174`
   (big-endian); then the kernel uImage magic + header CRC (standard).
3. Loads the LZMA uImage that follows the header (kernel_len field@0x50),
   decompresses to 0x80000000, jumps to the entry — identical mechanics to
   stock, which is a standard ramips-style uImage.
4. Passes the kernel cmdline
   `console=ttyS1,57600n8 <extra> BootImage=<n> root=/dev/mtdblock5
   rootfstype=squashfs,jffs2` — **the rootfs partition must be mtd index 5**
   in the OpenWrt partition map (the DTS carries a full-flash "ALL"
   placeholder partition to preserve stock indices).

OpenWrt side: `CONFIG_MIPS_RAW_APPENDED_DTB` — the kernel finds its own
appended DTB, no U-Boot FDT support needed [V: kernel config].

RAS header crafting: `mk_ras.py` (in this recipe) reproduces the banked
stock header byte-for-byte [V] — fields documented in the script.

## Flash procedure (no serial needed) — slot-2 experiment first

Slot 1 stays untouched = the stock telnet door survives a rejected slot-2
image. If U-Boot ignores slot 2, stock reboots and you iterate.

1. Build the OpenWrt initramfs image (ramips/mt7620 + the device profile +
   the NAND driver patch).
2. Wrap it: `mk_ras.py initramfs-kernel.bin slot2-ras.bin 0 seq 2` —
   imageSequence 2 > stock's 1 [E: higher sequence selects slot 2].
3. From stock root (telnet):
   - serve the image over HTTP, `wget` it to /tmp, verify md5
   - `mtd_write write /tmp/slot2-ras.bin firmware` (slot 2 = mtd7)
   - read back and verify, then `reboot`
4. Outcome:
   - OpenWrt initramfs answers on 192.168.1.1 ssh → validate (NAND read,
     ethernet, wifi, modem), then flash persistently
   - stock answers on telnet → slot-2 not selected; inspect
     `fw_printenv`, adjust the sequence, retry
   - nothing answers → kernel panic loop: attach serial (UARTF @ 57600,
     U-Boot @ 115200) and use the U-Boot TFTP menu; the bank
     (`data/bank/…`) restores stock via `mtd_write` after RAM boot

## Persistent flash (slot 1)

From the RAM-booted OpenWrt (or any OpenWrt on the box):

```
mtd write kernel-ras.bin kernel     # RAS header + uImage, 4MB, slot 1
mtd write rootfs.bin rootfs         # squashfs, mtd5 @ 0x700000
```

with the kernel image = `mk_ras.py openwrt-uImage.bin kernel-ras.bin 4194304`
(padded to the 4 MB kernel partition).

## Bank / restore

- Full 11-partition bank with per-partition MD5: `data/bank/lte3316-…/`
  (gitignored local evidence) + a second copy. Restore any partition with
  `mtd_write write <part>.bin <label>` from stock, `mtd write` from OpenWrt.

## Gotchas

- Host ufw default-DROPS inbound: open a scoped pinhole (e.g. 9101-9199/tcp
  from the device) before nc-based transfers [V].
- BusyBox nc on stock is minimal (`nc IP PORT`) but works for dd pushes [V].
- The stock `reg` switch tool prints to the serial console only — useless
  over telnet [V].
- Ports on the GSW: port map not yet verified per jack [E] — cable-test
  after first boot; DTS uses `llllw`.
- The stock telnet root/1234 may be firmware-family specific — treat as a
  per-firmware observation, not a species constant [E].
