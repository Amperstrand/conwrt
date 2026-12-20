# [research] LTE5388-M804: capture bootloader evidence

**Labels:** research, hardware, lte5388-m804, help-wanted

**Status 2026-12-13: platform identified offline; bootloader itself still
not captured.**

Done (from the vendor's own firmware, no device access needed): SoC
MT7621A, model id `0x05030808`, board id `LTE5388-M804`, same board design as
the upstream-supported LTE5398-M904 (see `docs/zycast/lte5388-m804-report.md`
and `scripts/zyfw_unpack.py`). A first zycast transfer was attempted the same
day; the unit sat in its bootloader afterwards, as this bootloader
generation does after a multicast write, and awaits a power cycle by hand.

**Update 2026-12-20:** the power cycle was done and the unit booted the
initramfs (`docs/lte5388-m804/LTE5388-M804-BRINGUP.md`); the profile is
`proven`. Still open in this issue: the bootloader dump itself — from the
running unit, `dd if=/dev/mtd0ro of=bootloader.bin` then
`conwrt analyze bootloader bootloader.bin`. That is the one remaining step
and it is read-only.

Still open, in order of value:

1. Power-cycle the unit and record what boots (serial console if possible).
2. From OpenWrt, dump the bootloader partition
   (`dd if=/dev/mtd0ro bs=64k count=8 | sha256sum`, then copy it off) and run
   `conwrt analyze bootloader <dump>` against the fingerprint DB. Expected:
   the `zloader-1.30-multiboot` family. That is what turns the inferred write
   map, listen window and lack of a signature gate into evidence and raises
   the profile's grade.
3. Fill in `crates/conwrt-zycast/profiles/zyxel-lte5388-m804.json`
   (`bootloader_family`) once the dump says which it is.
4. Serial console at power-on (UART header inside the case; the sibling
   LTE5398-M904 uses 57600 8N1 at J5): capture the Multiboot banner.
