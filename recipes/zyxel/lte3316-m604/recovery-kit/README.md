# LTE3316-M604 recovery kit — the serial-session pickup point

Everything a future agent needs to recover this unit via serial, banked
durably (the session's /tmp staging dies with the host). Hashes in
SHA256SUMS; the full narrative in SESSION-SUMMARY (bench repo), the
procedure in ../RECOVERY-PLAN.md, the RE in ../re/ROOT-CAUSE.md.

## The state (2026-12-21)

- Slot-1: stock INTACT (banked: ../../../../data/bank/lte3316-m604-20261220/
  + a second copy on the bench host)
- Slot-2: OpenWrt initramfs v1 (valid header, kernel hangs pre-network)
- Every network door: serial-gated (the boot main never runs the network
  on this MitraStar bootbase generation — decoded, definitive)
- The unit: LED POST at power-on (bootloader alive) → steady orange power
  → LTE green ~30 s (the self-registering modem). Frozen kernel, forever.

## The serial recovery procedure (the 15-minute path)

1. Wire the console: the UARTF header (4-pin unpopulated, PCB — find GND
   by continuity to the shield). Adapter TX→RX, RX→TX, GND→GND, no VCC.
2. Start this kit's `lte3316-uboot-console.py <dev> 115200` — it logs
   everything and forwards stdin. Power-cycle the unit.
3. **The ESC window is 1 second** (decoded: the bootdelay is hardcoded
   1, the env's 5 is unused) — send ESC continuously during power-on.
4. The menu appears → the AT shell. The restricted set includes:
   `atnr 1,<filename>` — TFTP flash of a RAS image, **no password**.
5. Start this kit's `tftpd.py .` on the host (192.168.1.3 = the
   bootloader's baked-in default server IP; set the interface alias).
   Serve `zycast-v3-payload.bin` (the validated OpenWrt initramfs).
6. `atnr 1,zycast-v3-payload.bin` → the write → `atgo` (or the menu's
   boot) → OpenWrt initramfs on 192.168.1.1 (all jacks LAN).
7. From the initramfs: insmod the NAND driver (module — controlled first
   contact), validate, then the permanent flash per ../RECOVERY-PLAN.md
   (the nand=y rebuild + sysupgrade).

## The kit contents

- `openwrt-initramfs.bin` — the v2 diagnostic kernel (nand=m, no hogs,
  all-LAN): the RAM-boot/TFTP-flash payload
- `zycast-v3-payload.bin` — the same kernel in the validated zytrx
  container (computed CRCs; the atnr flash target)
- `slot1-kernel-ras.bin` + `rootfs.bin` — the permanent-install pieces
  (RAS-wrapped kernel + squashfs rootfs for mtd write from initramfs)
- `tftpd.py` — the read-only TFTP server (run from this directory)
- `lte3316-uboot-console.py` — the serial console driver
- `arp-probe.py` — the boot-window probe (the L2 instrument; useful for
  any future device)

## Fallbacks within the serial session

- If the restricted AT set is not enough: the ATRT RAM-overwrite trick
  (the watchfulip method — overwrite the BootExtension DebugFlag in RAM
  4 bytes below the "Other Feature Bits" address that ATSH prints) unlocks
  the full command set (flash read/write/erase, memory poke).
- The stock restore: serve the banked firmware_now.bin and atnr it, or
  write the banked partitions directly with ATWF/ATER.
- The kernel console after the flash: 57600 on the same UART (the stock
  cmdline's ttyS1) — it will show exactly why the v1 kernel hung.
