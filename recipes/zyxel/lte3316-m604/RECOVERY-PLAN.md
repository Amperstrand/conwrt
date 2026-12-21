# LTE3316-M604 — tomorrow's recovery plan (2026-12-21)

## The experiment (zycast v2 — the corrected dialect)

Everything is staged on ai-legion-small; the driver script is
`/tmp/opencode/lte3316/experiment-driver.sh`.

    1. bash /tmp/opencode/lte3316/experiment-driver.sh start
       -> the v2 sender streams (15 loops, ~19 min, systemd-managed)
    2. POWER-CYCLE the device ONCE (any time in the first ~15 min)
    3. HANDS OFF until the sender finishes + 10 min (the write window)
    4. bash /tmp/opencode/lte3316/experiment-driver.sh final
       -> ONE final power cycle; watch ~3 min for 192.168.1.1

Why this attempt differs from 2026-12-20 (both bugs found by full Ghidra
decompilation of the banked bootloader, two-way validated against a
receiver simulation):

  - BUG 1 (the killer): the receiver decodes the image TYPE from packet
    byte 19; the reference wire puts it at byte 20. Every one of the
    108,255 packets was silently rejected ("get unknow file flag").
    The v2 sender puts the type at byte 19.
  - BUG 2: the receiver's checksum is the single-fold sum WITHOUT the
    one's complement (bit-identical to zycast.c — my first draft wrongly
    complemented). Fixed + re-validated.
  - The payload (v3): the v2 diagnostic initramfs (NAND driver as a
    module, no GPIO hogs, all jacks LAN) in a zytrx container with
    COMPUTED len_t/crc32_p/crc32_h (the v1 attempt carried stale
    stock-image values).

The receiver arms on any first valid packet — no serial, no debug flag,
no button. The 6-second boot countdown EXTENDS while it is receiving.

## If the box comes up (192.168.1.1, any jack)

Phase A — validate from the running initramfs (ssh root@192.168.1.1,
first-boot has no password; if ssh refuses, telnet 23):

    # the controlled first hardware contact of the NAND driver:
    insmod /lib/modules/*/kernel/drivers/mtd/nand/raw/mt7620_nand.ko
    dmesg | tail -20            # expect: nand found, 11 partitions
    cat /proc/mtd               # the partition map
    ip link                     # port/carrier check (cable-test the jacks)
    lsusb                       # the EP06 modem

Phase B — the permanent flash (the full OpenWrt install):

    # 1. flip the NAND driver back to built-in for the permanent image
    #    (root=/dev/mtdblock5 needs it at boot):
    cd /storage/src/openwrt-lte3316
    sed -i 's/CONFIG_MTD_NAND_MT7620=m/CONFIG_MTD_NAND_MT7620=y/' \
        target/linux/ramips/mt7620/config-6.18
    make target/linux/install -j14
    # 2. sysupgrade from the running initramfs:
    scp -O bin/targets/ramips/mt7620/openwrt-ramips-mt7620-zyxel_lte3316-m604-squashfs-sysupgrade.bin \
        root@192.168.1.1:/tmp/
    ssh root@192.168.1.1 "sysupgrade -n /tmp/openwrt-*.bin"
    # 3. one more power cycle -> permanent OpenWrt

## If it stays dark

  1. Re-check the wire capture for the receiver's (invisible) write —
     then one more power cycle (the sequence stamping may need a second
     boot).
  2. If still dark after 2 cycles: the write-path validation rejected
     the image (the one un-decoded gate). Iterate the payload: try the
     tool-exact zytrx shape (kernelChksum dummy 0x12345678, verExt "\n")
     via the fresh conwrt build:
        /storage/src/conwrt-lte3316/target/release/conwrt zytrx build \
          --profile lte3316-m604 --sw-version "0.2.2-openwrt" \
          /tmp/opencode/lte3316/tftpboot/openwrt-initramfs.bin
  3. The serial door (the guaranteed fallback): the QinHeng adapter on
     ai-legion /dev/ttyACM0. The restricted AT set already includes
     `atnr 1,<file>` (TFTP RAS flash — no password needed); the full
     command set unlocks via the ATRT RAM-overwrite trick (watchfulip
     research) if needed. The tftpd is already serving on 192.168.1.3.

## Bank / restore

- Full 11-partition bank: /storage/src/conwrt/data/bank/lte3316-m604-20261220/
  + ~/backups/lte3316-m604-20261220/ (MD5/SHA256 manifests)
- Stock restore: mtd write from any running OpenWrt, or the U-Boot
  atnr/ATUR path via serial, or zycast with the stock slot-1 image as
  the payload (the same v2 sender, type ras).
