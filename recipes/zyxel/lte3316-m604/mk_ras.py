#!/usr/bin/env python3
"""Craft the Zyxel "0RDH" RAS firmware header for the LTE3316-M604.

Header format (380 = 0x17C bytes, big-endian) — reverse-engineered from
the banked stock image (2.00(ABMP.4)C0) and the stock bootloader
(U-Boot 1.1.3 Ralink/Zyxel 2019 build):

  +0x00  magic            "0RDH" (check also accepts "1RDH"/"2RDH")
  +0x04  0x0000017C       kernel offset = header size
  +0x08  0x00A80180       unknown (decompressed kernel size? informational)
  +0x0C  0x3C003F2F       unknown (informational)
  +0x10  str              image format version ("5.0.0.0\\n" on stock)
  +0x30  0x0A             unknown byte (informational)
  +0x50  kernel_len       uImage size INCLUDING its 64-byte header
  +0x58  0x009420D2       "kernelChksum" (formula unknown, NOT verified in
                          the flash-boot path; informational)
  +0x60  str              "3 6035 122 0\\n" vendor info on stock
  +0x104 str              SoC ("mt7620a")
  +0x10C str              model ("LTE3316-M604")
  +0x11C bytes            03 03 01 06 (flags/major-minor-ish)
  +0x124 u32              image sequence ("BootImage" sibling; 1 on stock)
  +0x128 str              firmware version ("2.00(ABMP.4)C0")
  +0x144 str              firmware version (repeated)
  +0x168 0x47341109       unknown
  +0x16C 0x28D09BD0       unknown
  +0x174 u32              ~CRC32(header[0x0:0x17C] with field zeroed)

Boot-chain checks validated by disassembly of the flash-boot path:
  1. read 0x17C bytes from the slot base (0x300000 slot1 / 0x3600000 slot2)
  2. magic in {0RDH, 1RDH, 2RDH}
  3. ~crc32(header) == field@0x174
  4. uImage magic + header CRC (standard bootm) at slot_base+0x17C
  5. hardcoded cmdline: "console=ttyS1,57600n8 %s BootImage=%d
     root=/dev/mtdblock%d" — the rootfs partition must be mtd index 5
"""
import zlib, struct, sys, hashlib

HLEN = 0x17C


def build_header(kernel_len, magic="0RDH", model="LTE3316-M604",
                 soc="mt7620a", fw_version="2.00(ABMP.4)C0",
                 img_format_version="5.0.0.0", seq=1,
                 stock_unknowns=True) -> bytes:
    h = bytearray(HLEN)
    h[0:4] = magic.encode()
    struct.pack_into(">I", h, 0x04, HLEN)
    if stock_unknowns:
        struct.pack_into(">I", h, 0x08, 0x00A80180)
        struct.pack_into(">I", h, 0x0C, 0x3C003F2F)
        h[0x30] = 0x0A
        struct.pack_into(">I", h, 0x58, 0x009420D2)
        v = b"3 6035 122 0\n"
        h[0x60:0x60 + len(v)] = v
        struct.pack_into(">I", h, 0x168, 0x47341109)
        struct.pack_into(">I", h, 0x16C, 0x28D09BD0)
    else:
        # unknown fields zeroed (boot checks don't reference them)
        struct.pack_into(">I", h, 0x58, 0x009420D2)
    fmt = (img_format_version + "\n").encode()
    h[0x10:0x10 + len(fmt)] = fmt
    struct.pack_into(">I", h, 0x50, kernel_len)
    s = (soc + "\0").encode()
    h[0x104:0x104 + len(s)] = s
    s = (model + "\0").encode()
    h[0x10C:0x10C + len(s)] = s
    h[0x11C:0x120] = bytes([3, 3, 1, 6])
    struct.pack_into(">I", h, 0x124, seq)
    s = (fw_version + "\0").encode()
    h[0x128:0x128 + len(s)] = s
    h[0x148:0x148 + len(s)] = s
    crc = zlib.crc32(bytes(h)) & 0xFFFFFFFF
    struct.pack_into(">I", h, 0x174, 0xFFFFFFFF - crc)
    return bytes(h)


def main():
    if len(sys.argv) < 3:
        print(f"usage: {sys.argv[0]} <uImage-file> <out> [pad-to-size] [fw-version]")
        sys.exit(1)
    uimg = open(sys.argv[1], "rb").read()
    if struct.unpack(">I", uimg[0:4])[0] != 0x27051956:
        print("ERROR: input is not a uImage (magic mismatch)")
        sys.exit(1)
    ver = sys.argv[4] if len(sys.argv) > 4 else "0.0.0-openwrt"
    hdr = build_header(len(uimg), fw_version=ver)
    out = bytearray(hdr + uimg)
    if len(sys.argv) > 3:
        pad = int(sys.argv[3], 0)
        if len(out) > pad:
            print(f"ERROR: image ({len(out)}) exceeds pad size ({pad})")
            sys.exit(1)
        out += b"\xff" * (pad - len(out))
    open(sys.argv[2], "wb").write(bytes(out))
    print(f"wrote {sys.argv[2]}: {len(out)} bytes "
          f"(hdr 0x17C + uImage {len(uimg)})")
    print(f"  md5: {hashlib.md5(bytes(out)).hexdigest()}")


if __name__ == "__main__":
    main()
