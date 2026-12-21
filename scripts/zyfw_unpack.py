#!/usr/bin/env python3
"""Unpack a ZyXEL MT7621 vendor firmware image for offline analysis.

A stock image is: a 380-byte zytrx (``0RDH``) header, a 64-byte uImage header,
then ONE LZMA stream holding the raw kernel. The vendor (Ralink SDK 3.10)
kernel carries its ``.config`` and the whole rootfs as embedded gzip members
(the rootfs is an initramfs cpio, so there is no squashfs to look for).

Nothing here executes vendor code or touches a device.

usage: python3 scripts/zyfw_unpack.py <firmware.bin> <outdir>

Writes ``<outdir>/zytrx.json``, ``kernel_image.bin``, ``kernel.config`` and
``rootfs.cpio`` (the last two when found). Unpack the rootfs yourself, e.g.::

    mkdir rootfs && bsdtar -x -f rootfs.cpio -C rootfs --no-same-owner

Why this matters: the vendor image is the authoritative source for a model's
zytrx identity (chip id, board id, model id) and for the board design (kernel
config, wireless configs, LED and button binaries), which is how a same-board
sibling's OpenWrt device tree can be justified for a model without upstream
support.
"""
from __future__ import annotations

import json
import lzma
import struct
import sys
import zlib
from pathlib import Path

ZYTRX_MAGIC = b"0RDH"
ZYTRX_LEN = 380
UIMAGE_MAGIC = b"\x27\x05\x19\x56"
UIMAGE_LEN = 64
GZIP_MAGIC = b"\x1f\x8b\x08"
CPIO_NEWC = b"070701"
MAX_MEMBER_BYTES = 512 << 20
MAX_MEMBERS = 64

Member = tuple[int, int, bytes]  # (offset in the kernel image, length, first 64 bytes)


def crc32_register(buf: bytes) -> int:
    """Vendor CRC-32 variant: zlib's CRC with the final XOR undone."""
    return zlib.crc32(buf) ^ 0xFFFFFFFF


def cstr(field: bytes) -> str:
    """Decode a NUL-padded fixed-size string field."""
    return field.split(b"\0", 1)[0].decode(errors="replace")


def parse_zytrx(data: bytes) -> dict[str, object]:
    """Parse and verify the zytrx header. Raises ValueError on a wrong magic."""
    if len(data) < ZYTRX_LEN or data[:4] != ZYTRX_MAGIC:
        raise ValueError(f"not a zytrx ({ZYTRX_MAGIC.decode()}) image")
    len_h, len_t, crc32_p = struct.unpack(">III", data[4:16])
    len_p = struct.unpack(">I", data[80:84])[0]
    stored_h = struct.unpack(">I", data[372:376])[0]
    header = bytearray(data[:ZYTRX_LEN])
    header[372:376] = b"\0\0\0\0"
    payload = data[len_h : len_h + len_p]
    # encrypted packages (NR5101, NR7103) append a block after the payload;
    # the image CRC at +0x0c is taken to len_t, over that block as well
    body = data[len_h:len_t]
    return {
        "file_size": len(data),
        "len_h": len_h,
        "len_t": len_t,
        "len_p": len_p,
        "chipid": cstr(data[260:268]),
        "boardid": cstr(data[268:284]),
        "modelid": f"{struct.unpack('>I', data[284:288])[0]:#010x}",
        "version": cstr(data[296:328]),
        "kernel_chksum": f"{struct.unpack('>I', data[364:368])[0]:#010x}",
        "payload_len_ok": len(payload) == len_p,
        "payload_crc_ok": len(body) == len_t - len_h and crc32_register(body) == crc32_p,
        "header_crc_ok": crc32_register(bytes(header)) == stored_h,
    }


def parse_uimage(data: bytes) -> dict[str, object]:
    """Parse the legacy 64-byte uImage header (``include/image.h`` layout)."""
    if len(data) < UIMAGE_LEN or data[:4] != UIMAGE_MAGIC:
        raise ValueError("not a legacy uImage")
    hcrc, time_, size, load, ep, dcrc = struct.unpack(">6I", data[4:28])
    return {
        "hcrc": f"{hcrc:#010x}",
        "time": time_,
        "size": size,
        "load": f"{load:#x}",
        "ep": f"{ep:#x}",
        "dcrc": f"{dcrc:#010x}",
        "os": data[28],
        "arch": data[29],
        "type": data[30],
        "comp": data[31],
        "name": cstr(data[32:64]),
    }


def gzip_members(blob: bytes) -> list[Member]:
    """Gzip members embedded in ``blob`` as ``(offset, length, first_64_bytes)``.

    A member is accepted only when its DEFLATE stream runs to a normal end
    with the gzip trailer present, which filters out incidental magic bytes.
    """
    found: list[Member] = []
    pos = blob.find(GZIP_MAGIC)
    while pos != -1 and len(found) < MAX_MEMBERS:
        dec = zlib.decompressobj(31)
        try:
            out = dec.decompress(blob[pos:], MAX_MEMBER_BYTES)
        except zlib.error:
            out = b""
        consumed = len(blob) - pos - len(dec.unused_data)
        if out and dec.eof:
            found.append((pos, len(out), out[:64]))
            pos = blob.find(GZIP_MAGIC, pos + consumed)
        else:
            pos = blob.find(GZIP_MAGIC, pos + 1)
    return found


def member_kind(head: bytes) -> str:
    if head.startswith(CPIO_NEWC):
        return "rootfs.cpio"
    if head.find(b"Linux/") != -1:
        return "kernel.config"
    return "other"


def gunzip_at(blob: bytes, offset: int) -> bytes:
    dec = zlib.decompressobj(31)
    return dec.decompress(blob[offset:], MAX_MEMBER_BYTES)


def unpack(data: bytes, outdir: Path) -> dict[str, object]:
    """Unpack a vendor image into ``outdir``; returns a JSON-ready report."""
    zytrx = parse_zytrx(data)
    len_h = int(zytrx["len_h"])
    len_p = int(zytrx["len_p"])
    body = data[len_h : len_h + len_p]
    uimage = parse_uimage(body)
    stream = body[UIMAGE_LEN : UIMAGE_LEN + int(uimage["size"])]
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    image = dec.decompress(stream)
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "kernel_image.bin").write_bytes(image)

    report: dict[str, object] = {
        "zytrx": zytrx,
        "uimage": uimage,
        "kernel_image_bytes": len(image),
        "lzma_trailing_bytes": len(dec.unused_data),
    }
    members = []
    for off, length, head in gzip_members(image):
        kind = member_kind(head)
        members.append({"offset": off, "length": length, "kind": kind})
        if kind == "rootfs.cpio":
            (outdir / "rootfs.cpio").write_bytes(gunzip_at(image, off))
        elif kind == "kernel.config":
            (outdir / "kernel.config").write_bytes(gunzip_at(image, off))
    report["gzip_members"] = members
    (outdir / "zytrx.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: zyfw_unpack.py <firmware.bin> <outdir>", file=sys.stderr)
        return 2
    try:
        report = unpack(Path(argv[1]).read_bytes(), Path(argv[2]))
    except (ValueError, OSError, lzma.LZMAError, zlib.error) as exc:
        print(f"error: {argv[1]}: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
