#!/usr/bin/env python3
"""Re-header the kernel inside an OpenWrt sysupgrade-tar image for a
same-board ZyXEL model.

The sysupgrade image of the ZyXEL MT7621 devices is a tar holding
``sysupgrade-<board>/kernel`` (a zytrx + uImage) and ``.../root`` (UBI), with
fwtool metadata appended. Only the 380-byte zytrx header of ``kernel`` carries
the model identity, and that header is fixed-size, so the member is patched in
place: every offset in the file stays the same and the appended metadata
stays valid. Nothing else in the archive is touched.

usage: python3 scripts/zytrx_repack_sysupgrade.py <official-sysupgrade.bin> <new-header.bin> <out.bin>

Build the replacement header from the SAME image's own version string::

    tar xOf <official-sysupgrade.bin> 'sysupgrade-*/kernel' > kernel
    tail -c +381 kernel > payload            # strip the old zytrx header
    conwrt zytrx build --profile <model> --sw-version "<version from conwrt zytrx info kernel>" \\
        payload --output kernel.<model>
    head -c 380 kernel.<model > header.<model>

The bootloader checks the model id in this header on every boot, so an image
built for a sibling model must be re-headered before it is written to flash.
"""
from __future__ import annotations

import sys
from pathlib import Path

ZYTRX_MAGIC = b"0RDH"
ZYTRX_LEN = 380
BLOCK = 512


def tar_members(data: bytes | bytearray) -> list[tuple[str, int, int]]:
    """List ``(name, data_offset, size)`` of the tar members in ``data``."""
    members: list[tuple[str, int, int]] = []
    off = 0
    while off + BLOCK <= len(data):
        block = bytes(data[off : off + BLOCK])
        if block == bytes(BLOCK):
            break  # end-of-archive marker
        name = block[:100].split(b"\0", 1)[0].decode(errors="replace")
        size_field = block[124:136].split(b"\0", 1)[0].strip()
        size = int(size_field, 8) if size_field else 0
        members.append((name, off + BLOCK, size))
        off = off + BLOCK + ((size + BLOCK - 1) // BLOCK) * BLOCK
    return members


def repack(source: bytes, new_header: bytes) -> bytes:
    """Return ``source`` with the kernel member's zytrx header replaced."""
    if len(new_header) != ZYTRX_LEN or new_header[:4] != ZYTRX_MAGIC:
        raise ValueError(f"expected a {ZYTRX_LEN}-byte zytrx header (build one with `conwrt zytrx build`)")
    data = bytearray(source)
    patched = 0
    for name, data_off, _size in tar_members(data):
        if not name.endswith("/kernel"):
            continue
        if data[data_off : data_off + 4] != ZYTRX_MAGIC:
            raise ValueError(f"{name}: expected a zytrx image, found {bytes(data[data_off : data_off + 4]).hex()}")
        data[data_off : data_off + ZYTRX_LEN] = new_header
        patched += 1
    if patched != 1:
        raise ValueError(f"expected exactly one kernel member, found {patched}")
    return bytes(data)


def board_id(header: bytes) -> str:
    return header[268:284].split(b"\0", 1)[0].decode(errors="replace")


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print("usage: zytrx_repack_sysupgrade.py <official-sysupgrade.bin> <new-header.bin> <out.bin>", file=sys.stderr)
        return 2
    try:
        source = Path(argv[1]).read_bytes()
        header = Path(argv[2]).read_bytes()
        out = repack(source, header)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    kernels = [name for name, _off, _size in tar_members(source) if name.endswith("/kernel")]
    offset = dict((name, off) for name, off, _size in tar_members(source))[kernels[0]]
    print(f"{kernels[0]}: board id {board_id(source[offset : offset + ZYTRX_LEN])} -> {board_id(header)}")
    Path(argv[3]).write_bytes(out)
    print(f"wrote {argv[3]} ({len(out)} bytes; same length as the source: {len(out) == len(source)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
