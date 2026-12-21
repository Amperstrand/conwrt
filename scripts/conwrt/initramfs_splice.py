#!/usr/bin/env python3
"""initramfs-splice — bake an overlay INTO a stock initramfs image (#910 2a).

The zycast stage-1 for the NR7101 is OpenWrt's stock ``initramfs-recovery.bin``:

    RAS header (zytrx, ``0RDH``, 0x17c B) | uImage (64 B) | lzma-alone(vmlinux)

Inside the raw kernel binary the initramfs is its own lzma-alone stream
(``lc1 lp2 pb2``, unknown size, end-marker terminated) laid out by the
6.12 linker script as

    ALIGN(4)  .init.ramfs        the compressed cpio (newc)
    ALIGN(8)  .init.ramfs.info   u32 __initramfs_size == the stream length

``populate_rootfs()`` reads exactly ``__initramfs_size`` bytes from the
stream start, decodes until the end marker, and skips whatever zero
bytes remain. That is the whole opening this tool needs: append the
overlay's entries in front of the stock archive's ``TRAILER!!!``,
recompress with the SAME literal-context parameters (the dictionary may
grow — the kernel allocates it from the header), pad with zeros up to
the untouched ``__initramfs_size`` word, and re-wrap with the SDK's own
``lzma`` encoder. Everything outside the stream is byte-identical to
the stock image by construction and asserted after the fact.

No toolchain: the only external tool is ``<sdk>/staging_dir/host/bin/lzma``
(the LZMA SDK encoder the stock build used — liblzma cannot emit its
known-size/no-marker header form). Before anything is modified the
pipeline must reproduce the STOCK image byte-for-byte from its own
parts; otherwise it refuses (``PipelineNotReproducing``).

Fail shape: a wrong overlay, a non-stock layout, a stream that does not
fit, or a pipeline that cannot reproduce the stock image all raise
BEFORE an output file is written. A stage-1 that does not boot is still
a recoverable unit (nothing was flashed) — but this tool's job is to
never produce one.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import os
import re
import stat
import struct
import subprocess
import sys
import tempfile
import zlib
from dataclasses import dataclass
from pathlib import Path

RAS_MAGIC = b"0RDH"
RAS_HEADER_LEN = 0x17C            # sizeof(struct zytrx_t), firmware-utils src/zytrx.c
RAS_OFF_LEN_T = 8                 # total file length (header + uImage)
RAS_OFF_CRC32_P = 12              # ~crc32(uImage)
RAS_OFF_LEN_P = 80                # uImage length
RAS_OFF_CRC32_H = 372             # ~crc32(header with this field zeroed)
UIMAGE_MAGIC = b"\x27\x05\x19\x56"
UIMAGE_COMP_LZMA = 3
NEWC_MAGIC = b"070701"
TRAILER_NAME = b"TRAILER!!!"
NEWC_BLOCK = 512

# The stock build's outer encoder invocation (include/kernel-defaults.mk
# Build/lzma). The tool is the LZMA SDK `lzma`, whose default dictionary
# is 8 MiB and which records the uncompressed size with no end marker.
LZMA_OUTER_ARGS = ("e", "-lc1", "-lp2", "-pb2")

# The stock inner stream's literal-context parameters (kernel usr/Makefile).
INNER_LC, INNER_LP, INNER_PB = 1, 2, 2
# Dictionary ladder for the recompressed inner stream: splice() tries the
# stock stream's own dictionary first (fidelity), then these rungs.
# liblzma at the stock 1 MiB lands a few KiB ABOVE the stock stream for
# this archive (the SDK encoder is marginally better at equal settings),
# so the dictionary — not lc/lp/pb — is the lever. The kernel decoder
# allocates MIN(dst_size, dict_size) for its window (decompress_unlzma.c),
# so a larger dictionary only costs boot-time memory.
DICT_LADDER = (1 << 21, 1 << 22, 1 << 23)
FIT_MARGIN = 16384


class RegionTooSmall(ValueError):
    """The recompressed stream would overrun the stock __initramfs_size."""


class PipelineNotReproducing(RuntimeError):
    """lzma + header pipeline does not reproduce the stock image."""


@dataclass(frozen=True)
class Entry:
    path: str          # archive-relative, no leading slash
    mode: int          # full st_mode (S_IFMT | permission bits)
    data: bytes = b""  # file content, or the symlink target
    nlink: int = 1


@dataclass(frozen=True)
class Region:
    start: int         # offset of the lzma-alone stream in vmlinux
    stream_len: int    # compressed length of the stock stream
    info_off: int      # ALIGN(8) offset of the __initramfs_size word
    info_word: int     # its value (== stream_len for a stock image)
    dict_size: int     # the stock stream's dictionary
    cpio: bytes        # the decompressed stock archive


@dataclass(frozen=True)
class StockImage:
    data: bytes
    ras: bytes         # the full RAS header, as-is
    uimage: bytes      # 64-byte uImage header + lzma payload
    vmlinux: bytes     # the decompressed raw kernel binary

    @property
    def header(self) -> bytes:
        return self.uimage[:64]

    @property
    def payload(self) -> bytes:
        return self.uimage[64:]


@dataclass(frozen=True)
class SpliceReport:
    stock_reproduced: bool
    entries: list[str]
    region: Region
    new_stream_len: int
    dict_size: int
    stock_sha256: str
    output_sha256: str

    @property
    def info_word(self) -> int:
        return self.region.info_word

    def manifest(self) -> dict:
        return {
            "stock_sha256": self.stock_sha256,
            "output_sha256": self.output_sha256,
            "stock_reproduced": self.stock_reproduced,
            "stream_start": hex(self.region.start),
            "stream_len_stock": self.region.stream_len,
            "stream_len_new": self.new_stream_len,
            "stream_headroom": self.region.info_word - self.new_stream_len,
            "dict_stock": self.region.dict_size,
            "dict_new": self.dict_size,
            "dict_escalated": self.dict_size != self.region.dict_size,
            "entries": self.entries,
        }


# --------------------------------------------------------------------------
# cpio (newc)
# --------------------------------------------------------------------------
def _pad4(n: int) -> int:
    return (-n) % 4


def cpio_entries(entries: list[Entry]) -> bytes:
    """Serialize entries as newc records (no trailer): deterministic —
    inode numbers sequential, uid/gid/mtime 0, one link each."""
    out = bytearray()
    for ino, e in enumerate(entries, start=1):
        if e.nlink != 1:
            raise ValueError(f"{e.path}: cpio hardlinks (nlink={e.nlink}) are not spliced")
        name = e.path.encode() + b"\0"
        fields = (ino, e.mode, 0, 0, 1, 0, len(e.data), 0, 0, 0, 0, len(name), 0)
        out += NEWC_MAGIC + b"".join(b"%08X" % v for v in fields) + name
        out += b"\0" * _pad4(len(out))
        out += e.data
        out += b"\0" * _pad4(len(out))
    return bytes(out)


def _trailer_record() -> bytes:
    """The end-of-archive record: all-zero fields (nlink 1), name TRAILER!!!."""
    out = bytearray(NEWC_MAGIC + b"".join(b"%08X" % v for v in (0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 11, 0))
                    + TRAILER_NAME + b"\0")
    out += b"\0" * _pad4(len(out))
    return bytes(out)


def cpio_newc(entries: list[Entry]) -> bytes:
    """A complete archive: entries, TRAILER!!!, zero-padded to 512 bytes."""
    out = bytearray(cpio_entries(entries) + _trailer_record())
    out += b"\0" * (-len(out) % NEWC_BLOCK)
    return bytes(out)


def find_trailer(cpio: bytes) -> tuple[int, int]:
    """Offset of the TRAILER!!! header and the number of entries before it."""
    i, n = 0, 0
    while True:
        if i % 4:
            raise ValueError(f"cpio header at {i:#x} is not 4-byte aligned")
        if i + 110 > len(cpio) or cpio[i:i + 6] != NEWC_MAGIC:
            raise ValueError("cpio archive has no TRAILER!!! entry"
                             if n or i + 110 > len(cpio) else "not a newc cpio archive")
        f = [int(cpio[i + 6 + j * 8:i + 14 + j * 8], 16) for j in range(13)]
        filesize, namesize = f[6], f[11]
        if namesize == 0 or i + 110 + namesize > len(cpio):
            raise ValueError(f"cpio entry at {i:#x} has an impossible name size {namesize}")
        if cpio[i + 110:i + 110 + namesize - 1] == TRAILER_NAME:
            return i, n
        i = ((i + 110 + namesize + 3) & ~3)
        i = ((i + filesize + 3) & ~3)
        n += 1


def insert_entries(stock_cpio: bytes, entries: list[Entry]) -> bytes:
    """The stock archive with ``entries`` inserted in front of its original
    trailer. Stock records stay byte-identical and in order."""
    if not entries:
        return stock_cpio
    t, _ = find_trailer(stock_cpio)
    trailer_end = t + 110 + len(TRAILER_NAME) + 1
    trailer_end += _pad4(trailer_end)
    trailer = stock_cpio[t:trailer_end]
    out = bytearray(stock_cpio[:t] + cpio_entries(entries) + trailer)
    out += b"\0" * (-len(out) % NEWC_BLOCK)
    return bytes(out)


def _stock_dirs(cpio: bytes) -> set[str]:
    """Names of directory records already in the stock archive."""
    i, dirs = 0, set()
    while True:
        f = [int(cpio[i + 6 + j * 8:i + 14 + j * 8], 16) for j in range(13)]
        mode, filesize, namesize = f[1], f[6], f[11]
        name = cpio[i + 110:i + 110 + namesize - 1]
        if name == TRAILER_NAME:
            return dirs
        if stat.S_ISDIR(mode):
            dirs.add(name.decode())
        i = ((i + 110 + namesize + 3) & ~3)
        i = ((i + filesize + 3) & ~3)


def overlay_entries(overlay: Path) -> list[Entry]:
    """Walk an overlay tree (``initramfs-bake`` output, or its ``files/``)
    into archive entries: parents first, regular files / dirs / symlinks only."""
    root = overlay / "files" if (overlay / "files").is_dir() else overlay
    entries = []
    for p in sorted(root.rglob("*"), key=lambda q: q.relative_to(root).as_posix()):
        rel = p.relative_to(root).as_posix()
        st = p.lstat()
        if stat.S_ISDIR(st.st_mode):
            entries.append(Entry(rel, 0o040755))
        elif stat.S_ISREG(st.st_mode):
            if st.st_nlink > 1:
                raise ValueError(f"{rel}: hardlink in overlay — splice regular files only")
            entries.append(Entry(rel, 0o100000 | (stat.S_IMODE(st.st_mode) & 0o777), p.read_bytes()))
        elif stat.S_ISLNK(st.st_mode):
            entries.append(Entry(rel, 0o120777, os.readlink(p).encode()))
        else:
            kind = "fifo" if stat.S_ISFIFO(st.st_mode) else "socket" if stat.S_ISSOCK(st.st_mode) else "device"
            raise ValueError(f"{rel}: unsupported overlay entry ({kind})")
    return entries


# --------------------------------------------------------------------------
# lzma-alone streams and the kernel's initramfs region
# --------------------------------------------------------------------------
def compress_stream(cpio: bytes, dict_size: int, *, lc: int = INNER_LC, lp: int = INNER_LP,
                    pb: int = INNER_PB) -> bytes:
    """lzma-alone in the stock inner form: lc1 lp2 pb2, unknown size,
    end-marker terminated (what liblzma's alone encoder emits)."""
    filters = [{"id": lzma.FILTER_LZMA1, "preset": 9 | lzma.PRESET_EXTREME,
                "lc": lc, "lp": lp, "pb": pb, "dict_size": dict_size}]
    return lzma.compress(cpio, format=lzma.FORMAT_ALONE, filters=filters)


# props byte (pb*45+lp*9+lc <= 216) followed by a power-of-two dictionary
# (2^12..2^30, little-endian). Candidates are then verified by decoding.
_LZMA_HEAD = re.compile(
    rb"(?=([\x00-\xd8](?:\x00[\x01-\x80]\x00\x00|\x00\x00[\x01-\x80]\x00|\x00\x00\x00[\x01-\x40])))")


def _lzma_candidates(vmlinux: bytes):
    """Offsets of plausible lzma-alone headers — overlapping, because a
    false match ending inside a real header must not hide it."""
    return (m.start() for m in _LZMA_HEAD.finditer(vmlinux))


def _decode_alone(blob: bytes, max_length: int | None = None):
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    out = dec.decompress(blob) if max_length is None else dec.decompress(blob, max_length=max_length)
    return dec, out


def locate_initramfs(vmlinux: bytes) -> Region:
    """Find the one lzma-alone stream in the kernel binary that decodes to a
    well-formed newc archive, and verify the 6.12 .init.ramfs.info layout
    around it (ALIGN(8) zero pad, then u32 == the stream length)."""
    hits = []
    for off in _lzma_candidates(vmlinux):
        if off + 13 > len(vmlinux):
            break
        size_field = vmlinux[off + 5:off + 13]
        if size_field != b"\xff" * 8 and int.from_bytes(size_field, "little") > 1 << 30:
            continue
        try:
            dec, head = _decode_alone(vmlinux[off:off + 8192], max_length=6)
        except lzma.LZMAError:
            continue
        if head != NEWC_MAGIC:
            continue
        try:
            dec, cpio = _decode_alone(vmlinux[off:])
        except lzma.LZMAError:
            continue
        if not dec.eof:
            continue
        hits.append((off, len(vmlinux) - off - len(dec.unused_data), cpio))
    if not hits:
        raise ValueError("no lzma-alone stream in the kernel decodes to a newc cpio archive")
    if len(hits) > 1:
        raise ValueError("ambiguous: lzma streams at "
                         + ", ".join(hex(h[0]) for h in hits) + " all decode to cpio archives")
    off, stream_len, cpio = hits[0]
    find_trailer(cpio)
    # .init.ramfs.info sits at ALIGN(8) after the stock stream. A spliced
    # stream is shorter and zero-padded up to that same word, so skip the
    # padding instead of assuming the word directly follows the stream.
    end = off + stream_len
    info_off = (end + 7) & ~7
    while info_off + 4 <= len(vmlinux) and vmlinux[info_off:info_off + 4] == b"\0\0\0\0":
        info_off += 8
    if vmlinux[end:info_off].strip(b"\0"):
        raise ValueError(f"non-zero bytes between the initramfs stream and ALIGN(8) at {info_off:#x}")
    if info_off + 4 > len(vmlinux):
        raise ValueError("__initramfs_size word missing: the stream runs to the end of the image")
    info_word = struct.unpack_from("<I", vmlinux, info_off)[0]
    if info_word < stream_len:
        raise ValueError(f"__initramfs_size word at {info_off:#x} is {info_word}, smaller than the "
                         f"{stream_len}-byte stream: not the 6.12 .init.ramfs.info layout")
    return Region(off, stream_len, info_off, info_word,
                  int.from_bytes(vmlinux[off + 1:off + 5], "little"), cpio)


def splice_vmlinux(vmlinux: bytes, region: Region, new_cpio: bytes, *,
                   dict_size: int | None = None) -> tuple[bytes, bytes]:
    """Replace the stream; everything from the size word on is the stock image."""
    stream = compress_stream(new_cpio, dict_size or region.dict_size)
    if len(stream) > region.info_word:
        raise RegionTooSmall(
            f"recompressed stream is {len(stream)} B, the stock __initramfs_size allows "
            f"{region.info_word} B (dict {dict_size or region.dict_size:#x})")
    gap = region.info_off - region.start - len(stream)
    out = vmlinux[:region.start] + stream + b"\0" * gap + vmlinux[region.info_off:]
    return out, stream


# --------------------------------------------------------------------------
# image headers
# --------------------------------------------------------------------------
def uimage_header(*, time: int, size: int, load: int, ep: int, dcrc: int, os_: int,
                  arch: int, type_: int, comp: int, name: str) -> bytes:
    nb = name.encode()
    if len(nb) > 32:
        raise ValueError("uImage name longer than 32 bytes")
    body = struct.pack(">7I4B", int.from_bytes(UIMAGE_MAGIC, "big"), 0, time, size, load, ep,
                       dcrc, os_, arch, type_, comp) + nb.ljust(32, b"\0")
    return body[:4] + struct.pack(">I", zlib.crc32(body)) + body[8:]


def uimage_parse(header: bytes, payload: bytes) -> dict:
    if len(header) != 64 or header[:4] != UIMAGE_MAGIC:
        raise ValueError("not a uImage header")
    magic, hcrc, t, size, load, ep, dcrc, os_, arch, typ, comp = struct.unpack(">7I4B", header[:32])
    if hcrc != zlib.crc32(header[:4] + b"\0\0\0\0" + header[8:]):
        raise ValueError("uImage header CRC (hcrc) mismatch")
    if size != len(payload):
        raise ValueError(f"uImage size field {size} != payload length {len(payload)}")
    if dcrc != zlib.crc32(payload):
        raise ValueError("uImage data CRC (dcrc) mismatch")
    return {"time": t, "size": size, "load": load, "ep": ep, "dcrc": dcrc, "os": os_,
            "arch": arch, "type": typ, "comp": comp, "name": header[32:].rstrip(b"\0").decode()}


def ras_header(stock_ras: bytes, *, uimage: bytes) -> bytes:
    """The stock RAS header (zytrx ``struct zytrx_t``, firmware-utils) with its
    four payload-derived fields recomputed exactly as zytrx does: total
    length, uImage length, ~crc32(uImage), and ~crc32(header with the
    header-CRC field zeroed). Everything else is the stock board/version
    identity and stays byte-identical."""
    if stock_ras[:4] != RAS_MAGIC:
        raise ValueError("not a RAS (0RDH) header")
    ras_len = struct.unpack(">I", stock_ras[4:8])[0]
    if ras_len != RAS_HEADER_LEN or ras_len != len(stock_ras):
        raise ValueError(f"RAS header length {ras_len} is not the zytrx struct size {RAS_HEADER_LEN}")
    out = bytearray(stock_ras)
    struct.pack_into(">I", out, RAS_OFF_LEN_T, ras_len + len(uimage))
    struct.pack_into(">I", out, RAS_OFF_CRC32_P, zlib.crc32(uimage) ^ 0xFFFFFFFF)
    struct.pack_into(">I", out, RAS_OFF_LEN_P, len(uimage))
    struct.pack_into(">I", out, RAS_OFF_CRC32_H, 0)
    struct.pack_into(">I", out, RAS_OFF_CRC32_H, zlib.crc32(out) ^ 0xFFFFFFFF)
    return bytes(out)


def ras_verify(ras: bytes, uimage: bytes, total_len: int) -> None:
    if ras[:4] != RAS_MAGIC:
        raise ValueError("not a RAS (0RDH) header")
    ras_len = struct.unpack(">I", ras[4:8])[0]
    if ras_len != RAS_HEADER_LEN or ras_len != len(ras):
        raise ValueError(f"RAS header length {ras_len} is not the zytrx struct size {RAS_HEADER_LEN}")
    if struct.unpack(">I", ras[RAS_OFF_LEN_T:RAS_OFF_LEN_T + 4])[0] != total_len:
        raise ValueError(f"RAS total length field does not match the {total_len}-byte file")
    if struct.unpack(">I", ras[RAS_OFF_LEN_P:RAS_OFF_LEN_P + 4])[0] != len(uimage):
        raise ValueError("RAS payload length field does not match the uImage")
    if struct.unpack(">I", ras[RAS_OFF_CRC32_P:RAS_OFF_CRC32_P + 4])[0] != zlib.crc32(uimage) ^ 0xFFFFFFFF:
        raise ValueError("RAS payload CRC mismatch: the uImage does not match the header")
    zeroed = bytearray(ras)
    struct.pack_into(">I", zeroed, RAS_OFF_CRC32_H, 0)
    if struct.unpack(">I", ras[RAS_OFF_CRC32_H:RAS_OFF_CRC32_H + 4])[0] != zlib.crc32(zeroed) ^ 0xFFFFFFFF:
        raise ValueError("RAS header CRC mismatch")


def parse_stock(data: bytes) -> StockImage:
    if data[:4] != RAS_MAGIC:
        raise ValueError("not a RAS (0RDH) image")
    ras_len = struct.unpack(">I", data[4:8])[0]
    if ras_len != RAS_HEADER_LEN or ras_len + 64 > len(data):
        raise ValueError(f"RAS header length {ras_len} is not the zytrx struct size {RAS_HEADER_LEN}")
    ras, uimage = data[:ras_len], data[ras_len:]
    ras_verify(ras, uimage, len(data))
    f = uimage_parse(uimage[:64], uimage[64:])
    if f["comp"] != UIMAGE_COMP_LZMA:
        raise ValueError(f"uImage compression {f['comp']} is not lzma")
    try:
        dec, vmlinux = _decode_alone(uimage[64:])
    except lzma.LZMAError as exc:
        raise ValueError(f"outer lzma stream does not decode: {exc}") from exc
    if not dec.eof or dec.unused_data:
        raise ValueError("outer lzma stream is truncated or has trailing bytes")
    return StockImage(data, ras, uimage, vmlinux)


# --------------------------------------------------------------------------
# the pipeline
# --------------------------------------------------------------------------
def _sdk_lzma(tools: Path, src: Path, dst: Path) -> bytes:
    tool = tools / "lzma"
    if not os.access(tool, os.X_OK):
        raise FileNotFoundError(
            f"SDK host tool not executable: {tool} (point --sdk-host-tools at "
            "<sdk>/staging_dir/host/bin — the SDK's LZMA SDK encoder is required)")
    r = subprocess.run([str(tool), *LZMA_OUTER_ARGS, str(src), str(dst)], capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f"{tool} {LZMA_OUTER_ARGS} failed: {r.stderr.decode(errors='replace').strip()}")
    return dst.read_bytes()


def rewrap(stock: StockImage, vmlinux: bytes, tools: Path, workdir: Path) -> bytes:
    """uImage + RAS around ``vmlinux`` with the stock header fields, the
    SDK's outer encoder, and recomputed sizes/CRCs."""
    src, dst = workdir / "vmlinux.bin", workdir / "vmlinux.lzma"
    src.write_bytes(vmlinux)
    payload = _sdk_lzma(tools, src, dst)
    h = stock.header
    _, _, t, _, load, ep, _, os_, arch, typ, comp = struct.unpack(">7I4B", h[:32])
    header = uimage_header(time=t, size=len(payload), load=load, ep=ep, dcrc=zlib.crc32(payload),
                           os_=os_, arch=arch, type_=typ, comp=comp, name=h[32:].rstrip(b"\0").decode())
    uimage = header + payload
    return ras_header(stock.ras, uimage=uimage) + uimage


def verify_output(stock: StockImage, out: bytes, region: Region, new_cpio: bytes) -> Region:
    """Every invariant the splice claims, read back from the output bytes."""
    s1 = parse_stock(out)
    f0, f1 = uimage_parse(stock.header, stock.payload), uimage_parse(s1.header, s1.payload)
    for k in ("time", "load", "ep", "os", "arch", "type", "comp", "name"):
        if f0[k] != f1[k]:
            raise ValueError(f"uImage field {k} changed: {f0[k]!r} -> {f1[k]!r}")
    # RAS: only the four payload-derived zytrx fields may differ
    derived = {RAS_OFF_LEN_T, RAS_OFF_CRC32_P, RAS_OFF_LEN_P, RAS_OFF_CRC32_H}
    if any(stock.ras[i] != s1.ras[i] for i in range(RAS_HEADER_LEN)
           if all((i - off) // 4 != 0 for off in derived)):
        raise ValueError("RAS header changed outside its length/CRC fields")
    if s1.vmlinux[:region.start] != stock.vmlinux[:region.start]:
        raise ValueError("kernel bytes before the initramfs stream changed")
    if s1.vmlinux[region.info_off:] != stock.vmlinux[region.info_off:]:
        raise ValueError("bytes from __initramfs_size on changed (size word, kernel tail or dtb)")
    r1 = locate_initramfs(s1.vmlinux)
    if r1.start != region.start or r1.info_word != region.info_word:
        raise ValueError("initramfs region moved")
    if r1.cpio != new_cpio:
        raise ValueError("the baked archive does not decode to the spliced cpio")
    return r1


def splice(stock_data: bytes, overlay: Path, tools: Path, *, fit_margin: int = FIT_MARGIN) -> tuple[bytes, SpliceReport]:
    """Bake ``overlay`` into ``stock_data``. Returns the new image and a report."""
    stock = parse_stock(stock_data)
    region = locate_initramfs(stock.vmlinux)
    with tempfile.TemporaryDirectory(prefix="initramfs-splice-") as td:
        work = Path(td)
        # The gate: the pipeline must first reproduce the stock image as-is.
        if rewrap(stock, stock.vmlinux, tools, work) != stock_data:
            raise PipelineNotReproducing(
                "the wrap pipeline (SDK lzma + headers) does not reproduce the stock image "
                "byte-for-byte — refusing to splice; use the SDK's staging_dir/host/bin "
                "that built this image")
        existing = _stock_dirs(region.cpio)
        entries = [e for e in overlay_entries(overlay) if not (stat.S_ISDIR(e.mode) and e.path in existing)]
        new_cpio = insert_entries(region.cpio, entries)
        new_vmlinux, stream, dict_size = None, None, region.dict_size
        too_small: RegionTooSmall | None = None
        for dict_size in (region.dict_size, *DICT_LADDER):
            try:
                new_vmlinux, stream = splice_vmlinux(stock.vmlinux, region, new_cpio, dict_size=dict_size)
            except RegionTooSmall as exc:
                too_small = exc
                continue
            # the smallest dictionary that fits with margin; the top rung is
            # accepted whenever it fits at all
            if region.info_word - len(stream) >= fit_margin or dict_size == DICT_LADDER[-1]:
                break
        else:
            raise too_small or RegionTooSmall("no dictionary size fits the overlay")
        out = rewrap(stock, new_vmlinux, tools, work)
    r1 = verify_output(stock, out, region, new_cpio)
    return out, SpliceReport(
        stock_reproduced=True, entries=[e.path for e in entries], region=region,
        new_stream_len=r1.stream_len, dict_size=dict_size,
        stock_sha256=hashlib.sha256(stock_data).hexdigest(), output_sha256=hashlib.sha256(out).hexdigest())


def cmd_initramfs_splice(args: argparse.Namespace) -> int:
    try:
        stock = Path(args.stock).read_bytes()
        if args.expect_stock_sha256 and hashlib.sha256(stock).hexdigest() != args.expect_stock_sha256.lower():
            raise ValueError(f"{args.stock}: sha256 is {hashlib.sha256(stock).hexdigest()}, "
                             f"expected {args.expect_stock_sha256} — not the stock image this run pinned")
        tools = Path(args.sdk_host_tools or os.environ.get("CONWRT_SDK_HOST_TOOLS", ""))
        if not tools.is_dir():
            raise FileNotFoundError(f"--sdk-host-tools {tools}: not a directory")
        out, rep = splice(stock, Path(args.overlay), tools)
        tmp = Path(args.out).with_suffix(Path(args.out).suffix + ".tmp")
        tmp.write_bytes(out)
        tmp.replace(args.out)
    except (ValueError, FileNotFoundError, PipelineNotReproducing, RuntimeError) as exc:
        print(f"initramfs-splice: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({**rep.manifest(), "out": str(args.out), "bytes": len(out)}))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="conwrt initramfs-splice",
        description="bake an overlay into a stock initramfs image without a toolchain "
                    "(#910 2a): the stock kernel's embedded cpio gains the overlay's entries "
                    "in front of its trailer, everything else stays byte-identical")
    p.add_argument("--stock", required=True, help="the known-good stock initramfs-recovery image")
    p.add_argument("--overlay", required=True,
                   help="initramfs-bake output directory (its files/ tree), or a files/ tree itself")
    p.add_argument("--out", required=True, help="output image path (written only on success)")
    p.add_argument("--sdk-host-tools", default=None,
                   help="the OpenWrt SDK's staging_dir/host/bin (needs the LZMA SDK `lzma`); "
                        "default: $CONWRT_SDK_HOST_TOOLS")
    p.add_argument("--expect-stock-sha256", default="",
                   help="refuse unless --stock has this sha256 (the proven-artifact pin)")
    return p


def main(argv: list[str] | None = None) -> int:
    return cmd_initramfs_splice(build_parser().parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
