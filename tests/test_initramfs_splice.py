"""Offline tests for initramfs_splice (#910 2a — the no-toolchain build path).

The stock initramfs-recovery image is
    RAS header (zytrx) | uImage (64 B) | lzma-alone(vmlinux + initramfs + dtb)
and the kernel binary embeds the initramfs as its own lzma-alone stream
followed (ALIGN 8) by a 32-bit ``__initramfs_size`` word. The splice
bakes an overlay into that stream and re-wraps the image with the SDK's
own ``lzma`` encoder — everything outside the stream is byte-identical
to the stock image by construction and asserted here.

No SDK, no bench, no wire: the synthetic stock image and the fake SDK
``lzma`` tool are built in the test. The real image is exercised only
when CONWRT_SPLICE_STOCK_IMAGE + CONWRT_SDK_HOST_TOOLS point at it.
"""
from __future__ import annotations

import importlib
import lzma
import os
import random
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

splice_mod = importlib.import_module("conwrt.initramfs_splice")

UIMAGE_MAGIC = 0x27051956
LOAD = 0x80001000
EPOCH = 1792273538  # the stock uImage's ih_time (SOURCE_DATE_EPOCH of 25.12.6)
NAME = "MIPS OpenWrt Linux-6.12.112"
INNER = [{"id": lzma.FILTER_LZMA1, "preset": 9 | lzma.PRESET_EXTREME,
          "lc": 1, "lp": 2, "pb": 2, "dict_size": 1 << 20}]
# A deliberately weak encoder for the synthetic stock stream (fast preset,
# no context bits), so the overlay fits inside the stock __initramfs_size
# once recompressed at 9e with the stock context parameters.
WEAK = [{"id": lzma.FILTER_LZMA1, "preset": 0, "lc": 0, "lp": 0, "pb": 0, "dict_size": 1 << 20}]
OUTER = [{"id": lzma.FILTER_LZMA1, "preset": 9 | lzma.PRESET_EXTREME,
          "lc": 1, "lp": 2, "pb": 2, "dict_size": 8 << 20}]


def _words(n: int, seed: int = 1) -> bytes:
    """Moderate-redundancy text (random 3-9 letter words): compresses well
    enough to be a plausible file, with enough entropy that a weak encoder
    leaves measurable room for an overlay once recompressed at 9e."""
    rng = random.Random(seed)
    return b" ".join(bytes(rng.choice(b"abcdefghijklmnopqrstuvwxyz") for _ in range(rng.randint(3, 9)))
                     for _ in range(n))


_WORDS = _words(12000)


# -- helpers: a spec-level newc reader (independent of the module's writer) --
def read_newc(blob: bytes) -> list[tuple[str, int, int, bytes]]:
    out, i = [], 0
    while blob[i:i + 6] == b"070701":
        f = [int(blob[i + 6 + j * 8:i + 14 + j * 8], 16) for j in range(13)]
        mode, filesize, namesize = f[1], f[6], f[11]
        name = blob[i + 110:i + 110 + namesize - 1].decode()
        d = (i + 110 + namesize + 3) & ~3
        out.append((name, mode, i, blob[d:d + filesize]))
        i = (d + filesize + 3) & ~3
        if name == "TRAILER!!!":
            break
    return out


def alone_encode(data: bytes) -> bytes:
    """A stand-in for the SDK ``lzma e -lc1 -lp2 -pb2``: lzma-alone."""
    return lzma.compress(data, format=lzma.FORMAT_ALONE, filters=OUTER)


def write_fake_tools(dir_: Path) -> Path:
    """The one tool the pipeline calls, in the shape the pipeline calls it."""
    dir_.mkdir(exist_ok=True)
    tool = dir_ / "lzma"
    tool.write_text(
        "#!/usr/bin/env python3\n"
        "import os, sys, lzma\n"
        "args = sys.argv[1:]\n"
        "assert args[0] == 'e' and args[1:4] == ['-lc1', '-lp2', '-pb2'], args\n"
        "src, dst = args[4], args[5]\n"
        "f=[{'id':lzma.FILTER_LZMA1,'preset':9|lzma.PRESET_EXTREME,'lc':1,'lp':2,'pb':2,'dict_size':8<<20}]\n"
        "out = lzma.compress(open(src,'rb').read(), format=lzma.FORMAT_ALONE, filters=f)\n"
        "if os.environ.get('FAKE_LZMA_TRIM'):\n"
        "    out = out[:-1]\n"
        "open(dst,'wb').write(out)\n")
    tool.chmod(0o755)
    return dir_


def inner_region(cpio: bytes, pre: bytes, tail: bytes, filters=None) -> tuple[bytes, dict]:
    """vmlinux layout: pre | inner stream | zero pad to 8 | u32 len | tail."""
    stream = lzma.compress(cpio, format=lzma.FORMAT_ALONE, filters=filters or INNER)
    pad = b"\0" * ((-(len(pre) + len(stream))) % 8)
    start = len(pre)
    return (pre + stream + pad + struct.pack("<I", len(stream)) + tail,
            {"start": start, "stream_len": len(stream), "info_off": start + len(stream) + len(pad)})


def make_stock(tmp_path: Path, stock_entries, pre=b"\xaa" * 1000,
               tail=b"\x55" * 200, decoy=True, filters=None) -> bytes:
    """A miniature stock image with the real one's layering (weak inner
    encoder by default, so there is room for an overlay). The RAS header
    follows zytrx's struct: len_t@8, crc32_p@12, len_p@80, crc32_h@372."""
    cpio = splice_mod.cpio_newc(stock_entries)
    lead = pre + (alone_encode(b"not a cpio: decoy") if decoy else b"")
    body, _ = inner_region(cpio, lead, tail, filters or WEAK)
    payload = alone_encode(body)
    hdr = splice_mod.uimage_header(
        time=EPOCH, size=len(payload), load=LOAD, ep=LOAD,
        dcrc=zlib.crc32(payload), os_=5, arch=5, type_=2, comp=3, name=NAME)
    uimage = hdr + payload
    return zytrx_header("NR7101", "9.99(ABUV.9)OpenWrt-recovery", uimage) + uimage


def zytrx_header(board: str, version: str, uimage: bytes) -> bytes:
    """zytrx's struct zytrx_t as the tool fills it (firmware-utils src/zytrx.c)."""
    h = bytearray(0x17C)
    h[0:4] = b"0RDH"
    h[4:8] = struct.pack(">I", 0x17C)
    h[16:25] = b"5.0.0.0\n\0"                 # verInt (rest zero padded)
    h[48:50] = b"\n\0"                        # verExt
    h[96:110] = b"3 6035 122 0\n\0"           # code
    h[260:268] = b"MT7621A\0"                 # chipid
    h[268:284] = board.encode().ljust(16, b"\0")
    h[284:288] = struct.pack(">I", 0x07010001)  # modelid
    for off in (296, 328):                   # swVersionInt / swVersionExt
        h[off:off + 32] = version.encode().ljust(32, b"\0")
    h[364:368] = struct.pack(">I", 0x12345678)  # kernelChksum
    struct.pack_into(">I", h, 8, 0x17C + len(uimage))
    struct.pack_into(">I", h, 80, len(uimage))
    struct.pack_into(">I", h, 12, zlib.crc32(uimage) ^ 0xFFFFFFFF)
    struct.pack_into(">I", h, 372, zlib.crc32(h) ^ 0xFFFFFFFF)   # crc32_h computed over itself-as-zero
    return bytes(h)


def overlay_tree(root: Path) -> Path:
    files = root / "files"
    initd = files / "etc" / "init.d"
    initd.mkdir(parents=True)
    s = initd / "conwrt-self-install"
    s.write_text("#!/bin/sh\necho hi\n")
    s.chmod(0o755)
    rc = files / "etc" / "rc.d"
    rc.mkdir()
    (rc / "S99conwrt-self-install").symlink_to("../init.d/conwrt-self-install")
    ud = files / "etc" / "uci-defaults"
    ud.mkdir()
    ident = ud / "99-conwrt-identity"
    ident.write_text("uci set system.@system[0].hostname='x'\n")
    # PINNED, not inherited: without this the file takes whatever the caller's
    # umask produced, so the suite passed under umask 022 and failed under the
    # umask 002 that is the Debian/Ubuntu per-user default (#1216). Every other
    # entry here is pinned for the same reason; this one was missed.
    ident.chmod(0o644)
    return root


STOCK_ENTRIES = [
    splice_mod.Entry("init", 0o100755, b"#!/bin/sh\nexec /sbin/init\n"),
    splice_mod.Entry("etc", 0o40700),
    splice_mod.Entry("etc/rc.d", 0o40755),
    splice_mod.Entry("etc/rc.d/S10boot", 0o120777, b"../init.d/boot"),
    splice_mod.Entry("sbin", 0o40755),
    splice_mod.Entry("sbin/procd", 0o100755, b"\x7fELF" + b"\0" * 300),
    splice_mod.Entry("usr/share/blob.txt", 0o100644, _WORDS),
]
STOCK_NAMES = ["init", "etc", "etc/rc.d", "etc/rc.d/S10boot", "sbin", "sbin/procd", "usr/share/blob.txt"]
OVERLAY_NAMES = ["etc/init.d", "etc/init.d/conwrt-self-install", "etc/rc.d/S99conwrt-self-install",
                 "etc/uci-defaults", "etc/uci-defaults/99-conwrt-identity"]  # etc and etc/rc.d already exist


class TestCpioNewc:
    def test_regular_file_header_fields_and_alignment(self):
        arc = splice_mod.cpio_newc([splice_mod.Entry("etc/init.d/x", 0o100755, b"#!/bin/sh\n")])
        hdr = arc[:110]
        assert hdr[:6] == b"070701"
        f = [int(hdr[6 + i * 8:14 + i * 8], 16) for i in range(13)]
        ino, mode, uid, gid, nlink, mtime, filesize, devmaj, devmin, rdevmaj, rdevmin, namesize, check = f
        assert (mode, filesize, namesize) == (0o100755, 10, len("etc/init.d/x") + 1)
        assert (uid, gid, mtime, devmaj, devmin, rdevmaj, rdevmin, check, nlink) == (0, 0, 0, 0, 0, 0, 0, 0, 1)
        assert ino == 1  # sequential, unique within the archive
        assert arc[110:123] == b"etc/init.d/x\0"
        assert arc[123:124] == b"\0"              # name padded to a 4-byte boundary
        assert arc[124:134] == b"#!/bin/sh\n"
        assert arc[134:136] == b"\0\0"          # data padded to a 4-byte boundary
        assert arc[136:142] == b"070701"        # the trailer follows at a 4-aligned offset

    def test_dir_and_symlink_entries(self):
        arc = splice_mod.cpio_newc([
            splice_mod.Entry("etc/rc.d", 0o40755),
            splice_mod.Entry("etc/rc.d/S99x", 0o120777, b"../init.d/x"),
        ])
        names = read_newc(arc)
        assert [n[0] for n in names] == ["etc/rc.d", "etc/rc.d/S99x", "TRAILER!!!"]
        assert names[0][1] == 0o40755 and names[0][3] == b""
        assert names[1][1] == 0o120777 and names[1][3] == b"../init.d/x"

    def test_trailer_and_512_padding(self):
        arc = splice_mod.cpio_newc([splice_mod.Entry("a", 0o100644, b"x")])
        entries = read_newc(arc)
        assert entries[-1][0] == "TRAILER!!!" and entries[-1][1] == 0 and entries[-1][3] == b""
        assert len(arc) % 512 == 0 and len(arc) > 110
        t = entries[-1][2] + 110 + 11
        assert arc[t:] == b"\0" * (len(arc) - t)

    def test_deterministic(self):
        e = STOCK_ENTRIES
        assert splice_mod.cpio_newc(e) == splice_mod.cpio_newc(e)

    @pytest.mark.skipif(shutil.which("cpio") is None, reason="no host cpio")
    def test_host_cpio_tool_lists_the_archive(self):
        arc = splice_mod.cpio_newc(STOCK_ENTRIES)
        r = subprocess.run(["cpio", "-it", "--quiet"], input=arc, capture_output=True)
        assert r.returncode == 0, r.stderr
        assert r.stdout.decode().split() == STOCK_NAMES


class TestFindTrailer:
    def test_locates_trailer_and_counts_entries(self):
        arc = splice_mod.cpio_newc(STOCK_ENTRIES)
        off, count = splice_mod.find_trailer(arc)
        assert count == len(STOCK_ENTRIES)
        assert arc[off:off + 6] == b"070701" and off % 4 == 0
        assert arc[off + 110:off + 121] == b"TRAILER!!!\0"

    def test_rejects_archive_without_trailer(self):
        arc = splice_mod.cpio_newc(STOCK_ENTRIES)
        off, _ = splice_mod.find_trailer(arc)
        with pytest.raises(ValueError, match="TRAILER"):
            splice_mod.find_trailer(arc[:off])

    def test_rejects_non_newc_bytes(self):
        with pytest.raises(ValueError, match="newc"):
            splice_mod.find_trailer(b"garbage" * 40)


class TestInsertEntries:
    NEW = [splice_mod.Entry("etc/init.d/conwrt-self-install", 0o100755, b"#!/bin/sh\n"),
           splice_mod.Entry("etc/rc.d/S99conwrt-self-install", 0o120777, b"../init.d/conwrt-self-install")]

    def test_entries_land_before_the_original_trailer(self):
        stock = splice_mod.cpio_newc(STOCK_ENTRIES)
        t, _ = splice_mod.find_trailer(stock)
        out = splice_mod.insert_entries(stock, self.NEW)
        added = len(splice_mod.cpio_entries(self.NEW))
        assert out[:t] == stock[:t]                      # stock entries byte-identical
        assert out[t + added:t + added + 124] == stock[t:t + 124]  # the ORIGINAL trailer record
        assert len(out) % 512 == 0 and out[t + added + 124:] == b"\0" * (len(out) - t - added - 124)
        assert [n[0] for n in read_newc(out)] == STOCK_NAMES + [e.path for e in self.NEW] + ["TRAILER!!!"]
        data = {n[0]: (n[1], n[3]) for n in read_newc(out)}
        assert data["etc/rc.d/S99conwrt-self-install"] == (0o120777, b"../init.d/conwrt-self-install")
        assert data["etc"][0] == 0o40700                  # an untouched stock dir keeps its mode

    def test_empty_overlay_is_a_no_op(self):
        stock = splice_mod.cpio_newc(STOCK_ENTRIES)
        assert splice_mod.insert_entries(stock, []) == stock


class TestOverlayEntries:
    ALL_NAMES = ["etc", "etc/init.d", "etc/init.d/conwrt-self-install", "etc/rc.d",
                 "etc/rc.d/S99conwrt-self-install", "etc/uci-defaults", "etc/uci-defaults/99-conwrt-identity"]

    def test_overlay_tree_modes_do_not_depend_on_the_caller_umask(self, tmp_path):
        """The fixture must pin every mode it asserts on (#1216).

        A regular file created under umask 002 lands 0o664, so an unpinned
        fixture passed on a umask-022 CI runner and failed on the umask-002
        default of a Debian/Ubuntu user shell. Build the tree under both
        umasks and require identical modes.
        """
        import os

        def modes(umask: int) -> dict[str, int]:
            d = tmp_path / f"umask-{umask:03o}"
            d.mkdir()
            old = os.umask(umask)
            try:
                root = overlay_tree(d)
                return {e.path: e.mode for e in splice_mod.overlay_entries(root / "files")}
            finally:
                os.umask(old)

        assert modes(0o022) == modes(0o002)

    def test_walk_orders_parents_first_and_classifies_types(self, tmp_path):
        root = overlay_tree(tmp_path)
        entries = splice_mod.overlay_entries(root / "files")
        assert [e.path for e in entries] == self.ALL_NAMES
        by = {e.path: e for e in entries}
        assert by["etc"].mode == 0o40755
        assert by["etc/init.d/conwrt-self-install"].mode == 0o100755
        assert by["etc/init.d/conwrt-self-install"].data == b"#!/bin/sh\necho hi\n"
        assert by["etc/rc.d/S99conwrt-self-install"].mode == 0o120777
        assert by["etc/rc.d/S99conwrt-self-install"].data == b"../init.d/conwrt-self-install"
        assert by["etc/uci-defaults/99-conwrt-identity"].mode == 0o100644

    def test_accepts_a_bake_output_dir_by_its_files_subdir(self, tmp_path):
        root = overlay_tree(tmp_path)
        assert splice_mod.overlay_entries(root) == splice_mod.overlay_entries(root / "files")

    def test_rejects_special_files(self, tmp_path):
        root = overlay_tree(tmp_path)
        os.mkfifo(root / "files" / "etc" / "fifo")
        with pytest.raises(ValueError, match="fifo"):
            splice_mod.overlay_entries(root / "files")

    def test_rejects_hardlinks(self, tmp_path):
        root = overlay_tree(tmp_path)
        f = root / "files" / "etc" / "a"
        f.write_text("x")
        os.link(f, root / "files" / "etc" / "b")
        with pytest.raises(ValueError, match="hardlink"):
            splice_mod.overlay_entries(root / "files")


class TestCompressStream:
    def test_header_matches_the_stock_inner_form(self):
        s = splice_mod.compress_stream(b"070701" + b"\0" * 5000, dict_size=1 << 20)
        assert s[0] == 0x6D                              # lc1 lp2 pb2
        assert struct.unpack("<I", s[1:5])[0] == 1 << 20
        assert s[5:13] == b"\xff" * 8                    # unknown size (end-marker terminated)
        d = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
        assert d.decompress(s) == b"070701" + b"\0" * 5000 and d.eof and d.unused_data == b""


class TestLocateInitramfs:
    def test_finds_the_cpio_stream_and_the_info_word(self):
        cpio = splice_mod.cpio_newc(STOCK_ENTRIES)
        pre = b"\xaa" * 1000 + alone_encode(b"decoy")
        v, g = inner_region(cpio, pre, b"\x55" * 200)
        r = splice_mod.locate_initramfs(v)
        assert (r.start, r.stream_len, r.info_off) == (g["start"], g["stream_len"], g["info_off"])
        assert r.info_off % 8 == 0 and r.info_word == g["stream_len"]
        assert r.cpio == cpio and r.dict_size == 1 << 20

    def test_rejects_a_missing_info_word(self):
        stream = lzma.compress(splice_mod.cpio_newc(STOCK_ENTRIES), format=lzma.FORMAT_ALONE, filters=INNER)
        with pytest.raises(ValueError, match="initramfs_size|non-zero bytes"):
            splice_mod.locate_initramfs(stream + b"\0" * 7 + b"\x55" * 200)
        with pytest.raises(ValueError, match="initramfs_size"):
            splice_mod.locate_initramfs(stream)                      # runs to the end: no word at all

    def test_a_shorter_padded_stream_reads_the_stock_size_word(self):
        # what a spliced image looks like: new stream, zero padding, the stock word
        stock_cpio = splice_mod.cpio_newc(STOCK_ENTRIES)
        v, g = inner_region(stock_cpio, b"\xaa" * 1000, b"\x55" * 200, WEAK)
        r = splice_mod.locate_initramfs(v)
        new_cpio = splice_mod.insert_entries(stock_cpio, [splice_mod.Entry("etc/new", 0o100644, b"hello")])
        out, stream = splice_mod.splice_vmlinux(v, r, new_cpio)
        r1 = splice_mod.locate_initramfs(out)
        assert (r1.start, r1.info_off, r1.info_word) == (r.start, r.info_off, r.info_word)
        assert len(stream) == r1.stream_len < r1.info_word and r1.cpio == new_cpio

    def test_rejects_two_cpio_streams(self):
        cpio = splice_mod.cpio_newc(STOCK_ENTRIES)
        s1 = lzma.compress(cpio, format=lzma.FORMAT_ALONE, filters=INNER)
        s2 = lzma.compress(cpio, format=lzma.FORMAT_ALONE, filters=INNER)
        with pytest.raises(ValueError, match="ambiguous"):
            splice_mod.locate_initramfs(s1 + b"\0" * 7 + struct.pack("<I", len(s1)) + s2)


class TestSpliceVmlinux:
    def _v(self, cpio):
        v, g = inner_region(cpio, b"\xaa" * 1000, b"\x55" * 200, WEAK)   # slack for the overlay
        return v, splice_mod.locate_initramfs(v)

    def test_only_the_stream_region_changes(self):
        stock_cpio = splice_mod.cpio_newc(STOCK_ENTRIES)
        v, r = self._v(stock_cpio)
        new_cpio = splice_mod.insert_entries(stock_cpio, [splice_mod.Entry("etc/new", 0o100644, b"hello")])
        out, stream = splice_mod.splice_vmlinux(v, r, new_cpio)
        assert len(out) == len(v)
        assert out[:r.start] == v[:r.start]                      # kernel before the stream
        assert out[r.info_off:] == v[r.info_off:]                # the size word, the tail and the dtb
        assert out[r.start:r.start + len(stream)] == stream
        assert out[r.start + len(stream):r.info_off] == b"\0" * (r.info_off - r.start - len(stream))
        d = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
        assert d.decompress(out[r.start:r.info_off]) == new_cpio and d.eof

    def test_a_stream_longer_than_the_stock_one_is_refused(self):
        stock_cpio = splice_mod.cpio_newc([splice_mod.Entry("init", 0o100755, b"x")])
        v, r = self._v(stock_cpio)
        big = splice_mod.cpio_newc([splice_mod.Entry("init", 0o100755, b"x"),
                                    splice_mod.Entry("etc/blob", 0o100644, os.urandom(4000))])
        with pytest.raises(splice_mod.RegionTooSmall):
            splice_mod.splice_vmlinux(v, r, big)

    def test_stock_dict_fits_when_there_is_slack(self):
        stock_cpio = splice_mod.cpio_newc(STOCK_ENTRIES)
        v, r = self._v(stock_cpio)
        new_cpio = splice_mod.insert_entries(stock_cpio, [splice_mod.Entry("etc/new", 0o100644, b"hello")])
        _, stream = splice_mod.splice_vmlinux(v, r, new_cpio)
        assert struct.unpack("<I", stream[1:5])[0] == r.dict_size   # no escalation when it fits


class TestHeaders:
    def _hdr(self, payload):
        return splice_mod.uimage_header(time=EPOCH, size=len(payload), load=LOAD, ep=LOAD,
                                        dcrc=zlib.crc32(payload), os_=5, arch=5, type_=2, comp=3, name=NAME)

    def test_uimage_header_fields_and_crcs(self):
        payload = b"\x01\x02\x03\x04" * 100
        h = self._hdr(payload)
        assert len(h) == 64 and h[:4] == b"\x27\x05\x19\x56"
        assert struct.unpack(">7I4B", h[:32]) == (
            UIMAGE_MAGIC, zlib.crc32(h[:4] + b"\0\0\0\0" + h[8:]), EPOCH, len(payload),
            LOAD, LOAD, zlib.crc32(payload), 5, 5, 2, 3)
        assert h[32:64] == NAME.encode().ljust(32, b"\0")

    def test_uimage_parse_verifies_header_and_data_crc(self):
        payload = b"payload" * 50
        good = self._hdr(payload)
        f = splice_mod.uimage_parse(good, payload)
        assert (f["size"], f["load"], f["ep"], f["comp"], f["name"]) == (len(payload), LOAD, LOAD, 3, NAME)
        with pytest.raises(ValueError, match="dcrc"):
            splice_mod.uimage_parse(good, payload[:-1] + b"\x00")
        bad = bytearray(good); bad[8] ^= 1          # corrupt a header field (time)
        with pytest.raises(ValueError, match="hcrc"):
            splice_mod.uimage_parse(bytes(bad), payload)

    def test_ras_fields(self):
        uimage = b"uimage-bytes" * 10
        template = bytearray(0x17C)
        template[0:4] = b"0RDH"
        template[4:8] = struct.pack(">I", 0x17C)
        template[268:284] = b"NR7101".ljust(16, b"\0")
        ras = splice_mod.ras_header(bytes(template), uimage=uimage)
        assert struct.unpack(">I", ras[8:12])[0] == 0x17C + len(uimage)
        assert struct.unpack(">I", ras[80:84])[0] == len(uimage)
        assert struct.unpack(">I", ras[12:16])[0] == zlib.crc32(uimage) ^ 0xFFFFFFFF
        zeroed = bytearray(ras)
        struct.pack_into(">I", zeroed, 372, 0)
        assert struct.unpack(">I", ras[372:376])[0] == zlib.crc32(zeroed) ^ 0xFFFFFFFF
        assert struct.unpack(">I", ras[376:380])[0] == 0
        changed = {8, 9, 10, 11, 12, 13, 14, 15} | set(range(80, 84)) | set(range(372, 376))
        assert all(ras[i] == template[i] for i in range(0x17C) if i not in changed)  # the rest is stock identity
        assert ras == zytrx_header("NR7101", "", uimage) or ras[296:328] == bytes(32)

    def test_ras_verify_rejects_a_bad_header_crc(self):
        data = zytrx_header("NR7101", "9.99", b"payload") + b"payload"
        bad = bytearray(data)
        bad[16] ^= 1                       # flip a byte outside the derived fields
        with pytest.raises(ValueError, match="header CRC"):
            splice_mod.ras_verify(bytes(bad[:0x17C]), b"payload", len(bad))


class TestParseStock:
    def test_round_trips_the_layers(self, tmp_path):
        data = make_stock(tmp_path, STOCK_ENTRIES)
        st = splice_mod.parse_stock(data)
        assert len(st.ras) == 0x17c and st.ras[:4] == b"0RDH"
        assert len(st.header) == 64 and zlib.crc32(st.payload) == struct.unpack(">I", st.uimage[24:28])[0]
        assert st.vmlinux.endswith(b"\x55" * 200)

    def test_rejects_bad_magic_and_bad_ras_crc(self, tmp_path):
        data = make_stock(tmp_path, STOCK_ENTRIES)
        with pytest.raises(ValueError, match="RAS"):
            splice_mod.parse_stock(b"X" + data[1:])
        bad = bytearray(data); bad[12] ^= 1
        with pytest.raises(ValueError, match="CRC"):
            splice_mod.parse_stock(bytes(bad))


STOCK_IMAGE = os.environ.get("CONWRT_SPLICE_STOCK_IMAGE")
SDK_TOOLS = os.environ.get("CONWRT_SDK_HOST_TOOLS")


class TestPipeline:
    def test_splice_end_to_end_with_a_fake_sdk_tool(self, tmp_path):
        stock = make_stock(tmp_path, STOCK_ENTRIES)
        tools = write_fake_tools(tmp_path / "tools")
        root = overlay_tree(tmp_path / "bake")
        out, rep = splice_mod.splice(stock, root, tools, fit_margin=64)   # the synthetic slack is small
        assert rep.stock_reproduced is True
        assert rep.entries == OVERLAY_NAMES          # existing dirs are not re-created
        s0, s1 = splice_mod.parse_stock(stock), splice_mod.parse_stock(out)
        r0 = splice_mod.locate_initramfs(s0.vmlinux)
        assert s1.ras[:8] == s0.ras[:8] and s1.ras[16:80] == s0.ras[16:80]
        assert s1.ras[84:372] == s0.ras[84:372] and s1.ras[376:] == s0.ras[376:]  # only zytrx's derived fields move
        assert struct.unpack(">I", s1.ras[80:84])[0] == len(s1.uimage)      # len_p = uImage header + payload
        assert s1.uimage[:4] == s0.uimage[:4] and s1.uimage[8:12] == s0.uimage[8:12]   # magic, ih_time
        assert s1.uimage[16:24] == s0.uimage[16:24] and s1.uimage[28:64] == s0.uimage[28:64]  # load/ep, os..comp, name
        assert struct.unpack(">I", s1.uimage[12:16])[0] == len(s1.payload)  # ih_size follows the new payload
        assert s1.vmlinux[:r0.start] == s0.vmlinux[:r0.start]
        assert s1.vmlinux[r0.info_off:] == s0.vmlinux[r0.info_off:]
        r1 = splice_mod.locate_initramfs(s1.vmlinux)
        names = [n[0] for n in read_newc(r1.cpio)]
        assert names == STOCK_NAMES + OVERLAY_NAMES + ["TRAILER!!!"]
        assert rep.info_word == r0.stream_len == r1.info_word and r1.stream_len <= r0.stream_len
        assert rep.dict_size == r0.dict_size
        m = rep.manifest()
        assert m["stream_headroom"] == r0.stream_len - r1.stream_len and m["dict_escalated"] is False
        import hashlib
        assert m["output_sha256"] == hashlib.sha256(out).hexdigest()

    def test_default_margin_escalates_to_the_smallest_dict_that_fits(self, tmp_path):
        # the synthetic slack (~400 B) is under the 16 KiB margin at the stock
        # dict and at 4 MiB, so the ladder stops at its top rung — still fitting
        stock = make_stock(tmp_path, STOCK_ENTRIES)
        tools = write_fake_tools(tmp_path / "tools")
        root = overlay_tree(tmp_path / "bake")
        out, rep = splice_mod.splice(stock, root, tools)
        assert rep.dict_size == splice_mod.DICT_LADDER[-1] and rep.manifest()["dict_escalated"] is True
        assert 0 < rep.region.info_word - rep.new_stream_len

    def test_refuses_when_the_overlay_fits_at_no_dict_size(self, tmp_path):
        stock = make_stock(tmp_path, STOCK_ENTRIES)
        tools = write_fake_tools(tmp_path / "tools")
        root = overlay_tree(tmp_path / "bake")
        (root / "files" / "etc" / "big").write_bytes(os.urandom(200_000))   # incompressible, far over the slot
        with pytest.raises(splice_mod.RegionTooSmall):
            splice_mod.splice(stock, root, tools, fit_margin=0)

    def test_refuses_when_the_pipeline_does_not_reproduce_the_stock(self, tmp_path, monkeypatch):
        stock = make_stock(tmp_path, STOCK_ENTRIES)
        tools = write_fake_tools(tmp_path / "tools")
        root = overlay_tree(tmp_path / "bake")
        monkeypatch.setenv("FAKE_LZMA_TRIM", "1")
        with pytest.raises(splice_mod.PipelineNotReproducing, match="reproduce"):
            splice_mod.splice(stock, root, tools)

    def test_cli_drives_the_pipeline(self, tmp_path):
        stock = make_stock(tmp_path, STOCK_ENTRIES)
        (tmp_path / "stock.bin").write_bytes(stock)
        tools = write_fake_tools(tmp_path / "tools")
        root = overlay_tree(tmp_path / "bake")
        out = tmp_path / "out.bin"
        rc = splice_mod.main(["--stock", str(tmp_path / "stock.bin"), "--overlay", str(root),
                              "--sdk-host-tools", str(tools), "--out", str(out)])
        assert rc == 0 and out.exists() and not (tmp_path / "out.bin.tmp").exists()
        s1 = splice_mod.parse_stock(out.read_bytes())
        names = [n[0] for n in read_newc(splice_mod.locate_initramfs(s1.vmlinux).cpio)]
        assert "etc/rc.d/S99conwrt-self-install" in names

    def test_cli_requires_the_lzma_tool(self, tmp_path):
        stock = make_stock(tmp_path, STOCK_ENTRIES)
        (tmp_path / "stock.bin").write_bytes(stock)
        root = overlay_tree(tmp_path / "bake")
        (tmp_path / "notools").mkdir()
        rc = splice_mod.main(["--stock", str(tmp_path / "stock.bin"), "--overlay", str(root),
                              "--sdk-host-tools", str(tmp_path / "notools"), "--out", str(tmp_path / "o.bin")])
        assert rc == 1 and not (tmp_path / "o.bin").exists()

    def test_cli_refuses_a_stock_image_that_misses_the_expected_sha(self, tmp_path):
        stock = make_stock(tmp_path, STOCK_ENTRIES)
        (tmp_path / "stock.bin").write_bytes(stock)
        tools = write_fake_tools(tmp_path / "tools")
        root = overlay_tree(tmp_path / "bake")
        rc = splice_mod.main(["--stock", str(tmp_path / "stock.bin"), "--overlay", str(root),
                              "--sdk-host-tools", str(tools), "--out", str(tmp_path / "o.bin"),
                              "--expect-stock-sha256", "0" * 64])
        assert rc == 1 and not (tmp_path / "o.bin").exists()


class TestCliEntryPoint:
    """Drive the entry the USER invokes. A new subcommand is registered in
    three places (the parser, main()'s argv allowlist, the dispatch table);
    a suite that only calls the module function stays green through a broken
    registration (an unlisted subcommand silently gets `flash` prepended)."""

    def _run(self, *argv: str) -> subprocess.CompletedProcess:
        env = {**os.environ, "PYTHONPATH": str(REPO / "scripts")}
        env.pop("CONWRT_SDK_HOST_TOOLS", None)
        return subprocess.run([sys.executable, "-m", "conwrt", *argv],
                              capture_output=True, text=True, env=env, cwd=REPO)

    def _stock(self, tmp_path: Path) -> tuple[Path, Path, Path]:
        stock = tmp_path / "stock.bin"
        stock.write_bytes(make_stock(tmp_path, STOCK_ENTRIES))
        tools = write_fake_tools(tmp_path / "tools")
        return stock, tools, overlay_tree(tmp_path / "bake")

    def test_module_and_shim_entries_match_the_module_call(self, tmp_path):
        import hashlib
        import json
        stock, tools, root = self._stock(tmp_path)
        sha = hashlib.sha256(stock.read_bytes()).hexdigest()
        common = ["--stock", str(stock), "--overlay", str(root), "--sdk-host-tools", str(tools),
                  "--expect-stock-sha256", sha]
        expected, _ = splice_mod.splice(stock.read_bytes(), root, tools)
        for i, entry in enumerate((["-m", "conwrt"], [str(REPO / "scripts" / "conwrt.py")])):
            out = tmp_path / f"stage1-{i}.bin"
            r = subprocess.run([sys.executable, *entry, "initramfs-splice", *common, "--out", str(out)],
                               capture_output=True, text=True,
                               env={**os.environ, "PYTHONPATH": str(REPO / "scripts")}, cwd=REPO)
            assert r.returncode == 0, r.stdout + r.stderr
            man = json.loads(r.stdout)
            assert man["stock_reproduced"] is True and man["stock_sha256"] == sha
            assert man["bytes"] == len(expected) == out.stat().st_size
            assert out.read_bytes() == expected and out.with_suffix(".bin.tmp").exists() is False

    def test_wrong_stock_sha_refuses_and_writes_nothing(self, tmp_path):
        stock, tools, root = self._stock(tmp_path)
        out = tmp_path / "stage1.bin"
        r = self._run("initramfs-splice", "--stock", str(stock), "--overlay", str(root),
                      "--sdk-host-tools", str(tools), "--out", str(out),
                      "--expect-stock-sha256", "0" * 64)
        assert r.returncode == 1 and "expected" in r.stderr
        assert not out.exists() and not out.with_suffix(".bin.tmp").exists()

    def test_help_lists_the_subcommand(self):
        r = self._run("--help")
        assert r.returncode == 0 and "initramfs-splice" in r.stdout


@pytest.mark.skipif(not (STOCK_IMAGE and SDK_TOOLS), reason="set CONWRT_SPLICE_STOCK_IMAGE + CONWRT_SDK_HOST_TOOLS")
class TestRealStockImage:
    """The pinned stock 25.12.6 nr7101-initramfs against the real SDK tools."""

    def test_real_stock_reproduces_and_splices(self, tmp_path):
        stock = Path(STOCK_IMAGE).read_bytes()
        s0 = splice_mod.parse_stock(stock)
        r0 = splice_mod.locate_initramfs(s0.vmlinux)
        assert (r0.start, r0.stream_len, r0.info_off, r0.dict_size) == (0xA80958, 4209089, 0xE84320, 1 << 20)
        assert len(s0.vmlinux) == 15260685 and s0.vmlinux[0xe8a9a0:0xe8a9a4] == b"\xd0\x0d\xfe\xed"  # appended dtb
        root = overlay_tree(tmp_path / "bake")
        out, rep = splice_mod.splice(stock, root, Path(SDK_TOOLS))
        s1 = splice_mod.parse_stock(out)
        r1 = splice_mod.locate_initramfs(s1.vmlinux)
        assert s1.vmlinux[:r0.start] == s0.vmlinux[:r0.start]
        assert s1.vmlinux[r0.info_off:] == s0.vmlinux[r0.info_off:]
        assert len(s1.vmlinux) == len(s0.vmlinux)
        assert r1.info_word == r0.stream_len and r1.stream_len <= r0.stream_len
        assert rep.stock_reproduced and rep.dict_size >= r0.dict_size
        names = [n[0] for n in read_newc(r1.cpio)]
        assert "etc/rc.d/S99conwrt-self-install" in names and names[-1] == "TRAILER!!!"
        # the SDK's own wrappers agree with the Python headers when present
        mk, zy = Path(SDK_TOOLS) / "mkimage", Path(SDK_TOOLS) / "zytrx"
        if mk.exists() and zy.exists():
            (tmp_path / "p.bin").write_bytes(s1.payload)
            env = dict(os.environ, SOURCE_DATE_EPOCH=str(EPOCH))
            subprocess.run([str(mk), "-A", "mips", "-O", "linux", "-T", "kernel", "-C", "lzma", "-a", hex(LOAD),
                            "-e", hex(LOAD), "-n", NAME, "-d", str(tmp_path / "p.bin"), str(tmp_path / "mk.bin")],
                           check=True, env=env, capture_output=True)
            assert (tmp_path / "mk.bin").read_bytes() == s1.uimage
            subprocess.run([str(zy), "-B", "NR7101", "-v", "9.99(ABUV.9)OpenWrt-recovery", "-i",
                            str(tmp_path / "mk.bin"), "-o", str(tmp_path / "zy.bin")],
                           check=True, capture_output=True)
            assert (tmp_path / "zy.bin").read_bytes() == out
