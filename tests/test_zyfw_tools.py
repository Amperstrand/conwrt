"""Offline tools for ZyXEL vendor and OpenWrt images: zyfw_unpack, zytrx_repack_sysupgrade.

The fixtures are built here (no vendor binaries in the repo) in the exact
shapes the tools meet in the field:

* a vendor image = zytrx header | uImage header | LZMA(raw kernel with an
  embedded gzip'd .config and an embedded gzip'd cpio rootfs),
* an OpenWrt sysupgrade image = tar with ``sysupgrade-<board>/kernel`` (a
  zytrx image), ``CONTROL`` and ``root``, plus appended fwtool metadata.
"""
from __future__ import annotations

import gzip
import io
import lzma
import struct
import sys
import tarfile
import zlib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import zyfw_unpack  # noqa: E402
import zytrx_repack_sysupgrade as repack  # noqa: E402


def zytrx_header(payload: bytes, board: bytes, model_id: int, version: bytes) -> bytes:
    header = bytearray(zyfw_unpack.ZYTRX_LEN)
    header[0:4] = zyfw_unpack.ZYTRX_MAGIC
    struct.pack_into(">III", header, 4, zyfw_unpack.ZYTRX_LEN, zyfw_unpack.ZYTRX_LEN + len(payload), zlib.crc32(payload) ^ 0xFFFFFFFF)
    header[16:24] = b"5.0.0.0\n"
    struct.pack_into(">I", header, 80, len(payload))
    header[96:96 + len(b"3 6035 122 0\n")] = b"3 6035 122 0\n"
    header[260:268] = b"MT7621A\0"  # 8-byte chipid field ("MT7621A" alone is 7)
    header[268 : 268 + len(board)] = board
    struct.pack_into(">I", header, 284, model_id)
    header[296 : 296 + len(version)] = version
    header[328 : 328 + len(version)] = version
    struct.pack_into(">I", header, 364, 0x12345678)
    struct.pack_into(">I", header, 372, zlib.crc32(bytes(header)) ^ 0xFFFFFFFF)
    return bytes(header)


def uimage(payload: bytes) -> bytes:
    header = bytearray(64)
    header[0:4] = zyfw_unpack.UIMAGE_MAGIC
    struct.pack_into(">I", header, 12, len(payload))
    struct.pack_into(">II", header, 16, 0x80001000, 0x80001000)
    header[28:32] = bytes([5, 5, 2, 3])  # Linux, MIPS, kernel, LZMA
    header[32 : 32 + len(b"OpenWrt Linux-3.10.14")] = b"OpenWrt Linux-3.10.14"
    struct.pack_into(">I", header, 4, zlib.crc32(bytes(header[4:])) ^ 0xFFFFFFFF)
    return bytes(header) + payload


def vendor_image(board: bytes = b"LTE5388-M804", model_id: int = 0x05030808) -> bytes:
    # incidental magic bytes that must NOT be taken for members
    kernel = b"\x00KERNEL-CODE\x1f\x8b\x08garbage" + b"\x00" * 300
    config = gzip.compress(b"#\n# Automatically generated file; DO NOT EDIT.\n# Linux/mips 3.10.14\nCONFIG_RALINK_MT7621=y\n")
    rootfs = gzip.compress(b"070701" + b"\x00" * 100 + b"TRAILER!!!")
    image = kernel + b"\x00" * 64 + config + b"\x00" * 32 + rootfs
    body = uimage(lzma.compress(image, format=lzma.FORMAT_ALONE))
    return zytrx_header(body, board, model_id, b"V1.00(ABSQ.4)C0") + body


class TestZyfwUnpack:
    def test_parses_and_verifies_a_vendor_image(self, tmp_path: Path) -> None:
        report = zyfw_unpack.unpack(vendor_image(), tmp_path)
        zt = report["zytrx"]
        assert isinstance(zt, dict)
        assert zt["boardid"] == "LTE5388-M804"
        assert zt["chipid"] == "MT7621A"
        assert zt["modelid"] == "0x05030808"
        assert zt["version"] == "V1.00(ABSQ.4)C0"
        assert zt["payload_crc_ok"] and zt["header_crc_ok"] and zt["payload_len_ok"]
        ui = report["uimage"]
        assert isinstance(ui, dict)
        assert (ui["os"], ui["arch"], ui["type"], ui["comp"]) == (5, 5, 2, 3)
        assert ui["name"] == "OpenWrt Linux-3.10.14"
        kinds = [m["kind"] for m in report["gzip_members"]]  # type: ignore[index]
        assert kinds == ["kernel.config", "rootfs.cpio"]

    def test_writes_config_and_rootfs(self, tmp_path: Path) -> None:
        zyfw_unpack.unpack(vendor_image(), tmp_path)
        assert b"CONFIG_RALINK_MT7621=y" in (tmp_path / "kernel.config").read_bytes()
        assert (tmp_path / "rootfs.cpio").read_bytes().startswith(b"070701")
        assert (tmp_path / "zytrx.json").is_file()

    def test_image_crc_covers_a_trailing_block(self) -> None:
        # the shape of the NR5101/NR7103 packages: the CRC at +0x0c runs to len_t, past len_p
        base = vendor_image()
        tail = b"\x0d" * 20 + b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n"
        data = bytearray(base + tail)
        struct.pack_into(">I", data, 8, len(data))
        struct.pack_into(">I", data, 12, zyfw_unpack.crc32_register(bytes(data[zyfw_unpack.ZYTRX_LEN :])))
        header = bytearray(data[: zyfw_unpack.ZYTRX_LEN])
        header[372:376] = b"\x00" * 4
        struct.pack_into(">I", data, 372, zyfw_unpack.crc32_register(bytes(header)))
        zt = zyfw_unpack.parse_zytrx(bytes(data))
        assert isinstance(zt, dict)
        assert (zt["payload_len_ok"], zt["payload_crc_ok"], zt["header_crc_ok"]) == (True, True, True)
        assert zt["len_p"] == len(base) - zyfw_unpack.ZYTRX_LEN

    def test_rejects_non_zytrx_and_flags_corruption(self) -> None:
        with pytest.raises(ValueError):
            zyfw_unpack.parse_zytrx(b"HDR0" + b"\x00" * 400)
        data = bytearray(vendor_image())
        data[500] ^= 0xFF  # corrupt one payload byte
        zt = zyfw_unpack.parse_zytrx(bytes(data))
        assert isinstance(zt, dict)
        assert zt["payload_crc_ok"] is False
        assert zt["header_crc_ok"] is True

    def test_cli(self, tmp_path: Path) -> None:
        fw = tmp_path / "fw.bin"
        fw.write_bytes(vendor_image())
        assert zyfw_unpack.main(["zyfw_unpack.py", str(fw), str(tmp_path / "out")]) == 0
        assert zyfw_unpack.main(["zyfw_unpack.py", str(fw)]) == 2


def sysupgrade_tar(board_dir: str, board: bytes, model_id: int) -> bytes:
    kernel = zytrx_header(b"uimage-payload", board, model_id, b"OpenWrt-r1") + b"uimage-payload"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, blob in (
            (f"{board_dir}/CONTROL", b"BOARD=zyxel_test\n"),
            (f"{board_dir}/kernel", kernel),
            (f"{board_dir}/root", b"UBI#rootfs-data"),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(blob)
            tar.addfile(info, io.BytesIO(blob))
    return buf.getvalue() + b'{"metadata":{"supported_devices":["zyxel_test"]}}\n'


class TestRepackSysupgrade:
    def test_only_the_380_header_bytes_change(self) -> None:
        source = sysupgrade_tar("sysupgrade-zyxel_test", b"LTE5398-M904", 0x05030908)
        new_header = zytrx_header(b"uimage-payload", b"LTE5388-M804", 0x05030808, b"OpenWrt-r1")
        out = repack.repack(source, new_header)
        assert len(out) == len(source)
        diff = [i for i, (a, b) in enumerate(zip(source, out, strict=True)) if a != b]
        kernel_off = repack.tar_members(source)[1][1]
        assert diff and min(diff) >= kernel_off and max(diff) < kernel_off + zyfw_unpack.ZYTRX_LEN
        assert out[-40:] == source[-40:]  # appended metadata untouched
        assert out.endswith(b'{"supported_devices":["zyxel_test"]}}\n')

    def test_rejects_bad_header_and_missing_kernel(self) -> None:
        source = sysupgrade_tar("sysupgrade-zyxel_test", b"LTE5398-M904", 0x05030908)
        good = zytrx_header(b"x", b"LTE5388-M804", 0x05030808, b"v")
        with pytest.raises(ValueError, match="380-byte"):
            repack.repack(source, good[:100])
        with pytest.raises(ValueError, match="exactly one kernel"):
            repack.repack(b"not a tar at all" + bytes(1024), good)
