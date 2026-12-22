#!/usr/bin/env python3
"""Differential static test for the NR7302 ZIP-FOTA container (no hardware, no OEM image).

Two independent implementations of the same recipe must agree:

* Python side: this file. It follows the member list, the manifest layout (as
  far as the tooling shows it) and the two CRC writes of
  davidohne/Zyxel_NR7302 ``firmware/rebuild_firmware.sh``:
  an HDR1 ``sdxlemur-boot.img`` (CRC-32s in the raw-register convention at 0x0C
  and 0x174), a ``fotaconfig.xml`` manifest with true MD5 values, six members
  packed as a ZIP.
* Rust side: conwrt's ``zip_fota`` module, through the CLI (``analyze image``
  and ``zycast validate --profile nr7302``).

Two variants are built and checked: DEFLATED members (what the tooling writes;
conwrt is structural-only there by design) and STORED members (conwrt
deep-verifies the nested HDR1 header). Every value both sides can see must
match: the member names, sizes and CRC-32s, the boot image's model id.

What this is NOT: the tooling keeps the OEM image's header and rewrites only
its two CRCs; it never builds one. The header here is synthesized, and its
identity strings (board, chip, version) are stand-ins, not evidence. The
output is not a flashable image.

Usage:
    python3 scripts/nr7302_container.py [--conwrt PATH] [--out DIR]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PROFILE = "nr7302"
BOOT_MEMBER = "sdxlemur-boot.img"
MANIFEST_MEMBER = "fotaconfig.xml"

HDR1_MAGIC = b"HDR1"
H = 0x17C  # the 380-byte header
OFF_MODEL_ID = 0x11C
OFF_CHIP_ID = 260
OFF_BOARD_ID = 268
OFF_SW_VERSION = 296
MODEL_ID = 0x07030002  # bytes 07 03 00 02
# The tooling's own expectation, as its read_model_id() packs the four bytes.
EXPECTED_MODEL_ID = 0x7302

# A gate line of `conwrt zycast validate`: "[PASS] image-header   …".
GATE_LINE = re.compile(r"^\[(PASS|WARN|FAIL)\] +([a-z][a-z-]*) +(.*\S)\s*$")


def raw_register(data: bytes) -> int:
    """The zytrx CRC convention: the CRC-32 register without the final
    inversion: ``zlib.crc32(x) ^ 0xFFFFFFFF``, as the tooling stores it."""
    return zlib.crc32(data) & 0xFFFFFFFF ^ 0xFFFFFFFF


def build_hdr1_boot(modelid: int = MODEL_ID) -> bytes:
    """A synthetic HDR1 boot image with the tooling's two CRC writes
    (its ``patch_hdr1_preserve``)."""
    payload = b"SDX65 synthetic boot payload " * 6
    img = bytearray(H + len(payload))
    img[0:4] = HDR1_MAGIC
    # model id: the four bytes at 0x11C that the tooling nibble-packs
    # (07 03 00 02 give its EXPECTED_MODEL_ID, 0x7302)
    img[OFF_MODEL_ID : OFF_MODEL_ID + 4] = modelid.to_bytes(4, "big")
    # identity strings: stand-ins at the zytrx family offsets
    img[OFF_CHIP_ID : OFF_CHIP_ID + 6] = b"SDX65\x00"
    img[OFF_BOARD_ID : OFF_BOARD_ID + 7] = b"NR7302\x00"
    img[OFF_SW_VERSION : OFF_SW_VERSION + 16] = b"1.00(ACHA.4)b5\x00\x00"
    img[H:] = payload
    img[0x0C:0x10] = struct.pack("<I", zlib.crc32(bytes(img[H:])) & 0xFFFFFFFF ^ 0xFFFFFFFF)
    img[0x174:0x178] = b"\x00" * 4
    img[0x174:0x178] = struct.pack("<I", zlib.crc32(bytes(img[:H])) & 0xFFFFFFFF ^ 0xFFFFFFFF)
    return bytes(img)


def manifest(members: dict[str, bytes]) -> bytes:
    """``fotaconfig.xml``: one ``<partition>`` per partition image, each with
    the MD5 of the member it names, serialized the way the tooling serializes
    it (``ET.tostring(root, encoding="utf-8", xml_declaration=True)``). The
    ``<fota>`` root and the one-entry-per-member layout are this script's
    choice: the tooling rewrites an OEM manifest and shows neither."""
    root = ET.Element("fota")
    for name, data in members.items():
        part = ET.SubElement(root, "partition")
        ET.SubElement(part, "image").text = name
        ET.SubElement(part, "newmd5").text = hashlib.md5(data).hexdigest()
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def build_zip(path: Path, stored: bool) -> dict[str, bytes]:
    """The tooling's member list, in its order; returns the members."""
    members = {
        "oemapp.ubi": b"synthetic oemapp data " * 4,
        "sdxlemur-sysfs.ubi": b"synthetic sysfs data " * 4,
        BOOT_MEMBER: build_hdr1_boot(),
        "NON-HLOS.ubi": b"synthetic nonhlos data " * 4,
        "multifota.bin": b"synthetic fota data " * 4,
    }
    members[MANIFEST_MEMBER] = manifest(members)
    compression = zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED
    with zipfile.ZipFile(path, "w", compression) as z:
        for name, data in members.items():
            z.writestr(name, data)
    return members


def validate_python(path: Path) -> dict[str, object]:
    """Independent deep validation: what the tooling's validator should have
    done (its own CRC comparison forgets the final inversion, hence the two
    'normal' warnings its guide mentions)."""
    zf = zipfile.ZipFile(path)
    assert zf.testzip() is None, "ZIP member CRC failure"
    xml = zf.read(MANIFEST_MEMBER)
    entries = re.findall(rb"<image>([^<]+)</image><newmd5>([^<]+)</newmd5>", xml)
    # the manifest lists the five partition images (it cannot carry its own
    # MD5: the tooling regenerates it last)
    assert len(entries) == 5, f"manifest lists {len(entries)} partitions, expected 5"
    for name, md5 in entries:
        assert hashlib.md5(zf.read(name.decode())).hexdigest() == md5.decode(), f"MD5 mismatch: {name}"

    boot = zf.read(BOOT_MEMBER)
    assert boot[:4] == HDR1_MAGIC, "boot image magic"
    assert struct.unpack_from("<I", boot, 0x0C)[0] == raw_register(boot[H:]), "HDR1 crc32_p (raw register)"
    hdr = bytearray(boot[:H])
    hdr[0x174:0x178] = b"\x00" * 4
    assert struct.unpack_from("<I", boot, 0x174)[0] == raw_register(bytes(hdr)), "HDR1 crc32_h (raw register)"
    b = boot[OFF_MODEL_ID : OFF_MODEL_ID + 4]
    assert b == bytes([0x07, 0x03, 0x00, 0x02]), f"modelid bytes {b.hex()}"
    nibble = (b[0] << 12) | (b[1] << 8) | (b[2] << 4) | b[3]
    assert nibble == EXPECTED_MODEL_ID, "nibble-packed model id"
    be = int.from_bytes(b, "big")
    assert be == MODEL_ID, "BE model id"
    seen = {name: (zf.getinfo(name).file_size, zf.getinfo(name).CRC) for name in zf.namelist()}
    print(
        f"[python] {path.name}: {len(seen)} members, MD5 manifest OK, "
        f"HDR1 CRCs OK (raw register), modelid {be:#010x} "
        f"(nibble {nibble:#06x}, bytes {b.hex(' ')})"
    )
    return {"model_id": be, "members": seen}


def default_conwrt() -> Path:
    """The conwrt binary: $CONWRT_BIN, else cargo's effective target directory
    (a global cargo config can redirect it away from ./target, #432)."""
    env = os.environ.get("CONWRT_BIN")
    if env:
        return Path(env)
    target = REPO / "target"
    cargo = shutil.which("cargo")
    if cargo:
        proc = subprocess.run(
            [cargo, "metadata", "--format-version", "1", "--no-deps"],
            cwd=REPO, capture_output=True, text=True, timeout=60,
        )
        if proc.returncode == 0:
            try:
                target = Path(json.loads(proc.stdout)["target_directory"])
            except (json.JSONDecodeError, KeyError):
                pass
    return target / "debug" / "conwrt"


def conwrt(bin_: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(bin_), *args], capture_output=True, text=True, timeout=120)


def gate_lines(out: str) -> dict[str, tuple[str, str]]:
    """``validate`` output as {gate: (status, text)}."""
    gates: dict[str, tuple[str, str]] = {}
    for line in out.splitlines():
        m = GATE_LINE.match(line)
        if m:
            gates[m.group(2)] = (m.group(1), m.group(3))
    return gates


def cross_check_rust(bin_: Path, path: Path, stored: bool, expect: dict[str, object]) -> None:
    method = "stored" if stored else "deflated"
    analyzed = conwrt(bin_, "analyze", "image", str(path))
    assert analyzed.returncode == 0, f"analyze image {path.name}: {analyzed.stderr}"
    out = analyzed.stdout
    print(f"[rust]   {path.name}:")
    for line in out.splitlines():
        if line.startswith(("format", "member", "boot image", "model id", "manifest")):
            print("        " + line)
    assert "NR7302 ZIP-FOTA container" in out, "container kind"
    members = expect["members"]
    assert isinstance(members, dict)
    assert f", {len(members)} members" in out, "member count"
    for name, (size, crc) in members.items():
        assert f"{name} ({size} bytes, {method}, crc32 {crc:08x})" in out, f"member line: {name}"

    model_id = expect["model_id"]
    assert isinstance(model_id, int)
    if stored:
        assert "HDR1 header verified (both CRCs)" in out, "deep boot verification"
        assert f"{model_id:#010x}" in out, "nested model id"
        assert "all <image> entries name a member" in out, "manifest check"
    else:
        assert "compressed" in out and "structural" in out, "structural-only path"
        assert "not deep-checked" in out, "manifest not deep-checked"

    # without the override the model-id gate refuses the image
    plain = conwrt(bin_, "zycast", "validate", "--profile", PROFILE, str(path))
    assert plain.returncode != 0, "validate without --allow-unknown-model must refuse"
    gates = gate_lines(plain.stdout + plain.stderr)
    assert gates["model-id"][0] == "FAIL", gates.get("model-id")

    ok = conwrt(bin_, "zycast", "validate", "--profile", PROFILE, "--allow-unknown-model", str(path))
    assert ok.returncode == 0, f"validate with --allow-unknown-model: {ok.stderr}"
    print("        gates:")
    all_out = ok.stdout + ok.stderr
    gates = gate_lines(all_out)
    # the `profile` gate's line is its whole source list: too long to echo here
    for name, (status, text) in gates.items():
        if name != "profile":
            print(f"        [{status}] {name:<13} {text}")
    # #1314: the honest summary line — "all gates passed" when nothing
    # warned, "no gate failed (N warnings: ...)" when gates warned (the
    # built container's image-header gate is a documented WARN).
    assert (
        "OK: all gates passed" in all_out or "OK: no gate failed" in all_out
    ), "safety gates"
    status, text = gates["image-header"]
    assert "ZIP-FOTA container" in text, text
    if stored:
        # the stored container: the header is verified, so the gate passes
        assert status == "PASS", text
        assert "6 members" in text and "HDR1 header verified (both CRCs)" in text, text
        assert "every <image> name in the manifest is a member" in text, text
    else:
        # the tooling's DEFLATED container: the header cannot be read, so the
        # gate must WARN, never silently pass
        assert status == "WARN", text
        assert "compressed" in text and "structural check only" in text, text
    assert gates["model-id"][0] == "WARN", gates["model-id"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--conwrt", type=Path, default=None, help="conwrt binary (default: cargo's debug build)")
    parser.add_argument("--out", type=Path, default=None, help="output directory (default: a new temporary one)")
    args = parser.parse_args(argv)

    bin_ = args.conwrt or default_conwrt()
    if not bin_.exists():
        print(f"{bin_} missing: run cargo build -p conwrt-cli first, or pass --conwrt", file=sys.stderr)
        return 2
    out_dir = args.out or Path(tempfile.mkdtemp(prefix="nr7302-synthetic-"))
    out_dir.mkdir(parents=True, exist_ok=True)

    print("=== building synthetic NR7302 images to the field tooling's recipe ===")
    work: dict[str, tuple[Path, bool, dict[str, bytes]]] = {}
    for stored, name in ((False, "synthetic_100ACHA4b5_F0.bin"), (True, "synthetic_100ACHA4b5_F0_stored.bin")):
        path = out_dir / name
        work[name] = (path, stored, build_zip(path, stored))
        print(f"[build]  {path} ({path.stat().st_size} bytes)")

    print("=== python-side deep validation (independent implementation) ===")
    expect: dict[str, dict[str, object]] = {}
    for name, (path, _stored, _members) in work.items():
        expect[name] = validate_python(path)

    print("=== rust-side cross-check via the conwrt CLI ===")
    for name, (path, stored, _members) in work.items():
        cross_check_rust(bin_, path, stored, expect[name])

    # the boot image the two sides saw must be identical bytes
    stored_path = next(p for (p, stored, _m) in work.values() if stored)
    assert zipfile.ZipFile(stored_path).read(BOOT_MEMBER) == build_hdr1_boot(), "deterministic boot image"

    print("=== differential result: python and rust agree on every shared value ===")
    model_id = expect[next(iter(expect))]["model_id"]
    assert isinstance(model_id, int)
    print(
        f"model id {model_id:#010x}, 6 members, HDR1 header 380 bytes, "
        "CRC convention raw-register: the recipe's member list and CRC writes reproduced"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
