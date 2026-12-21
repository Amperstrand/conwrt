"""Differential pin for the NR7302 ZIP-FOTA container: Python recipe vs the Rust binary.

``scripts/nr7302_container.py`` builds two synthetic containers to the field
tooling's recipe (the DEFLATED shape it writes, and a STORED one) and checks
that its own implementation and conwrt's ``zip_fota`` module agree on every
value both can see. These tests run that harness against a freshly built
binary, and prove the Python side can fail (a positive control, so agreement
is evidence and not two vacuous checks).
"""
from __future__ import annotations

import hashlib
import shutil
import struct
import subprocess
import sys
import zipfile
import zlib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import nr7302_container as container  # noqa: E402


@pytest.fixture(scope="session")
def conwrt_bin() -> Path:
    cargo = shutil.which("cargo")
    if cargo is None:
        pytest.skip("cargo toolchain not available for the Rust parity binary")
    # The #432 hazard class: resolve the target directory through cargo
    # metadata, never a hardcoded ./target guess.
    from test_parity_rust_plan import _require_built, _resolve_target_dir

    bin_path = _resolve_target_dir(cargo, REPO) / "debug" / "conwrt"
    # Always build (incremental): an existence check would test a stale
    # binary and false-pass Rust-side drift.
    build = subprocess.run(
        [cargo, "build", "-q", "-p", "conwrt-cli", "--bin", "conwrt"],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    if build.returncode != 0:
        pytest.fail(f"conwrt build failed (exit {build.returncode}):\n{build.stderr.strip()}")
    _require_built(cargo, bin_path, REPO)
    return bin_path


@pytest.fixture
def stored_container(tmp_path: Path) -> Path:
    path = tmp_path / "synthetic_100ACHA4b5_F0_stored.bin"
    container.build_zip(path, stored=True)
    return path


def test_python_and_rust_agree(conwrt_bin: Path, tmp_path: Path) -> None:
    rc = container.main(["--conwrt", str(conwrt_bin), "--out", str(tmp_path / "out")])
    assert rc == 0


def test_recipe_puts_each_field_where_the_tooling_expects_it() -> None:
    boot = container.build_hdr1_boot()
    assert boot[:4] == b"HDR1"
    assert len(boot) > container.H
    # model id: big-endian BCD at 0x11C, which the tooling reads nibble-packed
    assert boot[0x11C:0x120] == bytes([0x07, 0x03, 0x00, 0x02])
    # both CRC-32s little-endian, in the raw-register convention
    assert struct.unpack_from("<I", boot, 0x0C)[0] == container.raw_register(boot[container.H :])
    zeroed = bytearray(boot[: container.H])
    zeroed[0x174:0x178] = b"\x00" * 4
    assert struct.unpack_from("<I", boot, 0x174)[0] == container.raw_register(bytes(zeroed))
    # the CRC convention is pinned on its own, against a published vector: a
    # convention wrong on both sides of the differential would else agree
    assert zlib.crc32(b"123456789") == 0xCBF43926
    assert container.raw_register(b"123456789") == 0x340BC6D9
    # the manifest is serialized with the tooling's own call
    xml = container.manifest({"oemapp.ubi": b"x"})
    assert xml.startswith(b"<?xml version='1.0' encoding='utf-8'?>\n<fota><partition><image>oemapp.ubi</image>")
    assert f"<newmd5>{hashlib.md5(b'x').hexdigest()}</newmd5>".encode() in xml


def repack_stored(path: Path, members: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as out:
        for name, data in members.items():
            out.writestr(name, data)


def test_python_validator_refuses_a_boot_image_whose_crcs_no_longer_match(
    stored_container: Path,
) -> None:
    """Positive control: the HDR1 CRC check has teeth on its own.

    One payload byte of the boot image is flipped and everything derived
    from it is made consistent again (the ZIP member CRC, the manifest's
    MD5), so only the header's image CRC-32 is left wrong. The validator
    must fail there, by name."""
    source = zipfile.ZipFile(stored_container)
    order = source.namelist()
    members = {name: source.read(name) for name in order if name != container.MANIFEST_MEMBER}
    boot = members[container.BOOT_MEMBER]
    members[container.BOOT_MEMBER] = boot[:-1] + bytes([boot[-1] ^ 0xFF])
    members[container.MANIFEST_MEMBER] = container.manifest(members)
    damaged = stored_container.with_name("damaged.bin")
    repack_stored(damaged, {name: members[name] for name in order})

    assert zipfile.ZipFile(damaged).testzip() is None, "control: the ZIP itself is intact"
    with pytest.raises(AssertionError, match="crc32_p"):
        container.validate_python(damaged)


def test_bare_boot_image_is_refused_under_the_nr7302_profile(conwrt_bin: Path, stored_container: Path) -> None:
    """The archive passes; its boot image on its own does not, whatever the
    overrides say."""
    boot = stored_container.with_name("sdxlemur-boot.img")
    boot.write_bytes(zipfile.ZipFile(stored_container).read(container.BOOT_MEMBER))
    proc = subprocess.run(
        [
            str(conwrt_bin),
            "zycast",
            "validate",
            "--profile",
            container.PROFILE,
            "--allow-raw",
            "--allow-unknown-model",
            str(boot),
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode != 0
    assert container.gate_lines(proc.stdout + proc.stderr)["image-header"][0] == "FAIL"
