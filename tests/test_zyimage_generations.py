"""Offline container-generation check for ZyXEL vendor images (scripts/zyimage_generations.py).

The fixtures are built here in the exact shapes of the four public vendor
packages the tool was read off (no vendor binaries in the repo):

* ``hdr0`` + uImage + LZMA — the plain generation (LTE5388-M804, NR7101),
* ``hdr0`` + OpenSSL ``Salted__`` + base64 tail, model id little-endian — the
  NR5101 package,
* ``hdr2`` + bare LZMA — the NR7102 package (656-byte header, little-endian).

Set ``CONWRT_ZY_IMAGES`` to a directory holding the real vendor ``.bin``
files to also run them (they are picked by MD5, so names do not matter).
"""
from __future__ import annotations

import base64
import hashlib
import json
import lzma
import os
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import zyimage_generations as gen  # noqa: E402


def build(
    magic: bytes,
    payload: bytes,
    *,
    board: bytes = b"NR7101",
    model_id_bytes: bytes | None = None,
    chip: bytes = b"MT7621A",
    version: bytes = b"V1.00(TEST.0)C0",
    tail: bytes = b"",
    tail_text_len: int | None = None,
    fw_encrypt: int = 0,
) -> bytes:
    """Assemble a vendor-style image with both CRC fields computed the vendor way.

    ``tail_text_len`` is what the vendor writes at +0x88: the length of the
    base64 text inside the tail. ``None`` leaves the field at 0, the way a
    builder that does not describe its tail would.
    """
    _, len_h, order = gen.GENERATIONS[magic]
    order = ">" if order == "big" else "<"
    rule = gen.model_rule(board.decode())
    model_id_bytes = model_id_bytes or rule.to_bytes(4, "big")
    header = bytearray(len_h)
    header[0:4] = magic
    header[16:24] = b"5.0.0.0\n"
    header[96:96 + len(b"3 6035 122 0\n")] = b"3 6035 122 0\n"
    struct.pack_into(order + "I", header, gen.FW_ENCRYPT_FIELD, fw_encrypt)
    struct.pack_into(order + "I", header, gen.TAIL_TEXT_LEN_FIELD, tail_text_len or 0)
    header[260:268] = chip.ljust(8, b"\0")[:8]
    header[268:284] = board.ljust(16, b"\0")[:16]
    header[284:288] = model_id_bytes
    header[296:296 + len(version)] = version
    struct.pack_into(order + "I", header, gen.KERNEL_CHKSUM_FIELD, 0x12345678)
    body = payload + tail
    struct.pack_into(order + "I", header, 4, len_h)
    struct.pack_into(order + "I", header, 8, len_h + len(body))
    struct.pack_into(order + "I", header, 12, gen.crc32_register(body))
    struct.pack_into(order + "I", header, gen.LEN_P_FIELD, len(payload))
    # the CRC field is still zero here, which is exactly the state it is taken over
    struct.pack_into(order + "I", header, gen.CRC_FIELD, gen.crc32_register(bytes(header)))
    return bytes(header) + body


def uimage(data: bytes) -> bytes:
    header = bytearray(64)
    header[0:4] = gen.UIMAGE_MAGIC
    struct.pack_into(">I", header, 12, len(data))
    struct.pack_into(">II", header, 16, 0x80001000, 0x80001000)
    header[28:32] = bytes([5, 5, 2, 3])  # Linux, MIPS, kernel, LZMA
    header[32:32 + len(b"OpenWrt Linux-3.10")] = b"OpenWrt Linux-3.10"
    struct.pack_into(">I", header, 24, zlib.crc32(data))
    struct.pack_into(">I", header, 4, zlib.crc32(bytes(header)))  # taken last, over the zeroed field: it covers the data CRC
    return bytes(header) + data


def lzma_alone(data: bytes) -> bytes:
    return lzma.compress(data, format=lzma.FORMAT_ALONE, filters=[{"id": lzma.FILTER_LZMA1, "preset": 9}])


def wrapped_base64(raw: bytes, width: int = 64) -> bytes:
    text = base64.b64encode(raw)
    return b"\n".join(text[i : i + width] for i in range(0, len(text), width)) + b"\n"


@pytest.fixture(name="plain")
def fixture_plain() -> bytes:
    return build(gen.MAGIC_HDR0, uimage(lzma_alone(b"KERNEL-CODE" + b"\x00" * 4096)), board=b"LTE5388-M804")


@pytest.fixture(name="encrypted")
def fixture_encrypted() -> bytes:
    payload = b"Salted__" + bytes(range(8)) + b"\x9f" * 300
    text = wrapped_base64(b"\x0a\xec" + b"\x11" * 254)
    tail = bytes([0x0D, 0x66, 0xD4, 0x7D, 0xFF, 0x00]) + text
    return build(
        gen.MAGIC_HDR0,
        payload,
        board=b"NR5101",
        model_id_bytes=b"\x01\x00\x01\x05",
        tail=tail,
        tail_text_len=len(text),
        fw_encrypt=1,
        version=b"V1.00(ABVC.6)C1",
    )


@pytest.fixture(name="nr7103_like")
def fixture_nr7103_like() -> bytes:
    """The NR7103's shape: a 25-byte prefix whose last two bytes are base64 characters."""
    text = wrapped_base64(bytes(range(256)) * 2)
    prefix = bytes([0x8C, 0x76, 0x3E, 0x1C, 0x78, 0x55, 0xCB, 0xAA, 0xBB, 0x4C, 0xAD, 0x01, 0x72, 0x87, 0xF9, 0x70, 0xB0, 0x3E, 0x10, 0xE0, 0xFB, 0x33, 0x21]) + b"xS"
    return build(
        gen.MAGIC_HDR0,
        b"Salted__" + bytes(range(8)) + b"\x9f" * 300,
        board=b"NR7103",
        chip=b"mt6890",
        tail=prefix + text,
        tail_text_len=len(text),
        fw_encrypt=1,
        version=b"V1.00(ACCZ.1)C0",
    )


@pytest.fixture(name="hdr2")
def fixture_hdr2() -> bytes:
    return build(gen.MAGIC_HDR2, lzma_alone(b"KERNEL" + b"\x00" * 8192), board=b"NR7102", chip=b"en7565", version=b"1.00(ABYD.2)C0")


def test_plain_uimage_generation_parses(plain: bytes) -> None:
    info = gen.parse(plain)
    assert info["generation"] == "hdr0-380-be"
    assert (info["crc32_h_ok"], info["crc32_p_ok"], info["length_ok"]) == (True, True, True)
    assert (info["chipid"], info["boardid"], info["version"]) == ("MT7621A", "LTE5388-M804", "V1.00(TEST.0)C0")
    assert info["fw_encrypt"] == 0
    assert info["signature_tail"] is None
    payload = sub(info, "payload")
    assert payload["class"] == "uimage"
    assert (payload["hcrc_ok"], payload["dcrc_ok"], payload["name"]) == (True, True, "OpenWrt Linux-3.10")
    assert sub(info, "model_id") == {
        "raw": "05 03 08 08",
        "be": 0x05030808,
        "le": 0x08080305,
        "nibble_gate_sees": "5388",
        "byte_order_of_rule_value": "be",
    }


def test_encrypted_generation_reports_the_tail_and_the_reversed_model_id(encrypted: bytes) -> None:
    info = gen.parse(encrypted)
    assert (info["crc32_h_ok"], info["crc32_p_ok"]) == (True, True)  # the image CRC covers the tail
    assert info["payload_encrypted"] is True
    assert info["fw_encrypt"] == 1
    assert info["signature_tail"] == {
        "length": 356,
        "prefix_bytes": 6,
        "prefix_hex": "0d 66 d4 7d ff 00",
        "prefix_source": "header +0x88",
        "base64_chars": 344,
        "decoded_bytes": 256,
    }
    mid = sub(info, "model_id")
    assert (mid["le"], mid["be"], mid["nibble_gate_sees"], mid["byte_order_of_rule_value"]) == (0x05010001, 0x01000105, "1015", "le")


def test_hdr2_generation_parses_little_endian(hdr2: bytes) -> None:
    info = gen.parse(hdr2)
    assert info["generation"] == "hdr2-656-le"
    assert (info["len_h"], info["crc32_h_ok"], info["crc32_p_ok"]) == (656, True, True)
    assert (info["chipid"], info["version"]) == ("en7565", "1.00(ABYD.2)C0")
    assert sub(info, "payload")["class"] == "lzma-alone"
    assert sub(info, "model_id")["byte_order_of_rule_value"] == "be"  # the id is big-endian even here


def test_the_header_field_splits_a_prefix_that_ends_in_base64_characters(nr7103_like: bytes) -> None:
    info = gen.parse(nr7103_like)
    assert info["signature_tail"] == {
        "length": 720,
        "prefix_bytes": 25,
        "prefix_hex": "8c 76 3e 1c 78 55 cb aa bb 4c ad 01 72 87 f9 70 b0 3e 10 e0 fb 33 21 78 53",
        "prefix_source": "header +0x88",
        "base64_chars": 684,
        "decoded_bytes": 512,
    }


def test_without_the_header_field_the_prefix_is_only_guessed(encrypted: bytes, nr7103_like: bytes) -> None:
    def strip_field(image: bytes) -> bytes:
        """Zero the +0x88 field and take the header CRC again, the vendor way."""
        header = bytearray(image[: gen.GENERATIONS[image[:4]][1]])
        struct.pack_into(">I", header, gen.TAIL_TEXT_LEN_FIELD, 0)
        struct.pack_into(">I", header, gen.CRC_FIELD, 0)
        struct.pack_into(">I", header, gen.CRC_FIELD, gen.crc32_register(bytes(header)))
        return bytes(header) + image[len(header) :]

    # a prefix of non-base64 bytes is still found
    tail = sub(gen.parse(strip_field(encrypted)), "signature_tail")
    assert (tail["prefix_bytes"], tail["prefix_source"], tail["decoded_bytes"]) == (6, "guessed from character classes", 256)
    # the NR7103's last two prefix bytes are base64 characters: the guess swallows them
    tail = sub(gen.parse(strip_field(nr7103_like)), "signature_tail")
    assert (tail["prefix_bytes"], tail["prefix_source"], tail["base64_chars"], tail["decoded_bytes"]) == (23, "guessed from character classes", 686, None)


@pytest.mark.parametrize("offset", ["payload", "tail"])
def test_a_flipped_byte_fails_the_image_crc(encrypted: bytes, offset: str) -> None:
    data = bytearray(encrypted)
    pos = 380 + 50 if offset == "payload" else len(data) - 10
    data[pos] ^= 0x01
    info = gen.parse(bytes(data))
    assert (info["crc32_h_ok"], info["crc32_p_ok"]) == (True, False)


def test_a_flipped_header_byte_fails_the_header_crc(plain: bytes) -> None:
    data = bytearray(plain)
    data[300] ^= 0x01  # inside the version string
    info = gen.parse(bytes(data))
    assert (info["crc32_h_ok"], info["crc32_p_ok"]) == (False, True)


@pytest.mark.parametrize(
    ("blob", "message"),
    [
        (b"HDR0" + b"\0" * 400, "byte-swapped magic"),
        (b"4RDH" + b"\0" * 400, "bootloader image"),
        (b"HDR4" + b"\0" * 400, "bootloader image"),
        (b"\x27\x05\x19\x56" + b"\0" * 400, "unknown magic"),
        (b"0RDH" + b"\0" * 100, "truncated"),
    ],
)
def test_refused_magics_say_why(blob: bytes, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        gen.parse(blob)


def test_corrupt_uimage_crcs_are_reported_not_hidden() -> None:
    payload = bytearray(uimage(b"KERNEL" + b"\x00" * 64))
    payload[100] ^= 0xFF
    info = gen.parse(build(gen.MAGIC_HDR0, bytes(payload)))
    assert info["crc32_p_ok"] is True  # the outer CRC was rebuilt over the broken payload
    payload = sub(info, "payload")
    assert (payload["hcrc_ok"], payload["dcrc_ok"]) == (True, False)


@pytest.mark.parametrize(
    ("model", "expected"),
    [
        ("NR7101", 0x07010001),
        ("NR5101", 0x05010001),
        ("NR7102", 0x07010002),
        ("NR7103", 0x07010003),
        ("LTE5388-M804", 0x05030808),
        ("LTE5398-M904", 0x05030908),
        ("LTE3301-PLUS", 0x03030001),
        ("LTE7490-M904", 0x07040900),
        ("LTE7480-M804", 0x07040800),  # the rule's value; its vendor package carries another one
        ("EX5601-T0", 0x05060001),  # a prediction: no artifact has been read
        ("WSM20", None),
        ("DX5401-B1", 0x05040001),  # a prediction as well
    ],
)
def test_model_id_rule(model: str, expected: int | None) -> None:
    assert gen.model_rule(model) == expected
    measured = gen.MEASURED.get(model)
    if measured is not None:
        assert measured[0] == expected, f"{model}: MEASURED table disagrees with the rule"


def test_a_prediction_is_never_reported_as_measured() -> None:
    # No artifact has been read for the EX5601-T0, so the rule's value is a
    # prediction and the command says so. (The LTE7480-M804's own value was
    # once listed as measured, sourced to a profile that holds no model id.)
    model = "EX5601-T0"
    assert model not in gen.MEASURED and model not in gen.EXCEPTIONS
    out = run_cli("model-id", model)
    assert out.returncode == 0
    assert b"0x05060001" in out.stdout and b"PREDICTION" in out.stdout
    assert b"measured" not in out.stdout


def test_a_package_that_breaks_the_rule_is_reported_as_such() -> None:
    # The LTE7480-M804's vendor package carries 0x07040801 where the rule
    # gives 0x07040800. The package is the fact; the rule stays as it is.
    value, source = gen.EXCEPTIONS["LTE7480-M804"]
    assert value == 0x07040801 and value != gen.model_rule("LTE7480-M804")
    assert "V1.00(ABRA.9)C0" in source
    assert "LTE7480-M804" not in gen.MEASURED
    out = run_cli("model-id", "LTE7480-M804")
    assert out.returncode == 0
    assert b"0x07040800" in out.stdout and b"0x07040801" in out.stdout
    assert b"RULE BROKEN" in out.stdout
    assert b"PREDICTION" not in out.stdout and b"measured" not in out.stdout


def test_measured_table_only_names_rule_consistent_models() -> None:
    for model, (value, source) in gen.MEASURED.items():
        assert value == gen.model_rule(model), model
        assert source


def sub(info: dict[str, object], key: str) -> dict[str, object]:
    """Narrow a nested report to a dict (pyright cannot see the shapes)."""
    value = info[key]
    assert isinstance(value, dict), key
    return value


def run_cli(*args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run([sys.executable, str(Path(gen.__file__)), *args], capture_output=True, check=False)


def test_cli_exit_codes_and_json(tmp_path: Path, plain: bytes, encrypted: bytes) -> None:
    good, bad, junk = tmp_path / "good.bin", tmp_path / "bad.bin", tmp_path / "junk.bin"
    good.write_bytes(plain)
    broken = bytearray(encrypted)
    broken[400] ^= 0x01
    bad.write_bytes(bytes(broken))
    junk.write_bytes(b"HDR0" + b"\0" * 400)

    out = run_cli("parse", str(good), "--json")
    assert out.returncode == 0, out.stderr
    report = json.loads(out.stdout)
    assert (report["generation"], report["md5"]) == ("hdr0-380-be", hashlib.md5(plain).hexdigest())

    out = run_cli("parse", str(bad))
    assert out.returncode == 1
    assert b"MISMATCH" in out.stdout

    out = run_cli("parse", str(junk))
    assert (out.returncode, b"byte-swapped" in out.stderr) == (1, True)

    assert run_cli("parse", str(good), "--xml").returncode == 2
    assert run_cli().returncode == 2

    out = run_cli("model-id", "NR7102", "WSM20")
    assert (out.returncode, b"PREDICTION" not in out.stdout) == (0, True)
    assert b"0x07010002" in out.stdout and b"outside the rule" in out.stdout
    assert b"PREDICTION" in run_cli("model-id", "NR7301").stdout


REAL_IMAGES = {
    # md5: (generation, board, version, chip, fw_encrypt, payload class, model-id byte order,
    #       tail length, prefix bytes, bytes the base64 decodes to)
    "78a2a82d03ed31e49f8b26cde9c1cfda": ("hdr0-380-be", "NR5101", "V1.00(ABVC.6)C1", "MT7621A", 1, "encrypted", "le", 370, 20, 256),
    "181854aa26948eb96e764817843ec2b1": ("hdr0-380-be", "LTE5388-M804", "V1.00(ABSQ.4)C0", "MT7621A", 0, "uimage", "be", 0, 0, None),
    "596ef2320bba4b0452c497368512830a": ("hdr2-656-le", "NR7102", "1.00(ABYD.2)C0", "en7565", 0, "lzma-alone", "be", 0, 0, None),
    "155cdb07d95bf3b634c8a559274be3b0": ("hdr0-380-be", "NR7103", "V1.00(ACCZ.1)C0", "mt6890", 1, "encrypted", "be", 720, 25, 512),
    "d8507cbf0561fb72a092d68b99e8c657": ("hdr0-380-be", "LTE5398-M904", "V1.00(ABQV.6)C0", "MT7621A", 0, "uimage", "be", 0, 0, None),
    "95667764de328a80c5f05aa7014bacec": ("hdr0-380-be", "LTE7490-M904", "1.00(ABQY.7)C0", "MT7621A", 0, "uimage", "be", 0, 0, None),
    "91e5052a8e490740e8d97bc63e7a6845": ("hdr0-380-be", "LTE7480-M804", "1.00(ABRA.9)C0", "MT7621A", 0, "uimage", "neither", 0, 0, None),
    "d5820b3699bd8ae1767ee12aa7ad382c": ("hdr0-380-be", "LTE3301-PLUS", "V1.00(ABQU.9)C0", "MT7621A", 0, "uimage", "be", 0, 0, None),
    "9190e41ef1a4cf584cbd24c0c0bd66de": ("hdr0-380-be", "NR7101", "1.00(ABUV.11)C0", "MT7621A", 0, "uimage", "be", 0, 0, None),
    "80524f7ae4a021b1b292fb53c90ad1ed": ("hdr0-380-be", "NR7101", "1.00(ABUV.8)C0", "MT7621A", 0, "uimage", "be", 0, 0, None),
}

# Where each recorded package came from: the vendor's public download for nine,
# a private copy for the tenth. To run the test below, fetch the nine, unpack
# each zip, and point CONWRT_ZY_IMAGES at a directory that holds the `.bin`
# files.
REAL_IMAGE_SOURCES = {
    "78a2a82d03ed31e49f8b26cde9c1cfda": "https://download.zyxel.com/NR5101/firmware/NR5101_V1.00(ABVC.6)C1.zip",
    "181854aa26948eb96e764817843ec2b1": "https://download.zyxel.com/LTE5388-M804/firmware/LTE5388-M804_1.00(ABSQ.4)C0.zip",
    "596ef2320bba4b0452c497368512830a": "https://download.zyxel.com/NR7102/firmware/NR7102_V1.00(ABYD.2)C0.zip",
    "155cdb07d95bf3b634c8a559274be3b0": "the campaign's banked copy of the stock package; not found on the vendor's download path",
    "d8507cbf0561fb72a092d68b99e8c657": "https://download.zyxel.com/LTE5398-M904/firmware/LTE5398-M904_V1.00(ABQV.6)C0.zip",
    "95667764de328a80c5f05aa7014bacec": "https://download.zyxel.com/LTE7490-M904/firmware/LTE7490-M904_V1.00(ABQY.7)C0.zip",
    "91e5052a8e490740e8d97bc63e7a6845": "https://download.zyxel.com/LTE7480-M804/firmware/LTE7480-M804_V1.00(ABRA.9)C0.zip",
    "d5820b3699bd8ae1767ee12aa7ad382c": "https://download.zyxel.com/LTE3301-PLUS/firmware/LTE3301-PLUS_V1.00(ABQU.9)C0.zip",
    "9190e41ef1a4cf584cbd24c0c0bd66de": "https://download.zyxel.com/NR7101/firmware/NR7101_V1.00(ABUV.11)C0.zip",
    "80524f7ae4a021b1b292fb53c90ad1ed": "https://download.zyxel.com/NR7101/firmware/NR7101_V1.00(ABUV.8)C0.zip",
}


def test_every_recorded_package_says_where_it_comes_from() -> None:
    assert set(REAL_IMAGE_SOURCES) == set(REAL_IMAGES)
    for digest, source in REAL_IMAGE_SOURCES.items():
        assert source.startswith("https://download.zyxel.com/") or "banked copy" in source, digest


@pytest.mark.skipif(
    not os.environ.get("CONWRT_ZY_IMAGES"),
    reason="set CONWRT_ZY_IMAGES to a directory of the recorded vendor .bin files (REAL_IMAGE_SOURCES says where each comes from)",
)
def test_real_vendor_images_match_the_recorded_facts() -> None:
    directory = Path(os.environ["CONWRT_ZY_IMAGES"])
    found: dict[str, Path] = {}
    for path in sorted(directory.rglob("*.bin")):
        digest = hashlib.md5(path.read_bytes()).hexdigest()
        if digest in REAL_IMAGES:
            found[digest] = path
    missing = sorted(set(REAL_IMAGES) - set(found))
    assert not missing, "not found under {}: {}".format(
        directory, "; ".join(f"{digest[:8]} ({REAL_IMAGE_SOURCES[digest]})" for digest in missing)
    )
    for digest, path in found.items():
        info = gen.parse(path.read_bytes())
        generation, board, version, chip, enc, payload_class, order, tail, prefix, decoded = REAL_IMAGES[digest]
        assert info["md5"] == digest
        assert (info["crc32_h_ok"], info["crc32_p_ok"], info["length_ok"]) == (True, True, True), path
        assert (info["generation"], info["boardid"], info["version"], info["chipid"]) == (generation, board, version, chip), path
        payload = sub(info, "payload")
        assert (info["fw_encrypt"], payload["class"]) == (enc, payload_class), path
        assert sub(info, "model_id")["byte_order_of_rule_value"] == order, path
        block = sub(info, "signature_tail") if info["signature_tail"] is not None else {}
        assert (block.get("length", 0), block.get("prefix_bytes", 0), block.get("decoded_bytes")) == (tail, prefix, decoded), path
        if payload_class == "uimage":
            assert (payload["hcrc_ok"], payload["dcrc_ok"]) == (True, True), path
