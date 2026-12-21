#!/usr/bin/env python3
"""Identify the container generation of a ZyXEL vendor firmware image, offline.

ZyXEL ships firmware in generations that look alike and are not. The header
layout below was read off four public vendor packages on 2026-12-20 (NR5101
V1.00(ABVC.6)C1, LTE5388-M804 1.00(ABSQ.4)C0, NR7102 V1.00(ABYD.2)C0, NR7103
V1.00(ACCZ.1)C0) and is pinned by ``tests/test_zyimage_generations.py``:

* on-disk magic ``30 52 44 48`` ("0RDH" in a hex dump): the 0x30524448
  constant stored big-endian — a 380-byte header, every integer big-endian.
  This is the only magic every receiver parsed so far accepts; the ASCII
  "HDR0" form is the byte-swapped one and fails.
* on-disk magic ``48 44 52 32`` ("HDR2"): a 656-byte header, every integer
  little-endian (seen on the EN7565-based NR7102).
* both CRC fields: zlib's CRC-32 with the final XOR undone, i.e. the raw
  register — ``crc32(data) ^ 0xFFFFFFFF``. The header CRC at +0x174 is taken
  over the header with its own field zeroed; the image CRC at +0x0c is taken
  over ``[len_h, len_t)``, which INCLUDES a signature tail when one follows
  the payload.

What differs between generations is the payload, and that is the part a
flash path cares about:

* plain — a classic 64-byte uImage (both CRCs verify) or a bare LZMA-alone
  stream. ``scripts/zyfw_unpack.py`` can take these apart.
* encrypted — an OpenSSL ``Salted__`` blob, flagged by ``fw_encrypt = 1`` at
  +0x84, followed by a block of newline-wrapped base64 that nothing here
  verifies: a short binary prefix, then the text. The header's +0x88 field
  gives the length of that text, line breaks included (0 when nothing follows
  the payload), so the prefix is ``tail length - +0x88``. It decodes to 256
  opaque bytes (RSA-2048 sized) on the NR5101 and to 512 (RSA-4096 sized) on
  the NR7103, whose prefix ends in two bytes that are base64 characters — a
  character-class guess would split that one wrongly.

The model id follows one rule across generations: the last four digits of the
model name, one BCD digit per byte (NR7101 -> 0x07010001). The BYTE ORDER
of the field is not stable — the NR5101 builder stores it reversed (``01 00
01 05``), the others in digit order — and one package breaks the rule itself:
the LTE7480-M804's carries ``07 04 08 01`` where the rule gives ``07 04 08
00``. ``parse`` prints all three readings and says which one matches the
rule; ``model-id`` says ``RULE BROKEN`` for that model.

Nothing here executes vendor code or touches a device.

usage:
  python3 scripts/zyimage_generations.py parse <image.bin> [--json]
  python3 scripts/zyimage_generations.py model-id <MODEL> [<MODEL> ...]

``parse`` exits 0 when both CRCs verify, 1 when they do not or the magic is
unknown, 2 on a wrong invocation. A verified image is authentic as a file; it
says nothing about whether any given device will accept it.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import string
import struct
import sys
import zlib
from pathlib import Path

MAGIC_HDR0 = b"0RDH"  # 0x30524448 stored big-endian: the 380-byte firmware header
MAGIC_HDR2 = b"HDR2"  # 0x32524448 stored little-endian: the 656-byte firmware header
MAGIC_SWAPPED = b"HDR0"  # the HDR0 constant stored little-endian: no receiver reads this
MAGIC_BOOTLOADER = (b"4RDH", b"HDR4")  # bootloader images: never a zycast payload
UIMAGE_MAGIC = b"\x27\x05\x19\x56"
UIMAGE_LEN = 64
SALTED = b"Salted__"
CRC_FIELD = 0x174
LEN_P_FIELD = 80
FW_ENCRYPT_FIELD = 0x84
MODEL_ID_FIELD = 0x11C
KERNEL_CHKSUM_FIELD = 0x16C
TAIL_TEXT_LEN_FIELD = 0x88  # bytes after the payload's binary prefix: the base64 text, line breaks included

# magic -> (generation name, header length, integer byte order)
GENERATIONS: dict[bytes, tuple[str, int, str]] = {
    MAGIC_HDR0: ("hdr0-380-be", 380, "big"),
    MAGIC_HDR2: ("hdr2-656-le", 656, "little"),
}

# Model ids that were READ off an artifact, with what the artifact was. The
# rule's output for any other name is a prediction, and ``model-id`` says so.
MEASURED: dict[str, tuple[int, str]] = {
    "NR7101": (0x07010001, "OpenWrt zytrx.c board table and vendor images V1.00(ABUV.11)C0, V1.00(ABUV.8)C0"),
    "LTE3301-PLUS": (0x03030001, "OpenWrt zytrx.c board table and vendor image V1.00(ABQU.9)C0"),
    "LTE5398-M904": (0x05030908, "OpenWrt zytrx.c board table and vendor image V1.00(ABQV.6)C0"),
    "LTE7490-M904": (0x07040900, "OpenWrt zytrx.c board table and vendor image 1.00(ABQY.7)C0"),
    "NR5101": (0x05010001, "vendor image V1.00(ABVC.6)C1"),
    "LTE5388-M804": (0x05030808, "vendor image 1.00(ABSQ.4)C0"),
    "NR7102": (0x07010002, "vendor image V1.00(ABYD.2)C0"),
    "NR7103": (0x07010003, "vendor image V1.00(ACCZ.1)C0"),
}

# Models whose read artifact carries a model id OTHER than the rule's value.
# The artifact is the fact for that model; the rule stays as it is until a
# second example shows a pattern.
EXCEPTIONS: dict[str, tuple[int, str]] = {
    "LTE7480-M804": (0x07040801, "vendor image V1.00(ABRA.9)C0 (md5 91e5052a8e490740e8d97bc63e7a6845)"),
}


def crc32_register(buf: bytes) -> int:
    """Vendor CRC-32 variant: zlib's CRC with the final XOR undone."""
    return zlib.crc32(buf) ^ 0xFFFFFFFF


def cstr(field: bytes) -> str:
    """Decode a NUL-padded fixed-size string field."""
    return field.split(b"\0", 1)[0].decode(errors="replace")


def model_rule(model: str) -> int | None:
    """Predict the zytrx model id from a model name.

    The four digits of the model number, one decimal digit per byte:
    NR7101 -> 0x07010001, LTE5388-M804 -> 0x05030808 (the hardware suffix is
    not part of it). A name without a four-digit number (WSM20) is outside
    the rule and yields None rather than a guess.
    """
    found = re.search(r"(?<!\d)(\d{4})(?!\d)", model)
    if not found:
        return None
    d0, d1, d2, d3 = (int(c) for c in found.group(1))
    return (d0 << 24) | (d1 << 16) | (d2 << 8) | d3


def model_id_readings(raw: bytes, rule: int | None) -> dict[str, object]:
    """The ways a receiver could read the 4 model-id bytes, and which one matches the rule."""
    be = int.from_bytes(raw, "big")
    le = int.from_bytes(raw, "little")
    nibble = (raw[0] << 12) | (raw[1] << 8) | (raw[2] << 4) | raw[3]  # the NR7101 bootloader gate
    if rule is None:
        stored = "unknown"
    elif be == rule and le == rule:
        stored = "be+le (palindrome)"
    elif be == rule:
        stored = "be"
    elif le == rule:
        stored = "le"
    else:
        stored = "neither"
    return {
        "raw": raw.hex(" "),
        "be": be,
        "le": le,
        "nibble_gate_sees": f"{nibble:04x}",
        "byte_order_of_rule_value": stored,
    }


def _payload_class(payload: bytes) -> dict[str, object]:
    info: dict[str, object] = {"class": "unknown"}
    if payload.startswith(SALTED):
        info["class"] = "encrypted"
        info["detail"] = "OpenSSL enc container; not unpackable without the device key"
    elif payload.startswith(UIMAGE_MAGIC) and len(payload) >= UIMAGE_LEN:
        hcrc, _time, size, load, ep, dcrc = struct.unpack(">6I", payload[4:28])
        header = bytearray(payload[:UIMAGE_LEN])
        header[4:8] = b"\0\0\0\0"
        data = payload[UIMAGE_LEN : UIMAGE_LEN + size]
        hcrc_ok = zlib.crc32(bytes(header)) == hcrc
        dcrc_ok = len(data) == size and zlib.crc32(data) == dcrc
        info.update(
            {
                "class": "uimage",
                "name": cstr(payload[32:64]),
                "os": payload[28],
                "arch": payload[29],
                "type": payload[30],
                "comp": payload[31],
                "size": size,
                "load": f"{load:#x}",
                "ep": f"{ep:#x}",
                "hcrc_ok": hcrc_ok,
                "dcrc_ok": dcrc_ok,
                "data": _lzma_note(payload[UIMAGE_LEN:]),
            }
        )
    else:
        note = _lzma_note(payload)
        if note:
            info.update({"class": "lzma-alone", "detail": note})
    return info


def _lzma_note(stream: bytes) -> str | None:
    """Describe a plausible LZMA-alone header (13 bytes: props, dict size, size)."""
    if len(stream) < 13:
        return None
    props = stream[0]
    lc, rem = props % 9, props // 9
    lp, pb = rem % 5, rem // 5
    dict_size = struct.unpack_from("<I", stream, 1)[0]
    if props >= 225 or dict_size == 0 or dict_size & (dict_size - 1):
        return None
    return f"props {props:#04x} (lc{lc}/lp{lp}/pb{pb}), dictionary {dict_size >> 20} MiB"


def _signature_tail(tail: bytes, text_len: int) -> dict[str, object]:
    """Describe the block that follows an encrypted payload.

    The NR5101 carries a 20-byte binary prefix plus newline-wrapped base64
    that decodes to 256 opaque bytes (RSA-2048 sized, not DER); the NR7103 a
    25-byte prefix and 684 characters that decode to 512. The role of the
    block is undecoded, so only the shape is reported; nothing here verifies
    a signature.

    ``text_len`` is the header's +0x88 field. When it fits the block it is
    exact, which matters because a prefix can end in bytes that are base64
    characters; otherwise the prefix is guessed from character classes.
    """
    alphabet = set(string.ascii_letters + string.digits + "+/=")
    if 0 < text_len <= len(tail):
        prefix = len(tail) - text_len
        source = "header +0x88"
    else:
        junk = [i for i, c in enumerate(tail) if chr(c) not in alphabet and c not in (10, 13)]
        prefix = junk[-1] + 1 if junk else 0
        source = "guessed from character classes"
    compact = bytes(c for c in tail[prefix:] if c not in (10, 13))
    info: dict[str, object] = {
        "length": len(tail),
        "prefix_bytes": prefix,
        "prefix_hex": tail[:prefix].hex(" "),
        "prefix_source": source,
        "base64_chars": len(compact),
        "decoded_bytes": None,
    }
    if len(compact) >= 8 and len(compact) % 4 == 0:
        try:
            info["decoded_bytes"] = len(base64.b64decode(compact, validate=True))
        except (binascii.Error, ValueError):
            pass
    return info


def parse(data: bytes) -> dict[str, object]:
    """Parse and verify one vendor image. Raises ValueError on a magic it refuses."""
    if len(data) >= 4 and data[:4] in MAGIC_BOOTLOADER:
        raise ValueError("bootloader image magic: never a zycast payload")
    if len(data) >= 4 and data[:4] == MAGIC_SWAPPED:
        raise ValueError("byte-swapped magic (ASCII HDR0): not what any receiver reads")
    if len(data) < 4 or data[:4] not in GENERATIONS:
        raise ValueError("not a ZyXEL image: unknown magic")
    generation, len_h, order = GENERATIONS[data[:4]]
    endian = ">" if order == "big" else "<"
    if len(data) < len_h:
        raise ValueError(f"truncated: {len(data)} bytes, header alone is {len_h}")
    def u32(off: int) -> int:
        return struct.unpack_from(endian + "I", data, off)[0]
    len_t = u32(4 + 4)
    len_p = u32(LEN_P_FIELD)
    stored_h = u32(CRC_FIELD)
    header = bytearray(data[:len_h])
    header[CRC_FIELD : CRC_FIELD + 4] = b"\0\0\0\0"
    crc_end = min(len_t, len(data)) if len_t else len(data)
    body = data[len_h:crc_end]
    board_id = cstr(data[268:284])
    rule = model_rule(board_id)
    raw_model_id = data[MODEL_ID_FIELD : MODEL_ID_FIELD + 4]
    be = int.from_bytes(raw_model_id, "big")
    payload = data[len_h : len_h + len_p]
    tail = data[len_h + len_p : crc_end] if len_t > len_h + len_p else b""
    payload_info = _payload_class(payload)
    signature = _signature_tail(tail, u32(TAIL_TEXT_LEN_FIELD)) if tail else None
    return {
        "file_size": len(data),
        "md5": hashlib.md5(data).hexdigest(),
        "generation": generation,
        "len_h": len_h,
        "len_t": len_t,
        "len_p": len_p,
        "length_ok": len_t == len(data),
        "crc32_p_ok": crc32_register(body) == u32(12),
        "crc32_h_ok": crc32_register(bytes(header)) == stored_h,
        "ver": cstr(data[16:48]).strip(),
        "code": cstr(data[96:260]).strip(),
        "fw_encrypt": u32(FW_ENCRYPT_FIELD),
        "chipid": cstr(data[260:268]),
        "boardid": board_id,
        "model_rule": f"{rule:#010x}" if rule is not None else None,
        "model_id": model_id_readings(raw_model_id, rule),
        "version": cstr(data[296:328]),
        "kernel_chksum": f"{u32(KERNEL_CHKSUM_FIELD):#010x}",
        "payload": payload_info,
        "signature_tail": signature,
        "model_id_be": f"{be:#010x}",
        "payload_encrypted": payload_info["class"] == "encrypted",
    }


def _print_report(info: dict[str, object]) -> None:
    ok = {True: "OK", False: "MISMATCH"}
    print(f"generation     : {info['generation']}  ({info['file_size']} bytes)")
    print(f"md5            : {info['md5']}")
    print(f"lengths        : len_h={info['len_h']} len_p={info['len_p']} len_t={info['len_t']}  [{'OK' if info['length_ok'] else 'MISMATCH'}]")
    print(f"crc32_h        : {ok[info['crc32_h_ok']]}   crc32_p: {ok[info['crc32_p_ok']]}")
    print(f"identity       : chip {info['chipid']!r}, board {info['boardid']!r}, version {info['version']!r}")
    mid = info["model_id"]
    assert isinstance(mid, dict)
    print(
        f"model id bytes : {mid['raw']}  -> be {int(mid['be']):#010x} / le {int(mid['le']):#010x} / "
        f"NR7101-style nibble gate {mid['nibble_gate_sees']}"
    )
    print(f"model-id rule  : {info['model_rule'] or 'outside the rule'} for {info['boardid']}   stored as: {mid['byte_order_of_rule_value']}")
    print(f"fw_encrypt     : {info['fw_encrypt']}   kernelChksum: {info['kernel_chksum']}")
    payload = info["payload"]
    assert isinstance(payload, dict)
    line = f"payload        : {payload['class']}"
    if payload["class"] == "uimage":
        line += f" {payload['name']!r}, {payload['size']} bytes, load {payload['load']}, ep {payload['ep']}, hcrc {ok[payload['hcrc_ok']]} / dcrc {ok[payload['dcrc_ok']]}"
    if "detail" in payload:
        line += f" — {payload['detail']}"
    print(line)
    tail = info["signature_tail"]
    if tail is None:
        print("tail after payload: none")
    else:
        assert isinstance(tail, dict)
        line = f"tail after payload: {tail['length']} bytes ({tail['prefix_bytes']}-byte prefix + {tail['base64_chars']} base64 characters"
        if tail["decoded_bytes"]:
            line += f", decodes to {tail['decoded_bytes']} opaque bytes"
        line += f"; prefix {tail['prefix_source']}) — role not decoded"
        print(line)
    if info["payload_encrypted"]:
        print("note           : encrypted package — a receiver that refuses encrypted firmware will refuse this file as shipped")


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[1] == "parse" and len(argv) in (3, 4):
        path = Path(argv[2])
        as_json = len(argv) == 4 and argv[3] == "--json"
        if not as_json and len(argv) == 4:
            print(f"unknown option {argv[3]!r}", file=sys.stderr)
            return 2
        try:
            info = parse(path.read_bytes())
        except (OSError, ValueError) as exc:
            print(f"{path}: {exc}", file=sys.stderr)
            return 1
        if as_json:
            print(json.dumps(info, indent=2, sort_keys=True))
        else:
            _print_report(info)
        return 0 if info["crc32_h_ok"] and info["crc32_p_ok"] else 1
    if len(argv) >= 3 and argv[1] == "model-id":
        for model in argv[2:]:
            rule = model_rule(model)
            if rule is None:
                print(f"{model:<16} outside the rule (no four-digit model number)")
                continue
            line = f"{model:<16} {rule:#010x}  big-endian bytes {rule.to_bytes(4, 'big').hex(' ')}"
            if model in MEASURED and MEASURED[model][0] == rule:
                line += f"  measured: {MEASURED[model][1]}"
            elif model in EXCEPTIONS:
                value, source = EXCEPTIONS[model]
                line += f"  RULE BROKEN: the {source} carries {value:#010x} (bytes {value.to_bytes(4, 'big').hex(' ')})"
            else:
                line += "  PREDICTION from the rule — never read off an image"
            print(line)
        return 0
    print(__doc__.split("usage:")[1].split("``parse``")[0].strip(), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
