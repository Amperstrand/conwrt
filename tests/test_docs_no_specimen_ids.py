"""Specimen identifiers do not belong in this repository's prose.

AGENTS.md, "Specimen Inventory and Network Details Belong in a Private
Project": conwrt is species-level. A full unit MAC, a card's EID or ICCID, or
a provider's subject identifier names one unit. ``docs/redaction.md`` rule 3
says what a MAC becomes: the OUI stays, the tail is ``xx:xx:xx``.

The sweeps (#508 and its audit passes) cleaned the tree by hand, and in the
week after the last audit four documents and one recipe grew identifiers
again, one of them inside a backup directory name. This is the mechanical
version of the sweep, over prose only: every tracked Markdown file and the
model registry. Code and tests are full of synthetic MAC literals and are out
of scope.

What counts:

- six hex pairs separated by colons or hyphens, as one word. A seventh pair in
  front is dropped when it completes a word ("mac-2c-fd-a1-12-f3-19" was a
  backup directory name that carried a full MAC). Longer runs (EUI-64,
  documentation examples) are not MACs;
- ``89`` followed by 17-18 digits (an ICCID) or 30 digits (an EID), unless the
  value is one of the synthetic placeholders listed below;
- 15 digits on their own whose Luhn checksum is valid (an IMEI or IMEISV's
  first half). A 15-digit run that fails the checksum, or that is part of a
  longer run (a hash, a timestamp next to other digits), is not flagged.

A MAC also travels without separators, and none of these shapes was in the
sweep:

- twelve hex digits packed into an interface name by systemd's scheme for
  USB, WLAN and WWAN adapters: ``enx``, ``wlx`` or ``wwx``, followed by the
  address. #1323
  reached master with one, in a test comment. This form is checked in every
  tracked text file, prose or not: the three in the tree when this was
  added were all real addresses, and code and tests hold no synthetic ones;
- a MAC inside an IPv6 literal: as the EUI-64 it becomes (``ff:fe`` in
  the middle, one bit flipped), the interface identifier of a link-local
  or of a SLAAC address; or in the ULA prefix OpenWrt derives from the LAN
  MAC (``fd<b1>:<b2>ff:fe<b3>:<b4><b5>::``, five of the six bytes). The
  sweeps (#508) left two of the first kind in recipes, next to the redacted
  colon form of the same unit. These are checked in prose only, like the
  colon form: code and tests carry 50 of them, most of them observed bench
  units, and deciding which of those are synthetic is the code sweep
  (#1327), not this test.
"""

import bisect
import ipaddress
import random
import re
import socket
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

# Placeholders, and the two addresses that are the same on every unit of
# their model.
MAC_PREFIX_ALLOWLIST = (
    "aa:bb:cc",  # documentation placeholder
    "11:22:33",  # documentation placeholder
    "52:54:00",  # QEMU's default OUI; the tails in the tree are 12:34:56
    "3e:85:be",  # the recovery-mode soft MAC of one D-Link model: model-wide
    "00:aa:bb",  # the recovery-mode address of another D-Link model: model-wide
)
# Synthetic ICCID placeholders written by #644: 89, a test MCC, zeros.
ICCID_SYNTHETIC = frozenset({"89470000000000000000", "89470000000000000001"})

_RUN = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[:-])+[0-9A-Fa-f]{2}(?![0-9A-Fa-f])")
_PAIR = re.compile(r"^[0-9A-Fa-f]{2}$")
_ICCID_OR_EID = re.compile(r"(?<![0-9A-Za-z])89(?:[0-9]{17,18}|[0-9]{30})(?![0-9A-Za-z])")
_DIGITS15 = re.compile(r"(?<![0-9A-Za-z])[0-9]{15}(?![0-9A-Za-z])")
# "enx" (ethernet), "wlx" (WLAN) or "wwx" (WWAN) and twelve hex digits: the
# name systemd gives an adapter from its address. No boundary on the left: a
# colour code or a glued word in front must not hide the address.
_IFNAME_MAC = re.compile(r"(?:en|wl|ww)x([0-9A-Fa-f]{12})(?![0-9A-Fa-f])", re.IGNORECASE)
# An IPv6 literal in running text: hex and colons, two colons at least, so a
# clock time is not a candidate, and not glued to a letter, so a redacted
# tail ("...:00xx") is not read as the address "...:00". It is parsed as an
# address, not read group by group: the parser is exact where a pattern
# shifts on "::", on dropped leading zeros, and on a prefix whose last group
# ends in "ff".
_IPv6_TOKEN = re.compile(r"(?<![0-9A-Fa-f:])[0-9A-Fa-f]*(?::[0-9A-Fa-f]*){2,}(?![0-9A-Za-z])")
# A MAC as an EUI-64 written as byte pairs, the way Wireshark and the RFCs
# write it: dc:ad:be:ff:fe:ef:00:01.
_EUI64_PAIRS = re.compile(
    r"(?<![0-9A-Fa-f:])([0-9A-Fa-f]{2}):([0-9A-Fa-f]{2}):([0-9A-Fa-f]{2}):ff:fe:([0-9A-Fa-f]{2}):"
    r"([0-9A-Fa-f]{2}):([0-9A-Fa-f]{2})(?![0-9A-Fa-f])",
    re.IGNORECASE,
)
# On no unit: the allowlisted OUIs, and 00:00:00, which every placeholder
# uses and no device on the bench came with.
_QUIET = (*MAC_PREFIX_ALLOWLIST, "00:00:00")
# The largest tracked text file is 7 MB; the one file above this is a binary.
_MAX_SCAN_BYTES = 16_000_000
# Test vectors are joined at run time: this file is among the tracked text the
# interface-name scan reads, and a literal of the forbidden form fails it.
_V_MAC = "dead" "beef" "0001"  # de:ad:be:ef:00:01: synthetic, on no allowlist
_V_ENX = "en" "x" + _V_MAC
_V_WLX = "wl" "x" + _V_MAC
_V_EUI = "fe80::dcad:be" "ff:feef:0001"  # the same address as an EUI-64
_V_ULA = "fd" + "dc:ad" "ff:fe" + "be:ef" + "00::/64"  # the planner's ULA prefix for it


def _luhn_ok(digits):
    """Whether ``digits`` (a string) carries a valid Luhn checksum."""
    total = 0
    for i, d in enumerate(reversed(digits)):
        n = int(d)
        if i % 2:
            n = n * 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _imeis(text):
    """IMEI-shaped numbers in ``text``, each with the line it is on."""
    return [
        (text.count("\n", 0, m.start()) + 1, m.group(0))
        for m in _DIGITS15.finditer(text)
        if _luhn_ok(m.group(0))
    ]


def _macs(text):
    """Full MACs in ``text``, each with the line it is on."""
    found = []
    for m in _RUN.finditer(text):
        pairs = re.split("[:-]", m.group(0))
        if not all(_PAIR.match(p) for p in pairs):
            continue
        if len(pairs) == 6:
            candidates = [pairs]
        elif len(pairs) == 7 and text[m.start() - 1 : m.start()].isalpha():
            # "mac-2c-fd-a1-12-f3-19": the first pair only completes the word
            candidates = [pairs[1:]]
        else:
            continue
        for candidate in candidates:
            mac = ":".join(candidate).lower()
            if not mac.startswith(MAC_PREFIX_ALLOWLIST):
                found.append((text.count("\n", 0, m.start()) + 1, mac))
    return found


def _lines(text, position):
    return text.count("\n", 0, position) + 1


def _line_finder(text):
    """Position to 1-based line: one pass over ``text`` on first use, then a search."""
    offsets = []

    def line(position):
        if not offsets:
            offsets.extend(m.end() for m in re.finditer("\n", text))
        return bisect.bisect_right(offsets, position) + 1

    return line


def _spaced(digits):
    """``2cfdA112f319`` as ``2c:fd:a1:12:f3:19``."""
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def _placeholder(mac):
    """Whether ``mac`` is a placeholder in either orientation.

    The universal/local bit of the first byte is flipped on the way into an
    EUI-64 (``de:ad:be`` becomes ``dc:ad:be``), and a hand-written
    documentation address is often left unflipped (``fe80::aabb:ccff:...``
    for aa:bb:cc). Neither orientation of an allowlisted OUI names a unit.
    """
    twin = f"{int(mac[:2], 16) ^ 0x02:02x}" + mac[2:]
    return mac.startswith(_QUIET) or twin.startswith(_QUIET)


def _interface_name_macs(text):
    """MACs packed into an interface name (``enx``, ``wlx``, ``wwx``), each with its line."""
    line = _line_finder(text)
    found = []
    for m in _IFNAME_MAC.finditer(text):
        mac = _spaced(m.group(1).lower())
        if not _placeholder(mac):
            found.append((line(m.start()), mac))
    return found


def _identifier(token):
    """The IPv6 literal ``token`` as sixteen packed bytes, or None.

    A single colon at either end belongs to a label (an unquoted YAML key,
    a ``name:`` list), not to the address.
    """
    if token.endswith(":") and not token.endswith("::"):
        token = token[:-1]
    if token.startswith(":") and not token.startswith("::"):
        token = token[1:]
    try:
        return ipaddress.IPv6Address(token).packed
    except ValueError:
        return None


def _eui64_macs(text):
    """MACs carried inside IPv6 literals in ``text``, each with its line.

    Three shapes, each parsed whole rather than read group by group, so a
    dropped leading zero, a ``::`` and a prefix that ends in ``ff`` cannot
    shift the reading:

    - an interface identifier with ``ff:fe`` in the middle was made from a
      MAC: the identifier without those two bytes, first byte's bit set
      back (``dcad:beff:feef:0001`` is de:ad:be:ef:00:01);
    - a ULA prefix of the form ``fd<b1>:<b2>ff:fe<b3>:<b4><b5>::``, which
      OpenWrt derives from the LAN MAC and this repo's planner writes too:
      five of the six bytes (the sixth reads ``xx``);
    - the first shape as byte pairs (``dc:ad:be:ff:fe:ef:00:01``).
    """
    line = _line_finder(text)
    found = []  # (line, the MAC on the label, bytes the literal carries)
    for m in _IPv6_TOKEN.finditer(text):
        packed = _identifier(m.group(0))
        if packed is None:
            continue
        if packed[11:13] == b"\xff\xfe":
            written = packed[8:11] + packed[13:16]
            found.append((line(m.start()), bytes([written[0] ^ 0x02]) + written[1:], 6))
        if packed[0] == 0xFD and packed[3:5] == b"\xff\xfe":
            label = bytes([packed[1] ^ 0x02, packed[2], packed[5], packed[6], packed[7], 0])
            found.append((line(m.start()), label, 5))
    for m in _EUI64_PAIRS.finditer(text):
        written = bytes(int(h, 16) for h in m.groups())
        found.append((line(m.start()), bytes([written[0] ^ 0x02]) + written[1:], 6))
    return [
        (n, mac[:known].hex(":") + ":xx" * (6 - known))
        for n, mac, known in found
        if not _placeholder(mac.hex(":"))
    ]


def _tracked_text():
    """Every tracked file under the size cap, prose or not, as (name, text).

    Read leniently: a configuration block carved from flash is text between
    its NUL bytes, and strict decoding was dropping it with the binaries.
    """
    out = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=REPO_ROOT,
        capture_output=True,
        check=False,
    )
    if out.returncode != 0:
        pytest.skip("git ls-files is unavailable")
    files = []
    for name in out.stdout.decode().split("\0"):
        if not name:
            continue
        try:
            raw = (REPO_ROOT / name).read_bytes()
        except OSError:
            continue
        if len(raw) <= _MAX_SCAN_BYTES:
            files.append((name, raw.decode("utf-8", errors="replace")))
    assert files, "git ls-files returned nothing readable"
    return files


def _tracked_prose():
    out = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.md", "models/*.json"],
        cwd=REPO_ROOT,
        capture_output=True,
        check=False,
    )
    if out.returncode != 0:
        pytest.skip("git ls-files is unavailable")
    names = [n for n in out.stdout.decode().split("\0") if n]
    assert names, "git ls-files returned nothing"
    return names


def test_no_specimen_identifier_in_tracked_prose():
    violations = []
    for name in _tracked_prose():
        try:
            text = (REPO_ROOT / name).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for line, mac in _macs(text):
            violations.append(f"{name}:{line}: full MAC {mac[:9]}xx:xx:xx")
        for line, mac in _eui64_macs(text):
            violations.append(f"{name}:{line}: IPv6 literal carries a MAC {mac[:9]}xx:xx:xx")
        for m in _ICCID_OR_EID.finditer(text):
            if m.group(0) in ICCID_SYNTHETIC:
                continue
            violations.append(f"{name}:{_lines(text, m.start())}: {len(m.group(0))}-digit 89... number (ICCID or EID)")
        for line, _number in _imeis(text):
            violations.append(f"{name}:{line}: 15-digit number with a valid checksum (IMEI)")
    assert not violations, "\n".join(
        [
            "Specimen identifiers in tracked prose. AGENTS.md keeps them in the private",
            "project; docs/redaction.md rule 3 keeps the OUI and redacts the tail:",
            *violations,
        ]
    )


def test_no_specimen_mac_in_an_interface_name():
    violations = []
    for name, text in _tracked_text():
        for line, mac in _interface_name_macs(text):
            violations.append(f"{name}:{line}: interface name carries a full MAC {mac[:9]}xx:xx:xx")
    assert not violations, "\n".join(
        [
            "A full MAC in an interface name, in a tracked file. AGENTS.md keeps unit",
            "addresses in the private project; docs/redaction.md rule 3 keeps the OUI and",
            "redacts the tail:",
            *violations,
        ]
    )


def test_detector_sees_a_mac_packed_into_an_interface_name():
    # must flag: the form that reached master in #1323, in the shapes a
    # transcript, a config file, a path and a shell assignment give it
    assert _interface_name_macs(f"$ ip route get 1.1.1.1 oif {_V_ENX}\n") == [(1, "de:ad:be:ef:00:01")]
    assert _interface_name_macs(f'  "nic": "enxdeadbe" "xxxxxx",\n  "nic": "{_V_WLX}",') == [
        (2, "de:ad:be:ef:00:01")
    ]
    assert _interface_name_macs(f"backups/x-{_V_ENX}-fw-384/") == [(1, "de:ad:be:ef:00:01")]
    assert _interface_name_macs(f"dev={_V_ENX}") == [(1, "de:ad:be:ef:00:01")]
    assert _interface_name_macs(_V_ENX.upper()) == [(1, "de:ad:be:ef:00:01")]
    # the WWAN spelling, a colour code in front, a word glued to either side
    assert _interface_name_macs("ww" "x" + _V_MAC) == [(1, "de:ad:be:ef:00:01")]
    assert _interface_name_macs(f"\x1b[32m{_V_ENX}\x1b[0m") == [(1, "de:ad:be:ef:00:01")]
    assert _interface_name_macs("nic" + _V_ENX) == [(1, "de:ad:be:ef:00:01")]
    assert _interface_name_macs(_V_ENX + "Port") == [(1, "de:ad:be:ef:00:01")]
    # must stay silent: a redacted tail, a placeholder, a name that carries
    # no MAC, the allowlisted OUIs either way round, an OUI no vendor holds
    # either way round, 11 or 13 hex digits
    for quiet in (
        "enxdeadbe" "xxxxxx",
        "wlxdeadbe" "<tail>",
        "enx<nic>",
        "enx",
        "wlx",
        "wwx",
        "enp2s0",
        "wlan0",
        "wwan0",
        "enxaabbccddeeff",
        "wlx112233445566",
        "enx" + "a8bbccd" "eeff",
        "enx" + "000000" "000000",
        "enx" + "020000" "123456",
        "enx" + "dead" "beef" "000",
        "enx" + "dead" "beef" "00010",
    ):
        assert _interface_name_macs(quiet) == [], quiet


def test_detector_sees_the_mac_inside_a_eui64():
    # must flag, with the universal/local bit flipped back to the label's
    assert _eui64_macs(f"lan8's `{_V_EUI}` answered ping6") == [(1, "de:ad:be:ef:00:01")]
    assert _eui64_macs(f"dbclient root@{_V_EUI.upper()}%switch.1007") == [
        (1, "de:ad:be:ef:00:01")
    ]
    assert _eui64_macs(f"{_V_EUI}: unquoted YAML key") == [(1, "de:ad:be:ef:00:01")]
    assert _eui64_macs(f"link-local:{_V_EUI}") == [(1, "de:ad:be:ef:00:01")]
    # the ULA prefix OpenWrt and this repo's planner derive from the LAN MAC:
    # five of the six bytes
    assert _eui64_macs(f"uci get network.globals.ula_prefix  # {_V_ULA}") == [(1, "de:ad:be:ef:00:xx")]
    # a short group stands for a zero-padded one, and inet_ntop drops leading
    # zeros: byte 3 of 0x0f prints as "fff", of 0x00 as "ff", and a zero
    # first group is swallowed by the "::"
    assert _eui64_macs("ping fe80::11:22" "ff:fe33:4455") == [(1, "02:11:22:33:44:55")]
    assert _eui64_macs("inet6 fe80::dcad:fff:feef:0001/64") == [(1, "de:ad:0f:ef:00:01")]
    assert _eui64_macs("inet6 fe80::dcad:ff:feef:0001/64") == [(1, "de:ad:00:ef:00:01")]
    assert _eui64_macs("inet6 fe80::adff:feef:0001/64") == [(1, "02:00:ad:ef:00:01")]
    assert _eui64_macs("a\nfd12:3456::dcad:be" "ff:feef:0001\n") == [(2, "de:ad:be:ef:00:01")]
    # a prefix whose last group ends in "ff" does not shift the reading
    assert _eui64_macs("fd12:3456:1:ff:fe12:34" "ff:fe56:789a") == [(1, "fc:12:34:56:78:9a")]
    assert _eui64_macs("2001:db8:12" "ff:fe34:dcad:be" "ff:feef:0001") == [(1, "de:ad:be:ef:00:01")]
    # the same identifier as byte pairs
    assert _eui64_macs("EUI-64: dc:ad:be:" "ff:fe:ef:00:01") == [(1, "de:ad:be:ef:00:01")]
    assert _eui64_macs("Extended Address: DC:AD:BE:" "FF:FE:EF:00:01") == [(1, "de:ad:be:ef:00:01")]
    assert _eui64_macs("dc:ad:be:" "ff:fe:ef:00:01: lan7") == [(1, "de:ad:be:ef:00:01")]
    # must stay silent: a redacted tail, a placeholder, an address that was
    # not made from a MAC, the allowlisted OUIs either way round, an OUI no
    # vendor holds either way round, a colon-form MAC
    for quiet in (
        "fe80::dcad:be" "ff:fexx:xxxx",
        "fe80::dcad:be" "ff:feXX:XXXX",
        "fe80::dcad:be" "ff:feef:00xx",
        "fe80::<EUI-64>",
        "fe80::1",
        "fe80::a8bb:ccdd:eeff:0011",
        "fe80::a8bb:ccff:fedd:eeff",
        "fe80::aabb:ccff:fedd:eeff",
        "fe80::5054:00" "ff:fe12:3456",
        "fe80::5254:00" "ff:fe12:3456",
        "fe80::" "ff:fe00:1000",
        "ff02::1:ffef:0001",
        "fe80::5efe:192.168.12.20",
        "fd00::/8",
        "fd12:3456:789a::/64",
        "fdaa:bbff:fecc::/64",
        "fd00::" "ff:fe00:abcd",
        "00:00:00:" "ff:fe:12:34:56",
        "11:22:33:44:55:66",
        "12:34:56 at 01:02:03",
    ):
        assert _eui64_macs(quiet) == [], quiet


def test_detector_sees_what_the_address_stack_prints():
    """Every MAC, rendered by inet_ntop and by systemd's naming, is found.

    The red team of the first version found the hole this closes: the
    detector read byte 3 only when it was spelled with two digits, and
    inet_ntop drops a leading zero, so one MAC in sixteen went by unseen.
    Its second pass found the reading shift on a prefix that ends in "ff".
    """
    rng = random.Random(1323)
    prefixes = (bytes.fromhex("fe80" + "0" * 12), bytes.fromhex("fd123456000100ff"), bytes.fromhex("fd12000000000002"))
    for n in range(500):
        mac = bytes(rng.randrange(256) for _ in range(6))
        if n % 7 == 0:
            mac = bytes([0xFC, 0x12, 0x34, *mac[3:]])  # the identifier then starts with "fe"
        label = ":".join(f"{b:02x}" for b in mac)
        address = bytes([mac[0] ^ 0x02, mac[1], mac[2], 0xFF, 0xFE, *mac[3:]])
        for prefix in prefixes:
            line = "inet6 " + socket.inet_ntop(socket.AF_INET6, prefix + address) + "/64 scope link"
            assert _eui64_macs(line) == [(1, label)], line
        name = "enx" + mac.hex()
        assert _interface_name_macs(f"5: {name}: <BROADCAST> mtu 1500") == [(1, label)], name
        ula = f"fd{mac[0] ^ 0x02:02x}:{mac[1]:02x}ff:fe{mac[2]:02x}:{mac[3]:02x}{mac[4]:02x}::/64"
        assert _eui64_macs(f"uci set network.globals.ula_prefix=\"{ula}\"") == [(1, label[:15] + "xx")], ula


def test_detector_sees_a_full_mac_in_either_form():
    assert _macs("BD Address: `02:00:00:aa:bb:cc`") == [(1, "02:00:00:aa:bb:cc")]
    assert _macs("lan_hwaddr=02-00-00-aa-bb-cc") == [(1, "02:00:00:aa:bb:cc")]


def test_detector_sees_a_mac_inside_a_directory_name():
    text = "first\n- Backups: `backups/x-mac-02-00-00-aa-bb-cc-fw-384/`\n"
    assert _macs(text) == [(2, "02:00:00:aa:bb:cc")]


def test_detector_accepts_what_the_sweep_leaves_behind():
    assert _macs("lan_hwaddr=02:00:00:xx:xx:xx") == []
    assert _macs("- Backups: `backups/x-mac-02-00-00-<tail>-fw-384/`") == []
    assert _macs("`AA:BB:CC:12:34:56`") == []
    assert _macs("00:11:22:33:44:55:66:77:88") == []  # a documentation run, not a MAC


def test_detector_sees_an_imei_only_when_the_checksum_holds():
    # the example IMEI of the IMEI article; its last digit changed fails Luhn
    assert _imeis("imei: 490154203237518") == [(1, "490154203237518")]
    assert _imeis("imei 490154203237519") == []
    # part of a longer run of digits or of a hex word: not an identifier
    assert _imeis("id 123490154203237518") == []
    assert _imeis("sha ab490154203237518cd") == []


def test_detector_sees_an_iccid_or_eid_unless_it_is_a_placeholder():
    real_looking = "iccid 89000000000000000001 eid 89000000000000000000000000000001"
    assert [m.group(0) for m in _ICCID_OR_EID.finditer(real_looking)] == [
        "89000000000000000001",
        "89000000000000000000000000000001",
    ]
    for placeholder in sorted(ICCID_SYNTHETIC):
        assert placeholder in {m.group(0) for m in _ICCID_OR_EID.finditer(placeholder)}
