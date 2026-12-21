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
"""

import re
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
