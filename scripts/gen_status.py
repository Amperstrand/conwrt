#!/usr/bin/env python3
"""Generate the README's self-documenting test-status block.

The README carries hand-written status claims that go stale (the
"tested on OpenWrt 24.10.2" line survived long after the oracle moved
to 25.12.5). This script derives the block from the REAL sources —
tests/integration/_pins.py (harness image), docs/roadmap/parity-matrix.md
(§4 count), scripts/use_cases registry (preset census), DEFAULT_RELEASE
(vanilla-image default; the Python and Rust literals must agree) — and a
pytest
asserts the committed README matches regeneration exactly. Edit the
SOURCES, never the block; run `make gen-status` to refresh.

Markers: <!-- BEGIN generated:test-status --> … <!-- END -->.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
README = REPO / "README.md"
BEGIN = "<!-- BEGIN generated:test-status -->"
END = "<!-- END generated:test-status -->"


def _pins_version() -> str:
    sys.path.insert(0, str(REPO / "tests" / "integration"))
    import _pins

    return _pins.OPENWRT_VERSION


def _matrix_counts() -> tuple[str, str]:
    """Typed and total preset counts from the parity matrix §4 row."""
    text = (REPO / "docs" / "roadmap" / "parity-matrix.md").read_text()
    m = re.search(r"(\d+) of (\d+) use cases typed", text)
    return (m.group(1), m.group(2)) if m else ("?", "?")


def _default_release() -> str:
    """The vanilla-image default, read from BOTH constants.

    Python (`scripts/conwrt/image_source.py`) and Rust
    (`crates/conwrt-image/src/vanilla.rs`) each hold the literal; a README
    bullet generated from both makes their disagreement a red test instead of
    a silent drift.
    """
    py = REPO / "scripts" / "conwrt" / "image_source.py"
    rs = REPO / "crates" / "conwrt-image" / "src" / "vanilla.rs"
    py_m = re.search(r'^DEFAULT_RELEASE\s*=\s*"([^"]+)"', py.read_text(), re.M)
    rs_m = re.search(
        r'^pub const DEFAULT_RELEASE: &str = "([^"]+)";', rs.read_text(), re.M
    )
    if not py_m or not rs_m:
        raise SystemExit(f"DEFAULT_RELEASE literal not found in {py} / {rs}")
    if py_m.group(1) != rs_m.group(1):
        raise SystemExit(
            f"DEFAULT_RELEASE drift: Python {py_m.group(1)!r} vs Rust {rs_m.group(1)!r}"
        )
    return py_m.group(1)


def _minimum_release() -> str:
    """The minimum supported OpenWrt release, read from the one Python
    literal (``scripts/profile/target.py``).
    ``tests/test_version_pins_minimum.py`` holds it to the Rust ones and to
    ``scripts/ucode-toolchain.json``; a README line generated from it makes a
    moved floor a red test here too."""
    source = REPO / "scripts" / "profile" / "target.py"
    match = re.search(r'^MIN_SUPPORTED_RELEASE = "([^"]+)"', source.read_text(), re.M)
    if not match:
        raise SystemExit(f"MIN_SUPPORTED_RELEASE literal not found in {source}")
    return match.group(1)


def _preset_census() -> tuple[int, list[str], int]:
    sys.path.insert(0, str(REPO / "scripts"))
    from use_cases import registry

    regs = registry()
    untested = [n for n, uc in regs.items() if uc.test_status == "untested"]
    return len(regs), untested, len(untested)


def generate() -> str:
    version = _pins_version()
    typed, total_presets = _matrix_counts()
    default = _default_release()
    minimum = _minimum_release()
    total, untested_list, untested_count = _preset_census()
    untested_names = f" ({', '.join(sorted(untested_list))})" if untested_list else ""
    return (
        f"**Test status (generated — do not edit; sources: "
        f"`tests/integration/_pins.py`, `docs/roadmap/parity-matrix.md`, "
        f"`DEFAULT_RELEASE` (Python and Rust), `MIN_SUPPORTED_RELEASE`, the use-case "
        f"registry; refresh: `make gen-status`):**\n"
        f"- **Minimum supported OpenWrt: {minimum}** (owner ruling 2026-12-25; "
        f"`docs/version-pins-ssot.md`) — anything below it is refused at plan time "
        f"and build time, in Rust and in Python, unless "
        f"`CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1` is set (it warns and continues)\n"
        f"- QEMU/oracle image: OpenWrt **{version}** "
        f"(single pin: `tests/integration/_pins.py`)\n"
        f"- §4 typed-ops: **{typed} of {total_presets}** presets ported with golden parity\n"
        f"- 1.x registry: **{total}** presets, "
        f"**{untested_count}** still 1.x-untested{untested_names}\n"
        f"- Vanilla image default (`conwrt flash --source-image`, "
        f"`make source-image`): OpenWrt **{default}**, one literal in Python "
        f"and Rust; `openwrt.release` pins below the minimum are refused — a "
        f"species not requalified on {minimum} is recorded in its model "
        f"(`openwrt.below_minimum`; `docs/DEPRECATION-24.10.md`)\n"
        f"- Policy: mptcp-bonding requires ≥ 25.12 and a kernel ≥ 6.12.113; "
        f"24.10 is unsupported (past end-of-support, CVE-2026-98432 — #607)"
    )


def refresh() -> bool:
    """Rewrite the README block; True if anything changed."""
    text = README.read_text()
    if BEGIN not in text or END not in text:
        print(f"README missing {BEGIN}/{END} markers", file=sys.stderr)
        return False
    head, rest = text.split(BEGIN, 1)
    _, tail = rest.split(END, 1)
    updated = f"{head}{BEGIN}\n{generate()}\n{END}{tail}"
    if updated != text:
        README.write_text(updated)
        print("README status block refreshed")
        return True
    print("README status block already current")
    return False


def check() -> bool:
    """Read-only drift check: True (exit 0) when the committed block
    matches regeneration; False (exit 1) when stale. Never writes."""
    text = README.read_text()
    if BEGIN not in text or END not in text:
        print(f"README missing {BEGIN}/{END} markers", file=sys.stderr)
        return False
    head, rest = text.split(BEGIN, 1)
    _, tail = rest.split(END, 1)
    current = f"{head}{BEGIN}\n{generate()}\n{END}{tail}" == text
    if not current:
        print("README status block is STALE — run `make gen-status`", file=sys.stderr)
    else:
        print("README status block current")
    return current


if __name__ == "__main__":
    if "--check" in sys.argv:
        sys.exit(0 if check() else 1)
    refresh()
