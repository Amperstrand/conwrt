#!/usr/bin/env python3
"""Within-repo OpenWrt version-pin audit (SSOT layering: docs/version-pins-ssot.md).

Checks (exit 1 on any failure):
  1. tests/integration pins are single-sourced — no `OPENWRT_VERSION =
     "…"` literal outside tests/integration/_pins.py.
  2. the minimum supported release (docs/version-pins-ssot.md): every
     models/*.json resolves (openwrt.release, else DEFAULT_RELEASE) to a
     release at or above it, and `openwrt.version` stands at or above it —
     except the species that carry `openwrt.below_minimum` with the reason.
     A missing note (below the minimum and not recorded) and a stale one
     (a supported species still marked) both fail. Prints the census: who
     pins `openwrt.release`, who is below the minimum and why.
  3. the harness pin (tests/integration/_pins.py) is at or above the minimum.
  4. cross-repo agreement (informational when the peer checkouts exist;
     path overrides: CONWRT_BENCH_REGISTRY, PRTA_REPO):
       - prta lib/fresh_flash.py bench image family
       - conwrt-bench registry/inventory.jsonl specimen firmwares
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from conwrt.image_source import DEFAULT_RELEASE, is_unsupported_release  # noqa: E402
from profile.target import MIN_SUPPORTED_RELEASE, release_standing  # noqa: E402

failures: list[str] = []
notes: list[str] = []


def fail(msg: str) -> None:
    failures.append(msg)


def main() -> int:
    # 1. single-sourced harness pin
    strays = []
    for py in (REPO / "tests" / "integration").glob("*.py"):
        if py.name == "_pins.py":
            continue
        for i, line in enumerate(py.read_text().splitlines(), 1):
            if re.search(r'OPENWRT_VERSION\s*=\s*["\']', line):
                strays.append(f"{py.name}:{i}")
    if strays:
        fail(f"stray OPENWRT_VERSION literals (import from _pins.py): {', '.join(strays)}")
    else:
        notes.append("integration pin single-sourced in tests/integration/_pins.py ✓")

    # 2. the minimum, over the whole corpus
    if is_unsupported_release(DEFAULT_RELEASE):
        fail(f"DEFAULT_RELEASE {DEFAULT_RELEASE} is below the minimum supported release {MIN_SUPPORTED_RELEASE}")
    by_version: dict[str, int] = {}
    pinned = 0
    below_image: dict[str, str] = {}
    below_qualification: dict[str, str] = {}
    noted: dict[str, str] = {}
    for mf in sorted((REPO / "models").glob("*.json")):
        try:
            openwrt = json.loads(mf.read_text())["openwrt"]
            version = openwrt["version"]
        except (KeyError, json.JSONDecodeError) as exc:
            fail(f"{mf.name}: unreadable openwrt.version ({exc})")
            continue
        if not re.fullmatch(r"\d+(\.\d+)*|snapshot", version):
            fail(f"{mf.name}: unparseable version {version!r}")
        by_version[version] = by_version.get(version, 0) + 1
        release = openwrt.get("release")
        if release:
            pinned += 1
        resolved = release or DEFAULT_RELEASE
        if release_standing(resolved) != "supported":
            below_image[mf.stem] = resolved
        if release_standing(version) != "supported":
            below_qualification[mf.stem] = version
        note = openwrt.get("below_minimum")
        if note is not None:
            if not isinstance(note, str) or not note.strip():
                fail(f"{mf.name}: openwrt.below_minimum must be a non-empty string")
            noted[mf.stem] = note
    owed = set(below_image) | set(below_qualification)
    for stem in sorted(owed - set(noted)):
        which = []
        if stem in below_image:
            which.append(f"openwrt.release {below_image[stem]!r}")
        if stem in below_qualification:
            which.append(f"openwrt.version {below_qualification[stem]!r}")
        fail(f"models/{stem}.json is below the minimum supported release {MIN_SUPPORTED_RELEASE} "
             f"({' and '.join(which)}) and carries no openwrt.below_minimum note — record the reason")
    for stem in sorted(set(noted) - owed):
        fail(f"models/{stem}.json carries openwrt.below_minimum but stands at or above "
             f"{MIN_SUPPORTED_RELEASE} — the note is stale; remove it")
    notes.append(f"minimum supported release: {MIN_SUPPORTED_RELEASE} — DEFAULT_RELEASE {DEFAULT_RELEASE}")
    notes.append(f"models: {dict(sorted(by_version.items()))} — {pinned} species pin openwrt.release, "
                 f"the other {sum(by_version.values()) - pinned} inherit the default")
    if below_image:
        notes.append("below the minimum by image pin (source-image refuses them): "
                     + ", ".join(f"{k} ({v})" for k, v in sorted(below_image.items())))
    if below_qualification:
        notes.append(f"below the minimum by qualification (refused by the planner and the ASU path; "
                     f"docs/DEPRECATION-24.10.md): {', '.join(sorted(below_qualification))}")
    notes.append(f"at or above the minimum in both fields: "
                 f"{sum(by_version.values()) - len(owed)} of {sum(by_version.values())} species")

    # 3. the harness pin
    pins_py = REPO / "tests" / "integration" / "_pins.py"
    m = re.search(r'"(\d+\.\d+\.\d+)"', pins_py.read_text())
    if not m:
        fail(f"{pins_py.relative_to(REPO)}: no OPENWRT_VERSION literal")
    elif release_standing(m.group(1)) != "supported":
        fail(f"{pins_py.relative_to(REPO)}: oracle {m.group(1)} is below the minimum {MIN_SUPPORTED_RELEASE}")
    else:
        notes.append(f"QEMU oracle: {m.group(1)} (at or above the minimum)")

    # 4. cross-repo (informational; skips silently when not checked out)
    prta = Path(os.environ.get("PRTA_REPO", str(Path.home() / "src" / "prta-scenario-poc")))
    ff = prta / "lib" / "fresh_flash.py"
    if ff.is_file():
        m = re.search(r'openwrt-(\d+\.\d+(?:\.\d+)?)-mediatek', ff.read_text())
        if m:
            notes.append(f"prta bench image family: {m.group(1)} ({ff})")
    bench = Path(os.environ.get("CONWRT_BENCH_REGISTRY", str(Path.home() / "conwrt-bench" / "registry")))
    inv = bench / "inventory.jsonl"
    if inv.is_file():
        fw: dict[str, int] = {}
        for line in inv.read_text().splitlines():
            try:
                v = json.loads(line).get("firmware_version", "?")
            except json.JSONDecodeError:
                continue
            fw[v] = fw.get(v, 0) + 1
        notes.append(f"bench specimens (ACTUAL, authoritative): {fw}")

    print("== conwrt version-pin audit ==")
    for n in notes:
        print(f"  · {n}")
    if failures:
        for f in failures:
            print(f"  ✗ {f}")
        return 1
    print("  PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
