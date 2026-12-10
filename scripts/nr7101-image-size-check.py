#!/usr/bin/env python3
"""Gate NR7101 firmware images on the storage invariants that matter.

A squashfs that overflows the UBI partition produces a device that boots to an
empty overlay, or does not boot at all. A squashfs that merely fits but leaves
no overlay produces a device that boots and then fails on first write — which
looks like a software bug and is not.

So there are two invariants, and this gate fails the build on either:

  1. FIT      squashfs < usable UBI, with margin
  2. OVERLAY  remaining space >= the minimum a first boot needs

Numbers are measured on the bench unit (docs/nr7101/STORAGE-BUDGET.md), not
guessed. UBI's usable size is less than the mtd size because UBI reserves
eraseblocks for bad-block management.

Usage:
    nr7101-image-size-check.py <image.bin> [...]
    nr7101-image-size-check.py --print-budget

Exit 0 = all invariants hold. Exit 1 = a violation, with the arithmetic shown.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

# --- measured on the bench NR7101, 2026-12-10 -------------------------------
# mtd4 "ubi": 28,049,408 B physical. Usable is what /proc/mtd reports for the
# volume area after UBI's bad-block reserve: 23.0 MB.
UBI_USABLE = 23_012_608          # bytes, 23.0 MB usable
ERASEBLOCK = 126_976             # bytes

# The squashfs must leave this much for rootfs_data. Below this the device boots
# but cannot initialise a wallet, config and identity — the failure mode that
# looks like a software fault.
MIN_OVERLAY = 6 * 1024 * 1024    # 6 MB

# Slack on the fit check: an image within 2 MB of the ceiling is a build that
# will break on the next dependency. Refuse early rather than discover it later.
FIT_MARGIN = 2 * 1024 * 1024     # 2 MB


def report(size: int, name: str) -> bool:
    overlay = UBI_USABLE - size
    ok = True
    print(f"\n{name}")
    print(f"  squashfs          {size:>12,} B  ({size / 1048576:6.2f} MB)")
    print(f"  UBI usable        {UBI_USABLE:>12,} B  ({UBI_USABLE / 1048576:6.2f} MB)")
    print(f"  overlay (auto)    {overlay:>12,} B  ({overlay / 1048576:6.2f} MB)")

    if size + FIT_MARGIN > UBI_USABLE:
        print(
            f"  FAIL fit: needs {FIT_MARGIN / 1048576:.1f} MB margin; "
            f"headroom is {overlay / 1048576:.2f} MB"
        )
        ok = False
    else:
        print(f"  OK   fit: {overlay / 1048576:.2f} MB headroom above the image")

    if overlay < MIN_OVERLAY:
        print(
            f"  FAIL overlay: {overlay / 1048576:.2f} MB < "
            f"{MIN_OVERLAY / 1048576:.1f} MB minimum. The device would boot and "
            f"then fail on first write."
        )
        ok = False
    else:
        print(f"  OK   overlay: {overlay / 1048576:.2f} MB available after boot")

    # Eraseblock alignment is informational: OpenWrt pads the rootfs volume, so a
    # non-multiple here is not a defect, but it tells you the real volume count.
    ebs = size // ERASEBLOCK + (1 if size % ERASEBLOCK else 0)
    print(f"  rootfs volume     ~{ebs} eraseblocks of {ERASEBLOCK:,} B")
    return ok


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("images", nargs="*", type=Path)
    ap.add_argument("--print-budget", action="store_true")
    args = ap.parse_args()

    if args.print_budget or not args.images:
        print(f"UBI usable   {UBI_USABLE:,} B ({UBI_USABLE / 1048576:.2f} MB)")
        print(f"eraseblock   {ERASEBLOCK:,} B")
        print(f"min overlay  {MIN_OVERLAY:,} B ({MIN_OVERLAY / 1048576:.1f} MB)")
        print(f"fit margin   {FIT_MARGIN:,} B ({FIT_MARGIN / 1048576:.1f} MB)")
        print(f"=> max image {UBI_USABLE - MIN_OVERLAY:,} B ({(UBI_USABLE - MIN_OVERLAY) / 1048576:.2f} MB)")
        return 0

    all_ok = True
    for img in args.images:
        if not img.is_file():
            print(f"FAIL: {img} does not exist", file=sys.stderr)
            all_ok = False
            continue
        if not report(img.stat().st_size, img.name):
            all_ok = False

    print()
    print("PASS: all invariants hold" if all_ok else "FAIL: see above")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
