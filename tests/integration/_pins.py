"""Single source of the OpenWrt version the integration suite tests against.

Every test in tests/integration/ imports from HERE — no local
`OPENWRT_VERSION = "…"` literals (scripts/check_version_pins.py enforces
it). The layering of version truth across the org is documented in
docs/version-pins-ssot.md:

  species qualification  → models/*.json `openwrt.version`
  specimen reality       → ~/conwrt-bench registry/inventory.jsonl
  harness test image     → THIS module (per-repo, one definition)
  minimum + planner floors → scripts/profile/target.py (MIN_SUPPORTED_RELEASE),
                           scripts/ucode-toolchain.json, crates/conwrt-core/src/plan.rs

Override for a local run: CONWRT_TEST_OPENWRT_VERSION (full X.Y.Z). The
QEMU oracle boots the MINIMUM SUPPORTED RELEASE, 25.12.7 (owner ruling
2026-12-25; docs/version-pins-ssot.md, "Minimum supported release") — the
oldest image conwrt supports: what the integration tier proves holds for
the oldest release it does (newer ones are not exercised here). Below it
the planner refuses
(CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1 proceeds with a warning).
"""
from __future__ import annotations

import os

OPENWRT_VERSION = os.environ.get("CONWRT_TEST_OPENWRT_VERSION", "25.12.7")

#: x86/64 combined image the QEMU oracle boots.
IMAGE_URL = (
    "https://downloads.openwrt.org/releases/"
    f"{OPENWRT_VERSION}/targets/x86/64/"
    f"openwrt-{OPENWRT_VERSION}-x86-64-generic-ext4-combined.img.gz"
)

#: package feed matching the image (arch: x86_64).
PACKAGES_URL = (
    "https://downloads.openwrt.org/releases/"
    f"{OPENWRT_VERSION}/packages/x86_64/packages"
)

#: package manager on this family (25.x = apk). Derived from the major so
#: tests branch on fact, not on another literal.
PKG_MANAGER = "opkg" if OPENWRT_VERSION.split(".")[0] == "24" else "apk"
