#!/usr/bin/env python3
"""target — derive a per-router "target profile" from a model + OpenWrt version.

The single source of truth for the router dimension that every renderer
(shell, markdown, web) and every deploy path must consume:

  - CPU architecture           (→ which tollgate ipk/apk to install)
  - package manager            (opkg on OpenWrt ≤24.x, apk on ≥25.x)
  - stock firmware image URL   (→ what to flash)

Keeping this here means ``opkg`` vs ``apk``, ``mipsel_24kc`` vs
``aarch64_cortex-a53``, and the downloads.openwrt.org URL are derived in ONE
place instead of being scattered across use cases and renderers.
"""
from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path
from typing import Any, Iterable

_VERSION_TTL = 3600
RELEASES_URL = "https://downloads.openwrt.org/releases/"

# The wizard bundle is the project's record of what each track meant when it
# was last baked (docs/version-pins-ssot.md, "Latest stable release").
WIZARD_BUNDLE = Path(__file__).resolve().parent.parent.parent / "docs" / "wizard-bundle.json"

# Digits are ASCII: a model file is JSON written in ASCII, and "٢٥" is not
# a track by another spelling.
_TRACK = re.compile(r"^([0-9]+(?:\.[0-9]+)?)$")
_STABLE_RELEASE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
_RELEASE_IN_HEADER = re.compile(r"^# OpenWrt ([0-9]+\.[0-9]+\.[0-9]+) · ", re.MULTILINE)
_RELEASE_IN_LISTING = re.compile(r'href="([0-9]+\.[0-9]+\.[0-9]+)/"')

_version_cache: dict[str, tuple[float, str]] = {}
_release_list_cache: tuple[float, list[str]] | None = None
_bundle_cache: dict[Path, tuple[tuple[int, int], list[str]]] = {}


class UnresolvedTrack(ValueError):
    """A track ("26") that names no stable release: neither the downloads
    listing nor the wizard bundle carries one. Raised by
    ``derive_target_profile`` — a render that cannot name a release is not
    published (``releases/26/`` is a 404)."""


def track_parts(version) -> tuple[int, ...] | None:
    """The numbers of a track — "24", "24.10" — or None when *version* is not one.

    A track is one or two numbers. Anything else is not a track: a release
    ("24.10.8"), a suffix ("21.02-SNAPSHOT"), "snapshot", "".
    """
    match = _TRACK.fullmatch(str(version or "").strip())
    return tuple(int(n) for n in match.group(1).split(".")) if match else None


def is_stable_release(version) -> bool:
    """True for a full stable release — "24.10.8" — and nothing else: not a
    track, not "-rc", not "-SNAPSHOT"."""
    return _release_numbers(version) is not None


def _release_numbers(release) -> tuple[int, ...] | None:
    """The three numbers of a stable release ("24.10.8"), else None.

    Anything with a suffix ("24.10.9-rc1", "21.02-SNAPSHOT") is not a stable
    release, and a track is always the latest stable one.
    """
    if not _STABLE_RELEASE.fullmatch(str(release or "")):
        return None
    return tuple(int(p) for p in str(release).split("."))


def newest_release(releases: Iterable[str], track: str) -> str:
    """The newest stable release in *releases* that carries *track*'s numbers.

    "" when there is none, or when *track* is not a track.

    This is the one rule for what a track means (owner, 2026-12-24, #1390):
    a track is always the latest stable OpenWrt release that starts with its
    numbers. "24" and "24.10" are both 24.10.8 while 24.10 is the only 24.x
    line; "25" is 25.12.7 while that is the newest 25.x. The flow render
    (``derive_target_profile``), the wizard bundle and the Python ASU
    request all resolve through here. What differs between them is only the
    list they hand in: the downloads listing, ASU's latest.json, or the
    committed bundle.
    """
    want = track_parts(track)
    if want is None:
        return ""
    # The answer is the release as listed, never rebuilt from its numbers:
    # a number can carry a zero ("23.05.5").
    best: tuple[int, ...] = ()
    best_release = ""
    for release in releases:
        numbers = _release_numbers(release)
        if numbers is not None and numbers[: len(want)] == want and numbers > best:
            best, best_release = numbers, release
    return best_release


def openwrt_releases() -> list[str]:
    """Every stable release downloads.openwrt.org lists, oldest first.

    The network half of the track rule, cached for an hour — a read that
    succeeded. [] when the listing could not be read: curl failed, was cut
    short (a cut listing would answer an older release), or returned
    something that is not the listing. Nothing is cached then, so the next
    call asks again. The real listing is never empty: [] means "could not
    look", never "there are no releases".
    """
    global _release_list_cache
    now = time.time()
    if _release_list_cache is not None and now - _release_list_cache[0] < _VERSION_TTL:
        return _release_list_cache[1]

    import subprocess

    try:
        result = subprocess.run(
            ["curl", "-s", "--max-time", "10", RELEASES_URL],
            capture_output=True, text=True, timeout=15,
        )
        if result.returncode != 0:
            return []
        releases = sorted(set(_RELEASE_IN_LISTING.findall(result.stdout)),
                          key=lambda v: [int(x) for x in v.split(".")])
    except Exception:
        return []
    if releases:
        _release_list_cache = (now, releases)
    return releases


def latest_openwrt_version(track: str | int) -> str:
    """The latest stable OpenWrt release of a track ("24", "24.10", "25").

    The newest release the downloads listing carries. When the listing
    could not be read, the newest the committed wizard bundle records —
    what the listing said when the bundle was baked — with a note on
    stderr, so a render is never silently an older release. "" when neither
    has one. Cached for an hour, per track.
    """
    key = str(track).strip()
    now = time.time()
    hit = _version_cache.get(key)
    if hit and now - hit[0] < _VERSION_TTL:
        return hit[1]
    releases = openwrt_releases()
    latest = newest_release(releases, key)
    if not releases:
        latest = newest_release(bundle_releases(), key)
        if latest:
            print(
                f"conwrt: {RELEASES_URL} could not be read — track {key} is {latest}, "
                f"the release {WIZARD_BUNDLE.name} recorded when it was last baked",
                file=sys.stderr,
            )
    if latest:
        _version_cache[key] = (now, latest)
    return latest


def _resolve_track(track: str) -> str:
    """The release a render uses for *track*; UnresolvedTrack when there is none."""
    resolved = latest_openwrt_version(track)
    if resolved:
        return resolved
    listed = openwrt_releases()
    if listed:
        where = f"{RELEASES_URL} lists no {track}.x stable release ({len(listed)} listed)"
    else:
        where = f"{RELEASES_URL} could not be read, and {WIZARD_BUNDLE.name} records no {track}.x release"
    raise UnresolvedTrack(
        f'track "{track}" names no release — {where}. Pass a full release (--version N.M.K).')


def bundle_releases(path: Path = WIZARD_BUNDLE) -> list[str]:
    """The releases the wizard bundle at *path* was baked with, oldest first.

    Read from the ``# OpenWrt <release> ·`` header of every shell render the
    bundle holds, so it is what the bundle publishes and not a note about
    it. [] when the file is missing, unreadable, or not a bundle.
    """
    try:
        stat = path.stat()
    except OSError:
        return []
    stamp = (stat.st_mtime_ns, stat.st_size)
    hit = _bundle_cache.get(path)
    if hit and hit[0] == stamp:
        return hit[1]
    try:
        bundle = json.loads(path.read_text())
        shells = [str(render["shell"])[:200]
                  for flows in bundle["rendered"].values()
                  for tracks in flows.values()
                  for render in tracks.values()]
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError):
        return []
    found: set[str] = set()
    for shell in shells:
        found.update(_RELEASE_IN_HEADER.findall(shell))
    releases = sorted(found, key=lambda v: [int(x) for x in v.split(".")])
    _bundle_cache[path] = (stamp, releases)
    return releases

# OpenWrt target → package architecture.
# Canonical home; ``use_cases/tollgate`` re-exports ``arch_from_target`` for
# backward compatibility, but new code should import it from here.
ARCH_BY_TARGET: dict[str, str] = {
    "mediatek/filogic": "aarch64_cortex-a53",
    "ipq40xx/generic": "arm_cortex-a7",
    "bcm27xx/bcm2711": "aarch64_cortex-a72",
    "bcm27xx/bcm2709": "arm_cortex-a7",
    "ramips/mt7621": "mipsel_24kc",
    "ath79/generic": "mips_24kc",
    "ath79/nand": "mips_24kc",
    "x86/64": "x86_64",
}


def arch_from_target(target: str) -> str:
    """Map an OpenWrt target (e.g. ``mediatek/filogic``) to its package architecture.

    Returns "" for unknown targets so callers can decide whether to auto-detect.
    """
    return ARCH_BY_TARGET.get(target, "")


def package_manager(version: str) -> str:
    """Return the package manager for an OpenWrt version string.

    OpenWrt switched from opkg to apk in 25.x. Anything with major ≥ 25 is apk;
    anything else (24.10.x, 23.05.x, SNAPSHOT pre-25) is treated as opkg.

    >>> package_manager("24.10.7")
    'opkg'
    >>> package_manager("25.12.0")
    'apk'
    >>> package_manager("SNAPSHOT")
    'opkg'
    """
    head = (version or "").split("-")[0].split(".")[0]
    try:
        return "apk" if int(head) >= 25 else "opkg"
    except ValueError:
        return "opkg"


def firmware_image_url(
    model: dict[str, Any],
    version: str | None = None,
    kind: str = "sysupgrade",
) -> str:
    """Build the stock OpenWrt image URL for a model + version + image kind.

    Mirrors the downloads.openwrt.org layout::

        https://downloads.openwrt.org/releases/{version}/targets/{target}/
            openwrt-{version}-{target-dashes}-{profile}-squashfs-{kind}.bin

    Args:
        model: A conwrt model dict (needs ``openwrt.target/profile``).
        version: OpenWrt version; defaults to ``model["openwrt"]["version"]``.
        kind: Image kind — ``sysupgrade``, ``factory``, or ``recovery``
              (recovery is not published for every device).

    Raises:
        KeyError: if the model lacks the required openwrt fields.
    """
    ow = model["openwrt"]
    ver = version or ow["version"]
    target = ow["target"]                       # e.g. "mediatek/filogic"
    profile = ow["profile"]                     # e.g. "glinet_gl-mt6000"
    target_dash = target.replace("/", "-")      # "mediatek-filogic"
    filename = f"openwrt-{ver}-{target_dash}-{profile}-squashfs-{kind}.bin"
    return f"https://downloads.openwrt.org/releases/{ver}/targets/{target}/{filename}"


def derive_target_profile(
    model: dict[str, Any],
    version: str | None = None,
    image_kind: str = "sysupgrade",
) -> dict[str, str]:
    """Bundle every per-router derivative a renderer/deployer needs.

    Keys: ``model_id``, ``target``, ``arch``, ``pkg_manager``, ``version``,
    ``image_kind``, ``firmware_url``, ``default_ip``, ``lan_subnet``,
    ``lan_gateway``.

    ``version`` (or the model's ``openwrt.version``) that is a track —
    "24", "24.10", "25" — is the latest stable release carrying its
    numbers; anything else is rendered as written. Raises
    ``UnresolvedTrack`` for a track that names no release.

    ``lan_gateway`` is the router's own address on ``lan_subnet`` (network +1),
    used to move the LAN off the OpenWrt default 192.168.1.1 so a freshly
    flashed router doesn't collide with neighbour devices (e.g. a peer router
    sitting in U-Boot recovery at 192.168.1.1).
    """
    import ipaddress

    ow = model["openwrt"]
    ver = version or ow["version"]
    # A track ("24", "24.10") is always the latest stable release that
    # carries its numbers (newest_release) — it is never rendered as itself:
    # `releases/24.10/` is a 404 (#1390). The digits-only test this replaced
    # let the one model on "24.10" through, and a failed lookup used to
    # render the track as given; a track no source can name is refused now.
    if track_parts(ver):
        ver = _resolve_track(ver)
    lan_subnet = model.get("lan_subnet", "")
    lan_gateway = ""
    if lan_subnet:
        try:
            net = ipaddress.ip_network(lan_subnet, strict=False)
            lan_gateway = str(net.network_address + 1)
        except ValueError:
            lan_gateway = ""
    return {
        "model_id": model.get("id", ""),
        "target": ow["target"],
        "arch": arch_from_target(ow["target"]),
        "pkg_manager": package_manager(ver),
        "version": ver,
        "image_kind": image_kind,
        "firmware_url": firmware_image_url(model, ver, image_kind),
        "default_ip": ow.get("default_ip", "192.168.1.1"),
        "lan_subnet": lan_subnet,
        "lan_gateway": lan_gateway,
    }
