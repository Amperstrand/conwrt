"""QEMU OpenWrt VM fixtures for integration testing.

Boots a real OpenWrt x86_64 VM in QEMU (with KVM if available) and provides
SSH access for conwrt configure + verification tests.

Requires: qemu-system-x86_64, losetup, mount
"""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable
from pathlib import Path
from typing import NoReturn

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
from vm_port import bind_from_env, port_from_env, require_free  # noqa: E402

VM_IMAGE = REPO_ROOT / "tests" / "integration" / ".openwrt.img"
# file-based consumers (tests/test_integration_image_gate.py loads this
# conftest via spec_from_file_location — no sys.path entry) resolve the
# pin by path, keeping the single-source contract for both import styles
import importlib.util as _ilu
from pathlib import Path as _Path

_pins_spec = _ilu.spec_from_file_location("_pins", _Path(__file__).with_name("_pins.py"))
_pins = _ilu.module_from_spec(_pins_spec)
_pins_spec.loader.exec_module(_pins)
IMAGE_URL, OPENWRT_VERSION = _pins.IMAGE_URL, _pins.OPENWRT_VERSION
PACKAGES_URL, PKG_MANAGER = _pins.PACKAGES_URL, _pins.PKG_MANAGER

VM_BASE = REPO_ROOT / "tests" / "integration" / ".openwrt-base.qcow2"
VM_OVERLAY = REPO_ROOT / "tests" / "integration" / ".openwrt-session.qcow2"
# #460: digest of the PREPPED image, recorded at creation time. Reuse
# requires this sidecar to exist AND match — a legacy .openwrt.img from
# the direct-boot era (accumulated mutations, no record) is untrusted
# and forces a from-scratch re-download + base rebuild.
# keyed by the REQUESTED release (Codex #608 P2): a digest-only cache
# would let a CONWRT_TEST_OPENWRT_VERSION override boot the previously
# cached image — the sidecar must miss when the release changes
DIGEST_SIDECAR = VM_IMAGE.with_name(VM_IMAGE.name + f".sha256-{OPENWRT_VERSION}")
# #1009 item 7: digest of the downloaded .img.gz archive verified against the
# published OpenWrt sha256sums before unpacking. Distinct from DIGEST_SIDECAR
# (which records the prepped, unpacked VM_IMAGE after _prepare_image mutates it).
ARCHIVE_DIGEST_SIDECAR = VM_IMAGE.with_name(VM_IMAGE.name + f".sha256-archive-{OPENWRT_VERSION}")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class ImageDigestError(RuntimeError):
    """The downloaded VM image archive failed SHA-256 verification."""


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _image_digest() -> str:
    return _file_sha256(VM_IMAGE)


def _image_cache_valid() -> bool:
    if not VM_IMAGE.exists():
        return False
    if not DIGEST_SIDECAR.exists():
        return False
    return DIGEST_SIDECAR.read_text().strip() == _image_digest()


def _image_sums_url(image_url: str) -> tuple[str, str]:
    base_url, _, filename = image_url.rpartition("/")
    if not base_url or not filename:
        raise ValueError(f"cannot derive sha256sums URL from image URL: {image_url!r}")
    return f"{base_url}/sha256sums", filename


def _parse_sha256sums(text: str, filename: str) -> str | None:
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest, listed = parts
        listed = listed.lstrip("*").strip()
        if listed == filename:
            lowered = digest.lower()
            if _SHA256_HEX_RE.match(lowered):
                return lowered
    return None


def _fetch_sha256sums(sums_url: str) -> str:
    try:
        r = subprocess.run(
            ["curl", "-sfL", "--retry", "3", "--retry-delay", "2", sums_url],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise RuntimeError(f"could not fetch {sums_url}: {exc}") from exc
    if r.returncode != 0 or not r.stdout.strip():
        detail = r.stderr.strip() or f"rc={r.returncode}"
        raise RuntimeError(f"could not fetch {sums_url}: {detail}")
    return r.stdout


def _archive_cache_digest(gz_path: Path, sidecar: Path, archive_name: str) -> str | None:
    if not gz_path.is_file() or not sidecar.is_file():
        return None
    recorded = _parse_sha256sums(sidecar.read_text(encoding="utf-8", errors="replace"), archive_name)
    if recorded is None:
        return None
    return recorded if _file_sha256(gz_path) == recorded else None


def _verify_image_archive(
    gz_path: Path,
    image_url: str | None = None,
    sidecar: Path | None = None,
) -> str:
    url = IMAGE_URL if image_url is None else image_url
    sums_url, archive_name = _image_sums_url(url)
    if sidecar is not None:
        cached = _archive_cache_digest(gz_path, sidecar, archive_name)
        if cached is not None:
            return cached

    def _fail(expected: str, found: str, detail: str = "") -> NoReturn:
        gz_path.unlink(missing_ok=True)
        if sidecar is not None:
            sidecar.unlink(missing_ok=True)
        suffix = f" ({detail})" if detail else ""
        raise ImageDigestError(
            f"image digest check failed for {archive_name} ({gz_path}): "
            f"expected {expected}, found {found}{suffix}"
        )

    if not gz_path.is_file():
        _fail(f"published sha256 in {sums_url}", "missing file")

    actual = _file_sha256(gz_path)
    try:
        sums_text = _fetch_sha256sums(sums_url)
    except RuntimeError as exc:
        _fail(f"unavailable ({sums_url})", actual, str(exc))

    expected = _parse_sha256sums(sums_text, archive_name)
    if expected is None:
        _fail(f"missing from {sums_url}", actual)

    if actual != expected:
        _fail(expected, actual)

    if sidecar is not None:
        sidecar.write_text(f"{expected}  {archive_name}\n")
    return actual


def _download_and_verify_archive(
    gz_path: Path | None = None,
    image_url: str | None = None,
    sidecar: Path | None = None,
) -> Path:
    target = VM_IMAGE.with_suffix(".img.gz") if gz_path is None else gz_path
    url = IMAGE_URL if image_url is None else image_url
    record = ARCHIVE_DIGEST_SIDECAR if sidecar is None else sidecar
    _, archive_name = _image_sums_url(url)

    if _archive_cache_digest(target, record, archive_name) is None:
        target.unlink(missing_ok=True)
        record.unlink(missing_ok=True)
        target.parent.mkdir(parents=True, exist_ok=True)
        print("Downloading OpenWrt x86_64 image...", flush=True)
        try:
            r = subprocess.run(
                ["curl", "-fL", "--retry", "3", "--retry-delay", "2", "-o", str(target), url],
                capture_output=True,
                text=True,
                timeout=600,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            target.unlink(missing_ok=True)
            pytest.fail(f"curl download failed: {exc}")
        if r.returncode != 0:
            target.unlink(missing_ok=True)
            pytest.fail(f"curl download failed: {r.stderr}")
        try:
            _verify_image_archive(target, url, record)
        except ImageDigestError as exc:
            pytest.fail(str(exc))
    return target


VM_PIDFILE = REPO_ROOT / "tests" / "integration" / ".openwrt-session-vm.pid"
SSH_PORT = port_from_env("CONWRT_VM_SESSION_PORT", 2222)
SSH_HOST = "127.0.0.1"
# #1389: the address QEMU binds the hostfwd forwards on — loopback only, as
# the provisioning serve binds (#1384): every client of this fixture (its own
# ssh, the WireGuard e2e's host client) reaches the VM as 127.0.0.1, and on a
# shared build host every other address is somebody's. The forwards used to
# bind every interface, so the test VM's root SSH (key only) was reachable
# from wherever the build host was, for the length of a session. A run that
# needs the forward from off-host opts in explicitly: CONWRT_VM_HOSTFWD_BIND=0.0.0.0.
HOSTFWD_BIND = bind_from_env("CONWRT_VM_HOSTFWD_BIND", "127.0.0.1")
# Host UDP port forwarded to the guest's WireGuard listen port (51820) for
# the VM-as-server E2E test (tests/integration/test_wireguard_e2e.py).
# Best-effort: if the port is busy on this host (a real wireguard server or a
# sibling QEMU session), the forward is omitted and that test skips — boot
# behavior for every other test is unchanged.
WG_FWD_PORT = port_from_env("CONWRT_VM_WG_FWD_PORT", 51820)
SSH_KEY = REPO_ROOT / "tests" / "integration" / ".vm_ssh_key"
SERIAL_LOG = REPO_ROOT / "tests" / "integration" / ".serial.log"
PREBAKE_PACKAGES = [
    "sqm-scripts",
    "luci-app-sqm",
    "iperf3",
    "libiperf3",
    "libatomic1",
    "wireguard-tools",
    "luci-proto-wireguard",
    "qrencode",
]
#: Where the prebake apks are fetched into and read from (#1389). An absolute
#: CONWRT_VM_PREBAKE_DIR wins and may be a shared, persistent directory: a
#: download lands under a temporary name in that directory and is renamed into
#: place, so a sibling session never reads a half-written package under its
#: final name. Without the variable the directory is the session's own (the
#: fixture passes its scratch directory). The shared /tmp/conwrt-prebake
#: default is gone: this value is None and exists for tests to pin.
PREBAKE_DIR: Path | None = None
# apk feeds split packages across subfeeds (base/luci/packages/...), and apk
# file names are `name-version.arch.apk` (DASH before the version — the opkg
# `name_version.ipk` convention is gone). A single-feed listing with an
# underscore matcher finds nothing on 25.x: wireguard-tools lives in base/,
# luci-app-sqm in luci/, sqm-scripts in packages/ (bench-verified 2026-10-31, #607 caveat).
PREBAKE_FEEDS = ("base", "luci", "packages", "routing")
# A feed that is being republished answers the listing and then refuses the
# file for a moment (curl rc 22): the nightly went red on that and was green
# on a rerun fifteen hours later (#956).
PREBAKE_ATTEMPTS = 3
PREBAKE_RETRY_WAIT = 3


def _prebake_dir(work_dir: Path | None = None) -> Path:
    """The directory the prebake packages are fetched into and read from.

    CONWRT_VM_PREBAKE_DIR wins and must be absolute — a relative path would
    name a different directory from each checkout. Else `prebake` under the
    session's scratch directory (*work_dir*); else the module's PREBAKE_DIR
    when a test pinned one. No shared default (#1389)."""
    env = os.environ.get("CONWRT_VM_PREBAKE_DIR", "").strip()
    if env:
        if not Path(env).is_absolute():
            raise RuntimeError(
                f"CONWRT_VM_PREBAKE_DIR={env!r} must be an absolute path — it names a directory every session reads the same way"
            )
        return Path(env)
    if work_dir is not None:
        return work_dir / "prebake"
    if PREBAKE_DIR is None:
        raise RuntimeError(
            "no prebake directory: set CONWRT_VM_PREBAKE_DIR or pass the session's scratch directory "
            "(the shared /tmp/conwrt-prebake default is gone, #1389)"
        )
    return PREBAKE_DIR


def pytest_collection_modifyitems(config, items):
    """Auto-mark every test under tests/integration as `integration`.

    Lets `pytest tests -m "not integration"` run the fast unit tier without
    the QEMU-backed tests sneaking in on KVM-capable hosts (they only skip
    on machines without qemu — see _available checks below).

    Path-scoped: when the whole `tests` tree is collected in one session,
    this hook also receives items from outside tests/integration, and
    marking those would deselect the entire unit tier (verified: 3778
    deselected with pytest 7.4.4 before the guard).
    """
    integration_root = Path(__file__).resolve().parent
    for item in items:
        try:
            item_path = Path(str(item.path))
        except (AttributeError, TypeError):
            continue
        # `layer1` opts a test out of this blanket: static, VM-free bundle
        # checks must stay in the fast unit tier so unsafe generated
        # scripts cannot merge without CI coverage (Codex finding on #82).
        if integration_root in item_path.parents and not item.get_closest_marker("layer1"):
            item.add_marker(pytest.mark.integration)


def _available(cmd: str) -> bool:
    return subprocess.run(["which", cmd], capture_output=True).returncode == 0


def _ssh(command: str, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            "ssh",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "ConnectTimeout=5",
            "-i",
            str(SSH_KEY),
            "-p",
            str(SSH_PORT),
            f"root@{SSH_HOST}",
            command,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _new_mount_point(work_dir: Path | None = None) -> Path:
    """A mount point for ONE image preparation (#1389): a fresh directory
    (mkdtemp) under *work_dir* — this session's scratch directory — or under
    the system temp directory when none is given. Never a fixed path: two
    preps at once used to mount over each other at /mnt/owrt."""
    return Path(tempfile.mkdtemp(prefix="conwrt-owrt-", dir=work_dir))


def _losetup_attach(image_path: Path) -> str:
    """Attach *image_path* to a free loop device, partitions scanned; names it."""
    r = subprocess.run(
        ["sudo", "losetup", "-fP", "--show", str(image_path)],
        capture_output=True, text=True, timeout=30,
    )
    lines = r.stdout.strip().splitlines()
    loop = lines[-1].strip() if lines else ""
    if r.returncode != 0 or not loop.startswith("/dev/loop"):
        why = r.stderr.strip() or loop or "no loop device named"
        pytest.fail(f"Image preparation failed (losetup {image_path}): {why}")
    return loop


def _mount_image(loop: str, mount_point: Path) -> None:
    """Mount the image's root partition at *mount_point*: partition 2, else 1."""
    stderr = ""
    for partition in ("p2", "p1"):
        r = subprocess.run(
            ["sudo", "mount", loop + partition, str(mount_point)],
            capture_output=True, text=True, timeout=30,
        )
        if r.returncode == 0:
            return
        stderr = r.stderr.strip()
    pytest.fail(f"Image preparation failed (mount {loop} at {mount_point}): {stderr or 'both partitions refused'}")


def _release_image(mount_point: Path, loop: str | None, *, mounted: bool) -> list[str]:
    """Undo what the prep attached: unmount *mount_point* (only when it was
    mounted) and detach *loop*. What could not be undone comes back as
    strings; this never raises, so a cleanup problem cannot hide the failure
    that brought us here (#1389)."""
    leftover: list[str] = []

    def undo(what: str, cmd: list[str]) -> None:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        except (subprocess.TimeoutExpired, OSError) as exc:
            leftover.append(f"{what}: {exc}")
            return
        if r.returncode != 0:
            leftover.append(f"{what}: {r.stderr.strip() or f'exit {r.returncode}'}")

    if mounted:
        undo(f"{mount_point} still mounted", ["sudo", "umount", str(mount_point)])
    if loop:
        undo(f"{loop} still attached", ["sudo", "losetup", "-d", loop])
    return leftover


def _drop_mount_point(mount_point: Path) -> None:
    """Remove the mount point when it is empty. One that a failed unmount left
    mounted is not empty: it stays, and _release_image has reported it."""
    try:
        mount_point.rmdir()
    except OSError:
        pass


def _prepare_image(image_path: Path, work_dir: Path | None = None) -> None:
    """Inject SSH key and configure eth0 as LAN DHCP so QEMU NAT can reach it.

    OpenWrt's default config puts eth0 in the WAN zone (firewall blocks SSH)
    and sets LAN to a static 192.168.1.1 bridge that QEMU user-mode NAT can't
    route to. We rewrite the network config so the single eth0 acts as LAN
    with DHCP (QEMU provides 10.0.2.15), and disable the firewall entirely
    so dropbear is reachable on port 22 via the hostfwd port forward.

    #1389: the image is mounted at a fresh directory under *work_dir* (the
    session's scratch directory), and the unmount and the loop detach sit in
    a `finally`. A prep that dies half-way used to leave the image mounted at
    a fixed, shared /mnt/owrt; it now unmounts what it mounted, and nothing
    else.
    """
    # Prep is keyed on the image, not the SSH key: a version bump replaces
    # the image and must re-run injection even when the key pair persists
    # (a 24.10→25.12 bump silently skipped prep and left the VM's dropbear
    # behind the default WAN firewall — unreachable via hostfwd).
    stamp = image_path.with_name(image_path.name + f".prepped-{OPENWRT_VERSION}")
    if stamp.exists():
        return
    # Read before anything is attached: a prep without its package directory
    # would bake an image with no packages and say nothing.
    prebake_dir = _prebake_dir(work_dir)
    if not prebake_dir.is_dir():
        pytest.fail(
            f"Image preparation refused: prebake directory {prebake_dir} does not exist — "
            f"_download_prebake_packages runs first (or CONWRT_VM_PREBAKE_DIR names a directory that is not)"
        )
    if not SSH_KEY.exists():
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(SSH_KEY)], capture_output=True, check=True)
    pubkey = (SSH_KEY.with_suffix(".pub")).read_text().strip()

    mount_point = _new_mount_point(work_dir)
    loop: str | None = None
    mounted = False
    failed = False
    try:
        loop = _losetup_attach(image_path)
        _mount_image(loop, mount_point)
        mounted = True
        _seed_image(mount_point, pubkey, prebake_dir)
    except BaseException:
        failed = True
        raise
    finally:
        leftover = _release_image(mount_point, loop, mounted=mounted)
        _drop_mount_point(mount_point)
        if leftover:
            detail = "; ".join(leftover)
            if failed:
                print(f"  Warning: a failed prep also left {detail} — undo it by hand", flush=True)
            else:
                pytest.fail(f"Image preparation failed (cleanup): {detail}")
    stamp.touch()


def _seed_image(mount_point: Path, pubkey: str, prebake_dir: Path) -> None:
    """Write the SSH key, the network/firewall/dropbear configs and the
    pre-baked packages from *prebake_dir* into the image mounted at
    *mount_point*."""
    mnt = shlex.quote(str(mount_point))
    pkgs = shlex.quote(str(prebake_dir))
    r = subprocess.run(
        [
            "bash",
            "-c",
            f"""
        set -e
        sudo mkdir -p {mnt}/etc/dropbear
        echo '{pubkey}' | sudo tee -a {mnt}/etc/dropbear/authorized_keys > /dev/null
        sudo chmod 600 {mnt}/etc/dropbear/authorized_keys

        # Replace network config: eth0 as LAN with DHCP
        sudo tee {mnt}/etc/config/network > /dev/null <<'NETCFG'
config interface 'loopback'
        option device 'lo'
        option proto 'static'
        option ipaddr '127.0.0.1'
        option netmask '255.0.0.0'

config interface 'lan'
        option device 'eth0'
        option proto 'dhcp'
NETCFG

        # Replace firewall: open zone accepting everything
        sudo tee {mnt}/etc/config/firewall > /dev/null <<'FWCFG'
config defaults
        option input 'ACCEPT'
        option output 'ACCEPT'
        option forward 'ACCEPT'

config zone
        option name 'lan'
        option input 'ACCEPT'
        option output 'ACCEPT'
        option forward 'ACCEPT'
        option device 'eth0'

config zone
        option name 'wan'
        option input 'ACCEPT'
        option output 'ACCEPT'
        option forward 'ACCEPT'
        option masq '1'
        option mtu_fix '1'
FWCFG

        # Allow root login with password and keys in dropbear
        sudo tee {mnt}/etc/config/dropbear > /dev/null <<'DROPBEAR'
config dropbear
        option PasswordAuth 'on'
        option RootPasswordAuth 'on'
        option Port '22'
        option Interface 'lan'
DROPBEAR

        sudo mkdir -p {mnt}/etc/uci-defaults
        sudo tee {mnt}/etc/uci-defaults/99-install-sqm > /dev/null <<'INSTALL'
#!/bin/sh
apk update >/dev/null 2>&1
apk add sqm-scripts luci-app-sqm >/dev/null 2>&1 || true
exit 0
INSTALL
        sudo chmod +x {mnt}/etc/uci-defaults/99-install-sqm

        # Pre-bake: inject .apk files into image — QEMU guest can't reach apk repos
        sudo mkdir -p {mnt}/tmp/prebake
        for pkg in {" ".join(PREBAKE_PACKAGES)}; do
            apk_file=$(ls {pkgs}/$pkg*.apk 2>/dev/null | head -1)
            if [ -n "$apk_file" ]; then
                sudo cp "$apk_file" {mnt}/tmp/prebake/
            fi
        done
        if sudo ls {mnt}/tmp/prebake/*.apk >/dev/null 2>&1; then
            sudo tee {mnt}/etc/uci-defaults/98-prebake-packages > /dev/null <<'PREBAKE'
#!/bin/sh
cd /tmp/prebake 2>/dev/null || exit 0
apk add --allow-untrusted ./*.apk >/dev/null 2>&1 || true
rm -rf /tmp/prebake
exit 0
PREBAKE
            sudo chmod +x {mnt}/etc/uci-defaults/98-prebake-packages
        fi
        """,
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if r.returncode != 0:
        pytest.fail(f"Image preparation failed: {r.stderr}")


class PrebakeFetchError(Exception):
    """A package that a feed lists could not be fetched whole."""

    def __init__(self, name: str, rc: int | None, size: int) -> None:
        super().__init__(name)
        self.name = name
        self.rc = rc
        self.size = size


def _prebake_name(pkg: str, available: Iterable[str]) -> str | None:
    """The apk the feeds give `pkg`: the exact package (`pkg-<digit>...`,
    iperf3 and not iperf3-ssl — both start with `iperf3-`), else anything
    that carries its name; None when nothing does."""
    names = list(available)
    exact = [
        n for n in names if n.startswith(pkg + "-") and len(n) > len(pkg) + 1 and n[len(pkg) + 1].isdigit()
    ]
    candidates = exact or [n for n in names if n.startswith(pkg + "-")]
    return sorted(candidates)[0] if candidates else None


def _prebake_listing(feed: str) -> tuple[dict[str, str], str]:
    """The feed's {apk filename: URL} and ''; or {} and the reason it could not be read."""
    try:
        listing = subprocess.run(["curl", "-sfL", feed + "/"], capture_output=True, text=True, timeout=60)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {}, type(exc).__name__
    if listing.returncode != 0:
        return {}, listing.stderr.strip()[:80]
    found: dict[str, str] = {}
    for name in re.findall(r'href="([^"]+\.apk)"', listing.stdout):
        found.setdefault(name, feed + "/" + name)
    return found, ""


def _prebake_feeds(feed_urls: list[str], tries: int = PREBAKE_ATTEMPTS) -> dict[str, dict[str, str]]:
    """{feed URL: {apk filename: URL}}; a feed that refuses is read again,
    up to *tries* times, and is absent when it never answers."""
    feeds: dict[str, dict[str, str]] = {}
    for feed in feed_urls:
        why = ""
        for attempt in range(1, tries + 1):
            found, why = _prebake_listing(feed)
            if found:
                feeds[feed] = found
                break
            if attempt < tries:
                time.sleep(PREBAKE_RETRY_WAIT)
        if feed not in feeds:
            print(f"  Warning: could not fetch feed listing {feed} "
                  f"({PREBAKE_ATTEMPTS} tries): {why}", flush=True)
    return feeds


def _prebake_fetch(
    pkg: str, feeds: dict[str, dict[str, str]], feed_urls: list[str], prebake_dir: Path,
) -> str | None:
    """Fetch `pkg`'s apk into *prebake_dir* and name it; None when no feed has it.

    Each later try reads the feeds again, so a file that a publish replaced
    while the feed refused is followed to its new name. PrebakeFetchError when
    a package the feeds listed could not be fetched whole in PREBAKE_ATTEMPTS
    tries."""
    rc: int | None = None
    size = 0
    refused = None
    for attempt in range(1, PREBAKE_ATTEMPTS + 1):
        if attempt > 1:
            time.sleep(PREBAKE_RETRY_WAIT)
            feeds = _prebake_feeds(feed_urls, tries=1)
        available = {name: url for apks in feeds.values() for name, url in apks.items()}
        match = _prebake_name(pkg, available)
        if match is None:
            if refused is None:
                return None
            continue
        refused = match
        out = prebake_dir / match
        # #1389: under a temporary name in the same directory, renamed into
        # place once whole — a sibling session listing the directory (or the
        # prep's `ls`) never sees a half-written apk under its final name.
        fd, part_name = tempfile.mkstemp(prefix=f".{match}.", suffix=".part", dir=prebake_dir)
        os.close(fd)
        part = Path(part_name)
        try:
            download = subprocess.run(
                ["curl", "-sfL", "-o", str(part), available[match]],
                capture_output=True, timeout=120,
            )
            rc = download.returncode
        except (subprocess.TimeoutExpired, OSError):
            rc = -1
        size = part.stat().st_size if part.exists() else 0
        if rc == 0 and size > 0:
            os.replace(part, out)
            return match
        part.unlink(missing_ok=True)
        print(f"  {match}: refused (rc={rc}, size={size or 'absent'}) — "
              f"try {attempt} of {PREBAKE_ATTEMPTS}", flush=True)
    if refused is None:
        return None
    raise PrebakeFetchError(refused, rc, size)


def _download_prebake_packages(work_dir: Path | None = None) -> Path:
    """Fetch the prebake apks into the session's directory (see _prebake_dir)
    and name it. Run before _prepare_image, which reads the directory."""
    prebake_dir = _prebake_dir(work_dir)
    prebake_dir.mkdir(parents=True, exist_ok=True)

    def have(pkg: str) -> bool:
        return _prebake_name(pkg, [p.name for p in prebake_dir.glob("*.apk")]) is not None

    if all(have(pkg) for pkg in PREBAKE_PACKAGES):
        return prebake_dir
    print("Downloading pre-bake packages...", flush=True)

    feed_urls = [PACKAGES_URL.rsplit("/", 1)[0] + "/" + feed for feed in PREBAKE_FEEDS]
    feeds = _prebake_feeds(feed_urls)
    # Prebake gate (conwrt#374 item 3b — the "quiet skip" class): with NO
    # feed listing reachable the image would bake with zero packages and
    # the suite would proceed to red later for unrelated reasons. Fail
    # HERE, naming the actual problem.
    if not feeds:
        pytest.fail(
            f"prebake: no package feed reachable ({', '.join(feed_urls)}) — "
            f"cannot pre-bake {PREBAKE_PACKAGES}; fix network/feed config "
            f"before preparing the image"
        )
    for pkg in PREBAKE_PACKAGES:
        if have(pkg):
            continue
        try:
            match = _prebake_fetch(pkg, feeds, feed_urls, prebake_dir)
        except PrebakeFetchError as exc:
            # Prebake gate (conwrt#374 item 3b): an ignored download failure
            # left a missing or truncated apk that baked into the image (or
            # silently skipped) — the suite then reds for unrelated reasons.
            pytest.fail(
                f"prebake: download failed for {exc.name} "
                f"(rc={exc.rc}, size={exc.size if exc.size else 'absent'}) — "
                f"refusing to bake an incomplete image"
            )
        if match is None:
            print(f"  Warning: {pkg} not found in any prebake feed")
            continue
        print(f"  {match}", flush=True)
    print(f"  Pre-baked {len(list(prebake_dir.glob('*.apk')))} packages",
          flush=True)
    return prebake_dir


def _vm_layer_supported() -> bool:
    """README contract for the VM layers: Linux with KVM (/dev/kvm).

    qemu being installed (e.g. homebrew on macOS) is not enough — the image
    preparation path needs losetup/mount and the boot path assumes KVM.
    """
    return sys.platform.startswith("linux") and os.path.exists("/dev/kvm")


def _udp_port_free(port: int) -> bool:
    """True if the host can bind the UDP port on HOSTFWD_BIND — the address
    QEMU will bind it on, and no other."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.bind((HOSTFWD_BIND, port))
        except OSError:
            return False
        return True


@pytest.fixture(scope="session")
def openwrt_vm(tmp_path_factory):
    if not _vm_layer_supported():
        pytest.skip("VM integration layer needs Linux with KVM (/dev/kvm) — run via `make integration`")
    if not _available("qemu-system-x86_64") or not _available("qemu-img"):
        pytest.skip("qemu-system-x86_64 / qemu-img not installed")

    # #1389: this session's scratch directory (pytest's own, unique per run):
    # the image prep's mount point is created under it, never at a path that
    # another session on this host also uses.
    work_dir = tmp_path_factory.mktemp("openwrt-vm")

    if not _image_cache_valid():
        # #460: an invalid cache (missing sidecar = legacy direct-boot era
        # image with accumulated mutations; digest mismatch = corruption or
        # tampering) must not leak into the one-time base — purge ALL
        # derived state so nothing derived from the dirty image survives.
        for stale in (
            VM_IMAGE,
            VM_IMAGE.with_name(VM_IMAGE.name + f".prepped-{OPENWRT_VERSION}"),
            VM_BASE,
            DIGEST_SIDECAR,
        ):
            stale.unlink(missing_ok=True)
        gz_path = _download_and_verify_archive()
        # gunzip exit 2 = warning (e.g. "trailing garbage ignored"), not a real failure
        r = subprocess.run(["gunzip", "-f", str(gz_path)], capture_output=True, text=True)
        if r.returncode not in (0, 2) or not VM_IMAGE.exists():
            pytest.fail(f"gunzip failed (exit {r.returncode}): {r.stderr}")
        ARCHIVE_DIGEST_SIDECAR.unlink(missing_ok=True)
        print(f"OpenWrt image ready: {VM_IMAGE} ({VM_IMAGE.stat().st_size} bytes)", flush=True)
        _download_prebake_packages(work_dir)
        _prepare_image(VM_IMAGE, work_dir)
        # recorded AFTER prep (prep mutates the image in place): this is
        # the digest the one-time base is built from (#460)
        DIGEST_SIDECAR.write_text(_image_digest() + "\n")

    kvm_args = ["-enable-kvm", "-cpu", "host"] if os.path.exists("/dev/kvm") else []

    # Pristine raw image → one-time qcow2 base → fresh per-session overlay.
    # The overlay (deleted at teardown) absorbs all mutations, so every session
    # boots a clean VM and the base is never dirtied (pattern proven in PRTA).
    if not VM_BASE.exists():
        print("Converting pristine image to qcow2 base (one-time)...", flush=True)
        r = subprocess.run(
            ["qemu-img", "convert", "-f", "raw", "-O", "qcow2", str(VM_IMAGE), str(VM_BASE)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if r.returncode != 0:
            pytest.fail(f"qemu-img convert failed: {r.stderr}")
    if VM_OVERLAY.exists():
        VM_OVERLAY.unlink()
    subprocess.run(
        ["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", str(VM_BASE), str(VM_OVERLAY)],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )

    require_free(SSH_PORT, SSH_HOST, "CONWRT_VM_SESSION_PORT", "session VM (QEMU OpenWrt integration fixture)")

    # Optional UDP forward for the WireGuard VM-as-server E2E test. Omitted
    # (never fatal — every other test boots exactly as before) when the host
    # port is taken.
    wg_fwd_port = WG_FWD_PORT if _udp_port_free(WG_FWD_PORT) else None
    if wg_fwd_port is None:
        print(
            f"  UDP {WG_FWD_PORT} busy — WireGuard hostfwd omitted (test_wireguard_e2e vm-as-server test will skip)",
            flush=True,
        )
    hostfwds = [f"tcp:{HOSTFWD_BIND}:{SSH_PORT}-:22"]
    if wg_fwd_port is not None:
        hostfwds.append(f"udp:{HOSTFWD_BIND}:{wg_fwd_port}-:51820")

    qemu_cmd = [
        "qemu-system-x86_64",
        "-drive",
        f"file={VM_OVERLAY},format=qcow2,if=virtio",
        "-m",
        "512M",
        "-netdev",
        "user,id=net0," + ",".join(f"hostfwd={h}" for h in hostfwds),
        "-device",
        "virtio-net-pci,netdev=net0",
        "-display",
        "none",
        "-serial",
        f"file:{SERIAL_LOG}",
        "-pidfile",
        str(VM_PIDFILE),
        "-daemonize",
        *kvm_args,
    ]

    print("Booting OpenWrt VM...", flush=True)
    # The root conftest's session-autouse egress stub shadows ssh/scp in
    # PATH unless CONWRT_REAL_NETWORK=1 — polling through it ALWAYS fails
    # and used to surface as a misleading "VM did not become reachable"
    # after a full 300s window. Fail fast with the actual cause instead.
    if "CONWRT_SSH_STUB_LOG" in os.environ:
        pytest.fail(
            "openwrt_vm needs real ssh, but the test session's network-egress "
            "stub is on PATH (set CONWRT_REAL_NETWORK=1 for VM tests)"
        )
    r = subprocess.run(qemu_cmd, capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        pytest.fail(f"QEMU failed to start: {r.stderr}")

    # The SSH wait sits INSIDE the try/finally: a fixture that gives up
    # here must still tear its QEMU down — the fail-before-yield path used
    # to leak the VM (and its host port) onto shared-host sessions
    # (observed twice on the night-queue 2026-10-29 lane).
    try:
        # Slow hosts (nested-virt CI runners) can take several minutes from
        # kernel boot to first SSH; fast KVM hosts finish in well under a
        # minute. Env-tunable so a slow exclusive-runner slot (#583) can
        # widen the window without code changes.
        wait_loops = int(os.environ.get("CONWRT_VM_SSH_WAIT_LOOPS", "60") or 60)
        print(f"Waiting for SSH (up to ~{wait_loops * 5}s)...", flush=True)
        for i in range(wait_loops):
            r = _ssh("true")
            if r.returncode == 0:
                print(f"SSH ready after ~{i * 5}s", flush=True)
                break
            time.sleep(5)
        else:
            serial_tail = ""
            if SERIAL_LOG.exists():
                serial_tail = SERIAL_LOG.read_text()[-2000:]
            pytest.fail(
                f"OpenWrt VM did not become reachable via SSH after {wait_loops * 5}s.\nSerial log tail:\n{serial_tail}"
            )
        yield {"host": SSH_HOST, "port": SSH_PORT, "key": str(SSH_KEY), "wg_fwd_port": wg_fwd_port}
    finally:
        _capture_evidence()
        if VM_PIDFILE.exists():
            try:
                pid = int(VM_PIDFILE.read_text().strip())
                cmdline = Path(f"/proc/{pid}/cmdline")
                if cmdline.exists() and "qemu-system-x86_64" in cmdline.read_text():
                    subprocess.run(["kill", str(pid)], capture_output=True)
            except (ValueError, OSError):
                pass
            VM_PIDFILE.unlink(missing_ok=True)
        if VM_OVERLAY.exists():
            VM_OVERLAY.unlink()


def _capture_evidence() -> None:
    """Snapshot VM state into $CONWRT_EVIDENCE_DIR (set by scripts/local-tests.sh).

    Local-only debugging aid: serial log, UCI state, and firmware identity for
    every run — written before the VM is killed at session teardown."""
    ev = os.environ.get("CONWRT_EVIDENCE_DIR")
    if not ev:
        return
    try:
        ev_dir = Path(ev)
        ev_dir.mkdir(parents=True, exist_ok=True)
        if SERIAL_LOG.exists():
            shutil.copy(SERIAL_LOG, ev_dir / "serial.log")
        r = _ssh("uci show 2>/dev/null", timeout=20)
        (ev_dir / "uci-show.txt").write_text(r.stdout or "")
        r = _ssh("cat /etc/openwrt_release 2>/dev/null", timeout=10)
        (ev_dir / "openwrt-release.txt").write_text(r.stdout or "")
    except Exception as exc:  # noqa: BLE001 — evidence capture must never fail a run
        print(f"Evidence capture failed (non-fatal): {exc}", flush=True)


@pytest.fixture(scope="session")
def ssh_cmd(openwrt_vm):
    def _run(command: str, timeout: int = 30) -> str:
        return _ssh(command, timeout=timeout).stdout

    return _run


def vm_ssh_cmd(command: str, timeout: int = 60):
    import subprocess as _sp

    return _sp.run(
        [
            "ssh",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "LogLevel=ERROR",
            "-i",
            str(SSH_KEY),
            "-p",
            str(SSH_PORT),
            f"root@{SSH_HOST}",
            command,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


@pytest.fixture(scope="session")
def wireguard_installed(openwrt_vm):
    # OpenWrt 24.10 = opkg; 25.x = apk (see AGENTS.md package-era map)
    def vm(command: str, timeout: int = 60) -> str:
        r = vm_ssh_cmd(command, timeout)
        assert r.returncode == 0, f"vm command failed: {command}\n{r.stderr}"
        return r.stdout.strip()

    if "opkg" in vm("command -v opkg || true"):
        if "wireguard-tools" not in vm("opkg list-installed"):
            vm(
                "opkg update >/dev/null 2>&1 && opkg install wireguard-tools kmod-wireguard curl >/dev/null 2>&1",
                timeout=180,
            )
    else:
        if "wireguard-tools" not in vm("apk info 2>/dev/null"):
            vm("apk update >/dev/null 2>&1 && apk add wireguard-tools kmod-wireguard curl >/dev/null 2>&1", timeout=180)
    assert "wg" in vm("command -v wg || true"), "wireguard-tools not installable on the VM"
    return vm


# --- Venue fixture (PRTA transition plan §3, step S2) --------------------------

import sys as _sys

_sys.path.insert(0, str(REPO_ROOT / "tests"))
from venues import (  # noqa: E402
    direct_device,
    flash_lease as flash_lease_ctx,
    venues_from_env,
)
import venues  # noqa: E402  (qualified: venues.acquire_with_queue at the call site)

VENUES = venues_from_env()

# Darkness = the PLACE/COORDINATOR is unreachable. The generic Python
# "Traceback" marker was removed (Codex P2 on #184): a remote command's
# transported traceback also matches it, and _run() then skipped the
# test before it could inspect a real product failure. Keep markers
# specific to labgrid/coordinator diagnostics.
_VENUE_UNREACHABLE_MARKERS = (
    "Timeout while waiting for ssh connection",
    "NoDriverFoundError",
    "Connection timed out",
    "Connection refused",
    "No route to host",
    "labgrid.client.",
    "Coordinator connection",
    # a place without a usable NetworkService (or with a resource class the
    # local labgrid install doesn't know) is an environment condition, not
    # a test failure — the sweep evidence 2026-10-15 hit both shapes
    "no NetworkService resource found",
    "unknown resource class",
)


def _venue_unreachable(stderr: str) -> bool:
    return any(marker in stderr for marker in _VENUE_UNREACHABLE_MARKERS)


class VenueHandle:
    """The whole venue contract a venue-agnostic test sees: a name + run().

    ``ssh_target`` (host, port, key) is the optional direct-SSH capability:
    present for venues reachable with plain ssh from this host (the QEMU
    session VM), None for exporter-proxied-only venues (bench places on
    unrouted VLANs). Flows that shell out to conwrt CLI tools need it.
    """

    def __init__(self, name: str, run, ssh_target=None, model_id=None):
        self.name = name
        self._run = run
        self.ssh_target = ssh_target
        self.model_id = model_id

    def run(self, command: str, timeout: int = 30):
        return self._run(command, timeout=timeout)


def _qemu_venue_runner(vm: dict):
    def _run(command: str, timeout: int):
        return vm_ssh_cmd(command, timeout=timeout)

    return _run


def _labgrid(args: list[str], place: str, timeout: int = 40):
    client = os.environ.get("CONWRT_LABGRID_CLIENT", "labgrid-client")
    # CONWRT_ override first, then labgrid's NATIVE LG_COORDINATOR — the
    # old chain ignored a runner-set LG_COORDINATOR and always passed the
    # hardcoded default via -x (Codex P1 on #184).
    coordinator = os.environ.get("CONWRT_LABGRID_COORDINATOR") or os.environ.get("LG_COORDINATOR") or "ai-legion:20408"
    return subprocess.run(
        [client, "-x", coordinator, "-p", place, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _reservation_token(stdout: str) -> str:
    m = re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", stdout)
    return m.group(0) if m else ""


def _queue_wait_s() -> int:
    return int(os.environ.get("CONWRT_VENUE_QUEUE_WAIT_S", "300") or 300)


def _acquire_place(place: str) -> tuple[bool, str]:
    """Acquire a labgrid place, queueing on contention per the bench
    coordination rule (review debt conwrt#184, r4274274165): ONE blocking
    `reserve --wait` instead of silently skipping (or poll-acquiring —
    the 2026-10-19 reserve-churn starvation). Returns (ok, token-or-reason);
    the token must be cancelled after the matching release."""
    acquired = _labgrid(["acquire"], place, timeout=25)
    if acquired.returncode == 0:
        return True, ""
    reserved = _labgrid(["reserve", "--wait", f"name={place}"], place, timeout=_queue_wait_s())
    if reserved.returncode != 0:
        return False, f"reservation queue exhausted: {reserved.stderr.strip()[-200:]}"
    token = _reservation_token(reserved.stdout)
    second = _labgrid(["acquire"], place, timeout=25)
    if second.returncode != 0:
        if token:
            _labgrid(["cancel-reservation", token], place, timeout=25)
        return False, f"place reserved but acquire refused: {second.stderr.strip()[-200:]}"
    return True, token


@pytest.fixture(scope="session", params=VENUES, ids=[v.key for v in VENUES])
def venue(request):
    """A device to run commands on — QEMU VM, labgrid place, or direct SSH.

    Selected by the runner via CONWRT_VENUES (default: qemu-session only).
    Dark labgrid venues SKIP (never fail) — on a multi-agent host the place
    may be held by a sibling session or the device itself dark.
    """
    chosen = request.param
    if chosen.kind == "qemu-session":
        vm = request.getfixturevalue("openwrt_vm")
        yield VenueHandle(
            name=f"virtual-x86-64@qemu(127.0.0.1:{vm['port']})",
            run=_qemu_venue_runner(vm),
            ssh_target=(vm["host"], vm["port"], vm["key"]),
            model_id="virtual-x86-64",
        )
        return

    if chosen.kind == "direct":
        dev = direct_device(chosen.place or "")
        host = dev["host"]
        port = int(dev.get("port", 22))
        if dev.get("key"):
            dev["key"] = str(Path(dev["key"]).expanduser())

        def _direct_run(command: str, timeout: int):
            cmd = [
                "ssh",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=8",
                "-o",
                "LogLevel=ERROR",
            ]
            if dev.get("key"):
                cmd += ["-i", str(dev["key"])]
            cmd += ["-p", str(port), f"root@{host}", command]
            return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)

        yield VenueHandle(
            name=f"direct:{chosen.place}({host})",
            run=_direct_run,
            ssh_target=(host, port, dev.get("key")),
            model_id=dev.get("model"),
        )
        return

    place = chosen.place or ""
    acquired, token = _acquire_place(place)
    if not acquired:
        pytest.skip(
            f"labgrid place {place!r} not acquirable on "
            f"{os.environ.get('LG_COORDINATOR') or os.environ.get('CONWRT_LABGRID_COORDINATOR', 'ai-legion:20408')}: "
            f"{token}"
        )

    def _run(command: str, timeout: int):
        # Exporter-proxied SSH: this host has no route to the bench VLANs;
        # the labgrid client tunnels through the exporter host.
        r = _labgrid(["ssh", "--", command], place, timeout=timeout)
        if _venue_unreachable(r.stderr):
            pytest.skip(f"{place}: venue unreachable via labgrid (rc={r.returncode}): {r.stderr.strip()[-300:]}")
        return r

    try:
        yield VenueHandle(name=f"labgrid:{place}", run=_run)
    finally:
        _labgrid(["release"], place, timeout=25)
        if token:
            # free the allocated reservation instead of waiting out its
            # expiry (labgrid-coordination.md: cancel on abort paths)
            _labgrid(["cancel-reservation", token], place, timeout=25)


@pytest.fixture
def flash_lease(request):
    """§4.3 lease factory for MUTATING work on a hardware place.

    Usage: ``with flash_lease("x1860-1", story="sysupgrade") as lease: ...``.
    Protected places raise ProtectedPlaceError (before any coordinator
    call); CONWRT_FLASH_LEASE_DRY=1 keeps the lease local (zero subprocess)
    — CI and hardware-safe development must set it. VM venues don't take
    leases (the QEMU overlay is its own isolation).
    """

    def _make(place: str, story: str = ""):
        session = os.environ.get("CONWRT_SESSION_ID") or f"pid{os.getpid()}"
        return flash_lease_ctx(
            place,
            session=session,
            story=story or request.node.name,
        )

    return _make
