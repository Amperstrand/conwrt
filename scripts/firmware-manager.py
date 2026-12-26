#!/usr/bin/env python3
"""firmware-manager -- CLI tool for requesting, caching, and managing OpenWrt
firmware images via the ASU (Attended SysUpgrade) API.

Subcommands:
    request   Submit a firmware build request to ASU and download the result.
    list      Show all cached firmware images.
    show      Display full metadata for a specific firmware.
    find      Print the path to the latest cached firmware (for scripting).
    scrub     Replace the first-boot script an old cache entry still holds in
              clear with its sha256 digest (lists them first; --apply acts).
"""

import argparse
import hashlib
import json
import logging
import os
import re
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from model_loader import load_model
from model_loader import resolve_model_any as _resolve_registry_model
from config import load_config as _load_config
from flash.context import sha256_file
from profile.builder import build_plan
from profile.plan import fleet_secret_steps, undeclared_fleet_secret
from profile.render import names_a_secret, print_plan, without_secrets
from profile.target import (
    UnsupportedRelease,
    allow_unsupported_openwrt,
    bundle_releases,
    newest_release,
    release_standing,
    require_supported_release,
    track_parts,
    unsupported_model_label,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parent.parent
IMAGES_DIR = REPO_ROOT / "images"

DEFAULT_ASU_BASE = "https://sysupgrade.openwrt.org"
ASU_BASE = os.environ.get("CONWRT_ASU_BASE", DEFAULT_ASU_BASE)
# CVE-2024-54143 class: the public ASU server had build-artifact poisoning via
# truncated-hash + command injection. Set CONWRT_ASU_BASE to a self-hosted
# instance or imagebuilder for fleet work; every image is sha-pinned locally
# regardless (bench research 2026-11-10, conwrt-bench #166).
ASU_BUILD_URL = f"{ASU_BASE}/api/v1/build"
ASU_STORE_URL = f"{ASU_BASE}/store"
LATEST_VERSIONS_URL = f"{ASU_BASE}/json/v1/latest.json"

# --- Fleet-wide secret material --------------------------------------------
#
# One secret that more than one unit depends on. Today that is the fleet salt
# of the `fleet_identity` preset: every unit's root password and management
# key derive from it and the unit's MAC (profile/plan.py, "Fleet-wide secret
# material"). The ASU `defaults` is handed to the image builder and baked
# into the image, so with the salt in it one leak of the request is every
# unit's credentials. Such a request is refused before anything is sent
# (`check_fleet_secrets`).
#
# "Your own ASU" is a statement, not a guess: the operator lists its origin
# in CONWRT_SELF_HOSTED_ASU. The public instances are never anyone's own,
# listed or not; and an origin is compared only when its host is one a
# socket dials as written (`_host_fault`) — a look-alike spelling of a
# public instance is no origin at all.
#
# The Rust gate (`conwrt image --defaults <file>`: crates/conwrt-image,
# `fleet_gate`) is this one's twin for the one ASU path that passes no plan.
# It reads the marker line the plan layer writes first into a generated
# script (`profile.plan.FLEET_SECRET_MARKER`), holds the same host rule, and
# `crates/conwrt-image/tests/fixtures/fleet_gate.json` holds both gates to
# the same cases.

ENV_SELF_HOSTED_ASU = "CONWRT_SELF_HOSTED_ASU"
ENV_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU = "CONWRT_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU"
# The public ASU instances, as origins. DEFAULT_ASU_BASE is the first.
PUBLIC_ASU_ORIGINS = (DEFAULT_ASU_BASE, "https://asu.openwrt.org")

# ASU rejects bare branch tracks ("Unsupported branch: 24") — a track is
# resolved to a release by ONE rule (profile.target.newest_release). Live,
# the releases are ASU's latest.json: ASU builds only what it lists. Without
# a network they are what the committed wizard bundle was baked with
# (profile.target.bundle_releases) — the project's record of the latest
# stable releases, renewed by `python3 scripts/generate_site.py`. NOT a
# version policy: models/*.json openwrt.version stays the single source
# (docs/version-pins-ssot.md).

# Upstream ASU caps `defaults` at 20480 bytes (asu/config.py
# max_defaults_length; self-hosted may differ). Warn only: the server decides.
ASU_MAX_DEFAULTS_LENGTH = 20480

POLL_INTERVAL = 10
POLL_TIMEOUT = 600

logger = logging.getLogger("conwrt.firmware")

_latest_versions_cache: Optional[list[str]] = None

# ---------------------------------------------------------------------------
# HTTP helpers (stdlib only)
# ---------------------------------------------------------------------------


def _http_get_json(url: str, timeout: int = 30) -> dict[str, Any]:
    """GET a URL and return parsed JSON. Raises on non-200."""
    logger.debug("GET %s", url)
    req = urllib.request.Request(url, headers={"User-Agent": "conwrt-firmware-manager/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode()
        return json.loads(body)


def _http_post_json(url: str, data: dict[str, Any], timeout: int = 30) -> dict[str, Any]:
    """POST JSON to a URL and return parsed response."""
    payload = json.dumps(data).encode()
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "conwrt-firmware-manager/1.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode()
        return json.loads(body)


# ---------------------------------------------------------------------------
# SHA-256 helpers
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# SSH key handling
# ---------------------------------------------------------------------------


# SSH public-key parsing lives in config.read_ssh_pubkey; WiFi helpers live in
# profile.wifi (re-exported above for backward compatibility).


# ---------------------------------------------------------------------------
# Metadata helpers
# ---------------------------------------------------------------------------


def _metadata_path(profile: str, request_hash: str) -> Path:
    return IMAGES_DIR / profile / request_hash / "build.metadata.json"


# Cache entries already announced as holding their script in clear (once
# per file and process: `find` and the flash read the same entry repeatedly).
_warned_plaintext_defaults: set[Path] = set()


def _plaintext_defaults_warning(path: Path) -> str:
    """What is said of a cache entry that still holds its first-boot script
    in clear — one written before 2026-12-26, when #1453 merged. No part of
    the script is in it."""
    shown = path
    if path.is_relative_to(IMAGES_DIR):
        shown = Path("images") / path.relative_to(IMAGES_DIR)
    return "\n".join(
        [
            f"a cached build still holds its first-boot script in clear: {shown}",
            "  It was written before 2026-12-26; since then a build's metadata keeps the sha256 of that script only.",
            "  The script carries every secret baked into the image — the root password, a PSK,",
            "  and the fleet salt when the fleet_identity preset was enabled.",
            "  `firmware-manager.py scrub` lists such entries; `firmware-manager.py scrub --apply` replaces each script with its digest.",
            "  A fleet salt that was ever requested from a public image builder, or sits in such an entry, is exposed: rotate it.",
        ]
    )


def _read_metadata(profile: str, request_hash: str) -> Optional[dict[str, Any]]:
    path = _metadata_path(profile, request_hash)
    if not path.exists():
        legacy_path = IMAGES_DIR / profile / request_hash / f"{request_hash}.metadata.json"
        if not legacy_path.exists():
            return None
        path = legacy_path
    try:
        meta = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return None
    if not isinstance(meta, dict):
        return None
    if meta.get("defaults") and path not in _warned_plaintext_defaults:
        # Said on stderr whatever the logging configuration is: the `conwrt`
        # CLI configures none. The file itself is not rewritten by a read.
        _warned_plaintext_defaults.add(path)
        loud("WARNING", _plaintext_defaults_warning(path))
    return meta


def _scrubbed_entry(meta: Mapping[str, Any]) -> dict[str, Any]:
    """A cache entry with the first-boot script it still holds replaced by
    its sha256 — what an entry written since 2026-12-26 holds instead. The
    other keys are kept, in the entry's own order, the digest standing where
    the script was. A digest the entry already carries is kept as it is; an
    empty one is no digest (the Rust ``digested()`` fills it too)."""
    script = meta.get("defaults")
    if not script:
        return dict(meta)
    digest = str(meta.get("defaults_sha256") or "") or defaults_sha256(str(script))
    scrubbed: dict[str, Any] = {}
    for key, value in meta.items():
        if key == "defaults":
            scrubbed.setdefault("defaults_sha256", digest)
        elif key == "defaults_sha256":
            scrubbed["defaults_sha256"] = digest
        else:
            scrubbed[key] = value
    return scrubbed


def _scrub_target(path: Path) -> tuple[Optional[Path], str, str]:
    """The file ``scrub --apply`` rewrites for the cache entry read at
    *path*, how to announce it, and — when it is ``None`` — why nothing can
    be done.

    A cache entry's metadata is read by its name, and that name may be a
    symbolic link: the script is in the file it points at, so THAT file is
    what gets scrubbed, and the link leads to the scrubbed file. Replacing
    the link by a new file (what a plain rename does) would leave the whole
    script in the target, where no later scrub looks."""
    if not path.is_symlink():
        return path, "", ""
    link = f" -> {os.readlink(path)}"
    target = path.resolve()
    if not target.is_file():
        return None, link, "the symbolic link leads to something that is not a file"
    return target, link, ""


def _rewrite_file(path: Path, text: str) -> str:
    """Write *text* over the file at *path* so that no name of it keeps the
    old content; says how ("", or ``" in place (N names)"``).

    A file with one name is replaced through a temporary file beside it: a
    reader sees the old file or the new one, never a half-written one. A
    file with several names — a hard link — cannot be replaced that way
    without leaving the old content under its other names, so its one inode
    is rewritten in place. The file's mode is kept either way."""
    info = path.stat()
    if info.st_nlink > 1:
        fd = os.open(path, os.O_WRONLY | os.O_TRUNC)
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        return f" in place ({info.st_nlink} names)"
    mode = stat.S_IMODE(info.st_mode)
    tmp = path.with_name(path.name + ".scrub-tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return ""


def _cache_metadata_files(profile_filter: Optional[str]) -> list[tuple[Path, str]]:
    """Every cache entry's metadata file with its profile: ``build.metadata.json``,
    or the legacy ``<cache key>.metadata.json`` where only that exists."""
    if not IMAGES_DIR.exists():
        return []
    found: list[tuple[Path, str]] = []
    for profile_dir in sorted(IMAGES_DIR.iterdir()):
        if not profile_dir.is_dir():
            continue
        if profile_filter and profile_dir.name != profile_filter:
            continue
        for hash_dir in sorted(profile_dir.iterdir()):
            if not hash_dir.is_dir():
                continue
            canonical = hash_dir / "build.metadata.json"
            legacy = hash_dir / f"{hash_dir.name}.metadata.json"
            if canonical.is_file():
                found.append((canonical, profile_dir.name))
            elif legacy.is_file():
                found.append((legacy, profile_dir.name))
    return found


def _find_cached_firmware(profile: str, request_hash: str) -> Optional[Path]:
    """Check if a firmware is already cached and verified."""
    meta = _read_metadata(profile, request_hash)
    if meta is None:
        return None
    images = meta.get("images", [])
    for img in images:
        if not img.get("verified"):
            return None
    hash_dir = IMAGES_DIR / profile / request_hash
    if hash_dir.exists():
        return hash_dir
    return None


# ---------------------------------------------------------------------------
# ASU query: default packages
# ---------------------------------------------------------------------------



def _compute_cache_key(
    distro: str,
    version: str,
    target: str,
    profile: str,
    packages: Optional[list[str]],
    defaults_script: Optional[str],
) -> str:
    payload = (
        f"{distro}\n{version}\n{target}\n{profile}\n"
        f"{':'.join(sorted(packages or []))}\n{defaults_script or ''}"
    )
    return hashlib.sha256(payload.encode()).hexdigest()


def defaults_sha256(defaults_script: Optional[str]) -> str:
    """sha256 of a first-boot script — the digest a cache entry and a dry-run
    summary carry in place of the script. "" when none was baked."""
    return hashlib.sha256(defaults_script.encode()).hexdigest() if defaults_script else ""


# ---------------------------------------------------------------------------
# Fleet-secret gate
# ---------------------------------------------------------------------------

_DEFAULT_PORT = {"http": 80, "https": 443}


# What stands at the ends of a URL is no part of it: urlsplit drops leading
# C0 controls itself, the URL parser reqwest uses does the same, and a shell
# hands a trailing newline or an environment's stray control character
# along. Both gates trim whitespace and C0 controls at both ends alike — the
# Rust gate used to trim Unicode whitespace only, so `https://HOST\x1c` was
# self-hosted here and no origin there (#1454 review). What remains of the
# host is then held to `_host_fault`.
_EDGE_CHARS_RE = re.compile(r"^[\s\x00-\x1f]+|[\s\x00-\x1f]+$")


def _trim_ends(url: str) -> str:
    """*url* without its leading and trailing whitespace and C0 controls."""
    return _EDGE_CHARS_RE.sub("", str(url))


def _split_url(url: str) -> Optional[tuple[urllib.parse.SplitResult, Optional[int]]]:
    """*url* as (parts, port) when it is a plain http(s) URL with a host — no
    userinfo, a port that parses (None when none is written). None otherwise:
    no scheme, a bare host name, a bad port."""
    try:
        parts = urllib.parse.urlsplit(_trim_ends(url))
        if parts.scheme.lower() not in _DEFAULT_PORT or not parts.hostname:
            return None
        if parts.username is not None or parts.password is not None:
            return None
        port = parts.port  # ValueError when it does not parse
    except ValueError:
        return None
    return parts, port


def _origin_of_url(url: str) -> Optional[tuple[str, str, int]]:
    """The origin of *url*: scheme, host, port — host lower-cased, a default
    port made explicit. ``https://HOST`` and ``https://host:443`` are one
    origin; ``http://HOST`` is another; so are ``HOST`` and ``HOST.`` (the
    DNS root's dot names the same host). None when *url* is no plain http(s)
    URL — or when its host is not one a socket dials as written
    (:func:`_host_fault`)."""
    split = _split_url(url)
    if split is None:
        return None
    parts, port = split
    host = _host_of(parts)
    if not host or _host_fault(host, bracketed="[" in parts.netloc) is not None:
        return None
    scheme = parts.scheme.lower()
    return scheme, host, port if port is not None else _DEFAULT_PORT[scheme]


# A host as the socket layer dials it. A name: ASCII letters, digits, '.',
# '_' and '-' (an internationalised name is written in punycode). An IPv6
# literal, in brackets: hex digits, ':' and '.'. Nothing else is compared —
# see `_host_fault` for why.
_NAME_HOST_RE = re.compile(r"[a-z0-9._-]+")
_IPV6_LITERAL_RE = re.compile(r"[0-9a-f:.]+")

# Said once, after the reason a host is no host of a valid origin.
_HOST_RULE = (
    "A host is a name in plain ASCII — letters, digits, dots, underscores and hyphens, "
    "an internationalised name in punycode (xn--…) — or an IPv6 literal in brackets; "
    "a look-alike of a public instance is never self-hosted."
)


def _host_of(parts: urllib.parse.SplitResult) -> str:
    """The host of parsed *parts* as an origin compares it: lower-cased, the
    DNS root's dot dropped."""
    host = (parts.hostname or "").lower()
    return host[:-1] if host.endswith(".") else host


def _host_fault(host: str, *, bracketed: bool) -> Optional[str]:
    """Why *host* is no host of a valid origin, ``None`` when it is one — or
    when there is none at all, which is "no plain URL", not a look-alike.

    The host used to be compared as ``urlsplit`` returns it, and that let a
    look-alike of a public instance count as self-hosted when an operator
    listed exactly that string (#1453 review): the socket layer IDNA-encodes
    ``sysupgrade.openwrt\\u00ad.org`` — a soft hyphen — into the public host,
    so the request really went there; ``\\u3002`` and a full-width letter
    read as the public host to a person; ``%2e`` is a dot to a decoder. A
    backslash is a slash to a URL parser, and a space or a control character
    is nothing a host name has. So only a host that means one thing to
    every reader is an origin anyone can list. The Rust gate
    (``conwrt_image::fleet_gate``) holds the same rule;
    ``crates/conwrt-image/tests/fixtures/fleet_gate.json`` holds both to it.
    """
    if not host:
        return None
    if not host.isascii():
        return "not plain ASCII"
    if "%" in host:
        return "percent-encoded"
    if not (_IPV6_LITERAL_RE if bracketed else _NAME_HOST_RE).fullmatch(host):
        return "built of characters no host name has"
    return None


def _host_fault_of(url: str) -> Optional[tuple[str, str]]:
    """The host of *url* and the reason it is no host of a valid origin;
    ``None`` when it is one, or when *url* is no plain http(s) URL at all
    (userinfo included: such a URL is not looked at, and never repeated)."""
    split = _split_url(url)
    if split is None:
        return None
    parts, _port = split
    fault = _host_fault(_host_of(parts), bracketed="[" in parts.netloc)
    return None if fault is None else (fault, _host_of(parts))


def _shown_host(host: str) -> str:
    """A host for a message: every character that is not plain printable
    ASCII written as an escape, so a look-alike shows what it is made of."""
    return host.encode("unicode_escape").decode("ascii")


def _host_notes(base: str, env: Optional[Mapping[str, str]]) -> list[str]:
    """Lines for the gate's messages when the host of the base or of a listed
    entry is no host of a valid origin: what was written, and that it counts
    for nothing."""
    notes: list[str] = []
    problem = _host_fault_of(base)
    if problem is not None:
        fault, host = problem
        notes.append(
            f"CONWRT_ASU_BASE's host is not a valid origin: it is {fault} "
            f"({_shown_host(host)}). {_HOST_RULE}"
        )
    for entry in _listed_entries(env):
        # the base's own host, listed as itself, is already said
        said = _host_fault_of(entry)
        if said is not None and said != problem:
            fault, host = said
            notes.append(
                f"{ENV_SELF_HOSTED_ASU} lists a host that is not a valid origin: it is {fault} "
                f"({_shown_host(host)}). The entry lists nothing."
            )
    return notes


def _origin_text(origin: tuple[str, str, int]) -> str:
    """The origin the way CONWRT_SELF_HOSTED_ASU writes it."""
    scheme, host, port = origin
    host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host}" + ("" if port == _DEFAULT_PORT[scheme] else f":{port}")


def _listed_origin(entry: str) -> Optional[tuple[str, str, int]]:
    """The origin a CONWRT_SELF_HOSTED_ASU entry names — only when the entry
    IS an origin: scheme, host, an optional port, nothing else (a trailing
    slash aside)."""
    split = _split_url(entry)
    if split is None:
        return None
    parts, _port = split
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return None
    return _origin_of_url(entry)


# The public instances in origin form, and their hosts — what no listing can
# make self-hosted.
_PUBLIC_ORIGINS = frozenset(origin for origin in map(_origin_of_url, PUBLIC_ASU_ORIGINS) if origin is not None)
_PUBLIC_HOSTS = frozenset(host for _scheme, host, _port in _PUBLIC_ORIGINS)


def _is_public(origin: Optional[tuple[str, str, int]]) -> bool:
    """Whether *origin* is one no listing can make the operator's own: a
    public instance — on any scheme and port, it is still that instance — or
    no plain http(s) origin at all."""
    return origin is None or origin in _PUBLIC_ORIGINS or origin[1] in _PUBLIC_HOSTS


def _listed_entries(env: Optional[Mapping[str, str]]) -> list[str]:
    """The entries of ``CONWRT_SELF_HOSTED_ASU`` in *env* (the process
    environment by default): comma-, whitespace- or C0-control-separated —
    the same three the Rust gate separates on."""
    environ = os.environ if env is None else env
    return [entry for entry in re.split(r"[,\s\x00-\x1f]+", str(environ.get(ENV_SELF_HOSTED_ASU, ""))) if entry]


def asu_is_self_hosted(base: str, env: Optional[Mapping[str, str]] = None) -> bool:
    """Whether *base* (``ASU_BASE``) names an ASU the operator declared their
    own: its origin is listed in ``CONWRT_SELF_HOSTED_ASU`` in *env* (the
    process environment by default) — one origin or several, comma- or
    whitespace-separated.

    The match is on the exact origin, scheme, host and port; the base itself
    may carry a path. The public instances are never self-hosted, listed or
    not — on any scheme or port (:func:`_is_public`). A base or an entry that
    is not a valid origin counts for nothing: nothing is guessed from a
    host name alone.
    """
    origin = _origin_of_url(base)
    if _is_public(origin):
        return False
    return any(_listed_origin(entry) == origin for entry in _listed_entries(env))


def _shown_base(base: str) -> str:
    """*base* for a message: origin and path, never userinfo."""
    split = _split_url(base)
    origin = _origin_of_url(base)
    if split is None or origin is None:
        return "<not a plain http(s) URL>"
    return _origin_text(origin) + split[0].path


def fleet_secret_refusal(
    labels: str, base: str, notes: Sequence[str] = ()
) -> str:
    """The refusal as the operator reads it: what carries the secret, why it
    stops here, and the ways out. No value of any secret is in it. *notes*
    (:func:`_host_notes`) are said after the ways out."""
    origin = _origin_of_url(base)
    if origin is None or _is_public(origin):
        own = "https://<your-asu-host>"
        way_out = (
            f"your own ASU — CONWRT_ASU_BASE={own} (the existing override) and "
            f"{ENV_SELF_HOSTED_ASU}={own}, that same origin"
        )
    else:
        way_out = (
            f"CONWRT_ASU_BASE names {_origin_text(origin)}, which is not listed as yours — "
            f"set {ENV_SELF_HOSTED_ASU}={_origin_text(origin)} (that exact origin)"
        )
    return "\n".join(
        [
            "REFUSED: this image request carries fleet-wide secret material to a public "
            f"image builder ({_shown_base(base)}).",
            f"  step(s) carrying it: {labels}",
            "  It derives every unit's root password and management key: one leak of the "
            "request yields every unit's credentials.",
            "  Ways out:",
            f"    (a) {way_out}.",
            "        The public instances are never self-hosted, listed or not.",
            "    (b) deliver the secret at adoption: leave the use case out of the image",
            "        (not in [use_cases].enabled when the image is requested) and apply it",
            "        to the unit afterwards — `conwrt configure` sends it over SSH to",
            "        that one unit.",
            f"  To accept the exposure knowingly: {ENV_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU}=1 "
            "(the request is sent, with a warning).",
            *(f"  {note}" for note in notes),
        ]
    )


def fleet_secret_warning(
    labels: str, base: str, notes: Sequence[str] = ()
) -> str:
    """The warning under ``CONWRT_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU=1``."""
    return "\n".join(
        [
            f"fleet-wide secret material is going to a PUBLIC image builder ({_shown_base(base)}).",
            f"  step(s) carrying it: {labels}",
            f"  {ENV_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU} is set, so it is sent on your word: "
            "one leak yields every unit's credentials.",
            *(f"  {note}" for note in notes),
        ]
    )


def check_fleet_secrets(
    plan: Any,
    defaults_script: str,
    base: str,
    env: Optional[Mapping[str, str]] = None,
) -> tuple[str, str]:
    """The gate on the request about to be built: ``(refusal, warning)`` — at
    most one of them is not empty.

    Asked of a request whose ``defaults`` would carry fleet-wide secret
    material: a step of *plan* that ``profile.plan.fleet_secret_steps`` names,
    or — in the finished *defaults_script* itself — the marker line the plan
    layer writes first or a v1 fleet derivation line (the text is checked
    too, so nothing reaches the builder on the strength of a plan that did
    not declare it). Nothing of the kind, or a builder that is self-hosted
    (:func:`asu_is_self_hosted`): not asked. Otherwise refused — unless
    ``CONWRT_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU`` is exactly ``1`` in *env*,
    which sends it with a warning.

    A plan without ``steps`` is not a plan this can vouch for: the attribute
    error propagates and nothing is sent.
    """
    steps = fleet_secret_steps(plan)
    undeclared = undeclared_fleet_secret(defaults_script or "")
    if not steps and not undeclared:
        return "", ""
    if asu_is_self_hosted(base, env):
        return "", ""
    labels = ", ".join(dict.fromkeys(step.label for step in steps)) or undeclared
    environ = os.environ if env is None else env
    notes = _host_notes(base, env)
    if str(environ.get(ENV_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU, "")).strip() == "1":
        return "", fleet_secret_warning(labels, base, notes)
    return fleet_secret_refusal(labels, base, notes), ""


def loud_line(level: str, text: str) -> str:
    """The line :func:`loud` writes."""
    return f"{level}: {text}\n"


def loud(level: str, text: str) -> str:
    """Say *text* on stderr whatever the logging configuration is, and return
    what was written.

    The ``conwrt`` CLI configures no logging: there a logger record reaches
    the operator only through the last-resort handler, and not at all under
    one configured elsewhere. The gate's two messages are the reason a flash
    stops or a warning is owed, so they do not depend on that."""
    line = loud_line(level, text)
    sys.stderr.write(line)
    return line


# ---------------------------------------------------------------------------
# request subcommand
# ---------------------------------------------------------------------------


def _fetch_latest_versions() -> list[str]:
    global _latest_versions_cache
    if _latest_versions_cache is None:
        try:
            latest = _http_get_json(LATEST_VERSIONS_URL, timeout=10).get("latest") or []
            _latest_versions_cache = [str(v) for v in latest]
        except (urllib.error.URLError, OSError, ValueError):
            _latest_versions_cache = []
    return _latest_versions_cache


def resolve_asu_version(version: str, *, offline: bool = False) -> str:
    """Resolve a version alias to a concrete ASU-accepted version string.

    A track ("25", "24.10") is the newest release that carries its numbers
    (profile.target.newest_release): from ASU's latest.json live, from the
    committed wizard bundle when *offline*, or live when latest.json could
    not be read or lists no release of the track — with a warning that says
    which. A track neither names is returned as given ("unresolved": ASU
    rejects it). Concrete versions pass through.
    """
    v = version.strip()
    if not v:
        return v
    if v.upper() == "SNAPSHOT":
        return "SNAPSHOT"
    base = v.split("-")[0]
    if "-" in v or track_parts(base) is None:
        return v
    if offline:
        fallback = newest_release(bundle_releases(), base)
        if fallback:
            logger.warning(
                "%s not consulted (offline) — using the wizard bundle's %s -> %s",
                LATEST_VERSIONS_URL, v, fallback,
            )
            return fallback
        return v
    latest = _fetch_latest_versions()
    resolved = newest_release(latest, base)
    if resolved:
        return resolved
    fallback = newest_release(bundle_releases(), base)
    if fallback:
        # Which of the two it was, in the log: a list that was read and has
        # no such track is not an unreachable one.
        logger.warning(
            "%s %s — using the wizard bundle's %s -> %s",
            LATEST_VERSIONS_URL,
            f"lists no {v}.x stable release ({len(latest)} listed)" if latest else "unreachable",
            v, fallback,
        )
        return fallback
    return v


def version_source(requested: str, resolved: str, *, offline: bool = False) -> str:
    """Where *resolved* came from: explicit | alias (SNAPSHOT) | asu-latest
    | pinned-fallback (a track resolved from the wizard bundle: offline, or
    latest.json unreachable live) | unresolved (a bare track ASU rejects)."""
    req = requested.strip()
    if req.upper() == "SNAPSHOT":
        return "alias"
    if resolved == req:
        if req and "-" not in req and track_parts(req.split("-")[0]) is not None:
            return "unresolved"
        return "explicit"
    if offline:
        return "pinned-fallback"
    # Only a version latest.json listed came from ASU (cached; no connection).
    return "asu-latest" if resolved in _fetch_latest_versions() else "pinned-fallback"


def _resolve_packages(
    plan: Any,
    cfg: Any,
    packages_str: Optional[str],
    netconsole_target: Optional[str],
) -> Optional[list[str]]:
    """The exact `packages` list ASU gets — ONE definition for dry-run and
    live (the dry-run used to drop kmod-netconsole). None = key omitted."""
    extras = list(cfg.extra_packages)
    if packages_str:
        extras += [p.strip() for p in packages_str.split(",") if p.strip()]
    if netconsole_target:
        extras.append("kmod-netconsole")
    combined = list(dict.fromkeys(plan.all_packages() + extras))
    remove = plan.all_packages_remove()
    if remove:
        combined = [p for p in combined if p not in remove]
    return combined or None


def cmd_request(args: argparse.Namespace) -> int:
    profile: str = args.profile
    requested_version: str = args.version
    offline: bool = bool(getattr(args, "offline", False))
    dry_run: bool = bool(getattr(args, "dry_run", False))
    if offline and not dry_run:
        logger.error("--offline only applies to --dry-run: a real build request has to reach ASU")
        return 2
    # The minimum supported release (owner ruling 2026-12-25,
    # docs/version-pins-ssot.md): ASU is never asked to build anything below
    # 25.12.7, nor a version that names no stable release. Before anything
    # else here — before the version is resolved (a branch track asks ASU
    # for latest.json), before the cache is consulted, before a dry run
    # prints, before the POST — so a dry run answers what the live path
    # would do: the same refusal. CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1
    # proceeds, with the warning said here.
    #
    # A species' own qualified line is refused as what it is: when the asked
    # version is the registry model's openwrt.version and that line is below
    # the minimum, the refusal names the species, its line, the image
    # published for it and the doors (--version names what the unit runs).
    registry_model = _resolve_registry_model(profile)
    label = (
        unsupported_model_label(registry_model, has_version_flag=True)
        if registry_model is not None
        and str(registry_model.get("openwrt", {}).get("version", "")) == requested_version.strip()
        else None
    )
    if label is not None:
        if allow_unsupported_openwrt():
            loud("WARNING", label.warning)
        else:
            loud("ERROR", label.refusal)
            return 1
    else:
        try:
            require_supported_release(requested_version,
                                      warn=lambda text: loud("WARNING", text))
        except UnsupportedRelease as refusal:
            loud("ERROR", str(refusal))
            return 1
    target: Optional[str] = args.target
    packages_str: Optional[str] = args.packages
    ssh_key_path: Optional[str] = args.ssh_key
    cfg = _load_config()
    password: Optional[str] = args.password
    wan_ssh: bool = args.wan_ssh or cfg.wan_ssh
    tofb: bool = args.tofb or cfg.tofb
    lan_ip_flag: Optional[str] = getattr(args, "lan_ip", None)
    if lan_ip_flag:
        # fail fast, before any ASU submission — same guard as the
        # sysupgrade overlay path (#828 parity)
        import ipaddress as _ipa
        try:
            if _ipa.ip_address(lan_ip_flag).version != 4:
                raise ValueError("not IPv4")
        except ValueError as exc:
            logger.error("--lan-ip must be an IPv4 literal, got %r (%s)",
                         lan_ip_flag, exc)
            return 1

    if not ssh_key_path:
        if cfg.ssh_public_key_path:
            ssh_key_path = cfg.ssh_public_key_path

    extra_pub_keys = cfg.ssh_all_keys[1:] if len(cfg.ssh_all_keys) > 1 else None

    model_data = None
    model_capabilities: Optional[list[str]] = getattr(args, "model_capabilities", None)

    if not target:
        model_data = _resolve_registry_model(profile)
        if model_data is None:
            logger.error(
                "unknown profile '%s': no models/*.json matches it as model id, "
                "underscored id, or openwrt.profile", profile,
            )
            return 1
        target = model_data["openwrt"]["target"]
        model_capabilities = model_data.get("capabilities", [])
        logger.info(
            "resolved target=%s from model %s",
            target,
            model_data.get("vendor", model_data.get("id", profile)),
        )

    if not target:
        logger.error("could not resolve target for profile '%s'", profile)
        return 1

    # ASU expects the image-builder profile name — a per-device fact
    # (openwrt.profile, ultimately from the target's profiles.json),
    # NOT derivable by separator-swapping the model id, and the swap is
    # NOT invertible ('glinet-mt3000' the id vs 'glinet_gl-mt3000' the
    # profile). Callers may pass the model id, its underscored form, or
    # the profile itself — with or without an explicit --target — and
    # the registry wins whenever the profile maps to a known model.
    # The cache is keyed by the SAME canonical name (matching the Rust
    # conwrt-image layout), so a cache hit always identifies the actual
    # ASU request (#487/#506 lineage).
    asu_profile: str = profile
    registry = model_data if model_data is not None else _resolve_registry_model(profile)
    if registry is not None:
        asu_profile = registry["openwrt"].get("profile") or profile
        if asu_profile != profile:
            logger.info("ASU profile '%s' (registry; arg was '%s')", asu_profile, profile)

    # Rendered as for a live request, before the gate — in a dry run too,
    # because the dry run is the operator's look at this plan. Some presets
    # contact their OWN provider's API while rendering: the NordVPN presets
    # with an access token exchange it there, tollgate reads an exchange
    # rate. That is the operator's own credentials going to their own
    # provider, not to the builder. (Until #1454's revert of the same day,
    # a dry run rendered inside the offline guard and could not show such a
    # plan at all.) What never leaves for a public builder is the gate's
    # business, and it is asked below — before any request to the builder.
    plan = build_plan(
        cfg,
        mode="asu_build",
        model_capabilities=model_capabilities,
        ssh_key_path=ssh_key_path,
        password=password,
        wan_ssh=wan_ssh,
        tofb=tofb,
        extra_pub_keys=extra_pub_keys,
        disable_dhcp=cfg.disable_lan_dhcp,
        lan_ip=lan_ip_flag or "",
    )
    defaults_script = plan.asu_defaults_script()
    ssh_key_cleaned = plan.ssh_key_cleaned
    ssh_key_source = plan.ssh_key_source

    netconsole_target = getattr(args, "netconsole", None)
    if netconsole_target:
        # Remote kernel+userspace log streaming via logd (uci log_ip): the
        # PROVEN path — logd captures the kernel ring from preinit and the
        # logread forwarder ships it to the receiver. The modules.d
        # netconsole approach this replaces NEVER worked live: netconsole's
        # config is a core_param (kernel command line only), so a modprobe
        # arg cannot configure a target — the module loads and prints
        # "network logging started" while forwarding nothing (found by
        # live-testing a baked image 2026-11-28).
        defaults_script = (defaults_script or "") + f"""
uci set system.@system[0].log_ip='{netconsole_target}'
uci set system.@system[0].log_port='514'
uci commit system
"""
        logger.info("remote log streaming baked: logd -> %s:514 (kernel+userspace)", netconsole_target)

    # One wire payload + cache key for dry-run AND live.
    packages_to_send: Optional[list[str]] = _resolve_packages(
        plan, cfg, packages_str, netconsole_target)
    defaults_bytes = len(defaults_script.encode()) if defaults_script else 0
    if defaults_bytes > ASU_MAX_DEFAULTS_LENGTH:
        logger.warning("defaults script is %d bytes; ASU rejects more than %d",
                       defaults_bytes, ASU_MAX_DEFAULTS_LENGTH)

    # Fleet-wide secret material never leaves for a public image builder —
    # before the version is resolved (a branch track asks ASU for
    # latest.json), before the cache is consulted, before a dry run prints,
    # before the POST. A dry run answers what the live path would do: the
    # same refusal. Both texts are left on the args for a caller that reports
    # them its own way (conwrt/asu_preview.py).
    args.fleet_secret_refusal, args.fleet_secret_warning = check_fleet_secrets(plan, defaults_script, ASU_BASE)
    if args.fleet_secret_refusal:
        loud("ERROR", args.fleet_secret_refusal)
        return 1
    if args.fleet_secret_warning:
        loud("WARNING", args.fleet_secret_warning)

    version = resolve_asu_version(requested_version, offline=offline)
    if version != requested_version:
        logger.info("version %s resolves to %s (%s)", requested_version, version,
                    version_source(requested_version, version, offline=offline))
    # A track is judged by the release it resolved TO, not by its label: the
    # label "25" passes the floor above, and a lagging latest.json or a stale
    # bundle record can still name a release below the minimum. Only when the
    # label itself was supported — an unsupported explicit version was
    # already refused, or already warned once, by the gate above.
    if version != requested_version and release_standing(requested_version) == "supported":
        try:
            require_supported_release(version, warn=lambda text: loud("WARNING", text))
        except UnsupportedRelease as refusal:
            loud("ERROR", str(refusal))
            return 1
    build_request: dict[str, Any] = {
        "distro": "openwrt",
        "version": version,
        "target": target,
        "profile": asu_profile,
    }
    if packages_to_send:
        build_request["packages"] = packages_to_send
    if defaults_script:
        build_request["defaults"] = defaults_script
    cache_key = _compute_cache_key(
        "openwrt", version, target, asu_profile, packages_to_send, defaults_script,
    )
    # The caller selects the image inside THIS build dir (conwrt/firmware.py).
    args.asu_cache_key = cache_key

    if dry_run:
        print_plan(plan)
        print()
        cached = _find_cached_firmware(asu_profile, cache_key)
        # Structured twin of the text below, for conwrt asu-preview: still
        # ONE place that builds the request.
        summary: dict[str, Any] = {
            "endpoint": ASU_BUILD_URL,
            "request": build_request,
            "requested_version": requested_version,
            "version_source": version_source(
                requested_version, version, offline=offline),
            "defaults_lines": len(defaults_script.splitlines()) if defaults_script else 0,
            "defaults_bytes": defaults_bytes,
            "defaults_sha256": defaults_sha256(defaults_script),
            "cache_key": cache_key,
            "cache_dir": str(IMAGES_DIR / asu_profile / cache_key),
            "cached": str(cached) if cached else None,
            # A password drawn per flash => a new key every time: never cached.
            "cache_key_deterministic": not bool(getattr(args, "password_is_random", False)),
            "plan": plan,
        }
        args.dry_run_summary = summary
        # Never print the root password: not here, not in the request, not
        # in the defaults script (the wizard's preview has done the same
        # since it exists).
        print("ASU build request (dry run):")
        shown = {**build_request,
                 "defaults_lines": summary["defaults_lines"],
                 "version_source": summary["version_source"]}
        if build_request.get("defaults"):
            shown["defaults"] = without_secrets(build_request["defaults"])
        print(json.dumps(shown, indent=2))
        if defaults_script:
            print()
            print("--- defaults script ---")
            print(without_secrets(defaults_script))
        # The cache key is a hash over the defaults script. With a literal
        # password in it the key is an offline guess oracle for that password;
        # a WiFi PSK or a VPN key chosen by an operator makes it one for that
        # secret. The cached path contains the key: both are withheld.
        literal_password = bool(password) and not getattr(args, "password_is_random", False)
        chosen_secret = literal_password or names_a_secret(defaults_script or "")
        if literal_password:
            print("\ncache_key=<withheld: derived from the defaults script, which "
                  "carries the password>")
        elif chosen_secret:
            print("\ncache_key=<withheld: derived from the defaults script, which "
                  "carries a secret an operator chose>")
        else:
            print(f"\ncache_key={cache_key}")
        if cached:
            where = Path(cached).name if chosen_secret else cached
            print(f"cached=yes — a verified build exists at {where}; the live path "
                  "would NOT contact ASU")
        else:
            print("cached=no — the live path would POST this build to ASU")
        return 0

    if defaults_script:
        logger.info(
            "defaults script: %d lines%s",
            len(defaults_script.splitlines()),
            " (includes SSH key)" if ssh_key_cleaned else "",
        )
    if packages_to_send:
        logger.info("extra packages (%d): %s", len(packages_to_send), packages_to_send)

    cached = _find_cached_firmware(asu_profile, cache_key)
    if cached:
        logger.info("firmware already cached at %s (cache key=%s)", cached, cache_key[:12])
        print(str(cached))
        return 0

    logger.info("submitting build request to ASU...")
    try:
        build_response = _http_post_json(ASU_BUILD_URL, build_request, timeout=30)
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode()
        except UnicodeDecodeError:
            pass
        logger.error("ASU build request failed (HTTP %d): %s", exc.code, body)
        return 1
    except urllib.error.URLError as exc:
        logger.error("ASU build request failed: %s", exc)
        return 1

    request_hash = build_response.get("request_hash")
    if not request_hash:
        logger.error("ASU did not return a request_hash: %s", build_response)
        return 1

    logger.info("build enqueued, request_hash=%s", request_hash)

    status_url = f"{ASU_BUILD_URL}/{request_hash}"
    deadline = time.time() + POLL_TIMEOUT
    status_data: dict[str, Any] = {}

    while time.time() < deadline:
        try:
            status_data = _http_get_json(status_url, timeout=15)
        except (json.JSONDecodeError, urllib.error.URLError) as exc:
            logger.warning("poll error: %s", exc)
            time.sleep(POLL_INTERVAL)
            continue

        status = status_data.get("status", "")
        if status in ("pending", "building", 202):
            logger.info("build status: %s, polling in %ds...", status, POLL_INTERVAL)
            time.sleep(POLL_INTERVAL)
            continue

        break
    else:
        logger.error("build timed out after %ds", POLL_TIMEOUT)
        return 1

    if status_data.get("status") not in ("done", 200):
        logger.error(
            "build failed: status=%s detail=%s message=%s",
            status_data.get("status"),
            status_data.get("detail", ""),
            status_data.get("message", ""),
        )
        return 1

    logger.info("build complete: %s", status_data.get("build_at", "unknown"))

    bin_dir = status_data.get("bin_dir", request_hash)
    image_list = status_data.get("images", [])
    if not image_list:
        logger.error("ASU response contains no images")
        return 1

    hash_dir = IMAGES_DIR / asu_profile / cache_key
    hash_dir.mkdir(parents=True, exist_ok=True)

    downloaded_images: list[dict[str, Any]] = []

    for img_info in image_list:
        filename = img_info.get("name", "")
        expected_sha = img_info.get("sha256", "")
        size = img_info.get("size", 0)

        if not filename:
            logger.warning("skipping image entry with no filename")
            continue

        download_url = f"{ASU_STORE_URL}/{bin_dir}/{filename}"
        dest_path = hash_dir / filename

        logger.info("downloading %s (%d bytes)...", filename, size)
        try:
            req = urllib.request.Request(
                download_url,
                headers={"User-Agent": "conwrt-firmware-manager/1.0"},
            )
            with urllib.request.urlopen(req, timeout=120) as resp:
                with open(dest_path, "wb") as f:
                    while True:
                        chunk = resp.read(1 << 20)
                        if not chunk:
                            break
                        f.write(chunk)
        except (urllib.error.URLError, json.JSONDecodeError) as exc:
            logger.error("download failed for %s: %s", filename, exc)
            dest_path.unlink(missing_ok=True)
            return 1

        actual_sha = sha256_file(dest_path)
        if expected_sha and actual_sha != expected_sha:
            logger.error(
                "SHA-256 mismatch for %s: expected %s, got %s",
                filename,
                expected_sha,
                actual_sha,
            )
            dest_path.unlink(missing_ok=True)
            return 1

        logger.info("verified %s (sha256: %s)", filename, actual_sha[:16] + "...")

        img_type = "unknown"
        if "sysupgrade" in filename:
            img_type = "sysupgrade"
        elif "factory" in filename:
            img_type = "factory"
        elif "recovery" in filename:
            img_type = "recovery"

        downloaded_images.append({
            "type": img_type,
            "name": filename,
            "sha256": actual_sha,
            "size_bytes": dest_path.stat().st_size,
            "verified": True,
        })

    metadata: dict[str, Any] = {
        "cache_key": cache_key,
        "request_hash": request_hash,
        "distro": status_data.get("distro", "openwrt"),
        "version": status_data.get("version", version),
        "version_code": status_data.get("version_code", ""),
        "target": status_data.get("target", target),
        "profile": status_data.get("profile", asu_profile),
        "packages": packages_to_send or [],
        "packages_all": status_data.get("packages", {}),
        # The digest of the first-boot script, not the script. It carries
        # every secret baked into the image — the root password, a PSK, and
        # for the fleet_identity preset the fleet salt — and this file is
        # read by `show`, by the flash and by the inventory. The digest
        # identifies the script without showing it; like the cache key (the
        # directory's name) it is a hash over the secret-bearing script, so
        # it belongs on this disk and nowhere that is pasted around: a dry
        # run prints it for no script that carries a secret.
        "defaults_sha256": defaults_sha256(defaults_script),
        "ssh_key_source": ssh_key_source,
        "images": downloaded_images,
        "linux_kernel": status_data.get("linux_kernel", {}),
        "build_at": status_data.get("build_at", ""),
        "enqueued_at": status_data.get("enqueued_at", ""),
        "downloaded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
    }

    meta_path = hash_dir / "build.metadata.json"
    meta_path.write_text(json.dumps(metadata, indent=2) + "\n")
    logger.info("metadata written to %s", meta_path)

    logger.info("=" * 60)
    logger.info("firmware cached at: %s", hash_dir)
    for img in downloaded_images:
        logger.info(
            "  [%s] %s (sha256: %s..., %d bytes)",
            img["type"],
            img["name"],
            img["sha256"][:16],
            img["size_bytes"],
        )
    logger.info("=" * 60)

    print(str(hash_dir))
    return 0


# ---------------------------------------------------------------------------
# list subcommand
# ---------------------------------------------------------------------------


def cmd_list(args: argparse.Namespace) -> int:
    profile_filter: Optional[str] = args.profile

    if not IMAGES_DIR.exists():
        logger.info("no cached firmware (images directory does not exist)")
        return 0

    entries: list[dict[str, Any]] = []

    profile_dirs = sorted(IMAGES_DIR.iterdir()) if IMAGES_DIR.exists() else []
    for profile_dir in profile_dirs:
        if not profile_dir.is_dir():
            continue
        profile = profile_dir.name
        if profile_filter and profile != profile_filter:
            continue

        for hash_dir in sorted(profile_dir.iterdir()):
            if not hash_dir.is_dir():
                continue
            cache_key = hash_dir.name
            meta = _read_metadata(profile, cache_key)
            if meta is None:
                entries.append({
                    "profile": profile,
                    "hash": cache_key[:12],
                    "version": "?",
                    "build_date": "?",
                    "types": "?",
                })
                continue

            image_types = sorted(set(
                img.get("type", "?") for img in meta.get("images", [])
            ))
            entries.append({
                "profile": profile,
                "hash": cache_key[:12],
                "version": meta.get("version", "?"),
                "build_date": meta.get("build_at", "?")[:19],
                "types": ", ".join(image_types) if image_types else "none",
            })

    if not entries:
        if profile_filter:
            logger.info("no cached firmware for profile '%s'", profile_filter)
        else:
            logger.info("no cached firmware")
        return 0

    col_widths = {
        "profile": max(len("PROFILE"), max(len(e["profile"]) for e in entries)),
        "hash": max(len("CACHE KEY"), max(len(e["hash"]) for e in entries)),
        "version": max(len("VERSION"), max(len(e["version"]) for e in entries)),
        "build_date": max(len("BUILD DATE"), max(len(str(e["build_date"])) for e in entries)),
        "types": max(len("TYPES"), max(len(e["types"]) for e in entries)),
    }

    header = (
        f"{'PROFILE':<{col_widths['profile']}}  "
        f"{'CACHE KEY':<{col_widths['hash']}}  "
        f"{'VERSION':<{col_widths['version']}}  "
        f"{'BUILD DATE':<{col_widths['build_date']}}  "
        f"{'TYPES':<{col_widths['types']}}"
    )
    print(header)
    print("  ".join("-" * w for w in col_widths.values()))

    for e in entries:
        print(
            f"{e['profile']:<{col_widths['profile']}}  "
            f"{e['hash']:<{col_widths['hash']}}  "
            f"{e['version']:<{col_widths['version']}}  "
            f"{str(e['build_date']):<{col_widths['build_date']}}  "
            f"{e['types']:<{col_widths['types']}}"
        )

    return 0


# ---------------------------------------------------------------------------
# show subcommand
# ---------------------------------------------------------------------------


def cmd_show(args: argparse.Namespace) -> int:
    profile: str = args.profile
    cache_key: str = args.hash

    meta = _read_metadata(profile, cache_key)
    if meta is None:
        profile_dir = IMAGES_DIR / profile
        if profile_dir.exists():
            for d in profile_dir.iterdir():
                if d.is_dir() and d.name.startswith(cache_key):
                    meta = _read_metadata(profile, d.name)
                    cache_key = d.name
                    break

    if meta is None:
        logger.error(
            "no metadata found for profile='%s' hash='%s'",
            profile,
            cache_key,
        )
        return 1

    print(json.dumps(_scrubbed_entry(meta), indent=2))
    return 0


# ---------------------------------------------------------------------------
# find subcommand
# ---------------------------------------------------------------------------


def cmd_find(args: argparse.Namespace) -> int:
    profile: str = args.profile
    image_type: Optional[str] = args.type

    profile_dir = IMAGES_DIR / profile
    if not profile_dir.exists():
        logger.error("no cached firmware for profile '%s'", profile)
        return 1

    candidates: list[tuple[str, str, dict[str, Any]]] = []

    for hash_dir in profile_dir.iterdir():
        if not hash_dir.is_dir():
            continue
        cache_key = hash_dir.name
        meta = _read_metadata(profile, cache_key)
        if meta is None:
            continue

        images = meta.get("images", [])
        if image_type:
            images = [img for img in images if img.get("type") == image_type]

        if not images:
            continue

        enqueued = meta.get("enqueued_at", "")
        candidates.append((enqueued, cache_key, meta))

    if not candidates:
        if image_type:
            logger.error(
                "no cached firmware found for profile='%s' type='%s'",
                profile,
                image_type,
            )
        else:
            logger.error("no cached firmware found for profile='%s'", profile)
        return 1

    candidates.sort(key=lambda x: x[0], reverse=True)
    newest_cache_key = candidates[0][1]
    newest_meta = candidates[0][2]

    hash_dir = IMAGES_DIR / profile / newest_cache_key

    for img in newest_meta.get("images", []):
        if image_type and img.get("type") != image_type:
            continue
        img_path = hash_dir / img["name"]
        if img_path.exists():
            print(str(img_path))
            return 0

    if hash_dir.exists():
        print(str(hash_dir))
        return 0

    logger.error("metadata found but image files missing for profile='%s'", profile)
    return 1


# ---------------------------------------------------------------------------
# scrub subcommand
# ---------------------------------------------------------------------------


def cmd_scrub(args: argparse.Namespace) -> int:
    """Replace the first-boot script an old cache entry still holds in clear
    with its sha256 digest.

    Without ``--apply`` this only lists them. Local files only: nothing is
    sent anywhere, and nothing else in an entry is touched. A symbolic link
    is followed: the file it leads to is scrubbed. A file with several names
    is scrubbed under every name. An entry that carries a
    ``defaults_sha256`` which is not its script's is left as it is and
    reported — two facts disagree there, and this picks neither.

    One entry that cannot be scrubbed — unreadable, a stale temporary file
    in its way — does not end the sweep: the rest are scrubbed, each failure
    is said, the end says how many of how many, and the exit is 1 if any was
    left.
    """
    profile_filter: Optional[str] = getattr(args, "profile", None)
    act: bool = bool(getattr(args, "apply", False))
    held = scrubbed = left = 0
    for path, _profile in _cache_metadata_files(profile_filter):
        shown = Path("images") / path.relative_to(IMAGES_DIR)
        try:
            meta = json.loads(path.read_text())
        except (json.JSONDecodeError, OSError) as exc:
            if act:
                print(f"{shown}  NOT scrubbed: cannot be read ({exc})")
                left += 1
            else:
                print(f"{shown}  cannot be read: {exc}")
            continue
        if not isinstance(meta, dict) or not meta.get("defaults"):
            continue
        held += 1
        text = str(meta["defaults"])
        size = len(text.encode())
        target, link, problem = _scrub_target(path)
        shown = f"{shown}{link}"
        if not act:
            print(f"{shown}  first-boot script in clear: {size} bytes")
            continue
        digest = defaults_sha256(text)
        stored = str(meta.get("defaults_sha256") or "")
        if stored and stored != digest:
            print(
                f"{shown}  NOT scrubbed: it carries a defaults_sha256 that is not its script's "
                f"({stored[:16]}... is not {digest[:16]}...); left as it is"
            )
            left += 1
            continue
        if target is None:
            print(f"{shown}  NOT scrubbed: {problem}")
            left += 1
            continue
        try:
            how = _rewrite_file(target, json.dumps(_scrubbed_entry(meta), indent=2) + "\n")
        except FileExistsError:
            stale = target.with_name(target.name + ".scrub-tmp")
            print(f"{shown}  NOT scrubbed: a stale temporary file is in the way ({stale}); remove it and run again")
            left += 1
            continue
        except OSError as exc:
            print(f"{shown}  NOT scrubbed: cannot be rewritten ({exc})")
            left += 1
            continue
        # A write is not done until it is read back — through the name the
        # cache reads, link or not.
        try:
            back = json.loads(path.read_text())
        except (json.JSONDecodeError, OSError) as exc:
            print(f"{shown}  NOT scrubbed: cannot be read back after the write ({exc})")
            left += 1
            continue
        if "defaults" in back or back.get("defaults_sha256") != (stored or digest):
            print(f"{shown}  NOT scrubbed: the write did not take")
            left += 1
            continue
        _warned_plaintext_defaults.discard(path)
        scrubbed += 1
        print(
            f"{shown}  scrubbed{how}: first-boot script ({size} bytes) -> defaults_sha256 {stored or digest}"
        )

    if not held and not left:
        print("no cached build holds its first-boot script in clear.")
        return 0
    if not act:
        print()
        print(
            f"{held} cached build(s) hold their first-boot script in clear. "
            "`firmware-manager.py scrub --apply` replaces each script with its sha256 digest; "
            "nothing else in the entry is touched, and nothing is sent anywhere."
        )
        print(
            "A fleet salt that was ever requested from a public image builder, or sits in such an entry, "
            "is exposed: rotate it (README, \"Fleet-wide secrets never go to a public image builder\")."
        )
        return 0
    print(
        f"scrubbed {scrubbed} of {held} cached build(s) that held their first-boot script in clear"
        + (f"; {left} not scrubbed, each said above" if left else "")
        + "."
    )
    return 1 if left else 0


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


def _ensure_gitignore() -> None:
    """Append 'images/' to .gitignore if not already present."""
    gitignore_path = REPO_ROOT / ".gitignore"
    if not gitignore_path.exists():
        return

    content = gitignore_path.read_text()
    for line in content.splitlines():
        if line.strip() == "images/":
            return

    if not content.endswith("\n"):
        content += "\n"
    content += "# --- Firmware image cache ---\nimages/\n"
    gitignore_path.write_text(content)
    logger.debug("added 'images/' to .gitignore")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Manage OpenWrt firmware images via the ASU API",
    )
    parser.set_defaults(func=None)

    subparsers = parser.add_subparsers(
        title="subcommands",
        dest="command",
    )

    # -- request --
    p_request = subparsers.add_parser(
        "request",
        help="Request a firmware build from ASU and download the result",
    )
    p_request.add_argument(
        "--profile", required=True,
        help="ASU device profile (e.g. dlink_covr-x1860-a1)",
    )
    p_request.add_argument(
        "--version", default="25",
        help="OpenWrt version: a branch track (default: '25', resolved to the newest "
             "25.12.x via ASU's latest.json) or a concrete release at or above the minimum "
             "supported release, 25.12.7 (e.g. 25.12.7). Anything below it, and SNAPSHOT — "
             "which names no stable release — is refused; CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1 "
             "proceeds with a warning",
    )
    p_request.add_argument(
        "--target", default=None,
        help="Target subtarget (e.g. ramips/mt7621). Auto-resolved from profile if omitted.",
    )
    p_request.add_argument(
        "--packages", default=None,
        help="Comma-separated list of extra packages to include",
    )
    p_request.add_argument(
        "--ssh-key", default=None,
        help="Path to SSH public key (default: [ssh].key from config.toml, then ~/.ssh/id_ed25519.pub)",
    )
    p_request.add_argument(
        "--lan-ip", default=None,
        help="Pin this image's LAN IPv4 address (baked as a first-boot "
             "uci-default; beats config.toml's static IP and overrides "
             "mac-hash for THIS request — the mac-hash default itself is "
             "never a flag away from device-side derivation)",
    )
    p_request.add_argument(
        "--password", default=None,
        help="Root password to set on first boot",
    )
    p_request.add_argument(
        "--wan-ssh", action="store_true",
        help="Open SSH on WAN (requires --ssh-key, forces key-only auth)",
    )
    p_request.add_argument(
        "--netconsole", default=None, metavar="RECEIVER_IP",
        help="Bake remote log streaming into the image (logd kernel+userspace "
             "via uci log_ip -> RECEIVER_IP:514 — the serial-free boot "
             "debugger from preinit onward; the receiver needs a UDP/514 "
             "listener, e.g. scripts/bench_rsyslog_deploy.sh)",
    )
    p_request.add_argument(
        "--tofb", action="store_true",
        help="Bake the TOFB first-boot enrollment service into the image (#228, ADR-0013)",
    )
    p_request.add_argument(
        "--dry-run", action="store_true",
        help="Print ASU payload and defaults script without submitting a build: no build request "
             "reaches the builder. The plan is rendered as for a live request (a use case may "
             "contact its own provider's API while rendering), and a branch track is still "
             "resolved from ASU's latest.json unless --offline",
    )
    p_request.add_argument(
        "--offline", action="store_true",
        help="Never touch the network (dry-run only): branch tracks resolve from "
             "the pinned fallback table instead of ASU's latest.json",
    )
    p_request.set_defaults(func=cmd_request)

    # -- list --
    p_list = subparsers.add_parser(
        "list",
        help="List cached firmware images",
    )
    p_list.add_argument(
        "--profile", default=None,
        help="Filter by device profile",
    )
    p_list.set_defaults(func=cmd_list)

    # -- show --
    p_show = subparsers.add_parser(
        "show",
        help="Show full metadata for a cached firmware",
    )
    p_show.add_argument(
        "--profile", required=True,
        help="Device profile name",
    )
    p_show.add_argument(
        "--hash", required=True,
        help="Cache key (full or prefix)",
    )
    p_show.set_defaults(func=cmd_show)

    # -- find --
    p_find = subparsers.add_parser(
        "find",
        help="Find the latest cached firmware for a profile (for scripting)",
    )
    p_find.add_argument(
        "--profile", required=True,
        help="Device profile name",
    )
    p_find.add_argument(
        "--type", default=None,
        choices=["recovery", "factory", "sysupgrade"],
        help="Filter by image type",
    )
    p_find.set_defaults(func=cmd_find)

    # -- scrub --
    p_scrub = subparsers.add_parser(
        "scrub",
        help="Replace the first-boot script an old cache entry still holds in clear "
             "with its sha256 digest (lists them first; --apply acts)",
    )
    p_scrub.add_argument(
        "--profile", default=None,
        help="Only this device profile's cache entries",
    )
    p_scrub.add_argument(
        "--apply", action="store_true",
        help="Rewrite the entries (without it, only list them). Local files only; nothing is sent",
    )
    p_scrub.set_defaults(func=cmd_scrub)

    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s: %(message)s",
        stream=sys.stderr,
    )

    _ensure_gitignore()

    if args.func is None:
        parser.print_help(sys.stderr)
        return 1

    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
