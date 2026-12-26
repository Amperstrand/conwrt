"""Offline preview of the ASU build ``conwrt flash --request-image`` would request.

Prints the exact POST body (version, target, profile, packages, defaults
script), its cache key, which cached file the flash would upload, and where
the unit will answer after first boot — without fetching, building or
downloading anything.

Parity is structural, not by hand: the preview calls the SAME request
builder and the SAME password decision the flash path uses
(:mod:`conwrt.firmware`), and runs ``cmd_request`` in dry-run mode inside a
socket guard, so anything that tries to open a connection fails loudly
instead of quietly reaching ASU. The only value that can differ from a live
flash is a branch-track version ("25"): offline it resolves from the pinned
fallback table and the output says so (``version_source``).

The preview is refused exactly where the flash would be. A request that
carries fleet-wide secret material to a public image builder stops at the
same gate, before anything is printed about it (firmware-manager,
``check_fleet_secrets``); under the deliberate override it is previewed and
warns on stderr, like the flash.
"""
from __future__ import annotations

import argparse
import base64
import importlib
import io
import json
import logging
import os
import socket
import sys
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any, Optional

_CONWRT_DIR = str(Path(__file__).resolve().parent.parent)  # scripts/ — sibling modules live here
if _CONWRT_DIR not in sys.path:
    sys.path.insert(0, _CONWRT_DIR)

from config import ConwrtConfig, load_config as _load_config
from flash.device_profile import find_recovery_flash_method
from mac_hash import mac_to_lan_ip
from model_loader import list_models, load_model
from profile.plan import KmsReferenceError
from profile.render import names_a_secret, without_named_secrets
from profile.target import MIN_SUPPORTED_RELEASE, release_standing

_fm = importlib.import_module("firmware-manager")

from conwrt import firmware

# Resolved through the module (not imported by name) so a test can repoint
# IMAGES_DIR / firmware_request once and have the preview follow.

# Stands in for the random password a real flash draws at request time. It
# is not a secret; it is here so the defaults script renders with a password
# block in the same place and of the same shape as the real one.
PREVIEW_STAND_IN = "preview-stand-in-not-a-real-password"
_STAND_IN_MARKER = "<STAND-IN: random password, generated at flash time>"
_REDACTED_MARKER = "<REDACTED: password from --password / config.toml>"


class PreviewError(RuntimeError):
    """The preview cannot describe the request (bad model, no key, ...)."""


class NetworkAttempt(RuntimeError):
    """Something tried to open a connection inside an offline preview."""


@contextmanager
def no_network():
    """Refuse every outbound connection for the duration of the block.

    Three seams, because stdlib clients reach the socket layer three ways:
    ``socket.socket`` (direct), ``socket.create_connection`` (http.client
    copies it per connection object) and ``socket.getaddrinfo`` (DNS).
    Also silences firmware-manager's logger: its "no cached firmware found"
    lines are ERROR-level and are the expected answer here, not a problem.
    """
    real = (socket.socket, socket.create_connection, socket.getaddrinfo)
    fm_logger = logging.getLogger("conwrt.firmware")
    level = fm_logger.level

    def _refuse(*_args, **_kwargs):
        raise NetworkAttempt("outbound connection attempted inside an offline preview")

    socket.socket = _refuse  # type: ignore[assignment]
    socket.create_connection = _refuse  # type: ignore[assignment]
    socket.getaddrinfo = _refuse  # type: ignore[assignment]
    fm_logger.setLevel(logging.CRITICAL + 1)
    try:
        yield
    finally:
        socket.socket = real[0]
        socket.create_connection = real[1]
        socket.getaddrinfo = real[2]
        fm_logger.setLevel(level)


def _other_cached_builds(asu_profile: str, cache_key: str) -> int:
    """Sibling builds of this profile in the local cache (never selected)."""
    profile_dir = firmware.IMAGES_DIR / asu_profile
    if not profile_dir.is_dir():
        return 0
    return sum(1 for d in profile_dir.iterdir() if d.is_dir() and d.name != cache_key)


def _recovery_method(model: dict, flash_method: Optional[str]) -> str:
    """The method cmd_flash's profile carries when OpenWrt is NOT running."""
    if flash_method:
        return flash_method
    try:
        return find_recovery_flash_method(model, "")[0]
    except ValueError as exc:
        raise PreviewError(str(exc)) from exc


def _steps(plan) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for step in plan.steps:
        out.append({
            "kind": step.kind.value,
            "label": step.label,
            "in_asu": bool(step.include_in_asu and step.firstboot_script),
            "firstboot_lines": len(step.firstboot_script.splitlines()) if step.firstboot_script else 0,
            "packages": list(step.opkg_packages or []),
            "removes": list(step.opkg_remove or []),
            "skipped_reason": step.skipped_reason or None,
        })
    return out


def _lan_after_first_boot(cfg: ConwrtConfig, model: dict, router_mac: str) -> dict[str, Any]:
    """Mirror of build_plan's LAN-IP decision, for the 'where is it now' line."""
    mode = cfg.lan_ip_mode or "mac-hash"
    if cfg.lan_ip and mode != "keep":
        mode = "static"
    info: dict[str, Any] = {"lan_ip_mode": mode}
    if mode == "mac-hash":
        info["address"] = "10.<mac-hash>.<mac-hash>.1/24"
        info["for_this_unit"] = mac_to_lan_ip(router_mac) if router_mac else None
    elif mode == "static" and cfg.lan_ip:
        info["address"] = f"{cfg.lan_ip}/24"
    else:
        info["address"] = f"{model.get('openwrt', {}).get('default_ip', '192.168.1.1')} (no LAN-IP step)"
    info["lan_dhcp_disabled"] = bool(cfg.disable_lan_dhcp)
    return info


def build_preview(
    model_id: str,
    *,
    ssh_key_path: Optional[str] = None,
    password: Optional[str] = None,
    no_password: bool = False,
    wan_ssh: bool = False,
    flash_method: Optional[str] = None,
    version: Optional[str] = None,
    router_mac: str = "",
) -> dict[str, Any]:
    """Describe the ASU request for *model_id*. Raises :class:`PreviewError`."""
    try:
        cfg = _load_config()
    except KmsReferenceError as exc:
        # The profile spells a `secret://` value where the root password is
        # wanted: said in one line, as `conwrt configure` says it — the one
        # error type this command raises, never a traceback.
        raise PreviewError(str(exc)) from None
    try:
        model = load_model(model_id)
    except FileNotFoundError as exc:
        raise PreviewError(str(exc)) from exc

    # Same key + password resolution cmd_flash performs for --request-image.
    if not ssh_key_path and cfg.ssh_public_key_path:
        ssh_key_path = cfg.ssh_public_key_path
    if not ssh_key_path:
        raise PreviewError("No SSH public key found. Set [ssh].key in config.toml or use --ssh-key.")
    wan_ssh = wan_ssh or cfg.wan_ssh
    auth = firmware.resolve_request_auth(
        password_flag=password, no_password=no_password, cfg=cfg,
        random_password_fn=lambda: PREVIEW_STAND_IN,
    )
    recovery_method = _recovery_method(model, flash_method)

    request_args = firmware.build_asu_request_args(
        model_id, ssh_key_path, auth.password, wan_ssh, recovery_method,
        version=version, password_is_random=bool(auth.generated_password),
        dry_run=True, offline=True,
    )
    buf = io.StringIO()
    err = io.StringIO()
    try:
        with no_network(), redirect_stdout(buf), redirect_stderr(err):
            rc = firmware.firmware_request(request_args)
    except NetworkAttempt as exc:
        sys.stderr.write(err.getvalue())
        raise PreviewError(f"{exc} — this is a conwrt bug: the offline preview stayed offline") from exc
    except (OSError, ValueError) as exc:
        sys.stderr.write(err.getvalue())
        raise PreviewError(f"cannot plan the request: {exc}") from exc
    # What the request wrote to stderr is the operator's to see, once: the
    # warning the fleet-secret gate raises under the override, a warning from
    # the config. The gate's refusal is repeated by the error raised here, so
    # that copy is dropped.
    stderr_text = err.getvalue()
    refusal = getattr(request_args, "fleet_secret_refusal", "")
    if rc != 0 or not hasattr(request_args, "dry_run_summary"):
        if refusal:
            stderr_text = stderr_text.replace(_fm.loud_line("ERROR", refusal), "")
        sys.stderr.write(stderr_text)
        if refusal:
            raise PreviewError(refusal)
        raise PreviewError(f"request planning failed (rc={rc}); see the log lines above")
    sys.stderr.write(stderr_text)
    summary: dict[str, Any] = request_args.dry_run_summary
    plan = summary["plan"]
    request = dict(summary["request"])
    defaults_script = request.get("defaults") or ""

    # Never print a password. In random mode the block shows a stand-in;
    # a literal one is redacted.
    marker: Optional[str] = None
    if auth.password:
        marker = _STAND_IN_MARKER if auth.generated_password else _REDACTED_MARKER
        blob = base64.b64encode(auth.password.encode()).decode()
        defaults_script = defaults_script.replace(blob, marker)
    # The defaults script carries use-case secrets too — a WiFi PSK, a VPN
    # key — wherever it shows one by name. Read before they are hidden; the
    # password markers above stay, they say more than a withheld line does.
    chosen_secret = names_a_secret(defaults_script)
    defaults_script = without_named_secrets(defaults_script)
    request["defaults"] = defaults_script

    # The cache key is sha256 over the defaults script, which embeds the
    # password: a key derived from a literal is an offline-guessing oracle
    # for it, so it is withheld — as it is for a secret an operator chose
    # elsewhere in the script; one derived from the stand-in is not the key
    # the flash will compute, so it is labelled rather than trusted.
    basis = "none"
    cache_key: Optional[str] = summary["cache_key"]
    cached: Optional[Any] = summary["cached"]
    if not summary["cache_key_deterministic"]:
        basis = "stand-in"
        cached = None
    elif auth.password or chosen_secret:
        basis = "withheld"
        cache_key = None
        cached = bool(cached)

    sysupgrade_method = "mtd-write" if recovery_method == "mtd-write" else "sysupgrade"
    # One row per distinct flash path. OpenWrt running -> sysupgrade (mtd-write
    # stays mtd-write); otherwise the recovery method. Selection is keyed to
    # the request's build dir, exactly as the flash does it; a path reveals
    # the cache key, so it is reduced to a file name whenever the key itself
    # is not printed.
    def _selection(method: str, when: str) -> dict[str, Any]:
        choice = firmware.select_cached_image(request["profile"], method, cache_key=summary["cache_key"])
        shown = choice.path
        if shown and basis != "none":
            shown = os.path.basename(shown)
        return {
            "when": when,
            "flash_method": method,
            "prefers": list(choice.prefers),
            "would_upload": shown,
            "image_type": choice.image_type,
        }

    if recovery_method == sysupgrade_method:
        # One path either way: sysupgrade-only models, or mtd-write.
        when = ("OpenWrt running (the model has no recovery method)"
                if recovery_method == "sysupgrade" else "OpenWrt running or recovery")
        choices = {sysupgrade_method: _selection(sysupgrade_method, when)}
    else:
        choices = {
            "recovery": _selection(recovery_method, f"recovery via {recovery_method}"),
            "sysupgrade": _selection(sysupgrade_method, "OpenWrt running"),
        }
    other_builds = _other_cached_builds(request["profile"], summary["cache_key"])

    flags = ["--model-id", model_id, "--request-image"]
    # The flash's --version takes a full release only. A track or SNAPSHOT
    # what-if therefore has no flash command: the one printed requests the
    # model's own version, and `flash_command_requests_this` says so.
    flash_version = version if version and firmware.is_full_release(version) else None
    if flash_version:
        flags += ["--version", flash_version]
    if wan_ssh:
        flags.append("--wan-ssh")
    if no_password:
        flags.append("--no-password")
    elif password:
        flags += ["--password", "<redacted>"]
    if ssh_key_path and ssh_key_path != cfg.ssh_public_key_path:
        flags += ["--ssh-key", ssh_key_path]
    if flash_method:
        flags += ["--flash-method", flash_method]

    return {
        "offline": True,
        "flash_command": "conwrt flash " + " ".join(flags),
        "version_override": version,
        "flash_command_requests_this": version is None or flash_version is not None,
        "model": model_id,
        "auth_type": auth.auth_type or "none",
        "password": (
            "random (generated at flash time, printed once)" if auth.generated_password
            else "literal (redacted)" if auth.password else "none — key-only"
        ),
        "endpoint": summary["endpoint"],
        "request": request,
        "requested_version": summary["requested_version"],
        "version_source": summary["version_source"],
        "defaults_lines": summary["defaults_lines"],
        "defaults_bytes": summary["defaults_bytes"],
        "defaults_too_long": summary["defaults_bytes"] > _fm.ASU_MAX_DEFAULTS_LENGTH,
        "cache_key": cache_key,
        "cache_key_basis": basis,
        "cache_key_deterministic": summary["cache_key_deterministic"],
        "cached": cached,
        "steps": _steps(plan),
        "image_selection": choices,
        "other_cached_builds_for_profile": other_builds,
        "after_first_boot": _lan_after_first_boot(cfg, model, router_mac),
    }


def all_models() -> list[dict[str, Any]]:
    """Per-model ASU version resolution, offline — which species bake 25.x,
    and which are below the minimum supported release (their own track
    would be refused by `cmd_request`; `--version` names a supported one)."""
    rows: list[dict[str, Any]] = []
    for model in list_models():
        requested = str(model.get("openwrt", {}).get("version", ""))
        with no_network():
            resolved = _fm.resolve_asu_version(requested, offline=True)
        rows.append({
            "model": model.get("id"),
            "asu_profile": model.get("openwrt", {}).get("profile"),
            "target": model.get("openwrt", {}).get("target"),
            "requested_version": requested,
            "asu_version": resolved,
            "version_source": _fm.version_source(requested, resolved, offline=True),
            "below_minimum": release_standing(requested) != "supported",
        })
    return rows


def render(p: dict[str, Any]) -> str:
    req = p["request"]
    out: list[str] = []
    w = out.append
    w("conwrt asu-preview — OFFLINE: nothing is fetched, built or downloaded")
    w("")
    w(f"flash command:  {p['flash_command']}")
    if not p["flash_command_requests_this"]:
        w(f"                 (preview-only: the flash refuses --version {p['version_override']} —"
          " a full release X.Y.Z only; the command above requests the model's own version)")
    w(f"auth:           {p['password']}")
    w("")
    w(f"ASU build request (POST {p['endpoint']}):")
    w(f"  distro:         {req['distro']}")
    note = {
        "pinned-fallback": f'  <- branch "{p["requested_version"]}", the release docs/wizard-bundle.json recorded; the live path asks ASU latest.json and may get a newer patch',
        "asu-latest": f'  <- branch "{p["requested_version"]}", ASU latest.json',
        # Offline the preview cannot know whether ASU lists a track the wizard
        # bundle does not record: the bundle records the offered line only.
        "unresolved": f'  !! a branch track left as asked ("{p["requested_version"]}"): the wizard bundle records '
                      "no release of it, and ASU was not consulted (offline) — it may know the line. "
                      "Pass a full release: --version N.M.K",
        "alias": "  <- the SNAPSHOT alias",
        "explicit": "",
    }[p["version_source"]]
    w(f"  version:        {req['version']}{note}")
    w(f"  target:         {req['target']}")
    w(f"  profile:        {req['profile']}")
    w(f"  packages:       {', '.join(req['packages']) if req.get('packages') else '(none)'}")
    w(f"  defaults:       {p['defaults_lines']} lines, {p['defaults_bytes']} bytes"
      f" -> /etc/uci-defaults/99-asu-defaults (ASU limit {_fm.ASU_MAX_DEFAULTS_LENGTH})")
    if p["defaults_too_long"]:
        w("  !! defaults script exceeds ASU's limit — the build request will be rejected")
    w("")
    if p["cached"]:
        w(f"cache:           VERIFIED BUILD CACHED — the live path would NOT contact ASU")
        if isinstance(p["cached"], str):
            w(f"                 {p['cached']}")
    elif p["cache_key_basis"] == "stand-in":
        w("cache:           never cached — the random password makes every flash a fresh ASU build")
    else:
        w("cache:           not cached — the live path would POST this build")
    if p["cache_key"]:
        w(f"cache key:       {p['cache_key']}"
          + ("" if p["cache_key_basis"] == "none" else "  (derived from the stand-in, NOT the key the flash computes)"))
    elif p["cache_key_basis"] == "withheld":
        w("cache key:       withheld — it is derived from the defaults script, "
          "which carries a secret")
    w("")
    w("first-boot steps, in the order the defaults script runs them:")
    for i, step in enumerate(p["steps"], 1):
        if step["skipped_reason"]:
            w(f"  {i:>2}. [{step['kind']}] {step['label']} — SKIPPED ({step['skipped_reason']})")
            continue
        baked = []
        if step["in_asu"]:
            baked.append(f"firstboot {step['firstboot_lines']} lines")
        if step["packages"]:
            baked.append("packages " + " ".join(step["packages"]))
        w(f"  {i:>2}. [{step['kind']}] {step['label']} — {', '.join(baked) if baked else 'post-install only (not in the image)'}")
    w("")
    w("image the flash would upload (from this request's build dir — what is cached right now):")
    for sel in p["image_selection"].values():
        target = sel["would_upload"] or "(nothing cached for this request — it would be built first)"
        w(f"  {sel['when']}:")
        w(f"      prefers {' -> '.join(sel['prefers'])}: {target}")
    if p["other_cached_builds_for_profile"]:
        w(f"  ({p['other_cached_builds_for_profile']} other cached build(s) of this profile exist; "
          "never selected — a sibling build bakes a different config)")
    w("")
    lan = p["after_first_boot"]
    w("after first boot:")
    w(f"  LAN address:    {lan['address']}"
      + (f"  (for --router-mac: {lan['for_this_unit']})" if lan.get("for_this_unit") else ""))
    w(f"  LAN DHCP/RA:    {'disabled by the bake' if lan['lan_dhcp_disabled'] else 'left as configured'}"
      " — the bench host needs a static address in that subnet")
    w("  the script runs once at S10 (uci_apply_defaults) and is deleted only if every step exits 0;")
    w("  a failed step keeps the file and is retried on the next boot.")
    return "\n".join(out)


def add_parser(subparsers) -> None:
    p = subparsers.add_parser(
        "asu-preview",
        help="Offline: print the ASU build `conwrt flash --request-image` would request (no network)",
    )
    p.add_argument("--model-id", default=None,
                   help="Model ID from models/ (the --model-id of the flash). Omit with --all.")
    p.add_argument("--ssh-key", default=None,
                   help="Path to SSH public key (default: [ssh].key from config.toml)")
    p.add_argument("--password", default=None,
                   help="Root password to bake (default: config.toml [password].mode; never echoed)")
    p.add_argument("--no-password", action="store_true",
                   help="Preview a key-only image (same flag as the flash)")
    p.add_argument("--wan-ssh", action="store_true",
                   help="Preview with SSH opened on WAN (same flag as the flash)")
    p.add_argument("--flash-method", default=None,
                   help="Recovery flash method to assume when OpenWrt is not running "
                        "(default: the model's own default method)")
    p.add_argument("--version", default=None,
                   help="What-if: the OpenWrt version to request instead of the model's "
                        "openwrt.version — a full release at or above the minimum supported "
                        "release (25.12.7), or a branch track such as 25. Anything below the "
                        "minimum, and SNAPSHOT (it names no stable release), is refused as the "
                        "model's own old line is; CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1 proceeds "
                        "with a warning. The flash takes a full release only "
                        "(conwrt flash --request-image --version X.Y.Z); a track is "
                        "preview-only here.")
    p.add_argument("--router-mac", default="",
                   help="The unit's LAN MAC, to print the mac-hash address it will boot on")
    p.add_argument("--json", action="store_true", dest="json_out",
                   help="Print one JSON document (includes the redacted defaults script)")
    p.add_argument("--all", action="store_true",
                   help="List every model's offline ASU version resolution instead (which species bake 25.x)")
    p.add_argument("--script", action="store_true",
                   help="Also print the defaults script (it is always in --json)")
    p.set_defaults(func=cmd_asu_preview)


def cmd_asu_preview(args: argparse.Namespace) -> int:
    try:
        if args.all:
            rows = all_models()
            if args.json_out:
                print(json.dumps(rows, indent=2))
                return 0
            print(f"{'MODEL':<30} {'ASU PROFILE':<28} {'openwrt.version':<16} {'ASU VERSION':<12} "
                  f"{'MINIMUM':<8} SOURCE")
            for r in rows:
                print(f"{r['model']:<30} {r['asu_profile']:<28} {r['requested_version']:<16} "
                      f"{r['asu_version']:<12} "
                      f"{'below' if r['below_minimum'] else 'ok':<8} {r['version_source']}")
            if any(r["below_minimum"] for r in rows):
                print(f"\nbelow: refused by the flash unless --version names a release at or above "
                      f"{MIN_SUPPORTED_RELEASE}, or CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1 is set")
            return 0

        if not args.model_id:
            print("ERROR: --model-id is required (or --all).", file=sys.stderr)
            return 2
        preview = build_preview(
            args.model_id,
            ssh_key_path=args.ssh_key,
            password=args.password,
            no_password=args.no_password,
            wan_ssh=args.wan_ssh,
            flash_method=args.flash_method,
            version=args.version,
            router_mac=args.router_mac,
        )
    except PreviewError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json_out:
        print(json.dumps(preview, indent=2))
        return 0
    print(render(preview))
    if args.script and preview["request"].get("defaults"):
        print()
        print("--- defaults script (redacted where marked) ---")
        print(preview["request"]["defaults"])
    return 0
