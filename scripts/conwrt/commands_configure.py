#!/usr/bin/env python3
# pyright: reportMissingImports=false, reportOptionalMemberAccess=false, reportArgumentType=false, reportCallIssue=false, reportAttributeAccessIssue=false
"""Configure router with config.toml profile via SSH."""

from __future__ import annotations

import os

import sys
from dataclasses import replace
from pathlib import Path

from conwrt.device_inventory import auto_detect_interface
from conwrt.device_credentials import ensure_root_password
from conwrt.postflash import (
    _apply_profile_post_flash,
    _cfg_install_ssh_key,
    _record_configure_inventory,
    _resolve_configure_options,
)
import argparse
from flash.context import log
from ssh_utils import run_ssh

from config import WifiSTAConfig, load_config as _load_config
from profile.apply import verify_persistence as _verify_persistence
from profile.plan import KmsReferenceError
from conwrt.postflash import _client_ip_for_subnet

_CONWRT_DIR = str(Path(__file__).resolve().parent.parent)
if _CONWRT_DIR not in sys.path:
    sys.path.insert(0, _CONWRT_DIR)

# The plan's password step is for the image bake. On this path it set a fresh
# random password on every run (`mode = "random"` draws one each time), so a
# routine `configure` silently replaced a password that was recorded — at
# flash time, or in the bench's secret store — and printed it in the dry run,
# base64 and all. The audit below is the only setter here: it records first
# and leaves alone what exists, unless the run was given a password.
_PASSWORD_NOTE = ("  root password: set only if the unit has none, and recorded before "
                  "it is set; one that exists is left alone")


def _sta_config_from_args(args: argparse.Namespace, cfg) -> "WifiSTAConfig | None":
    """Build a WifiSTAConfig from --sta-* flags, or None when --sta-ssid is absent."""
    ssid = getattr(args, "sta_ssid", None)
    if not ssid:
        return None
    existing = cfg.wifi_sta
    return WifiSTAConfig(
        band=getattr(args, "sta_band", None) or (existing.band if existing else "2.4ghz"),
        ssid=ssid,
        encryption=(getattr(args, "sta_encryption", None)
                    or (existing.encryption if existing else "psk2")),
        key=getattr(args, "sta_key", None) or (existing.key if existing else ""),
    )


def _ensure_root_password(
    ip: str,
    ssh_key: str | None,
    provided: str | None,
    model_id: str,
    log_fn=log,
    replace: bool = False,
) -> bool:
    """Configure-flow wrapper over conwrt.device_credentials.ensure_root_password.

    The policy and its reasoning live in that module (one audit for every
    conwrt path that ends with a configured device). This name is kept
    because the configure and dispatch tests patch it. Records are keyed by
    the unit's most stable MAC (#1029), or left without a MAC key when the
    only address may be random. Returns False when hardening could not
    complete.
    """
    result = ensure_root_password(ip, ssh_key, provided, model_id=model_id,
                                  source="configure", log_fn=log_fn, runner=run_ssh,
                                  replace=replace)
    return result.ok


def cmd_configure(args: argparse.Namespace) -> int:
    """Apply config.toml settings to a running OpenWrt router via SSH."""
    ip = args.ip
    port = getattr(args, "port", None)
    if port is not None:
        # venue-fed port: every nested ssh/scp in the apply stack reads it
        os.environ["CONWRT_SSH_PORT"] = str(port)
    try:
        cfg = _load_config()
    except KmsReferenceError as exc:
        # The profile names a key service reference where a password is
        # wanted: said here in one line, before anything is dialled.
        log(f"  ✗ {exc}")
        return 2

    sta = _sta_config_from_args(args, cfg)
    if sta is not None:
        cfg = replace(cfg, wifi_sta=sta)

    password, ssh_key_path, ssh_pub_path, ssh_key_text, wan_ssh = _resolve_configure_options(
        args, cfg,
    )
    if wan_ssh and not (ssh_pub_path or ssh_key_text):
        # The rule `flash --wan-ssh` already has: it turns password login off,
        # and with no key in this plan nobody could log in afterwards.
        log("  ✗ --wan-ssh requires an SSH key: it turns password login off, and with "
            "no key nobody could log in. Set [ssh].key in config.toml or use --ssh-key.")
        return 2
    model_id = args.model_id
    interface = args.interface or auto_detect_interface() or ""
    effective_hostname = args.hostname or cfg.hostname
    effective_wifi_disable = args.wifi_disable or cfg.wifi_disable
    effective_lan_ip_mode = args.lan_ip_mode or cfg.lan_ip_mode
    effective_hostname_pattern = args.hostname_pattern or cfg.hostname_pattern

    log(f"Configuring router at {ip}...")

    old_client_ip = ""
    if interface and not args.dry_run:
        if Path(f"/sys/class/net/{interface}").exists():
            r = run_ssh(ip, "uci get network.lan.ipaddr 2>/dev/null || echo ''", key=ssh_key_path)
            current_lan = r.stdout.strip().split("/")[0]
            old_client_ip = _client_ip_for_subnet(current_lan)

    if args.dry_run:
        log("  (dry run — no changes will be made)")
        try:
            ip = _apply_profile_post_flash(
                ip, ssh_key=ssh_key_path, cfg=cfg, model_id=model_id or "",
                interface=interface, old_client_ip=old_client_ip,
                password=None,
                wan_ssh=wan_ssh,
                ssh_key_path=ssh_pub_path or None,
                dry_run=True,
                hostname=effective_hostname,
                wifi_disable=effective_wifi_disable,
                lan_ip_mode=effective_lan_ip_mode,
                hostname_pattern=effective_hostname_pattern,
                transport=getattr(args, "transport", "ssh"),
                ubus_user=getattr(args, "ubus_user", "root"),
                ubus_password=getattr(args, "ubus_password", ""),
            )
        except KmsReferenceError as exc:
            # A `secret://kms/` value in the profile that is not a
            # reference: said in one line, where the dry run would have
            # printed the plan.
            log(f"  ✗ {exc}")
            return 2
        if ssh_pub_path or ssh_key_text:
            print("  # SSH key: idempotent install via authorized_keys check")
        log(_PASSWORD_NOTE + (" — and replaced with the password given to this run"
                              if password else ""))
        return 0

    if ssh_pub_path or ssh_key_text:
        _cfg_install_ssh_key(ip, key_path=ssh_pub_path, auth_key=ssh_key_path, ssh_key=ssh_key_text)

    try:
        ip = _apply_profile_post_flash(
            ip, ssh_key=ssh_key_path, cfg=cfg, model_id=model_id or "",
            interface=interface, old_client_ip=old_client_ip,
            password=None,
            wan_ssh=wan_ssh,
            ssh_key_path=ssh_pub_path or None,
            dry_run=False,
            hostname=effective_hostname,
            wifi_disable=effective_wifi_disable,
            lan_ip_mode=effective_lan_ip_mode,
            hostname_pattern=effective_hostname_pattern,
            transport=getattr(args, "transport", "ssh"),
            ubus_user=getattr(args, "ubus_user", "root"),
            ubus_password=getattr(args, "ubus_password", ""),
        )
    except KmsReferenceError as exc:
        log(f"  ✗ {exc}")
        return 2

    if not ip and not args.dry_run:
        log("  ⚠ Profile application failed (no IP). Aborting configure.")
        return 1

    if not args.dry_run:
        try:
            if not _ensure_root_password(
                ip, ssh_key=ssh_key_path, provided=password or None,
                model_id=model_id or "", log_fn=log, replace=bool(password),
            ):
                log("  ⚠ password hardening incomplete — configure reported as failed")
                return 1
        except Exception as exc:
            log(f"  ⚠ password audit did not run to the end ({type(exc).__name__}: {exc}) — "
                "nothing was changed; configure reported as failed")
            return 1

    if args.verify and not args.dry_run:
        _verify_persistence(
            ip, ssh_key=ssh_key_path,
            expected_hostname=effective_hostname,
            log=log,
        )

    if not args.dry_run:
        _record_configure_inventory(
            ip,
            password=password,
            password_set=True,
            serial=args.serial or "",
            model_id=model_id or "",
            ssh_key_path=ssh_key_path,
            wan_ssh=wan_ssh,
        )

    log(f"Configuration complete. Router at {ip}")
    return 0
