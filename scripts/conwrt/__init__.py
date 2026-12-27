#!/usr/bin/env python3
# pyright: reportMissingImports=false, reportOptionalMemberAccess=false, reportArgumentType=false, reportCallIssue=false, reportAttributeAccessIssue=false
"""conwrt — OpenWrt flasher with auto-detection, pcap monitoring, and ASU integration.

Reads device profiles from conwrt model JSON files via model_loader.
Auto-detects device state (OpenWrt running, U-Boot recovery, or offline) and
picks the appropriate flash method (SSH sysupgrade or U-Boot HTTP upload).

Usage:
    # Flash (auto-detects method):
    conwrt --request-image --wan-ssh
    conwrt flash --model-id dlink-covr-x1860-a1 --request-image --force-uboot

    # List supported models:
    conwrt list

    # Manage cached firmware:
    conwrt cache list
    conwrt cache clean --keep-latest
    conwrt cache clean --model-id dlink-covr-x1860-a1
"""

import os
import sys
from pathlib import Path

_CONWRT_DIR = str(Path(__file__).resolve().parent.parent)  # scripts/ — sibling modules live here
if _CONWRT_DIR not in sys.path:
    sys.path.insert(0, _CONWRT_DIR)

from conwrt._version import __version__ as __version__

from ssh_utils import check_ssh as check_ssh
from conwrt.cli import _build_parser


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] not in (
        "flash", "list", "list-use-cases", "setup-mgmt-wifi", "backup",
        "auto", "setup-nor-recovery", "configure", "profile", "fingerprint", "reset",
        "probe", "flow", "lan-migrate", "bench-doctor", "recovery-probe", "boot-watch", "listen",
        "sim", "esim", "adopt", "v6door", "discover", "initramfs-bake", "initramfs-splice", "esim-preflight",
        "overlay", "esim-bundle", "esim-card", "seat", "asu-preview", "multiwan", "fleet-derive",
        "-h", "--help", "--version", "-V",
    ):
        sys.argv.insert(1, "flash")

    parser = _build_parser()
    args = parser.parse_args()

    command = args.command or "flash"

    # Profile subcommand
    if command == "profile":
        if getattr(args, "profile_command", None) == "plan":
            from conwrt.commands_profile import cmd_profile_plan
            return cmd_profile_plan(args)
        _build_parser().print_help(sys.stderr)
        return 1

    # SIM-mode renderer/validator (no device access, no secrets in output by default)
    if command == "sim":
        from conwrt import sim_modes
        return sim_modes.cmd_sim(args)

    # eSIM subcommand (deprecated MBIM provisioning path; see docs/NR7101-SIM-MODES.md)
    if command == "esim":
        esim_cmd = getattr(args, "esim_command", None)
        ip = getattr(args, "ip", None) or "192.168.1.10"
        key = getattr(args, "key", None) or os.environ.get("CONWRT_SSH_KEY")
        from conwrt import esim as esim_mod
        if esim_cmd == "status":
            return esim_mod.cmd_esim_status(ip, key)
        elif esim_cmd == "profiles":
            return esim_mod.cmd_esim_profiles(ip, key)
        elif esim_cmd == "provision":
            return esim_mod.cmd_esim_provision(
                ip, key,
                smdp=args.smdp, matching_id=args.matching_id, apn=args.apn,
                wifi_ssid=args.wifi_ssid, wifi_key=args.wifi_password,
            )
        elif esim_cmd == "switch":
            return esim_mod.cmd_esim_switch(ip, key, args.iccid)
        else:
            _build_parser().print_help(sys.stderr)
            return 1

    # Flash command (default) — heavy imports
    if command == "flash":
        from conwrt.flash_dispatcher import cmd_flash
        return cmd_flash(args)

    # All other commands — lightweight lazy imports
    _COMMAND_MAP = {
        "list": ("conwrt.cmd_info", "cmd_list"),
        "list-use-cases": ("conwrt.cmd_info", "cmd_list_use_cases"),
            "setup-mgmt-wifi": ("conwrt.commands_wifi", "cmd_setup_mgmt_wifi"),
        "configure": ("conwrt.commands_configure", "cmd_configure"),
        "backup": ("conwrt.cmd_backup", "cmd_backup"),
        "auto": ("conwrt.cmd_detect", "cmd_auto"),
        "fingerprint": ("conwrt.cmd_detect", "cmd_fingerprint"),
        "setup-nor-recovery": ("conwrt.cmd_nor_recovery", "cmd_setup_nor_recovery"),
        "reset": ("conwrt.cmd_reset", "cmd_reset"),
        "probe": ("conwrt.cmd_probe", "cmd_probe"),
        "watch": ("conwrt.cmd_watch", "cmd_watch"),
        "flow": ("conwrt.cmd_flow", "cmd_flow"),
        "lan-migrate": ("conwrt.cmd_lan_migrate", "cmd_lan_migrate"),
        "bench-doctor": ("bench_doctor", "cmd_bench_doctor"),
        "recovery-probe": ("conwrt.cmd_recovery_probe", "cmd_recovery_probe"),
        "boot-watch": ("conwrt.cmd_boot_watch", "cmd_boot_watch"),
        "listen": ("conwrt.bootlisten", "cmd_listen"),
        "discover": ("conwrt.discover", "cmd_discover"),
        "seat": ("conwrt.seat", "cmd_seat"),
        "initramfs-bake": ("conwrt.initramfs_bake", "cmd_initramfs_bake"),
        "initramfs-splice": ("conwrt.initramfs_splice", "cmd_initramfs_splice"),
        "esim-preflight": ("conwrt.esim_preflight", "cmd_esim_preflight"),
        "adopt": ("conwrt.adopt", "cmd_adopt"),
        "v6door": ("conwrt.v6door", "cmd_v6door"),
        "overlay": ("conwrt.cmd_overlay", "cmd_overlay"),
        "esim-bundle": ("conwrt.cmd_esim_bundle", "cmd_esim_bundle"),
        "esim-card": ("esim.card_writer", "cmd_esim_card"),
        "asu-preview": ("conwrt.asu_preview", "cmd_asu_preview"),
        "multiwan": ("conwrt.cmd_multiwan", "cmd_multiwan"),
        "fleet-derive": ("conwrt.cmd_fleet_derive", "cmd_fleet_derive"),
        }

    entry = _COMMAND_MAP.get(command)
    if entry:
        import importlib
        mod = importlib.import_module(entry[0])
        handler = getattr(mod, entry[1])
        return handler(args)

    # Fallback
    from conwrt.flash_dispatcher import cmd_flash
    return cmd_flash(args)


if __name__ == "__main__":
    sys.exit(main())
