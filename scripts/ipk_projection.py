#!/usr/bin/env python3
"""The on-device projection of a model file — what the ipk ships of models/*.json.

``models/<id>.json`` is the species' whole record: flash coordinates AND the
operator-side tables every model carries since #1463 (``transitions``,
``tested_hardware``, ``bench_observations``, ``warnings``, prose notes).
``scripts/build_ipk.sh`` used to copy those files verbatim into
``/etc/conwrt/models/`` — about 14 KB compressed that no code in the package
reads, which is why the package sat within ~200 B of its size ceiling
(``tests/test_build_ipk.py::test_ipk_size_reasonable``: 614,399 B).

So the package ships a PROJECTION: for each model, exactly the keys a shipped
reader names. ``KEEP`` below is that keep-list — the ONE place it lives —
with the reader of each key next to it. The readers were established from
the code that ships, not from memory: ``tests/ipk_model_readers.py`` walks
every shipped Python file and records each key taken off a model as a path
from the root; ``tests/test_ipk_projection.py`` fails when

* a shipped reader takes a path ``KEEP`` does not allow (a reader has come
  to depend on a key the projection drops: add the key here, name the reader),
* a key in ``KEEP`` has no reader (the keep-list has rot: drop it here),
* a projection changes a kept value or the order of kept keys, or
* two projections of one model differ by a byte.

What the projection promises:

* it only REMOVES keys. Every kept value is the source's value, and kept
  keys keep the source's order — which is behaviour, not cosmetics: device
  code takes the first flash method (``router_classify.assess_readiness``)
  and the first one with a ``recovery_ip`` (``flash/device_profile.py``);
* it is a pure function of the parsed document: the same file projects to
  the same bytes, so the package builds byte-identically;
* a key the keep-list names survives even when nothing under it is kept
  (``"signatures": {}``): presence is the reader's to test.

Nothing here ships: the module is a build-time tool of the operator's
workstation (it is not in RUNTIME_TOP_SCRIPTS). The device side applies no
schema — ``model_loader.load_model`` checks only that ``id`` equals the file's
stem — so this keep-list, not ``schemas/model.schema.json``, is the device's
contract. The full record stays in the checkout for the host tools.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any, Final, Mapping

#: Keep the value as it is.
LEAF: Final = None

#: In a spec, applies to every key of the source object the spec does not
#: name (the methods of ``flash_methods``, the SIM modes of ``cellular``).
ANY: Final = "*"

Spec = Mapping[str, Any]  # a key -> LEAF or a nested Spec

# ── the keep-list ─────────────────────────────────────────────────────────
# Reader names are file:function inside the package (scripts/ is the root
# of /usr/share/conwrt). Readers marked "dead" name keys but have no caller
# in the package and are not a reason to keep anything.
KEEP: Final[Spec] = {
    # identity — model_loader.load_model (id must equal the file's stem),
    # conwrt/cmd_info.cmd_list, auto_detect.identify_router, model_match,
    # flash/device_profile, flash/device_detect, conwrt/cmd_probe, cmd_watch
    "id": LEAF,
    # conwrt/cmd_info.cmd_list, auto_detect.identify_router,
    # model_match.match_model_by_http, flash/device_profile, flash/device_detect
    "vendor": LEAF,
    # conwrt/cmd_info.cmd_list, model_match.match_model_by_lldp,
    # auto_detect.identify_router, flash/device_profile, cmd_watch._print_card
    "description": LEAF,
    "openwrt": {
        # model_loader.find_model_by_target, conwrt/firmware.build_asu_request_args,
        # profile/target, conwrt/image_source, conwrt/postflash, firmware-manager
        "target": LEAF,
        # model_loader.find_model_by_board_name, model_match.match_model_by_board
        "device": LEAF,
        # model_loader.openwrt_asu_profile + resolve_model_any, profile/target,
        # conwrt/image_source, conwrt/initramfs_bake, firmware-manager
        "profile": LEAF,
        # flash/device_profile.build_profile_from_model, conwrt/cmd_probe
        "default_ip": LEAF,
        # conwrt/firmware.build_asu_request_args, profile/target, firmware-manager
        "version": LEAF,
        # conwrt/image_source.resolve_release, profile/target.unsupported_model_label
        "release": LEAF,
        # conwrt/image_source.image_suffix
        "image_suffix": LEAF,
        # model_loader.find_model_by_board_name
        "board_name": LEAF,
        "board_names": LEAF,
    },
    "flash_methods": {
        ANY: {
            # model_loader.py flash-methods (the CLI)
            "description": LEAF,
            # transitions_table.backup_required — the one live function of that
            # module, imported by flash/device_profile (a bank must exist first)
            "envelope": LEAF,
            # conwrt/flash_dispatcher._handle_sysupgrade_uploading (mtd-write)
            "command": LEAF,
            # auto_detect.identify_router, flash/device_profile
            "default_password": LEAF,
            # the rest: flash/device_profile.build_profile_from_model (the
            # recovery coordinates), conwrt/cmd_probe (recovery_ip)
            "boot_openwrt": LEAF,
            "boot_partition": LEAF,
            "bootcmd_flash": LEAF,
            "bootcmd_tftp": LEAF,
            "bootmenu_interrupt": LEAF,
            "bootmenu_select_console": LEAF,
            "bootmenu_timeout_seconds": LEAF,
            "client_ip": LEAF,
            "client_subnet": LEAF,
            "edgeos_ip": LEAF,
            "edgeos_password": LEAF,
            "edgeos_user": LEAF,
            "eth_prime": LEAF,
            "final_uboot_vars": LEAF,
            "flash_time_seconds": LEAF,
            "ftp_active_mode": LEAF,
            "ftp_target": LEAF,
            "image_type": LEAF,
            "images": LEAF,
            "initramfs_file": LEAF,
            "initramfs_tftp_name": LEAF,
            "kernel_path": LEAF,
            "lan_port": LEAF,
            "led_pattern": LEAF,
            "md5_path": LEAF,
            "multicast_group": LEAF,
            "multicast_port": LEAF,
            "one_request_recovery": LEAF,
            "openwrt_client_ip": LEAF,
            "optional_alt_tftp_name": LEAF,
            "port_swap_note": LEAF,
            "port_swap_required": LEAF,
            "rdwr_boot_cfg_binary": LEAF,
            "recovery_ip": LEAF,
            "required_uboot_vars": LEAF,
            "reset_instructions": LEAF,
            "serial_baud": LEAF,
            "silence_timeout": LEAF,
            "stock_default_ip": LEAF,
            "stock_default_password": LEAF,
            "stock_default_user": LEAF,
            "stock_legacy_ssh_options": LEAF,
            "stock_ssh_timeout_disable_commands": LEAF,
            "sysupgrade_file": LEAF,
            "tftp_router_ip": LEAF,
            "tftp_server_ip": LEAF,
            "trigger_flash_endpoint": LEAF,
            "uboot_commands": LEAF,
            "upload_endpoint": LEAF,
            "upload_field": LEAF,
        }
    },
    # conwrt/cmd_info.cmd_list_use_cases, conwrt/commands_profile.cmd_profile_plan,
    # conwrt/firmware.build_asu_request_args, conwrt/initramfs_bake.bake,
    # conwrt/postflash._apply_profile_post_flash, firmware-manager.cmd_request
    "capabilities": LEAF,
    # model_loader.find_model_by_mac_oui, flash/device_detect (both readers),
    # conwrt/cmd_watch._oui_matches
    "mac_oui": LEAF,
    # profile/builder.build_plan, profile/target.derive_target_profile
    "lan_subnet": LEAF,
    # profile/builder.build_plan
    "hostname_prefix": LEAF,
    "signatures": {
        # model_match.match_model_by_http, flash/device_detect.match_models
        "recovery": {
            "http_title": LEAF,
            # flash/device_profile.build_profile_from_model (#242)
            "recovery_soft_mac": LEAF,
        },
        # the rest: flash/device_detect.match_models
        "edgeos": {"ssh_banner": LEAF},
        "active": {"ssh_banner": LEAF, "http_title": LEAF},
        "passive": {"ssh_banner": LEAF, "http_title": LEAF},
        "openwrt_ready": {"ssh_port": LEAF},
    },
    # conwrt/handlers_oem._handle_oem_login, router_classify.assess_readiness
    "stock_default_creds": {"username": LEAF, "password": LEAF},
    # sticker_creds.extract_mac_addresses (← conwrt/postflash)
    "sticker_credentials": {"mac_derivation": LEAF},
    # router_classify.assess_readiness
    "safety": {"serial_number_warning": LEAF},
    # conwrt/cmd_backup.cmd_backup
    "backup": {"method": LEAF, "critical_partitions": LEAF},
    # conwrt/sim_modes (it reads a model file by path: --model)
    "cellular": {
        "sim_modes": {
            ANY: {
                "carrier_profile": LEAF,
                "label": LEAF,
                "location": LEAF,
                "notes": LEAF,
                "requires": LEAF,
                "secrets": LEAF,
                "uci": LEAF,  # network.* lines, rendered as they are
                "verify": LEAF,
            }
        },
        "carrier_profiles": {
            ANY: {"apn": LEAF, "carrier": LEAF, "label": LEAF, "pdp_type": LEAF}
        },
    },
    # conwrt/cmd_nor_recovery.cmd_setup_nor_recovery
    "nor_recovery": {
        "boot_env": {"boot_dev": LEAF},
        "boot_local": LEAF,
        "boot_method": {"recommended": LEAF},
        "bootargs_fix": LEAF,
        "mtd_rw_module_param": LEAF,
        "nor_firmware": {"description": LEAF, "mtd_partition": LEAF, "sha256": LEAF, "url": LEAF},
        "post_setup_verification": LEAF,  # label -> text, printed as it is
        "recovery_hostname": LEAF,
        "requires_kmod_mtd_rw": LEAF,
        "uboot_upgrade": {"flash_command": LEAF, "sha256": LEAF, "url": LEAF, "version": LEAF},
    },
}


def _project(value: Any, spec: Any) -> Any:
    if spec is LEAF or not isinstance(value, Mapping) or not isinstance(spec, Mapping):
        return copy.deepcopy(value)
    any_spec = spec.get(ANY)
    out: dict[str, Any] = {}
    for key, sub in value.items():  # the source's order is kept
        if key != ANY and key in spec:
            sub_spec = spec[key]
        elif any_spec is not None:
            sub_spec = any_spec
        else:
            continue  # not in the keep-list: dropped
        out[key] = _project(sub, sub_spec)
    return out


def project_model(model: Mapping[str, Any]) -> dict[str, Any]:
    """The model as the package ships it: ``KEEP`` applied to it.

    Pure — the argument is neither changed nor shared with the result.
    """
    return _project(model, KEEP)


def dump(projected: Mapping[str, Any]) -> str:
    """The shipped file's text: 2-space indent, UTF-8 kept, trailing newline
    — the form the source files have."""
    return json.dumps(projected, indent=2, ensure_ascii=False) + "\n"


def project_file(text: str) -> str:
    """File text in, shipped file text out."""
    return dump(project_model(json.loads(text)))


def allows(path: tuple[str, ...]) -> bool:
    """Whether ``KEEP`` lets a reader take this path (``*`` matches any key)."""
    spec: Any = KEEP
    for key in path:
        if spec is LEAF:
            return True
        if not isinstance(spec, Mapping):
            return False
        if key != ANY and key in spec:
            spec = spec[key]
        elif ANY in spec:
            spec = spec[ANY]
        else:
            return False
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write the on-device projection of each models/*.json.")
    parser.add_argument("--models-dir", required=True, type=Path, help="the checkout's models/ directory")
    parser.add_argument("--out", required=True, type=Path, help="where to write the projected <id>.json files")
    args = parser.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    sources = sorted(args.models_dir.glob("*.json"))
    total_in = total_out = 0
    for src in sources:
        text = src.read_text(encoding="utf-8")
        shipped = project_file(text)  # a model that does not parse does not ship
        (args.out / src.name).write_text(shipped, encoding="utf-8")
        total_in += len(text.encode("utf-8"))
        total_out += len(shipped.encode("utf-8"))
    print(f"==> Models: projected {len(sources)} files, {total_in} B -> {total_out} B")
    return 0


if __name__ == "__main__":
    sys.exit(main())
