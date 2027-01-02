# pyright: reportMissingImports=false, reportOptionalMemberAccess=false, reportArgumentType=false, reportCallIssue=false, reportAttributeAccessIssue=false
from __future__ import annotations

import argparse
import os
import queue
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Callable, Optional

_CONWRT_DIR = str(Path(__file__).resolve().parent.parent)  # scripts/ — sibling modules live here
if _CONWRT_DIR not in sys.path:
    sys.path.insert(0, _CONWRT_DIR)
from ssh_utils import check_ssh, run_ssh
from config import load_config as _load_config
from model_loader import load_model
from flash.device_profile import build_profile_from_model as _build_profile_from_model
from flash.context import (
    DEFAULT_IP,
    Event,
    PROBE_IPS,
    REBOOT_TIMEOUT,
    SERIAL_MILESTONES,
    State,
    _note_boot_id_before_flash,
    apply_serial_milestone,
    drain_serial_milestones,
    log,
    say,
    sha256_file,
    ts,
    wait_for_event,
)
from flash.upload import detect_uboot_http
from flash.detect import detect_boot_state as _detect_boot_state
from flash.device_detect import (
    active_fingerprint as _active_fingerprint,
    match_models as _match_models,
)
import importlib
_router_fingerprint = importlib.import_module("router_fingerprint")
fingerprint_router = _router_fingerprint.fingerprint_router

from platform_utils import (
    detect_platform, check_external_deps, remove_interface_ip,
    remove_host_route, suspend_wifi, restore_wifi, interface_addr_is_alias,
)
from flash.preflight import run_preflight_checks

from conwrt.device_credentials import ensure_root_password
from profile.plan import KMS_REFERENCE_PREFIX, KmsReferenceError, is_secret_reference
from conwrt.extreme import (
    _cleanup_extreme_tftp_assets,
    _setup_interface_ips,
    _handle_extreme_stock_preflight, _handle_extreme_stock_writing_uboot,
    _handle_extreme_stock_rebooting, _handle_extreme_openwrt_initramfs_waiting,
    _handle_extreme_openwrt_backup, _handle_extreme_bootcmd_restore,
    _handle_extreme_sysupgrade_uploading, _handle_extreme_sysupgrade_flashing,
    _handle_port_isolation, _restore_port_isolation,
)

from conwrt.flash_utils import (
    _flash_via_sysupgrade, _flash_via_mtd_write,
    _wait_for_new_boot, _install_processes_of, _find_model_id_by_board, _detect_ssh_key_path,
    _verify_device_identity,
)

from conwrt.handlers_uboot import (
    _handle_waiting_for_power_off,
    _handle_waiting_for_uboot,
    _handle_uboot_uploading,
    _handle_uboot_flashing,
)
from conwrt.handlers_oem import (
    _handle_oem_login,
    _handle_oem_prepare,
    _handle_oem_uploading,
    _handle_oem_rebooting,
)
from conwrt.handlers_zycast import (
    _handle_zycast_waiting,
    _handle_zycast_sending,
)
from conwrt.handlers_serial import (
    _handle_serial_waiting_for_bootmenu,
    _handle_serial_uboot_interacting,
)
from conwrt.handlers_edgeos import (
    _handle_edgeos_stage1,
    _handle_edgeos_stage1_rebooting,
    _handle_edgeos_port_swap,
    _handle_edgeos_stage2_uploading,
    _handle_edgeos_stage2_flashing,
)

from conwrt.postflash import (
    _apply_profile_post_flash, _apply_sticker_credentials_post_flash,
    _register_wireguard_post_flash, _deploy_tollgate_post_flash,
    verify_router,
)

from conwrt.monitors import (
    PcapMonitor, LinkMonitor, SSHMonitor,
    monitor_lifecycle,
)

from conwrt.infrastructure import (
    RecoveryContext,
    _generate_random_password, _validate_args,
)

from conwrt.firmware import (
    _request_custom_image,
    defaults_digest,
    resolve_request_auth,
)

from conwrt.image_source import fetch_image as _fetch_image
from conwrt.image_source import image_suffix as _declared_image_suffix
from conwrt.image_source import sysupgrade_image_suffix as _sysupgrade_image_suffix

from conwrt.device_inventory import _print_timeline, _record_inventory, auto_detect_interface
from conwrt.cli import _build_parser


@dataclass
class FlashModeConfig:
    initial_state: State
    pcap_enabled: bool = True
    has_monitors: bool = True        # serial mode has no monitors
    setup_interface: bool = False    # uboot mode needs _setup_interface_ips
    cleanup: Optional[Callable] = None


def _extreme_cleanup(ctx: RecoveryContext, profile: object, interface: str) -> None:
    _cleanup_extreme_tftp_assets(ctx)
    openwrt_client_ip = getattr(profile, "openwrt_client_ip", "")
    if openwrt_client_ip and openwrt_client_ip != getattr(profile, "client_ip", ""):
        remove_interface_ip(interface, openwrt_client_ip, "24")


def _serial_cleanup(ctx: RecoveryContext, profile: object, interface: str) -> None:
    driver = getattr(ctx, '_serial_driver', None)
    if driver:
        driver.close()
    tftp_mgr = getattr(ctx, '_tftp_manager', None)
    if tftp_mgr:
        tftp_mgr.stop()


def _zycast_cleanup(ctx: RecoveryContext, profile: object, interface: str) -> None:
    zycast_proc = getattr(ctx, '_zycast_proc', None)
    if zycast_proc and zycast_proc.poll() is None:
        zycast_proc.terminate()


def _uboot_cleanup(ctx: RecoveryContext, profile: object, interface: str) -> None:
    """Tear down the U-Boot recovery network shims.

    The recovery IP is usually a subnet the operator also uses elsewhere (e.g.
    a 192.168.1.0/24 upstream). Leaving the /32 host route in place would
    hijack that address on the host after the flash, so remove it (and the
    recovery-side client alias once the device has moved to another subnet).
    """
    recovery_ip = getattr(profile, "recovery_ip", "")
    if recovery_ip:
        remove_host_route(interface, recovery_ip)
    final_ip = getattr(profile, "openwrt_ip", "") or recovery_ip
    client_ip = getattr(profile, "client_ip", "")
    if client_ip and final_ip and client_ip.rsplit(".", 1)[0] != final_ip.rsplit(".", 1)[0]:
        _remove_client_alias(interface, client_ip)


def _remove_client_alias(interface: str, ip: str) -> bool:
    """Remove a model client_ip alias from *interface* — only if alias-style.

    The address may instead be the operator's own configuration on that
    interface (a primary address shared with others); conwrt never deletes
    those. Returns True when the address was removed.
    """
    if not interface_addr_is_alias(interface, ip):
        log(f"Not removing {ip} from {interface}: it is the interface's primary "
            f"address (operator configuration, not a conwrt alias)")
        return False
    return remove_interface_ip(interface, ip, "24")


def _remove_stale_client_aliases(interface: str, profile: SimpleNamespace) -> None:
    """Clear leftover client aliases from a previous run before preflight.

    Preflight's stale_ip check demands a clean interface. Leftovers are
    alias-style additions (secondary addresses, or the sole address on a bare
    flash NIC) — a primary address the operator configured is never touched.
    """
    for _attr in ("client_ip", "openwrt_client_ip"):
        _ip = getattr(profile, _attr, "")
        if _ip:
            _remove_client_alias(interface, _ip)


FLASH_MODES: dict[str, FlashModeConfig] = {
    "sysupgrade": FlashModeConfig(State.SYSUPGRADE_UPLOADING, pcap_enabled=False),
    "edgeos": FlashModeConfig(State.EDGEOS_STAGE1, pcap_enabled=False),
    "extreme": FlashModeConfig(State.EXTREME_STOCK_PREFLIGHT, pcap_enabled=False, cleanup=_extreme_cleanup),
    "serial": FlashModeConfig(State.SERIAL_WAITING_FOR_BOOTMENU, has_monitors=False, cleanup=_serial_cleanup),
    "zycast": FlashModeConfig(State.ZYCAST_WAITING_FOR_DEVICE, cleanup=_zycast_cleanup),
    "uboot": FlashModeConfig(State.WAITING_FOR_POWER_OFF, setup_interface=True, cleanup=_uboot_cleanup),
}


def _resolve_flash_mode(profile: object, boot_state: str, args: argparse.Namespace,
                         use_sysupgrade: bool) -> str:
    """Determine flash mode from profile attributes and boot state."""
    is_serial_tftp = getattr(profile, 'is_serial_tftp', False)
    is_zycast = getattr(profile, 'is_zycast', False)
    is_edgeos_ks = getattr(profile, 'is_edgeos_kernel_swap', False)
    is_extreme_rdwr_tftp = getattr(profile, 'is_extreme_rdwr_tftp', False)

    if use_sysupgrade:
        return "sysupgrade"
    if getattr(profile, "flash_method", "") == "netboot-rescue":
        # #266: netboot-rescue has no unattended state machine — falling
        # through to uboot made `conwrt flash` wait on a recovery HTTP server
        # that never comes. Refuse with the operator-driven workflow instead.
        raise ValueError(
            f"'{getattr(profile, 'name', 'model')}' recovers via netboot-rescue, "
            "which is operator-driven, not an unattended flash mode: arm the "
            "rescue server with scripts/pi_netboot.py (arm --tree ... --mac ...), "
            "power-cycle the Pi, then deploy/provision — see "
            "recipes/raspberry-pi/netboot-rescue.md")
    if is_edgeos_ks:
        return "edgeos"
    if is_extreme_rdwr_tftp:
        return "extreme"
    if is_serial_tftp:
        return "serial"
    if is_zycast:
        return "zycast"
    return "uboot"


def _resolve_flash_mode_or_refuse(profile: object, boot_state: str,
                                  args: argparse.Namespace,
                                  use_sysupgrade: bool) -> str:
    """_resolve_flash_mode with refusals surfaced as an operator error.

    Review of #294: the netboot-rescue ValueError is raised past cmd_flash's
    earlier ValueError handling and the CLI entry does not catch — without
    this the refusal reaches the operator as a traceback. Returns "" when
    refusing.
    """
    try:
        return _resolve_flash_mode(profile, boot_state, args, use_sysupgrade)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return ""


def _resolve_initial_state(mode: str, profile: object, boot_state: str,
                           interface: str | None = None) -> State:
    """Resolve the initial state for the state machine."""
    config = FLASH_MODES[mode]

    if mode == "uboot":
        found, detail = detect_uboot_http(
            profile.recovery_ip,
            interface=interface,
            client_ip=getattr(profile, "client_ip", ""),
            one_request=getattr(profile, "one_request_recovery", False),
        )
        if found:
            log(f"Recovery HTTP already live at {profile.recovery_ip} ({detail}) — skipping power cycle")
            return State.UBOOT_UPLOADING
        return State.WAITING_FOR_POWER_OFF

    if mode == "extreme" and boot_state != "stock-extreme":
        return State.DETECTING

    return config.initial_state


def _run_state_machine(
    ctx: RecoveryContext,
    event_queue: queue.Queue,
    pcap_monitor: Optional[PcapMonitor],
    link_monitor: LinkMonitor,
) -> int:
    ctx.timeline.recovery_start = ts()

    def _uboot_with_link(c: RecoveryContext, eq: queue.Queue) -> None:
        _handle_waiting_for_uboot(c, eq, link_monitor)

    def _flashing_with_pcap(c: RecoveryContext, eq: queue.Queue) -> None:
        _handle_uboot_flashing(c, eq, pcap_monitor)

    _dispatch: dict[State, Callable[[RecoveryContext, queue.Queue], None]] = {
        State.DETECTING: _handle_detecting,
        State.SYSUPGRADE_UPLOADING: _handle_sysupgrade_uploading,
        State.SYSUPGRADE_REBOOTING: _handle_sysupgrade_rebooting,
        State.SYSUPGRADE_BOOTING: _handle_sysupgrade_booting,
        State.WAITING_FOR_POWER_OFF: _handle_waiting_for_power_off,
        State.WAITING_FOR_UBOOT: _uboot_with_link,
        State.UBOOT_UPLOADING: _handle_uboot_uploading,
        State.UBOOT_FLASHING: _flashing_with_pcap,
        State.SERIAL_WAITING_FOR_BOOTMENU: _handle_serial_waiting_for_bootmenu,
        State.SERIAL_UBOOT_INTERACTING: _handle_serial_uboot_interacting,
        State.ZYCAST_WAITING_FOR_DEVICE: _handle_zycast_waiting,
        State.ZYCAST_SENDING: _handle_zycast_sending,
        State.REBOOTING: _handle_rebooting,
        State.OPENWRT_BOOTING: _handle_openwrt_booting,
        State.EDGEOS_STAGE1: _handle_edgeos_stage1,
        State.EDGEOS_STAGE1_REBOOTING: _handle_edgeos_stage1_rebooting,
        State.EDGEOS_PORT_SWAP: _handle_edgeos_port_swap,
        State.EDGEOS_STAGE2_UPLOADING: _handle_edgeos_stage2_uploading,
        State.EDGEOS_STAGE2_FLASHING: _handle_edgeos_stage2_flashing,
        State.EXTREME_STOCK_PREFLIGHT: _handle_extreme_stock_preflight,
        State.EXTREME_STOCK_WRITING_UBOOT: _handle_extreme_stock_writing_uboot,
        State.EXTREME_STOCK_REBOOTING: _handle_extreme_stock_rebooting,
        State.EXTREME_OPENWRT_INITRAMFS_WAITING: _handle_extreme_openwrt_initramfs_waiting,
        State.EXTREME_OPENWRT_BACKUP: _handle_extreme_openwrt_backup,
        State.EXTREME_BOOTCMD_RESTORE: _handle_extreme_bootcmd_restore,
        State.EXTREME_SYSUPGRADE_UPLOADING: _handle_extreme_sysupgrade_uploading,
        State.EXTREME_SYSUPGRADE_FLASHING: _handle_extreme_sysupgrade_flashing,
        State.PORT_ISOLATION: _handle_port_isolation,
        State.OEM_LOGIN: _handle_oem_login,
        State.OEM_PREPARE: _handle_oem_prepare,
        State.OEM_UPLOADING: _handle_oem_uploading,
        State.OEM_REBOOTING: _handle_oem_rebooting,
    }

    while ctx.state not in (State.COMPLETE, State.FAILED):
        handler = _dispatch.get(ctx.state)
        if handler is None:
            log(f"Unhandled state: {ctx.state}")
            ctx.state = State.FAILED
        else:
            handler(ctx, event_queue)

    if ctx.state == State.COMPLETE:
        _print_timeline(ctx)
        if ctx.no_upload:
            return 0
        cfg = _load_config()
        device_ip = getattr(ctx.profile, "post_flash_ip", "") or ctx.profile.openwrt_ip or ctx.profile.recovery_ip
        # #1132: --keep-config means keep. The unit's own configuration is
        # its identity — no LAN-address rewrite (neither the static nor the
        # mac-hash shape), no rogue-DHCP suppression (the kept config is
        # already managed, not the fresh default an -n flash boots with), no
        # address move. The additive rungs below (credentials, wireguard,
        # tollgate, the blank-password guard) still run: they add, they do
        # not rewrite.
        keep = bool(getattr(ctx, "keep_config", False))
        try:
            openwrt_ip = _apply_profile_post_flash(
                device_ip,
                ssh_key=ctx.ssh_key_path,
                cfg=cfg,
                model_id=ctx.profile.name,
                interface=ctx.interface,
                old_client_ip=ctx.profile.openwrt_client_ip or ctx.profile.client_ip,
                lan_ip_mode="keep" if keep else "",
                disable_dhcp=False if keep else None,
            )
        except KmsReferenceError as exc:
            # A `secret://kms/` value in the profile that is not a
            # reference: said in one line, as `conwrt configure` says it —
            # never a traceback after a flash that succeeded. The chain
            # then aborts by the failure path below.
            log(f"  ✗ {exc}")
            openwrt_ip = ""
        if not openwrt_ip:
            log("  ⚠ Post-flash profile application failed (no IP). Aborting post-flash chain.")
            _restore_port_isolation(ctx)
            return 1
        # Always sync the profile to the address the device answers at now —
        # with --ip + sysupgrade -n the pre-flash override is stale, and
        # _record_inventory fingerprints profile.openwrt_ip.
        ctx.profile = SimpleNamespace(**{**vars(ctx.profile), "openwrt_ip": openwrt_ip})
        _apply_sticker_credentials_post_flash(
            openwrt_ip, ssh_key=ctx.ssh_key_path,
            model_id=ctx.profile.name, cfg=cfg,
        )
        wg_pubkey = _register_wireguard_post_flash(
            openwrt_ip, ssh_key=ctx.ssh_key_path, cfg=cfg,
        )
        ctx.wireguard_pubkey = wg_pubkey
        _deploy_tollgate_post_flash(
            openwrt_ip, ssh_key=ctx.ssh_key_path, cfg=cfg,
        )
        _restore_port_isolation(ctx)
        _record_inventory(ctx)
        # Never leave a freshly flashed unit with a blank root password
        # (owner decision 2026-12-06; until then a stock image plus this
        # chain ended blank-with-a-key until somebody ran `configure`).
        # It is the last step for the same reason it is last in `adopt`:
        # the inventory fingerprint dials WITHOUT the flash key and reaches
        # a stock unit only through the blank-password door this rung
        # closes (seen on the test VM, 2026-12-09: run first, it cost the
        # inventory record).
        # "key-only" is the operator's explicit opt-out (--no-password, or
        # [password] mode = "key-only"), on every flash path: honoured, and
        # said out loud. The command line wins where it speaks: a flash that
        # carries an auth type decided there (--password bakes one into the
        # image) is not overridden by the config; a literal --password is not
        # overridden by a key-only config either, on any path (#1148). Only a
        # prebuilt --image flash, which carries none, defers to [password] mode.
        explicit = ctx.explicit_password
        key_only = ctx.auth_type == "key-only" or (not ctx.auth_type and cfg.password_is_key_only)
        if key_only and not explicit:
            log("  root password: key-only requested — left as it is "
                "(blank if the image carries none, and dropbear accepts it)")
        else:
            _harden_root_password_post_flash(
                openwrt_ip, ssh_key=ctx.ssh_key_path, model_id=ctx.profile.name,
                # what this run wants on the unit: a literal --password first,
                # then what the build drew, then the config's literal
                provided=explicit or ctx.generated_password or cfg.password_literal or None,
                # `baked`: the image build was asked to carry it. A prebuilt
                # image (--source-image, --image) bakes nothing, so a password
                # the unit already has is not assumed to be this one.
                baked=bool(ctx.password_set),
                expect_mac=ctx.expect_mac,
            )
        return 0

    _print_timeline(ctx)
    _restore_port_isolation(ctx)
    if ctx.image_path and ctx.sha256_before:
        log("Recording partial inventory (flash may still succeed).")
        _record_inventory(ctx)
    return 1


def _harden_root_password_post_flash(ip: str, ssh_key: str, model_id: str,
                                     provided: str | None = None, baked: bool = False,
                                     expect_mac: str = "") -> bool:
    """Post-flash rung of the root-password policy (conwrt.device_credentials).

    A password the image build was asked to bake arrives as ``provided`` with
    ``baked`` set: confirmed-and-recorded if it took, set if it did not. A
    literal ``--password`` on a prebuilt image arrives with ``baked`` clear:
    the rung sets it on a unit that came up blank, and never records it as
    the password of a unit that came up with one (#1148: the wrong password
    in the recovery record). A blank password is
    replaced only once the audit has proven, from the unit's authorized_keys,
    that a key of this host works there (see conwrt.device_credentials: on a
    blank unit every dial gets in, so that is the only proof there is).
    ``expect_mac`` is the specimen: the unit that came up at ``ip`` must carry
    that hardware address or the rung sets nothing there (#1148).
    Reported, never fatal: the flash itself succeeded, and the cases that
    return False (no key of this host on the unit; a dial that timed out or
    could not start) leave a reachable unit exactly as it is. It is the
    LAST step of the chain: the inventory fingerprint before it gets into a
    stock unit through the blank-password door this rung closes.
    """
    try:
        result = ensure_root_password(ip, ssh_key or None, provided, model_id=model_id,
                                      source="flash", log_fn=log, runner=run_ssh,
                                      expect_mac=expect_mac, delivered=baked)
    except (subprocess.SubprocessError, OSError) as exc:
        log(f"  ⚠ root password not checked and not changed ({exc})")
        return False
    if not result.ok and (not result.reached or result.left_blank):
        log("  → the unit is left as the image brought it up: `conwrt adopt` installs the "
            "management key and sets a root password as its last rung")
    return result.ok


def _handle_detecting(ctx: RecoveryContext, event_queue: queue.Queue) -> None:
    boot_state = _detect_boot_state(ctx.interface, ctx.profile)
    ctx.boot_state = boot_state
    if boot_state == "openwrt" and not ctx.force_uboot:
        if ctx.profile.flash_method == "mtd-write":
            ctx._say_fn("OpenWrt detected. Using mtd-write for flash.")
            log("Boot state: OpenWrt — using mtd-write path")
        else:
            ctx._say_fn("OpenWrt detected. Using sysupgrade for faster re-flash.")
            log("Boot state: OpenWrt — using sysupgrade path")
        ctx.state = State.SYSUPGRADE_UPLOADING
    elif boot_state == "stock-edgeos":
        ctx._say_fn("EdgeOS detected. Starting kernel swap flash.")
        log("Boot state: EdgeOS stock firmware — using edgeos-kernel-swap")
        ctx.state = State.EDGEOS_STAGE1
    elif boot_state == "stock-extreme":
        ctx._say_fn("Extreme stock firmware detected. Starting TFTP initramfs flash.")
        log("Boot state: Extreme stock firmware — using extreme-rdwr-tftp-initramfs")
        ctx.state = State.EXTREME_STOCK_PREFLIGHT
    elif boot_state == "stock-zyxel" or (ctx.profile and getattr(ctx.profile, 'flash_method', '').startswith('oem-')):
        ctx._say_fn("ZyXEL stock firmware detected. Uploading via OEM method.")
        log("Boot state: ZyXEL stock firmware — using OEM flash")
        ctx.state = State.OEM_LOGIN
    elif boot_state == "stock-hnap" or ctx.profile.flash_method == "dlink-hnap":
        ctx._say_fn("D-Link router detected. Uploading via HNAP.")
        log("Boot state: stock firmware with HNAP API — uploading directly")
        ctx.state = State.UBOOT_UPLOADING
    else:
        if boot_state == "uboot":
            log("Boot state: U-Boot recovery mode detected")
            recovery_ip = ctx.profile.recovery_ip
            found, detail = detect_uboot_http(
                recovery_ip,
                interface=ctx.interface,
                client_ip=getattr(ctx.profile, "client_ip", ""),
                one_request=getattr(ctx.profile, "one_request_recovery", False),
            )
            if found:
                log(f"Recovery HTTP already live at {recovery_ip} ({detail}) — skipping power cycle")
                ctx.timeline.uboot_http_first = ts()
                ctx.state = State.UBOOT_UPLOADING
                return
        if ctx.force_uboot:
            log("Boot state: forced to U-Boot recovery (--force-uboot)")
        else:
            log("Boot state: unknown — proceeding with U-Boot recovery")
        ctx.state = State.WAITING_FOR_POWER_OFF


def _handle_sysupgrade_uploading(ctx: RecoveryContext, event_queue: queue.Queue) -> None:
    openwrt_ip = ctx.profile.openwrt_ip or DEFAULT_IP
    if ctx.profile.flash_method == "mtd-write":
        model = load_model(ctx.profile.name)
        mtd_cfg = model.get("flash_methods", {}).get("mtd-write", {})
        mtd_command = mtd_cfg.get("command", "mtd -r write /tmp/firmware.bin firmware")
        _note_boot_id_before_flash(ctx, openwrt_ip, _install_processes_of(mtd_command))
        success = _flash_via_mtd_write(openwrt_ip, ctx.image_path, ctx.ssh_key_path or None,
                                       mtd_command=mtd_command)
    else:
        _note_boot_id_before_flash(ctx, openwrt_ip, ("sysupgrade",))
        success = _flash_via_sysupgrade(openwrt_ip, ctx.image_path, ctx.ssh_key_path or None,
                                        keep_config=ctx.keep_config)
    if success:
        ctx.sha256_before = sha256_file(ctx.image_path)
        ctx.state = State.SYSUPGRADE_REBOOTING
    else:
        log("sysupgrade upload failed.")
        ctx.state = State.FAILED


def _handle_sysupgrade_rebooting(ctx: RecoveryContext, event_queue: queue.Queue) -> None:
    method = "mtd-write" if ctx.profile.flash_method == "mtd-write" else "sysupgrade"
    ctx._say_fn("Firmware flashing. Do not unplug.")
    log(f"{method}: device is rebooting")
    ctx.state = State.SYSUPGRADE_BOOTING


def _handle_sysupgrade_booting(ctx: RecoveryContext, event_queue: queue.Queue) -> None:
    openwrt_ip = getattr(ctx.profile, "post_flash_ip", "") or ctx.profile.openwrt_ip or DEFAULT_IP
    method = "mtd-write" if ctx.profile.flash_method == "mtd-write" else "sysupgrade"
    reboot_seen = _wait_for_new_boot(openwrt_ip, old_boot_id=ctx.pre_flash_boot_id,
                                     install_processes=ctx.install_processes)
    drain_serial_milestones(event_queue, ctx)
    if reboot_seen:
        ctx.mark_success(f"{method} recovery complete.", verify_fn=verify_router)
    else:
        ctx._say_fn("Device did not come back after flash.")
        log(f"FAIL: no new boot at {openwrt_ip} after {method}.")
        ctx.state = State.FAILED


def _handle_rebooting(ctx: RecoveryContext, eq: queue.Queue) -> None:
    ctx._say_fn("Router is rebooting. Waiting for it to come back online.")

    # Phase 1: Wait for link to come back up (pcap may be dead, but LinkMonitor still works)
    link_result = _wait_for_event_or_timeout(
        eq, timeout=REBOOT_TIMEOUT,
        target_events={Event.LINK_UP},
        success_state=None,
        fail_message="Link did not come back up after reboot.",
        fail_say="Link did not come back up. Check the ethernet cable.",
        ctx=ctx,
    )
    if link_result is None:
        ctx.state = State.FAILED
        return

    ctx._say_fn("Link detected. Waiting for OpenWrt to boot.")
    log("Link up after reboot — waiting for OpenWrt")

    # Phase 2: Wait for ICMPv6/SSH via pcap events, with active SSH polling fallback.
    # First boot with luci on MIPS can take several minutes, so use a generous timeout
    # and actively poll SSH in case pcap events are missed.
    timeout_after_link = 600
    openwrt_ip = ctx.profile.openwrt_ip or ctx.profile.recovery_ip
    start = ts()
    while ts() - start < timeout_after_link:
        try:
            event, event_ts, _ = eq.get(timeout=5.0)
            if event == Event.ICMPV6_FROM_ROUTER:
                ctx.timeline.first_openwrt_packet = event_ts
                ctx._say_fn("OpenWrt is booting.")
                log("ICMPv6 from router MAC detected — OpenWrt is booting")
                break
            elif event == Event.SERIAL_KERNEL_START:
                apply_serial_milestone(ctx, event, event_ts)
                log("Serial milestone: kernel starting — OpenWrt is booting")
                break
            elif event in SERIAL_MILESTONES:
                apply_serial_milestone(ctx, event, event_ts)
            elif event == Event.SSH_UP:
                ctx.timeline.ssh_available = event_ts
                ctx._say_fn("Recovery complete! Router is back online.")
                log("SUCCESS — router recovered (SSH detected during reboot phase).")
                verify_router(openwrt_ip,
                             wan_ssh_expected=ctx.wan_ssh_enabled,
                             mgmt_wifi_expected=ctx.defaults_baked)
                ctx.state = State.COMPLETE
                return
            elif event == Event.LINK_UP and ctx.state == State.REBOOTING:
                pass
        except queue.Empty:
            pass
        if check_ssh(openwrt_ip):
            ctx.mark_success("router recovered (SSH poll detected).", verify_fn=verify_router)
            return
    else:
        log(f"OpenWrt did not appear within {timeout_after_link}s after link up.")
        ctx._say_fn("OpenWrt is taking longer than expected. Check the router.")
        ctx.state = State.FAILED
        return

    ctx.state = State.OPENWRT_BOOTING


def _handle_openwrt_booting(ctx: RecoveryContext, eq: queue.Queue) -> None:
    """Wait for the unit to answer after the flash.

    A flash started from a running system leaves that system answering on
    SSH until it reboots, so its first answer proves nothing: the wait ends
    only on a boot other than the one the flash was started from (#1080).
    After a bootloader flash (U-Boot, Zycast, serial) no such system
    exists and the first answer counts.
    """
    openwrt_ip = ctx.profile.openwrt_ip or ctx.profile.recovery_ip
    if ctx.flash_from_running_boot or ctx.pre_flash_boot_id:
        reboot_seen = _wait_for_new_boot(openwrt_ip, old_boot_id=ctx.pre_flash_boot_id,
                                         install_processes=ctx.install_processes)
        drain_serial_milestones(eq, ctx)
        if reboot_seen:
            ctx.mark_success("router recovered.", verify_fn=verify_router)
        else:
            ctx._say_fn("Device did not come back after flash.")
            log(f"FAIL: no new boot at {openwrt_ip} after the flash.")
            ctx.state = State.FAILED
        return

    ssh_monitor = SSHMonitor(openwrt_ip, eq, poll_interval=5.0)
    ssh_thread = threading.Thread(target=ssh_monitor.run, daemon=True)
    ssh_thread.start()

    timeout = 120
    result = _wait_for_event_or_timeout(
        eq, timeout=timeout,
        target_events={Event.SSH_UP, Event.LINK_UP},
        success_state=None,
        fail_message=f"SSH not available within {timeout}s.",
        fail_say="Router is taking longer than expected. Check SSH in a few minutes.",
        ctx=ctx,
    )

    ssh_monitor.stop()

    if result == Event.SSH_UP:
        ctx.mark_success("router recovered.", verify_fn=verify_router)
    else:
        if check_ssh(openwrt_ip):
            ctx.mark_success("router recovered (SSH fallback check).", verify_fn=verify_router)
        else:
            ctx.state = State.FAILED


_wait_for_event_or_timeout = wait_for_event


def _build_profile_or_first_method(model_id: str, serial_method: str = "",
                                   flash_method: str = "",
                                   ) -> tuple[object, Optional[str], bool]:
    """Build a profile, falling back to the model's first method when the
    model has no unattended default (#382).

    A model whose only methods are operator-driven (the Pi's netboot-rescue)
    raises on default selection — but an OpenWrt-running unit still deserves
    the plain `conwrt flash` sysupgrade path. Build with the first declared
    method so boot-state detection and `_resolve_flash_mode_or_refuse` can
    route (sysupgrade when openwrt; clean refusal otherwise). Returns
    (profile, None, used_fallback) or (None, error_text, False).
    """
    try:
        return _build_profile_from_model(
            model_id, serial_method=serial_method,
            flash_method=flash_method), None, False
    except FileNotFoundError as e:
        return None, str(e), False
    except ValueError:
        methods = load_model(model_id).get("flash_methods", {}) or {}
        first = next(iter(methods), None)
        if not first:
            return None, f"Model '{model_id}' declares no flash methods.", False
        return _build_profile_from_model(
            model_id, serial_method=serial_method,
            flash_method=first), None, True


def _verify_fallback_specimen(args: argparse.Namespace, fp: Optional[dict],
                              openwrt_ip: str) -> tuple[bool, str]:
    """Specimen gate for the fallback-enabled sysupgrade route (#388 review P1).

    The first-method fallback opened a DESTRUCTIVE route onto whatever unit
    answers at the model's default IP — the --ip model check does not run on
    a plain invocation and checks the model, not the unit. AGENTS.md
    "Verify the SPECIMEN, Not Just the Model": require an explicit
    --expect-mac and match it against the live fingerprint's br-lan MAC.
    Returns (ok, detail); ok=False ⇒ cmd_flash refuses.
    """
    want = (getattr(args, "expect_mac", "") or "").strip().lower()
    live = ""
    if fp:
        live = ((fp.get("network", {}) or {}).get("macs", {}) or {}
                ).get("br-lan", "").strip().lower()
    if not want:
        return False, (
            "--expect-mac is required for the sysupgrade route this model "
            "reached via its first-method fallback (AGENTS.md: verify the "
            "SPECIMEN, not just the model) — name the exact unit's MAC "
            "(fingerprint or label)")
    if not live:
        return False, (
            f"cannot verify specimen {want}: no live br-lan MAC readable at "
            f"{openwrt_ip} — refusing (AGENTS.md specimen rule)")
    if live != want:
        return False, (
            f"specimen mismatch at {openwrt_ip}: expected {want}, found "
            f"{live} — wrong Pi, STOP (AGENTS.md specimen rule)")
    return True, f"specimen: {live}"


def _announce_version_override(version: str, model_id: Optional[str]) -> None:
    """Say what ``--version`` replaces — BEFORE the first probe or request,
    so a wrong release is seen while Ctrl-C is still free and before ASU is
    asked for a build it keeps for 30 minutes only."""
    pinned = None
    if model_id:
        try:
            pinned = load_model(model_id).get("openwrt", {}).get("version") or None
        except (OSError, ValueError, AttributeError, KeyError):
            pass  # an unknown model is reported by the profile build below
    if model_id and pinned:
        replaces = f"the model's openwrt.version \"{pinned}\" ({model_id})"
    elif model_id:
        replaces = f"the model's openwrt.version ({model_id})"
    else:
        replaces = "the model's openwrt.version"
    log(f"ASU version override: {version} replaces {replaces} in the ASU request; "
        f"nothing else in the request changes")


def cmd_flash(args: argparse.Namespace) -> int:
    parser = _build_parser()
    validation_error = _validate_args(args)
    if validation_error:
        parser.error(validation_error)

    # First line of output for a --version run; nothing above it touches the network.
    version_override = getattr(args, "version", None)
    if version_override:
        _announce_version_override(version_override, args.model_id)

    # Platform detection — warn about missing deps on OpenWrt
    if detect_platform() == "openwrt":
        missing = check_external_deps()
        if missing:
            log(f"WARNING: missing dependencies: {', '.join(missing)}")
            log("Install via: opkg update && opkg install " + " ".join(missing))

    # Nothing that spells a `secret://` value where the root password is
    # wanted gets past this point — the --password flag, the request-image
    # branch's profile read, the key lookup's — so it is said in one line
    # before any device contact, as `conwrt configure` says it: never a
    # traceback, and never a flash that ends with the password audit
    # refusing what was asked for.
    try:
        if getattr(args, "password", None) and is_secret_reference(args.password):
            raise KmsReferenceError(
                "--password: the root password cannot be a key service reference yet "
                f"({KMS_REFERENCE_PREFIX}<id>/root_pw is fleet identity v3, not built), nor a "
                "value of any other secret:// scheme; give the password itself, or --no-password"
            )
        if args.request_image and not args.ssh_key:
            cfg = _load_config()
            if cfg.ssh_public_key_path:
                args.ssh_key = cfg.ssh_public_key_path
            else:
                parser.error("No SSH public key found. Set [ssh].key in config.toml or use --ssh-key.")

        _say_fn = (lambda m: None) if args.no_voice else say

        ssh_key_path = _detect_ssh_key_path()
    except KmsReferenceError as exc:
        log(f"  ✗ {exc}")
        return 2

    if not args.model_id:
        probe_targets = ([args.ip] if getattr(args, "ip", None) else []) + PROBE_IPS
        for probe_ip in probe_targets:
            fp = fingerprint_router(probe_ip)
            if fp:
                board = fp.get("identity", {}).get("board", "")
                if board:
                    detected_id = _find_model_id_by_board(board)
                    if detected_id:
                        args.model_id = detected_id
                        log(f"Auto-detected model: {detected_id} (board={board})")
                        break

        if not args.model_id:
            for probe_ip in probe_targets:
                log(f"Active fingerprinting {probe_ip}...")
                fp_result = _active_fingerprint(probe_ip, timeout=5.0)
                if fp_result.candidates:
                    matches = _match_models(fp_result)
                    if matches:
                        best = matches[0]
                        args.model_id = best.model_id
                        log(f"Auto-detected model: {best.model_id} "
                            f"(confidence={best.confidence}, "
                            f"evidence={', '.join(best.evidence)})")
                        break

        if not args.model_id:
            parser.error("--model-id is required when device is not reachable via SSH "
                         "and active fingerprinting did not identify the model.")

    profile, profile_err, used_fallback = _build_profile_or_first_method(
        args.model_id,
        serial_method=args.serial_method or "",
        flash_method=getattr(args, 'flash_method', '') or "")
    if profile_err is not None:
        print(f"ERROR: {profile_err}", file=sys.stderr)
        return 1

    is_serial_tftp = getattr(profile, 'is_serial_tftp', False)
    is_zycast = getattr(profile, 'is_zycast', False)
    is_edgeos_ks = getattr(profile, 'is_edgeos_kernel_swap', False)
    is_extreme_rdwr_tftp = getattr(profile, 'is_extreme_rdwr_tftp', False)

    if is_serial_tftp and not args.serial_method:
        serial_methods = [k for k in load_model(args.model_id).get("flash_methods", {}).keys()
                          if k.startswith("serial-tftp-")]
        if len(serial_methods) == 1:
            method_suffix = serial_methods[0].replace("serial-tftp-", "")
            profile = _build_profile_from_model(args.model_id, serial_method=method_suffix,
                                                 flash_method=getattr(args, 'flash_method', '') or "")
            log(f"Auto-selected serial method: {serial_methods[0]}")
        elif len(serial_methods) > 1:
            print(f"ERROR: Multiple serial methods available: {serial_methods}. "
                  f"Use --serial-method to select one.", file=sys.stderr)
            return 1

    model_default_ip = profile.openwrt_ip
    if getattr(args, "ip", None):
        profile = SimpleNamespace(**{**vars(profile), "openwrt_ip": args.ip, "recovery_ip": args.ip})
        log(f"Router IP overridden via --ip: {args.ip}")

    openwrt_ip = profile.openwrt_ip or profile.recovery_ip

    interface = args.interface
    if is_serial_tftp or is_zycast:
        boot_state = "unknown"
        use_sysupgrade = False
    else:
        interface = args.interface or auto_detect_interface()
        if not interface:
            print("ERROR: no active ethernet interface found. Use --interface.", file=sys.stderr)
            return 1
        _remove_stale_client_aliases(interface, profile)
        boot_state = _detect_boot_state(interface, profile)
        use_sysupgrade = boot_state == "openwrt" and not args.force_uboot

    if getattr(args, "ip", None) and use_sysupgrade:
        # sysupgrade -n (and mtd write) wipe the configured LAN address: the
        # device comes back at the model default, not at --ip. Only a
        # --keep-config sysupgrade retains the override address across reboot.
        keeps_settings = bool(getattr(args, "keep_config", False)) and profile.flash_method != "mtd-write"
        post_flash_ip = args.ip if keeps_settings else model_default_ip
        profile = SimpleNamespace(**{**vars(profile), "post_flash_ip": post_flash_ip})
        if keeps_settings:
            log(f"Post-flash address: {post_flash_ip} (settings kept)")
        else:
            log(f"Post-flash address: {post_flash_ip} (sysupgrade resets config — "
                f"--ip {args.ip} applies to this flash only)")

    generated_password = ""
    password_set = False
    auth_type = ""
    wan_ssh_enabled = False
    image_path = args.image
    request_metadata: dict = {}

    if args.request_image:
        cfg = _load_config()
        # Same decision table the offline preview renders (conwrt asu-preview).
        auth = resolve_request_auth(
            password_flag=args.password,
            no_password=args.no_password,
            cfg=cfg,
            random_password_fn=_generate_random_password,
        )
        password = auth.password
        password_set = auth.password_set
        auth_type = auth.auth_type
        generated_password = auth.generated_password
        if generated_password:
            _say_fn("Random password generated. Check the console.")

        wan_ssh_enabled = args.wan_ssh or cfg.wan_ssh

        if wan_ssh_enabled:
            if not args.ssh_key and not cfg.ssh_public_key_path:
                parser.error("--wan-ssh requires an SSH key. Set [ssh].key in config.toml or use --ssh-key.")
            if args.no_password and not args.ssh_key:
                parser.error("--wan-ssh with --no-password requires --ssh-key (no way to log in otherwise).")

        effective_flash_method = profile.flash_method
        if use_sysupgrade and effective_flash_method != "mtd-write":
            effective_flash_method = "sysupgrade"
        image_path, request_metadata = _request_custom_image(
            model_id=args.model_id,
            ssh_key_path=args.ssh_key,
            password=password,
            wan_ssh=wan_ssh_enabled,
            flash_method=effective_flash_method,
            say_fn=_say_fn,
            password_is_random=bool(generated_password),
            version=version_override,
        )
        if not image_path:
            print("ERROR: Failed to obtain firmware image.", file=sys.stderr)
            return 1
    elif args.no_password:
        # key-only is the operator's opt-out on every flash path: a sourced
        # vanilla image flashed with --no-password must not pick up a root
        # password from the post-flash rung (--image rejects the flag; there
        # the opt-out is [password] mode = "key-only")
        auth_type = "key-only"

    if args.initramfs:
        request_metadata["initramfs_path"] = args.initramfs

    # Source the vanilla OpenWrt image for the resolved model when the operator
    # supplied neither a local image nor an ASU request. This is the recovery
    # path: the device is not running OpenWrt, so no ASU build is meaningful.
    if not image_path and getattr(args, "source_image", True):
        try:
            _say_fn("Sourcing vanilla OpenWrt image...")
            # The flavour follows the path the image takes (#1125). On a unit
            # that runs OpenWrt every flash method but mtd-write is a
            # `sysupgrade`, and the model's `openwrt.image_suffix` is its
            # recovery artefact (a factory image for an OEM upload): wrong
            # for that path. A recovery flash keeps the declared flavour.
            source_suffix = getattr(args, "image_suffix", None)
            if use_sysupgrade and profile.flash_method != "mtd-write":
                declared = _declared_image_suffix(args.model_id)
                source_suffix = _sysupgrade_image_suffix(source_suffix)
                if source_suffix != declared:
                    log(f"Image flavour: {source_suffix} (written by sysupgrade; "
                        f"{declared} is the model's recovery image)")
            image_path = _fetch_image(
                args.model_id,
                release=getattr(args, "release", None),
                suffix=source_suffix,
                log_fn=log,
            )
            log(f"Sourced image: {image_path}")
        except (FileNotFoundError, ValueError, RuntimeError) as e:
            log(f"Image sourcing failed: {e}")
            image_path = ""

    if not image_path:
        parser.error("One of --image, --request-image, or --source-image is required.")

    if not os.path.isfile(image_path):
        print(f"ERROR: image not found: {image_path}", file=sys.stderr)
        return 1

    initramfs_path = request_metadata.get("initramfs_path", "")
    if is_extreme_rdwr_tftp or is_edgeos_ks:
        if args.initramfs:
            initramfs_path = args.initramfs
        if not initramfs_path:
            print("ERROR: initramfs image required for this flash method. Use --initramfs or --request-image.", file=sys.stderr)
            return 1
        if not os.path.isfile(initramfs_path):
            print(f"ERROR: initramfs image not found: {initramfs_path}", file=sys.stderr)
            return 1

    interface = interface or auto_detect_interface()
    if not interface:
        print("ERROR: no active ethernet interface found. Use --interface.", file=sys.stderr)
        return 1

    # Pre-flight checks
    log("Running pre-flight checks...")
    preflight_results = run_preflight_checks(
        interface, profile, image_path,
        ssh_key_path=ssh_key_path,
        boot_state=boot_state,
        use_sysupgrade=use_sysupgrade,
        request_image=bool(args.request_image),
    )
    preflight_failed = False
    for r in preflight_results:
        if r.status == "pass":
            log(f"  \u2713 {r.name}: {r.message}")
        elif r.status == "warn":
            log(f"  \u26a0 {r.name}: {r.message}")
        else:
            log(f"  \u2717 {r.name}: {r.message}")
            preflight_failed = True
    if preflight_failed:
        print("Preflight checks failed. Fix the issues above and retry.", file=sys.stderr)
        return 1

    if args.capture:
        pcap_path = args.capture
    else:
        captures_dir = Path(__file__).resolve().parent.parent / "captures"
        captures_dir.mkdir(parents=True, exist_ok=True)
        ts = time.strftime("%Y%m%d-%H%M%S")
        pcap_path = str(captures_dir / f"{args.model_id}-{ts}.pcap")

    log(f"{profile.description} Recovery")
    log(f"Model:      {profile.name} ({profile.vendor})")
    log(f"Image:      {image_path}")
    log(f"Interface:  {interface}")
    log(f"Pcap:       {pcap_path}")
    log(f"Boot state: {boot_state}")
    if is_serial_tftp:
        log(f"Flash path: serial-tftp ({profile.flash_method})")
        log(f"Serial:     {args.serial_port or 'auto-detect'} @ {getattr(profile, 'serial_baud', 115200)} baud")
        if getattr(profile, 'lan_port', ''):
            log(f"LAN port:   {profile.lan_port} (for TFTP)")
    elif is_zycast and not use_sysupgrade:
        log(f"Flash path: zycast multicast ({profile.zycast_multicast_group}:{profile.zycast_multicast_port})")
    elif is_edgeos_ks and not use_sysupgrade:
        log("Flash path: edgeos-kernel-swap (2-stage SSH)")
    elif is_extreme_rdwr_tftp and not use_sysupgrade:
        log("Flash path: extreme-rdwr-tftp-initramfs (stock SSH + TFTP + initramfs sysupgrade)")
    else:
        log(f"Flash path: {'sysupgrade' if use_sysupgrade else 'U-Boot recovery'}")
    if not use_sysupgrade and not is_serial_tftp and not is_zycast:
        log(f"LED signal: {profile.led_pattern}")
    if args.request_image:
        log(f"Auth type:  {auth_type}")
        log(f"WAN SSH:    {wan_ssh_enabled}")
    print()

    fp = fingerprint_router(openwrt_ip) if use_sysupgrade else None
    if fp:
        ident = fp.get("identity", {})
        fw = fp.get("firmware", {})
        hw = fp.get("hardware", {})
        net = fp.get("network", {})
        sec = fp.get("security", {})
        log(f"Detected:   {ident.get('model', '?')} (board={ident.get('board', '?')})")
        log(f"Firmware:   {fw.get('version', '?')} {fw.get('target', '')}")
        log(f"Kernel:     {fw.get('kernel', '?')}")
        br_mac = net.get("macs", {}).get("br-lan", "")
        if br_mac:
            log(f"MAC:        {br_mac}")
            if not args.router_mac:
                args.router_mac = br_mac
        mem = hw.get("memory_mb", {})
        if mem:
            log(f"Memory:     {mem.get('total', '?')} kB total, {mem.get('free', '?')} kB free")
        pkgs = sec.get("packages_installed", 0)
        if pkgs:
            log(f"Packages:   {pkgs} installed")
        uptime = fp.get("diagnostics", {}).get("uptime", "")
        if uptime:
            log(f"Uptime:     {uptime}")
        print()
    else:
        # #1144: say which address was asked. Without --ip that is the model's
        # default address, not the unit's: a router that runs elsewhere is up
        # and healthy the whole time, and the operator is about to be asked
        # for a power pull.
        if getattr(args, "ip", None):
            log(f"No router answered at {openwrt_ip} (--ip; expected — device needs recovery)")
        else:
            log(f"No router answered at {openwrt_ip}, the model's default address "
                f"(expected — device needs recovery)")
            log("            If the unit runs elsewhere, pass --ip <addr>. Nothing was written yet.")
        print()

    # AGENTS.md "Always Identify Before Flashing": with an --ip override we are
    # about to sysupgrade whatever device answers there — verify its board
    # identity (board.json + /tmp/sysinfo/board_name) matches the selected
    # model first, and abort on any mismatch or unreadable identity.
    if use_sysupgrade and used_fallback:
        # #388 review P1: the first-method fallback opened the plain-
        # invocation sysupgrade route — gate it on specimen identity, not
        # just model (AGENTS.md: Verify the SPECIMEN, Not Just the Model).
        ok, detail = _verify_fallback_specimen(args, fp, openwrt_ip)
        if not ok:
            print(f"ERROR: {detail}", file=sys.stderr)
            return 1
        log(f"  ✓ {detail}")

    if use_sysupgrade and getattr(args, "ip", None):
        ok, detail = _verify_device_identity(openwrt_ip, args.model_id,
                                             ssh_key_path or None)
        if not ok:
            print(f"ERROR: device identity check failed at {openwrt_ip}: {detail}",
                  file=sys.stderr)
            print("Refusing to flash — --model-id does not match the device at "
                  "the overridden --ip address (AGENTS.md: Always Identify "
                  "Before Flashing).", file=sys.stderr)
            return 1
        log(f"  ✓ identity: {detail}")

    # Review of #294: the refusal must reach the operator as an error, not
    # as a traceback — this call site is past cmd_flash's earlier ValueError
    # handling and the CLI entry does not catch.
    mode = _resolve_flash_mode_or_refuse(profile, boot_state, args,
                                         use_sysupgrade)
    if not mode:
        return 1
    config = FLASH_MODES[mode]

    # Bring up the recovery interface (client alias + /32 host route) BEFORE
    # detecting the initial state. This runs after preflight (so the alias is
    # not flagged as stale) and lets a device already sitting in U-Boot/web
    # recovery be detected immediately instead of forcing an extra power cycle.
    if config.setup_interface:
        _setup_interface_ips(interface, profile)

    initial_state = _resolve_initial_state(mode, profile, boot_state, interface=interface)

    if args.isolate_port:
        initial_state = State.PORT_ISOLATION

    ctx = RecoveryContext(
        profile=profile,
        image_path=image_path,
        initramfs_path=initramfs_path,
        interface=interface,
        pcap_path=pcap_path,
        no_upload=args.no_upload,
        no_voice=args.no_voice,
        upload_client=getattr(args, "upload_client", "curl"),
        router_mac_openwrt=args.router_mac,
        router_mac_uboot=args.uboot_mac,
        generated_password=generated_password,
        password_set=password_set,
        explicit_password=getattr(args, "password", None) or "",
        # AGENTS.md's specimen rule for the last step of the chain: the unit
        # that comes up at the management address must be the one that was
        # flashed. --expect-mac names it; else the router MAC serves — given,
        # or read off the unit before the flash.
        expect_mac=(getattr(args, "expect_mac", "") or args.router_mac or ""),
        keep_config=bool(getattr(args, "keep_config", False)),
        auth_type=auth_type,
        wan_ssh_enabled=wan_ssh_enabled,
        force_uboot=args.force_uboot,
        no_pcap=getattr(args, 'no_pcap', False),
        boot_state=boot_state,
        ssh_key_path=ssh_key_path,
        serial_port=args.serial_port or "",
        serial_method=args.serial_method or "",
        serial_baud=args.serial_baud or getattr(profile, 'serial_baud', 115200),
        tftp_root=args.tftp_root or "",
        uboot_commands=getattr(profile, 'uboot_commands', []),
        request_hash=request_metadata.get("request_hash", ""),
        cache_key=request_metadata.get("cache_key", ""),
        packages=request_metadata.get("packages", []),
        # The cache entry holds the digest of the first-boot script, never
        # the script (it carries every secret baked into the image).
        defaults_sha256=defaults_digest(request_metadata),
        assume_yes=bool(getattr(args, "yes", False)),
        isolate_port=args.isolate_port or "",
        _say_fn=_say_fn,
        state=initial_state,
    )

    event_queue: queue.Queue = queue.Queue()

    if mode == "serial" and getattr(profile, 'lan_port', ''):
        log(f"IMPORTANT: Connect Ethernet cable to {profile.lan_port} port")
    if mode == "zycast":
        log(f"Flash path: zycast multicast ({profile.zycast_multicast_group}:{profile.zycast_multicast_port})")

    # Optional: temporarily disable host WiFi so a shared subnet (e.g. host
    # WiFi and the recovery address both on 192.168.1.0/24) cannot steal
    # recovery traffic. Restored in the finally block below.
    wifi_token = ""
    if getattr(args, "suspend_wifi", False):
        wifi_token = suspend_wifi()
        if wifi_token:
            log("Suspended host WiFi for recovery (will restore afterwards).")
        else:
            log("Note: --suspend-wifi requested but no supported WiFi control was found.")

    rc = 1
    try:
        if config.has_monitors:
            say_label = {
                "sysupgrade": "sysupgrade recovery",
                "edgeos": "edgeos-kernel-swap flash",
                "extreme": "extreme stock flash",
                "zycast": "multicast recovery",
            }.get(mode, "recovery. Listen for instructions")
            _say_fn(f"Starting {profile.description} {say_label}.")

            with monitor_lifecycle(
                interface, event_queue, pcap_path, profile, args,
                pcap_enabled=config.pcap_enabled,
            ) as (pcap, link):
                try:
                    rc = _run_state_machine(ctx, event_queue, pcap, link)
                except KeyboardInterrupt:
                    log("Interrupted by user.")
                    rc = 1
        else:
            _say_fn(f"Starting {profile.description} serial recovery.")
            try:
                rc = _run_state_machine(ctx, event_queue, None, None)
            except KeyboardInterrupt:
                log("Interrupted by user.")
                rc = 1
    finally:
        if wifi_token:
            restore_wifi(wifi_token)
        if config.cleanup:
            config.cleanup(ctx, profile, interface)

    return rc
