from __future__ import annotations

import base64
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from config import ConwrtConfig, UseCaseConfig, WifiSTAConfig
from profile import build_plan, print_plan
from profile.plan import StepKind
from profile.render import names_a_secret, opkg_install_script, without_secrets


def test_build_plan_collects_use_case_packages() -> None:
    cfg = ConwrtConfig(
        use_cases=[
            UseCaseConfig(name="sqm", params={"download_kbps": 1000, "upload_kbps": 500}),
        ],
    )
    plan = build_plan(cfg, mode="post_install")
    assert "sqm-scripts" in plan.all_packages()


def test_asu_build_includes_packages() -> None:
    cfg = ConwrtConfig(
        use_cases=[
            UseCaseConfig(name="sqm", params={"download_kbps": 1000, "upload_kbps": 500}),
        ],
    )
    plan = build_plan(cfg, mode="asu_build")
    assert "sqm-scripts" in plan.all_packages()
    assert "download" in plan.asu_defaults_script().lower() or "sqm" in plan.asu_defaults_script().lower()


def test_opkg_install_script() -> None:
    script = opkg_install_script(["sqm-scripts", "luci-app-sqm"], ["wpad-basic"])
    assert "opkg update" in script
    assert "sqm-scripts" in script
    assert "wpad-basic" in script


def test_opkg_install_script_apk_selfheal_and_offline_guard() -> None:
    """The install line must carry the 2.x EnsurePackage semantics
    (#421 lineage / a11bfd6): the apk branch self-heals a missing index
    (a fresh 25.x boot may lack the adb index until `apk update`), and
    the opkg branch short-circuits when everything is already installed
    so an offline device stays usable (AGENTS.md package rules)."""
    script = opkg_install_script(["wireguard-tools"])
    assert "apk add wireguard-tools || { apk update && apk add wireguard-tools; }" in script
    assert '[ -n "$(opkg list-installed wireguard-tools 2>/dev/null)" ]' in script


def test_opkg_install_script_offline_guard_covers_every_package() -> None:
    script = opkg_install_script(["a-pkg", "b-pkg"])
    assert '[ -n "$(opkg list-installed a-pkg 2>/dev/null)" ] && [ -n "$(opkg list-installed b-pkg 2>/dev/null)" ]' in script


def test_opkg_install_script_apk_swap_adds_before_removing() -> None:
    """A conflicting swap on apk (wpad-basic-mbedtls -> wpad-mbedtls on
    25.12.6) still tries `apk add` first and removes only after a
    conflict that names the package to remove."""
    script = opkg_install_script(["wpad-mbedtls", "mesh11sd"], ["wpad-basic-mbedtls"])
    first_add = script.index("apk add wpad-mbedtls mesh11sd 2>&1")
    swap = script.index("apk del wpad-basic-mbedtls && apk add wpad-mbedtls mesh11sd")
    assert first_add < swap
    assert '*conflicts*|*breaks*|*"trying to overwrite"*' in script
    assert '*"$_cw_r"*) _cw_hit=1' in script
    # the non-conflict path still removes afterwards
    assert "apk del wpad-basic-mbedtls 2>/dev/null || true" in script


# Stub apk: behaviour picked by $STUB_SCENARIO, every call logged. Once
# something was removed, `add` succeeds — the state after a real swap.
_APK_STUB = """#!/bin/sh
echo "$1 $2" >> "$STUB_LOG"
case "$1" in
update)
    [ "$STUB_SCENARIO" = offline ] && { echo "ERROR: network unreachable" >&2; exit 1; }
    exit 0 ;;
del)
    : > "$STUB_LOG.removed"
    exit 0 ;;
add)
    [ -e "$STUB_LOG.removed" ] && exit 0
    case "$STUB_SCENARIO" in
    offline) echo "ERROR: network unreachable" >&2; exit 1 ;;
    missing) echo "ERROR: unable to select packages:"; echo "  no-such-pkg (no such package):"; exit 1 ;;
    conflict) echo "ERROR: unable to select packages:"; echo "  wpad-basic-mbedtls-1.0-r6 conflicts wpad-mbedtls-1.0-r7"; exit 1 ;;
    overwrite) echo "ERROR: kmod-ath10k-1.0: trying to overwrite lib/a.ko owned by kmod-ath10k-ct-1.0"; exit 1 ;;
    foreign) echo "ERROR: unable to select packages:"; echo "  some-other-pkg-1.0 conflicts wpad-mbedtls-1.0-r7"; exit 1 ;;
    esac ;;
esac
exit 0
"""

_WPAD = ["wpad-mbedtls"]
_BASIC = ["wpad-basic-mbedtls"]
_RETRIED = [["add", "wpad-mbedtls"], ["update"], ["add", "wpad-mbedtls"]]
_REMOVED = ["del", "wpad-basic-mbedtls"]
# scenario -> (packages, remove, exits ok, expected apk calls)
_SWAP_CASES = {
    "ok": (_WPAD, _BASIC, True, [["add", "wpad-mbedtls"], _REMOVED]),
    "conflict": (_WPAD, _BASIC, True, [*_RETRIED, _REMOVED, ["add", "wpad-mbedtls"], _REMOVED]),
    "overwrite": (
        ["kmod-ath10k"], ["kmod-ath10k-ct"], True,
        [["add", "kmod-ath10k"], ["update"], ["add", "kmod-ath10k"],
         ["del", "kmod-ath10k-ct"], ["add", "kmod-ath10k"], ["del", "kmod-ath10k-ct"]],
    ),
    # never strip the working package on a dead feed or a bad name
    "offline": (_WPAD, _BASIC, False, [["add", "wpad-mbedtls"], ["update"]]),
    "missing": (_WPAD, _BASIC, False, _RETRIED),
    "foreign": (_WPAD, _BASIC, False, _RETRIED),
}


def _shells() -> list[list[str]]:
    sh = shutil.which("sh")
    assert sh is not None
    shells = [[sh, "-c"]]
    busybox = shutil.which("busybox")
    if busybox:
        shells.append([busybox, "sh", "-c"])
    return shells


@pytest.mark.parametrize("shell", _shells(), ids=lambda s: s[0].rsplit("/", 1)[-1])
@pytest.mark.parametrize("scenario", sorted(_SWAP_CASES))
def test_opkg_install_script_apk_swap_guard(tmp_path: Path, shell: list[str], scenario: str) -> None:
    """Executes the generated swap line under a real shell against a stub
    apk: add first, remove only on a conflict that names the removal,
    fail loudly otherwise."""
    packages, remove, exits_ok, want = _SWAP_CASES[scenario]
    log = tmp_path / "apk.log"
    stub = tmp_path / "apk"
    stub.write_text(_APK_STUB)
    stub.chmod(0o755)
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '')}",
        "STUB_LOG": str(log),
        "STUB_SCENARIO": scenario,
    }
    proc = subprocess.run([*shell, opkg_install_script(packages, remove)], env=env,
                          capture_output=True, text=True)
    calls = [line.split() for line in log.read_text().splitlines()] if log.exists() else []
    assert (proc.returncode == 0) is exits_ok, proc.stderr
    assert calls == want


def test_build_plan_wan_ssh_explicit_false_ignores_cfg() -> None:
    cfg = ConwrtConfig(wan_ssh=True)
    plan = build_plan(cfg, mode="post_install", wan_ssh=False)
    assert not any(s.kind == StepKind.WAN_SSH for s in plan.steps)


def test_build_plan_password_override_not_cfg() -> None:
    cfg = ConwrtConfig(password_mode="from-config")
    plan = build_plan(cfg, mode="post_install", password="from-cli")
    pw_steps = [s for s in plan.steps if s.kind == StepKind.PASSWORD]
    assert len(pw_steps) == 1
    cli_b64 = base64.b64encode(b"from-cli").decode()
    cfg_b64 = base64.b64encode(b"from-config").decode()
    assert cli_b64 in pw_steps[0].configure_script
    assert cfg_b64 not in pw_steps[0].configure_script


def test_print_plan_does_not_raise(capsys) -> None:
    cfg = ConwrtConfig(use_cases=[])
    plan = build_plan(cfg, mode="preview")
    print_plan(plan)
    out = capsys.readouterr().out
    assert "Profile plan" in out


def test_usb_use_case_skipped_on_non_usb_device() -> None:
    """USB tethering use cases must be filtered out for devices without USB."""
    cfg = ConwrtConfig(
        use_cases=[UseCaseConfig(name="tether-android-adb")],
    )
    plan = build_plan(cfg, mode="asu_build", model_capabilities=["ethernet", "wifi"])
    usb_pkgs = {"kmod-usb2", "kmod-usb-net", "kmod-usb-net-rndis", "kmod-usb-net-cdc-ether", "usbutils", "adb"}
    assert usb_pkgs.isdisjoint(set(plan.all_packages())), (
        f"USB packages should not be included for non-USB device, found: {usb_pkgs & set(plan.all_packages())}"
    )
    script = plan.asu_defaults_script()
    assert "usb-tether" not in script, "USB tether uci-defaults should not appear for non-USB device"


def test_usb_use_case_included_on_usb_device() -> None:
    """USB tethering use cases must be included for devices with USB."""
    cfg = ConwrtConfig(
        use_cases=[UseCaseConfig(name="tether-android-adb")],
    )
    plan = build_plan(cfg, mode="asu_build", model_capabilities=["ethernet", "wifi", "usb"])
    all_pkgs = set(plan.all_packages())
    assert "kmod-usb2" in all_pkgs, "USB packages should be included for USB-capable device"
    script = plan.asu_defaults_script()
    assert "usb-tether" in script, "USB tether uci-defaults should appear for USB-capable device"


def test_no_capabilities_disables_filtering() -> None:
    """When model_capabilities is None or empty, all use cases pass through."""
    cfg = ConwrtConfig(
        use_cases=[UseCaseConfig(name="tether-android-adb")],
    )
    plan_no_caps = build_plan(cfg, mode="asu_build", model_capabilities=None)
    plan_empty_caps = build_plan(cfg, mode="asu_build", model_capabilities=[])
    # No capabilities = no filtering, USB use cases pass through
    assert "kmod-usb2" in plan_no_caps.all_packages()
    assert "kmod-usb2" in plan_empty_caps.all_packages()


def test_mac_hash_ip_step_generated() -> None:
    cfg = ConwrtConfig(lan_ip_mode="mac-hash")
    plan = build_plan(
        cfg, mode="post_install", model_id="asus-lyra-map-ac2200",
    )
    mac_steps = [s for s in plan.steps if s.kind == StepKind.LAN_IP_MAC_HASH]
    assert len(mac_steps) == 1
    step = mac_steps[0]
    assert "10.$_o2.$_o3.1" in step.configure_script
    assert "sha256sum" in step.configure_script
    assert "uci set network.lan.netmask" in step.configure_script
    assert step.include_in_post_install is True


def test_mac_hash_ip_firstboot_script() -> None:
    cfg = ConwrtConfig(lan_ip_mode="mac-hash")
    plan = build_plan(
        cfg, mode="post_install", model_id="asus-lyra-map-ac2200",
    )
    mac_steps = [s for s in plan.steps if s.kind == StepKind.LAN_IP_MAC_HASH]
    assert len(mac_steps) == 1
    fb = mac_steps[0].firstboot_script
    assert "eth0/address" in fb
    assert "uci set network.lan.ipaddr" in fb
    assert "uci set network.lan.netmask" in fb
    assert "uci commit network" in fb


def test_mac_hash_ip_works_without_model() -> None:
    cfg = ConwrtConfig(lan_ip_mode="mac-hash")
    plan = build_plan(cfg, mode="post_install", model_id="")
    mac_steps = [s for s in plan.steps if s.kind == StepKind.LAN_IP_MAC_HASH]
    assert len(mac_steps) == 1


def test_mac_hash_ip_skipped_with_static_mode() -> None:
    cfg = ConwrtConfig(lan_ip_mode="static")
    plan = build_plan(
        cfg, mode="post_install", model_id="asus-lyra-map-ac2200",
    )
    mac_steps = [s for s in plan.steps if s.kind == StepKind.LAN_IP_MAC_HASH]
    assert len(mac_steps) == 0


def test_hostname_model_mac_pattern() -> None:
    cfg = ConwrtConfig(hostname_pattern="model_mac")
    plan = build_plan(
        cfg, mode="post_install", model_id="asus-lyra-map-ac2200",
    )
    host_steps = [s for s in plan.steps if s.kind == StepKind.HOSTNAME]
    assert len(host_steps) == 1
    assert "lyra_" in host_steps[0].configure_script


def test_wwan_setup_step_before_wifi_sta() -> None:
    cfg = ConwrtConfig(
        wifi_sta=WifiSTAConfig(band="5ghz", ssid="Upstream", encryption="psk2", key="pass"),
    )
    plan = build_plan(cfg, mode="post_install")
    wwan_steps = [s for s in plan.steps if s.kind == StepKind.WWAN_SETUP]
    sta_steps = [s for s in plan.steps if s.kind == StepKind.WIFI_STA]
    assert len(wwan_steps) == 1
    assert len(sta_steps) == 1
    assert "network.wwan=interface" in wwan_steps[0].configure_script
    assert "proto='dhcp'" in wwan_steps[0].configure_script
    assert "'wan'" in wwan_steps[0].configure_script
    assert sta_steps[0].wifi_params["network"] == "wwan"
    wwan_idx = plan.steps.index(wwan_steps[0])
    sta_idx = plan.steps.index(sta_steps[0])
    assert wwan_idx < sta_idx


def test_no_wwan_step_without_wifi_sta() -> None:
    cfg = ConwrtConfig()
    plan = build_plan(cfg, mode="post_install")
    wwan_steps = [s for s in plan.steps if s.kind == StepKind.WWAN_SETUP]
    assert len(wwan_steps) == 0


def test_hostname_uses_static_when_no_pattern() -> None:
    cfg = ConwrtConfig(hostname="my-router")
    plan = build_plan(
        cfg, mode="post_install", model_id="asus-lyra-map-ac2200",
    )
    host_steps = [s for s in plan.steps if s.kind == StepKind.HOSTNAME]
    assert len(host_steps) == 1
    assert "my-router" in host_steps[0].configure_script


def test_cli_lan_ip_mode_overrides_config() -> None:
    cfg = ConwrtConfig(lan_ip_mode="static")
    plan = build_plan(
        cfg, mode="post_install", model_id="asus-lyra-map-ac2200",
        lan_ip_mode="mac-hash",
    )
    mac_steps = [s for s in plan.steps if s.kind == StepKind.LAN_IP_MAC_HASH]
    assert len(mac_steps) == 1


def test_cli_hostname_pattern_overrides_config() -> None:
    cfg = ConwrtConfig(hostname_pattern="static")
    plan = build_plan(
        cfg, mode="post_install", model_id="asus-lyra-map-ac2200",
        hostname_pattern="model_mac",
    )
    host_steps = [s for s in plan.steps if s.kind == StepKind.HOSTNAME]
    assert len(host_steps) == 1
    assert "lyra_" in host_steps[0].configure_script


LAN_STEP_KINDS = {StepKind.LAN_IP, StepKind.LAN_IP_MAC_HASH}


def _lan_steps(plan):
    return [s for s in plan.steps if s.kind in LAN_STEP_KINDS]


def test_lan_ip_mode_keep_adds_no_lan_step() -> None:
    cfg = ConwrtConfig(lan_ip_mode="keep", lan_ip="192.168.1.99")
    plan = build_plan(cfg, mode="post_install")
    assert _lan_steps(plan) == [], "keep mode must not move the LAN even when lan_ip is set"


def test_lan_ip_mode_keep_wins_over_builder_arg_default() -> None:
    cfg = ConwrtConfig(lan_ip_mode="keep")
    plan = build_plan(cfg, mode="post_install", lan_ip_mode="keep")
    assert _lan_steps(plan) == []


def test_lan_ip_mode_static_with_lan_ip_adds_static_step() -> None:
    cfg = ConwrtConfig(lan_ip_mode="static", lan_ip="192.168.1.50")
    plan = build_plan(cfg, mode="post_install")
    kinds = [s.kind for s in _lan_steps(plan)]
    assert StepKind.LAN_IP in kinds
    step = next(s for s in _lan_steps(plan) if s.kind == StepKind.LAN_IP)
    # Regression (#151): a static ipaddr emitted without an explicit netmask
    # leaves 25.12 netifd defaulting to /32 — the device goes receive-only.
    assert "uci set network.lan.netmask" in step.firstboot_script
    assert "uci set network.lan.netmask" in step.configure_script


def test_lan_ip_mode_static_without_lan_ip_adds_no_step() -> None:
    """Preserved historical behavior: static mode without lan_ip skips the LAN
    step entirely (nothing to set)."""
    cfg = ConwrtConfig(lan_ip_mode="static", lan_ip="")
    plan = build_plan(cfg, mode="post_install")
    assert _lan_steps(plan) == []


def test_default_mode_is_mac_hash() -> None:
    cfg = ConwrtConfig()
    plan = build_plan(cfg, mode="post_install")
    kinds = [s.kind for s in _lan_steps(plan)]
    assert StepKind.LAN_IP_MAC_HASH in kinds


def test_asu_defaults_step_exit_isolation(tmp_path) -> None:
    """A step's early `exit 0` must not skip later steps in the ASU defaults
    file. Steps must run with a stubbed uci on PATH: with real `|| exit 1`
    failure propagation (#229), a missing binary would abort the file for
    the wrong reason."""
    cfg = ConwrtConfig(
        wifi_sta=WifiSTAConfig(band="5ghz", ssid="up", encryption="psk2", key="k"),
        use_cases=[UseCaseConfig(name="nodns")],
    )
    plan = build_plan(cfg, mode="asu_build")
    script = plan.asu_defaults_script()

    stub_dir = tmp_path / "bin"
    stub_dir.mkdir()
    (stub_dir / "uci").write_text("#!/bin/sh\nexit 0\n")
    (stub_dir / "uci").chmod(0o755)
    marker_file = tmp_path / "done"
    # Execute the real joined script with the marker appended; the wifi_sta
    # block ends in `exit 0` on band match — later blocks must still run.
    sentinel = f'echo done > {marker_file}'
    import subprocess
    result = subprocess.run(
        ["sh", "-c", f"{script}\n\n{sentinel}"],
        capture_output=True, text=True, timeout=30,
        env={"PATH": f"{stub_dir}:/usr/bin:/bin", "src": "", "i": "0"},
    )
    assert marker_file.exists(), f"later steps skipped: {result.stderr[-400:]}"


def test_asu_defaults_failure_aborts_file(tmp_path) -> None:
    """#229: a failing step must make the whole defaults file exit non-zero.
    uci_apply_defaults deletes only scripts that exit 0, so failing fast
    keeps the file for retry next boot instead of consuming a half-applied
    first boot (the recovery-flash SSH lockout)."""
    import subprocess
    cfg = ConwrtConfig()
    plan = build_plan(cfg, mode="asu_build")
    from profile.plan import ProfileStep
    plan.steps.insert(
        0, ProfileStep(kind=StepKind.USE_CASE, label="boom", firstboot_script="false")
    )
    script = plan.asu_defaults_script()
    assert "(\nfalse\n) || exit 1" in script
    stub_dir = tmp_path / "bin"
    stub_dir.mkdir()
    (stub_dir / "uci").write_text("#!/bin/sh\nexit 0\n")
    (stub_dir / "uci").chmod(0o755)
    result = subprocess.run(
        ["sh", "-c", script],
        capture_output=True, text=True, timeout=30,
        env={"PATH": f"{stub_dir}:/usr/bin:/bin", "src": "", "i": "0"},
    )
    assert result.returncode != 0


def test_wifi_sta_firstboot_expands_radio_variable() -> None:
    """The radio loop variable must reach uci as device="$_r", not literal '$_r'.

    Regression: single-quoted by render_shell, the 25.12.5 NordVPN build baked
    wireless.default_radio1.device='$_r' and the WiFi STA never came up.
    """
    from profile.wifi import wifi_sta_firstboot_script

    script = wifi_sta_firstboot_script("5ghz", "upstream", "psk2", key="k", network="wwan")
    assert "'$_r'" not in script, "radio variable baked as literal — STA will not bind"
    assert 'device="$_r"' in script
    assert "exit 0" not in script, "early exit would skip later ASU default steps"
    assert "break" in script


# --- TOFB opt-in image flag (#228 / ADR-0013, follow-up to PR #236) -------

def test_build_plan_tofb_step_present() -> None:
    plan = build_plan(ConwrtConfig(), mode="asu_build", tofb=True)
    steps = [s for s in plan.steps if s.kind == StepKind.TOFB]
    assert len(steps) == 1
    step = steps[0]
    assert step.include_in_asu is True
    # Image-only feature: no SSH/post-install side (scripts/tofb.py is the
    # operator side against a running unit).
    assert step.include_in_post_install is False
    assert step.configure_script == ""


def test_build_plan_tofb_default_absent() -> None:
    # Opt-in only: default builds must not change the ASU payload at all.
    plan = build_plan(ConwrtConfig(), mode="asu_build")
    assert not any(s.kind == StepKind.TOFB for s in plan.steps)
    assert "tofb" not in plan.asu_defaults_script().lower()


def test_build_plan_tofb_step_is_last_for_retention() -> None:
    # uci_apply_defaults deletes the defaults file based on the LAST
    # command's status, so the TOFB step must close the file: a failed
    # install then retains every step for next-boot retry (#229/#235).
    cfg = ConwrtConfig(lan_ip_mode="mac-hash")
    plan = build_plan(cfg, mode="asu_build", tofb=True, model_id="asus-lyra-map-ac2200")
    assert plan.steps[-1].kind == StepKind.TOFB


def test_build_plan_tofb_fragment_in_defaults_script() -> None:
    plan = build_plan(ConwrtConfig(), mode="asu_build", tofb=True)
    defaults = plan.asu_defaults_script()
    assert "sha256sum /etc/conwrt/tofb-device.sh" in defaults
    assert "/etc/init.d/tofb enable || exit 1" in defaults
    # Standard subshell isolation like every other step, and last block.
    # (#229: every block carries a `) || exit 1` failure-propagation tail,
    # so assert on the last BLOCK's content, not the literal suffix.)
    last_block = defaults.rstrip().rsplit("\n(", 1)[-1]
    assert "/etc/init.d/tofb enabled" in last_block


@pytest.mark.parametrize("mode", ["post_install", "preview", "asu_build"])
def test_the_plan_never_shows_the_root_password(capsys, mode) -> None:
    """Base64 is not a disguise. The plan summary and the dry-run step list
    printed the password line exactly as it runs on the unit."""
    from profile import ssh_steps_preview

    plan = build_plan(ConwrtConfig(), mode=mode, password="Fleet-Passw0rd-1")
    print_plan(plan)
    shown = capsys.readouterr().out + "\n".join(ssh_steps_preview(plan))

    assert "Fleet-Passw0rd-1" not in shown
    assert base64.b64encode(b"Fleet-Passw0rd-1").decode() not in shown
    assert "root password withheld" in shown
    # what runs on the unit is untouched
    (step,) = [s for s in plan.steps if s.kind == StepKind.PASSWORD]
    assert "Fleet-Passw0rd-1" not in step.configure_script  # base64 there, as it must be
    assert base64.b64encode(b"Fleet-Passw0rd-1").decode() in step.configure_script


_WG_SECRET = "DUMMY-WG-PRIV-789="
_WG_PSK = "DUMMY-WG-PSK-000="


def _wireguard_config() -> ConwrtConfig:
    return ConwrtConfig(use_cases=[UseCaseConfig(
        name="wireguard-client",
        params={"private_key": _WG_SECRET, "peer_public_key": "DUMMY-PEER-PUB=",
                "peer_psk": _WG_PSK, "endpoint_host": "203.0.113.1",
                "endpoint_port": 51820, "address": "10.9.0.2/32"})])


@pytest.mark.parametrize("mode", ["post_install", "preview"])
def test_the_plan_shows_no_secret_it_can_name(capsys, mode) -> None:
    """`configure --dry-run` printed a WireGuard private key and preshared
    key, line for line as they run on the unit (until 2026-12-11)."""
    from profile import ssh_steps_preview

    plan = build_plan(_wireguard_config(), mode=mode)
    print_plan(plan)
    shown = capsys.readouterr().out + "\n".join(ssh_steps_preview(plan))

    assert _WG_SECRET not in shown and _WG_PSK not in shown
    assert "uci set network.wg0.private_key='<redacted>'" in shown
    # what runs on the unit is untouched
    (step,) = [s for s in plan.steps if s.kind == StepKind.USE_CASE]
    assert _WG_SECRET in step.configure_script and _WG_PSK in step.configure_script


def test_a_secret_named_in_a_line_loses_only_its_value() -> None:
    shown = without_secrets(
        "uci set wireless.guest.key='wifi-psk' && uci commit wireless\n"
        "      password: cloud-init\n"
        "PrivateKey = ini-style\n"
        "WG_PASS='pa$word'\n"
        "wg_pass=$squid\n"
        "_key=$(wg genkey)\n"
        "uci set system.@system[0].hostname='probe'\n")
    assert shown.splitlines() == [
        "uci set wireless.guest.key='<redacted>' && uci commit wireless",
        "      password: <redacted>",
        "PrivateKey = <redacted>",
        "WG_PASS='<redacted>'",
        "wg_pass=$squid",
        "_key=$(wg genkey)",
        "uci set system.@system[0].hostname='probe'",
    ]
    for secret in ("wifi-psk", "cloud-init", "ini-style", "pa$word"):
        assert secret not in shown


def test_a_public_key_and_a_mode_are_no_secret() -> None:
    """A peer's public key is meant to be read; `generate` names what the unit
    does on first boot. The dry run keeps both."""
    for line in ("uci set network.wg0_peer.public_key='peer='",
                 "uci set network.wg0.private_key='generate'",
                 'uci set network.wg0.private_key="$(wg genkey)"'):
        assert without_secrets(line) == line and not names_a_secret(line)


def test_a_secret_nothing_names_is_shown_and_said_to_be() -> None:
    """The redaction reads names. It is no guarantee and does not claim one."""
    line = "echo 'hunter2' > /etc/openvpn/pass"
    assert without_secrets(line) == line and not names_a_secret(line)


def test_a_script_carries_a_chosen_secret_only_when_one_is_named() -> None:
    assert names_a_secret("uci set network.wg0.private_key='k'")
    assert names_a_secret("# defaults\n      password: x\n")
    assert not names_a_secret("# defaults\nuci set system.@system[0].hostname='probe'\n")
    # the root password has its own line and its own rule
    assert not names_a_secret("# defaults\nprintf 'abc' | base64 -d | passwd root\n")

