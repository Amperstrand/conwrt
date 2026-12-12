"""Dry-run conwrt configure tests — verify UCI output without SSH or QEMU.

These tests run in <1 second (no VM, no network) by using conwrt's --dry-run
flag which prints the UCI commands that would be applied.

This complements the QEMU integration tests (test_sqm.py) which verify the
commands actually work on a real OpenWrt instance.
"""
from __future__ import annotations

import os
import subprocess
import textwrap
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


def _run_configure_dry_run(config_toml_content: str, tmp_path: Path) -> str:
    """Run ``conwrt configure --dry-run`` with *config_toml_content* as the config.

    The config lives in *tmp_path* and reaches conwrt through ``CONWRT_CONFIG``.
    The checkout's own ``config.toml`` is never read, replaced or written here.
    """
    config_toml = tmp_path / "config.toml"
    config_toml.write_text(textwrap.dedent(config_toml_content))

    result = subprocess.run(
        ["python3", str(REPO_ROOT / "scripts" / "conwrt.py"), "configure",
         "--model-id", "virtual-x86-64",
         "--ip", "192.168.1.1",
         "--dry-run"],
        capture_output=True, text=True, timeout=30,
        cwd=str(REPO_ROOT),
        env=dict(os.environ, CONWRT_CONFIG=str(config_toml)),
    )
    assert result.returncode == 0, f"conwrt configure --dry-run failed:\n{result.stderr}"
    return result.stdout


def test_the_dry_run_leaves_the_checkouts_own_config_alone(tmp_path: Path) -> None:
    """Until 2026-12-11 this suite copied its config over the checkout's own
    ``config.toml`` and, when none existed, left it there. Every checkout that
    ran ``make test`` then carried a config that set the root password to the
    literal string "none" (and moved the LAN to 192.168.1.1, and enabled SQM)
    for the next real flash to pick up. The checkout must be left exactly as it
    was, byte for byte, whether or not it has a config.
    """
    original = REPO_ROOT / "config.toml"
    before = original.read_bytes() if original.exists() else None

    _run_configure_dry_run("""\
        [password]
        mode = "key-only"
        """, tmp_path)

    after = original.read_bytes() if original.exists() else None
    assert after == before


def test_sqm_dry_run_generates_cake_qdisc(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["sqm"]

        [use_cases.sqm]
        download_kbps = 10000
        upload_kbps = 5000
    """, tmp_path)

    assert "uci set sqm.wan.enabled='1'" in output
    assert "uci set sqm.wan.qdisc='cake'" in output
    assert "uci set sqm.wan.script='piece_of_cake.qos'" in output
    assert "uci set sqm.wan.download='10000'" in output
    assert "uci set sqm.wan.upload='5000'" in output
    assert "uci commit sqm" in output
    assert "/etc/init.d/sqm enable" in output
    assert "/etc/init.d/sqm restart" in output


def test_sqm_dry_run_custom_speeds(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["sqm"]

        [use_cases.sqm]
        download_kbps = 340000
        upload_kbps = 19000
    """, tmp_path)

    assert "uci set sqm.wan.download='340000'" in output
    assert "uci set sqm.wan.upload='19000'" in output


def test_sqm_dry_run_includes_packages(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["sqm"]

        [use_cases.sqm]
        download_kbps = 10000
        upload_kbps = 5000
    """, tmp_path)

    assert "sqm-scripts" in output
    assert "luci-app-sqm" in output


def test_doh_dry_run_generates_resolver_config(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["doh"]

        [use_cases.doh]
        provider = "cloudflare"
    """, tmp_path)

    assert "cloudflare-dns.com" in output or "dns-query" in output


def test_doh_dry_run_google_provider(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["doh"]

        [use_cases.doh]
        provider = "google"
    """, tmp_path)

    assert "dns.google" in output


def test_combined_sqm_doh_dry_run(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["sqm", "doh"]

        [use_cases.sqm]
        download_kbps = 10000
        upload_kbps = 5000

        [use_cases.doh]
        provider = "cloudflare"
    """, tmp_path)

    assert "uci set sqm.wan.qdisc='cake'" in output
    assert "cloudflare-dns.com" in output or "dns-query" in output


def test_nodns_dry_run_generates_dnsmasq_config(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["nodns"]
    """, tmp_path)

    assert "dnsmasq" in output.lower()


def _throwaway_pub(tmp_path: Path) -> str:
    key = tmp_path / "id_ed25519"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                   capture_output=True, text=True, check=True)
    return str(key) + ".pub"


def test_ssh_hardening_without_a_key_leaves_password_login_alone(tmp_path):
    """The use case turns password login off. With no SSH key in the plan
    that would leave nobody a way in, so conwrt leaves it as it is and says
    so in the dry run."""
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["ssh-hardening"]
    """, tmp_path)

    assert "dropbear" in output.lower()
    assert "ssh-hardening: password login left as it is" in output
    assert "PasswordAuth='off'" not in output and "PasswordAuth='on'" not in output
    assert "password_auth=as it is" in output


def test_ssh_hardening_disables_password_login_once_a_key_is_in_the_plan(tmp_path):
    output = _run_configure_dry_run(f"""\
        [password]
        mode = "key-only"

        [ssh]
        key = "{_throwaway_pub(tmp_path)}"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["ssh-hardening"]
    """, tmp_path)

    assert "dropbear" in output.lower()
    assert "PasswordAuth='off'" in output
    assert "password_auth=off" in output
    assert "left as it is" not in output


def test_wireguard_client_dry_run_generates_wg0_config(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["wireguard-client"]

        [use_cases.wireguard-client]
        peer_public_key = "dGhpcyBpcyBhIHRlc3Qga2V5IGZvciB3aXJlZ3VhcmQ="
        endpoint_host = "vpn.example.com"
        endpoint_port = 51820
        address = "10.0.0.2/32"
        allowed_ips = "10.0.0.0/24"
    """, tmp_path)

    assert "wg0" in output or "wireguard" in output.lower()
    assert "vpn.example.com" in output or "51820" in output


def test_adguard_dry_run_includes_packages(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["adguard"]
    """, tmp_path)

    assert "adguard" in output.lower()


def test_mwan3_dry_run_generates_interfaces(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["mwan3"]
    """, tmp_path)

    assert "mwan3" in output.lower()


def test_ssl_dry_run_includes_packages(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["ssl"]
    """, tmp_path)

    assert "ssl" in output.lower() or "acme" in output.lower()


def test_all_non_hardware_use_cases_combined(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["sqm", "doh", "nodns", "ssh-hardening"]

        [use_cases.sqm]
        download_kbps = 10000
        upload_kbps = 5000

        [use_cases.doh]
        provider = "cloudflare"
    """, tmp_path)

    assert "uci set sqm.wan.qdisc='cake'" in output
    assert "cloudflare-dns.com" in output or "dns-query" in output
    assert "dnsmasq" in output.lower()
    assert "dropbear" in output.lower()


def test_wireguard_server_dry_run_auto_generates_key(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["wireguard-server"]

        [use_cases.wireguard-server]
        listen_port = 51820
        subnet = "10.0.0.1/24"
    """, tmp_path)

    assert "uci set network.wg0=interface" in output
    assert "wireguard" in output
    assert "51820" in output
    assert "10.0.0.1/24" in output
    assert "private_key" in output
    assert "generate" in output or "private_key='generate'" in output
    assert "firewall" in output.lower()
    assert "vpn" in output.lower()


def test_wireguard_server_dry_run_with_peer(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["wireguard-server"]

        [use_cases.wireguard-server]
        listen_port = 51820
        subnet = "10.0.0.1/24"
        peer1_public_key = "dGhpcyBpcyBhIHRlc3Qga2V5IGZvciB3aXJlZ3VhcmQ="
        peer1_allowed_ips = "10.0.0.2/32"
    """, tmp_path)

    assert "wg0_peer1" in output or "wireguard_wg0" in output
    assert "dGhpcyBpcyBhIHRlc3Qga2V5IGZvciB3aXJlZ3VhcmQ=" in output
    assert "10.0.0.2/32" in output


def test_wireguard_client_server_loop(tmp_path):
    """Verify server and client configs are compatible — same port, compatible subnets."""
    server_output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["wireguard-server"]

        [use_cases.wireguard-server]
        listen_port = 51820
        subnet = "10.0.0.1/24"
    """, tmp_path)

    client_output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["wireguard-client"]

        [use_cases.wireguard-client]
        peer_public_key = "dGhpcyBpcyBhIHRlc3Qga2V5IGZvciB3aXJlZ3VhcmQ="
        endpoint_host = "vpn.example.com"
        endpoint_port = 51820
        address = "10.0.0.2/32"
        allowed_ips = "10.0.0.0/24"
    """, tmp_path)

    assert "51820" in server_output
    assert "51820" in client_output
    assert "10.0.0.1/24" in server_output
    assert "10.0.0.2/32" in client_output
    assert "wg0" in server_output
    assert "wg0" in client_output


def test_pbr_dry_run_generates_config(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["pbr"]
    """, tmp_path)

    assert "uci set pbr.config=pbr" in output
    assert "pbr.config.enabled" in output or "enabled='1'" in output
    assert "pbr.config.nft_file_helper" in output or "nft_file_helper='1'" in output
    assert "uci commit pbr" in output


def test_tollgate_security_dry_run_recognizes_use_case(tmp_path):
    """tollgate-security requires wifi — on virtual model it's correctly skipped."""
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["tollgate-security"]
    """, tmp_path)

    assert "tollgate-security" in output
    assert "SKIPPED" in output or "SKIP" in output
    assert "wifi" in output


def test_travelmate_dry_run_recognizes_use_case(tmp_path):
    """travelmate requires wifi — on virtual model it's correctly skipped."""
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["travelmate"]
    """, tmp_path)

    assert "travelmate" in output.lower()
    assert "SKIPPED" in output or "SKIP" in output
    assert "wifi" in output


def test_openclash_dry_run_generates_config(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["openclash"]
    """, tmp_path)

    assert "openclash" in output.lower()
    assert "uci set openclash" in output or "uci set openclash.config" in output
    assert "Meta" in output
    assert "uci commit openclash" in output


def test_guest_wifi_dry_run_recognizes_use_case(tmp_path):
    """guest-wifi requires wifi — on virtual model it's correctly skipped."""
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["guest-wifi"]
    """, tmp_path)

    assert "guest" in output.lower()
    assert "SKIPPED" in output or "SKIP" in output
    assert "wifi" in output


def test_auto_sqm_dry_run_generates_config(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["auto-sqm"]

        [use_cases.auto-sqm]
        mode = "static"
        download_kbps = 50000
        upload_kbps = 10000
    """, tmp_path)

    assert "auto_sqm" in output
    assert "uci set auto_sqm.config" in output
    assert "uci commit auto_sqm" in output


def test_vpn_node_dry_run_generates_listing_script(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["vpn-node"]

        [use_cases.vpn-node]
        nsec = "0123456789abcdef0123456789abcdef"
        endpoint_host = "vpn.example.com"
        endpoint_port = 51820
    """, tmp_path)

    assert "vpn-listing" in output or "vpn-node" in output
    assert "nak" in output.lower() or "30402" in output
    assert "vpn.example.com" in output


def test_mptcp_bonding_dry_run_generates_install_commands(tmp_path):
    output = _run_configure_dry_run("""\
        [password]
        mode = "key-only"

        [network]
        lan_ip_mode = "static"
        lan_ip = "192.168.1.1"

        [use_cases]
        enabled = ["mptcp-bonding"]

        [use_cases.mptcp-bonding]
        server_ipv4 = "66.92.204.237"
        server_port = "16384"
        uuid = "test-uuid-1234"
    """, tmp_path)

    assert "bondingshouldbefree" in output
    assert "66.92.204.237" in output
    assert "16384" in output
    assert "test-uuid-1234" in output
