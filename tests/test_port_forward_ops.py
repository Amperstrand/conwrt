from __future__ import annotations

import pytest

from profile.ops import render_shell
from use_cases import apply_defaults, registry
from use_cases.port_forward import _build_port_forward_ops


def _uc():
    return registry()["port-forward"]


def test_default_forward() -> None:
    script = _uc().build_configure(
        {"public_port": 8080, "target_ip": "192.168.1.10"}
    )
    assert "uci set firewall.pf_tcp_8080=redirect" in script
    assert "firewall.pf_tcp_8080.name='Port-Forward-8080'" in script
    assert "firewall.pf_tcp_8080.src='wan'" in script
    assert "firewall.pf_tcp_8080.dest='lan'" in script
    assert "firewall.pf_tcp_8080.proto='tcp'" in script
    assert "firewall.pf_tcp_8080.src_dport='8080'" in script
    assert "firewall.pf_tcp_8080.dest_ip='192.168.1.10'" in script
    assert "firewall.pf_tcp_8080.dest_port='8080'" in script
    assert "firewall.pf_tcp_8080.target='DNAT'" in script
    assert "firewall.pf_tcp_8080.family='ipv4'" in script
    assert "uci commit firewall" in script
    assert "/etc/init.d/firewall reload" in script


def test_udp_with_distinct_target_port() -> None:
    script = _uc().build_configure(
        {
            "proto": "udp",
            "public_port": 5353,
            "target_ip": "192.168.1.20",
            "target_port": 53,
            "name": "DNS",
        }
    )
    assert "uci set firewall.pf_udp_5353=redirect" in script
    assert "firewall.pf_udp_5353.proto='udp'" in script
    assert "firewall.pf_udp_5353.src_dport='5353'" in script
    assert "firewall.pf_udp_5353.dest_port='53'" in script
    assert "firewall.pf_udp_5353.name='DNS'" in script


def test_defaults_and_render_roundtrip() -> None:
    params = apply_defaults(
        "port-forward", {"public_port": 8080, "target_ip": "192.168.1.10"}
    )
    assert params["target_port"] == 0
    uc = _uc()
    assert uc.build_configure(params) == render_shell(
        _build_port_forward_ops(params)
    )


@pytest.mark.parametrize(
    "params",
    [
        {"public_port": 8080},
        {"public_port": 0, "target_ip": "192.168.1.10"},
        {"public_port": 8080, "target_ip": "not-an-ip"},
        {"public_port": 8080, "target_ip": "fd00::1"},
        {"public_port": 8080, "target_ip": "192.168.1.10", "proto": "sctp"},
        {"public_port": 8080, "target_ip": "192.168.1.10", "target_port": 70000},
        {"public_port": 8080, "target_ip": "192.168.1.10", "family": "ipv6"},
    ],
)
def test_rejects_invalid_params(params) -> None:
    with pytest.raises(ValueError):
        _uc().build_configure(params)
