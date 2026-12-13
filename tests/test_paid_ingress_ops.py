"""Characterization tests for the paid-ingress composite preset."""
from __future__ import annotations

import pytest

from profile.ops import render_shell
from use_cases import get as get_use_case
from use_cases.paid_ingress import _build_paid_ingress_ops

BASE = {
    "public_port": 18090,
    "target_ip": "192.168.1.10",
    "target_port": 8080,
    "ddns_domain": "ingress.example.org",
    "ddns_password": "tok123",
    "control_plane_url": "https://ingress.example",
    "lease_id": "lease-abc123",
    "control_plane_token": "test-bearer-token",
}


def _render(**overrides):
    params = dict(BASE)
    params.update(overrides)
    return render_shell(_build_paid_ingress_ops(params))


class TestPaidIngressOps:
    def test_agent_mode_composes_ddns_and_agent_without_a_static_forward(self):
        # The agent owns the forward: a static one would be committed with
        # no ownership record and never removed while the lease is inactive.
        rendered = _render()
        assert "uci set firewall.pf_tcp_18090=redirect" not in rendered
        assert "firewall.pf_tcp_18090." not in rendered
        assert "--- Port forward" not in rendered
        assert "ddns.myddns.domain='ingress.example.org'" in rendered
        assert "ddns.myddns.service_name='cloudflare.com/v4'" in rendered
        assert "uci set tollgate_ingress.main=service" in rendered
        assert "tollgate_ingress.main.control_plane_url='https://ingress.example'" in rendered
        assert "tollgate_ingress.main.lease_id='lease-abc123'" in rendered
        assert "tollgate_ingress.main.control_plane_token='test-bearer-token'" in rendered
        assert "chmod 600 /etc/config/tollgate_ingress" in rendered
        assert "tollgate_ingress.main.src='wan'" in rendered
        assert "tollgate_ingress.main.dest='lan'" in rendered
        assert "tollgate_ingress.main.family='ipv4'" in rendered
        assert 'uci set "firewall.$SECTION.src=$SRC"' in rendered
        assert 'uci set "firewall.$SECTION.dest=$DEST"' in rendered
        assert "cat > /etc/init.d/tollgate-ingress-agent" in rendered
        assert "cat > /usr/bin/tollgate-ingress-agent" in rendered
        assert "/etc/init.d/tollgate-ingress-agent enable" in rendered
        assert "/etc/init.d/tollgate-ingress-agent restart" in rendered

    def test_static_mode_renders_the_forward(self):
        rendered = _render(ddns_enabled=False, lease_agent=False)
        assert "uci set firewall.pf_tcp_18090=redirect" in rendered
        assert "firewall.pf_tcp_18090.dest_ip='192.168.1.10'" in rendered
        assert "firewall.pf_tcp_18090.dest_port='8080'" in rendered
        assert "firewall.pf_tcp_18090.src_dport='18090'" in rendered
        assert "uci commit firewall" in rendered
        assert "/etc/init.d/firewall reload" in rendered
        assert "ddns.myddns" not in rendered
        assert "tollgate-ingress-agent" not in rendered

    def test_agent_polls_the_lease_and_fails_open(self):
        rendered = _render()
        # no -f: a 404/410 must reach the agent as a status, not as an outage
        assert "curl -fsS" not in rendered
        assert "curl -sS -w '__HTTP_STATUS__%{http_code}' --connect-timeout 10" in rendered
        assert "config_get TOKEN main control_plane_token" in rendered
        assert 'AUTH_HEADER="Authorization: Bearer $TOKEN"' in rendered
        assert '-H "$AUTH_HEADER"' in rendered
        assert '"$URL/v1/leases/$LEASE_ID"' in rendered
        assert "jsonfilter -e '@.state'" in rendered
        assert "jsonfilter -e '@.port_start'" in rendered
        assert "404|410)" in rendered
        assert "keeping last redirect" in rendered
        assert 'sleep "$INTERVAL"' in rendered

    def test_agent_records_ownership_in_run_and_etc(self):
        rendered = _render()
        assert 'STATE_FILE="/var/run/tollgate-ingress-agent.section"' in rendered
        assert 'PERSIST_FILE="/etc/tollgate-ingress-agent.section"' in rendered
        assert '[ "$SECTION" != "$ACTIVE" ] || [ ! -f "$PERSIST_FILE" ]' in rendered
        assert 'rm -f "$STATE_FILE" "$PERSIST_FILE"' in rendered

    def test_static_mode_skips_ddns_and_agent(self):
        rendered = _render(ddns_enabled=False, lease_agent=False)
        assert "firewall.pf_tcp_18090=redirect" in rendered
        assert "ddns.myddns" not in rendered
        assert "tollgate-ingress-agent" not in rendered

    def test_invalid_control_plane_token_is_rejected(self):
        with pytest.raises(ValueError, match="control_plane_token"):
            _build_paid_ingress_ops(dict(BASE, control_plane_token="bad token"))

    def test_custom_source_zone_is_propagated(self):
        rendered = _render(src="vpn", lease_agent=False, ddns_enabled=False)
        assert "uci set firewall.pf_tcp_18090.src='vpn'" in rendered
        rendered = _render(src="vpn")
        assert "tollgate_ingress.main.src='vpn'" in rendered
        assert 'uci set "firewall.$SECTION.src=$SRC"' in rendered

    def test_ipv6_ddns_is_propagated(self):
        rendered = _render(ddns_ip_version="ipv6")
        assert "ddns.myddns.force_ipversion='2'" in rendered
        assert "ddns.myddns.ip_network='wan6'" in rendered

    def test_target_port_zero_uses_public_port(self):
        rendered = _render(target_port=0, lease_agent=False, ddns_enabled=False)
        assert "firewall.pf_tcp_18090.dest_port='18090'" in rendered
        rendered = _render(target_port=0)
        assert "tollgate_ingress.main.target_port='18090'" in rendered

    @pytest.mark.parametrize(
        "overrides, message",
        [
            ({"ddns_enabled": True, "ddns_domain": ""}, "ddns_domain"),
            ({"ddns_enabled": True, "ddns_password": ""}, "ddns_password"),
            ({"lease_agent": True, "control_plane_url": ""}, "control_plane_url"),
            ({"lease_agent": True, "lease_id": ""}, "lease_id"),
            ({"lease_agent": True, "control_plane_url": "ftp://x"}, "control_plane_url"),
            ({"lease_agent": True, "lease_id": "bad id"}, "lease_id"),
            ({"agent_interval": 5}, "agent_interval"),
            ({"ddns_ip_version": "ipx"}, "ddns_ip_version"),
            ({"ddns_provider": "nope"}, "ddns provider"),
        ],
    )
    def test_invalid_inputs_are_rejected(self, overrides, message):
        with pytest.raises(ValueError, match=message):
            _build_paid_ingress_ops(dict(BASE, **overrides))

    def test_registry_shape(self):
        uc = get_use_case("paid-ingress")
        assert uc is not None
        assert uc.params["public_port"].required
        assert uc.params["target_ip"].required
        assert uc.params["lease_agent"].default is True
        assert uc.test_status == "experimental"
        # a hardware apply is documented; the note must not deny one
        assert "no hardware apply" not in uc.tested_notes
        assert "docs/PAID-INGRESS.md" in uc.tested_notes
