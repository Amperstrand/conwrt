"""content_filter -- dnsmasq null-zone blocklist: rendered script, validation, registry.

render_shell(_build_content_filter_ops(...)) is the authoritative output.
If ops change, these tests must be updated to match.
"""
from __future__ import annotations

import pytest

from profile.ops import render_shell
from use_cases import apply_defaults, get
from use_cases.content_filter import (
    YOUTUBE_DOMAINS,
    _build_content_filter_ops,
    normalize_domain,
    resolve_domains,
)

YOUTUBE_LINES = tuple(
    f"uci add_list dhcp.@dnsmasq[0].server='/{domain}/'" for domain in YOUTUBE_DOMAINS
)


def _script(**params: object) -> str:
    return render_shell(_build_content_filter_ops(params))


class TestRenderYoutube:
    def test_default_youtube_set_is_exact(self) -> None:
        lines = _script(block_youtube=True, block_domains=[]).split("\n")
        assert lines[0] == (
            "# --- content filter: dnsmasq null-zones "
            "(NXDOMAIN for these domains and their subdomains) ---"
        )
        assert tuple(lines[1:1 + len(YOUTUBE_DOMAINS)]) == YOUTUBE_LINES
        assert "googlevideo.com" in "".join(YOUTUBE_LINES)
        # never a blanket Google block
        assert not any(
            line in YOUTUBE_LINES
            for line in (
                "uci add_list dhcp.@dnsmasq[0].server='/google.com/'",
                "uci add_list dhcp.@dnsmasq[0].server='/googleapis.com/'",
                "uci add_list dhcp.@dnsmasq[0].server='/googleusercontent.com/'",
            )
        )
        assert lines[1 + len(YOUTUBE_DOMAINS)] == "uci commit dhcp"
        assert lines[2 + len(YOUTUBE_DOMAINS)] == "/etc/init.d/dnsmasq restart"

    def test_starts_with_comment_marker(self) -> None:
        assert _script(block_youtube=True).startswith(
            "# --- content filter: dnsmasq null-zones"
        )

    def test_closing_summary_names_the_count(self) -> None:
        assert _script(block_youtube=True).split("\n")[-1] == (
            f'echo "content filter active: {len(YOUTUBE_DOMAINS)} null-zone(s): '
            f'{" ".join(YOUTUBE_DOMAINS)}"'
        )


class TestLivenessGate:
    def test_gate_is_set_e_safe_and_reverts_every_domain(self) -> None:
        lines = _script(block_youtube=True, block_domains=["Example.COM."]).split("\n")
        gate = next(line for line in lines if line.startswith("sleep 2; nslookup"))
        # probe needs no upstream (answered from /etc/hosts); AND-OR list = set -e exempt
        assert gate.startswith("sleep 2; nslookup localhost 127.0.0.1 >/dev/null 2>&1 || { ")
        assert 'reverting blocklist" >&2; ' in gate
        for domain in (*YOUTUBE_DOMAINS, "example.com"):
            assert f'uci del_list dhcp.@dnsmasq[0].server="/{domain}/" || true' in gate
        assert gate.endswith("uci commit dhcp; /etc/init.d/dnsmasq restart; false; }")

    def test_gate_is_directly_after_the_restart(self) -> None:
        lines = _script(block_youtube=True).split("\n")
        restart = lines.index("/etc/init.d/dnsmasq restart")
        assert lines[restart + 1].startswith("sleep 2; nslookup localhost")


class TestBlockDomains:
    def test_custom_domains_rendered_as_null_zones(self) -> None:
        lines = _script(block_youtube=False, block_domains=["tiktok.com", "doubleclick.net"]).split("\n")
        assert "uci add_list dhcp.@dnsmasq[0].server='/tiktok.com/'" in lines
        assert "uci add_list dhcp.@dnsmasq[0].server='/doubleclick.net/'" in lines
        assert not any("youtube" in line for line in lines)

    def test_normalisation_lowercases_strips_dot_and_wildcard_and_dedups(self) -> None:
        domains = resolve_domains({
            "block_youtube": True,
            "block_domains": ["*.YouTube.com", "YTIMG.COM.", "example.com", "example.com"],
        })
        assert domains.count("youtube.com") == 1
        assert domains.count("ytimg.com") == 1
        assert domains[-1] == "example.com"

    @pytest.mark.parametrize("bad", [
        "not a domain", "/etc/passwd", "example.com/", "a'b", "x;y", "-lead.com",
        "under_score.com", "*", "*.com", "", "example..com", "a" * 64 + ".com",
    ])
    def test_rejects_anything_but_a_plain_domain(self, bad: str) -> None:
        with pytest.raises(ValueError):
            normalize_domain(bad)

    def test_rejects_non_strings(self) -> None:
        with pytest.raises(TypeError):
            normalize_domain(42)

    def test_empty_block_set_renders_a_visible_noop(self) -> None:
        lines = _script(block_youtube=False, block_domains=[]).split("\n")
        assert lines[0] == "# --- content filter: nothing to block ---"
        assert lines[1] == (
            'echo "content_filter: no block set (block_youtube=false, '
            'block_domains empty) -- nothing changed"'
        )
        assert len(lines) == 2
        assert not any("uci" in line or "init.d" in line for line in lines)


class TestRegistry:
    def test_registered_with_two_params(self) -> None:
        uc = get("content_filter")
        assert uc is not None
        assert set(uc.params) == {"block_youtube", "block_domains"}
        assert uc.packages == [] and uc.packages_remove == []
        assert uc.test_status == "tested"
        assert uc.configure_via == "ssh"

    def test_defaults(self) -> None:
        assert apply_defaults("content_filter", {}) == {
            "block_youtube": False, "block_domains": [],
        }
        assert apply_defaults(
            "content_filter", {"block_youtube": True, "block_domains": ["x.com"]}
        ) == {"block_youtube": True, "block_domains": ["x.com"]}

    def test_unknown_param_rejected(self) -> None:
        with pytest.raises(ValueError, match="unknown param"):
            apply_defaults("content_filter", {"block_yutube": True})

    def test_block_youtube_must_be_bool(self) -> None:
        with pytest.raises(TypeError):
            apply_defaults("content_filter", {"block_youtube": "yes"})
