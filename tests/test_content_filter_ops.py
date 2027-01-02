"""content_filter -- dnsmasq null-zone blocklist: rendered script, validation, registry.

render_shell(_build_content_filter_ops(...)) is the authoritative output.
If ops change, these tests must be updated to match.
"""
from __future__ import annotations

import pytest

from profile.ops import render_shell
from use_cases import apply_defaults, get
from use_cases.content_filter import (
    BLOCKLIST_FILE,
    FETCHER,
    FETCHER_INIT,
    YOUTUBE_DOMAINS,
    _build_content_filter_ops,
    normalize_domain,
    normalize_url,
    resolve_blocklist,
    resolve_domains,
)

HAGEZI = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/dnsmasq/light.txt"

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
        gate = next(line for line in lines if line.startswith("sleep 5; i=0; while [ $i -lt 10 ]; do nslookup localhost"))
        # probe needs no upstream (answered from /etc/hosts); AND-OR list = set -e exempt
        assert gate.startswith("sleep 5; i=0; while [ $i -lt 10 ]; do nslookup localhost 127.0.0.1")
        assert gate.count("[ $i -lt 10 ] || {") == 1
        assert 'reverting blocklist" >&2; ' in gate
        for domain in (*YOUTUBE_DOMAINS, "example.com"):
            assert f'uci del_list dhcp.@dnsmasq[0].server="/{domain}/" || true' in gate
        assert gate.endswith("uci commit dhcp; /etc/init.d/dnsmasq restart; false; }")

    def test_gate_is_directly_after_the_restart(self) -> None:
        lines = _script(block_youtube=True).split("\n")
        restart = lines.index("/etc/init.d/dnsmasq restart")
        assert lines[restart + 1].startswith("sleep 5; i=0; while [ $i -lt 10 ]")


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
            'block_domains empty, blocklist_urls empty) -- nothing changed"'
        )
        assert len(lines) == 2
        assert not any("uci" in line or "init.d" in line for line in lines)


class TestRegistry:
    def test_registered_with_six_params(self) -> None:
        uc = get("content_filter")
        assert uc is not None
        assert set(uc.params) == {
            "block_youtube", "block_domains", "blocklist_urls", "blocklist_allow",
            "blocklist_min_entries", "blocklist_update_interval",
        }
        assert uc.packages == ["ca-bundle", "libustream-mbedtls"] and uc.packages_remove == []
        assert uc.test_status == "tested"
        assert uc.configure_via == "ssh"

    def test_defaults(self) -> None:
        assert apply_defaults("content_filter", {}) == {
            "block_youtube": False, "block_domains": [], "blocklist_urls": [],
            "blocklist_allow": [], "blocklist_min_entries": 1000,
            "blocklist_update_interval": 21600,
        }
        assert apply_defaults(
            "content_filter", {"block_youtube": True, "block_domains": ["x.com"]}
        ) == {"block_youtube": True, "block_domains": ["x.com"], "blocklist_urls": [],
              "blocklist_allow": [], "blocklist_min_entries": 1000,
              "blocklist_update_interval": 21600}

    def test_unknown_param_rejected(self) -> None:
        with pytest.raises(ValueError, match="unknown param"):
            apply_defaults("content_filter", {"block_yutube": True})

    def test_block_youtube_must_be_bool(self) -> None:
        with pytest.raises(TypeError):
            apply_defaults("content_filter", {"block_youtube": "yes"})


class TestBlocklist:
    def _lines(self, **extra: object) -> list[str]:
        return _script(block_youtube=False, block_domains=[], blocklist_urls=[HAGEZI], **extra).split("\n")

    def test_fetcher_then_init_then_first_fetch_then_deadman_then_uci_then_restart(self) -> None:
        lines = self._lines()
        def find(needle: str, mode: str = "contains", start: int = 0) -> int:
            for i in range(start, len(lines)):
                l = lines[i]
                if (mode == "exact" and l == needle) or (mode == "prefix" and l.startswith(needle)) \
                        or (mode == "contains" and needle in l):
                    return i
            raise AssertionError(needle)
        after_init = find("chmod 755 " + FETCHER_INIT, "exact")
        order = [find("cat > " + FETCHER + " << 'CWBL_FETCHER_EOF'"), find("chmod 755 " + FETCHER, "exact"),
                 after_init]
        for needle, mode in (("sh -n " + FETCHER, "prefix"), ("sh " + FETCHER + " || echo", "prefix"),
                             ("setsid sh -c 'sleep 300;", "prefix")):
            order.append(find(needle, mode, order[-1] + 1))
        deadman = order[-1]
        order.append(find("uci set dhcp.@dnsmasq[0].serversfile=", "prefix", deadman + 1))
        order.append(find("uci commit dhcp", "exact", order[-1] + 1))
        order.append(find("/etc/init.d/dnsmasq restart", "exact", order[-1] + 1))
        for needle, mode in (("servers-file NOT active", "contains"),
                             ("/etc/init.d/conwrt-blocklist enable", "exact"),
                             ("/etc/init.d/conwrt-blocklist restart", "exact"),
                             ("kill -- -$(cat /tmp/conwrt-cf-deadman.pid)", "prefix")):
            order.append(find(needle, mode, order[-1] + 1))
        assert order == sorted(order) and len(set(order)) == len(order), order
        assert lines[order[6]] == "uci set dhcp.@dnsmasq[0].serversfile='/etc/conwrt-blocklist/all.conf'"
        assert "uci add_list" not in "\n".join(lines)

    def test_fetcher_content_in_place_write_hup_selfheal(self) -> None:
        lines = self._lines(blocklist_allow=["Example.COM"], blocklist_min_entries=5000, blocklist_update_interval=3600)
        text = "\n".join(lines)
        assert 'URLS="' + HAGEZI + '"' in text
        assert "MIN=5000" in text and "INTERVAL=3600" in text
        assert 'ALLOW="example.com"' in text
        assert 'grep -v -x "server=/$d/"' in text
        assert 'cat "$TMP.one" > "$FILE"' in text          # in place: same inode
        assert "mv" not in text.replace('mv "$TMP.one" "$TMP"', "")
        assert "killall -HUP dnsmasq" in text              # no restart on refresh
        assert 'cmp -s "$TMP.one" "$FILE"' in text        # unchanged list: no rewrite, no HUP
        assert "sleep 5" in text and "while [ $i -lt 10 ]" in text   # poll, never guess
        assert "|| /etc/init.d/dnsmasq restart" in text    # self-heal only after the poll
        assert 'if fetch_once; then sleep "$INTERVAL"; else sleep 300; fi' in text
        assert "wget -q -T 30 -O -" in text
        assert text.startswith("\n# --- content filter: fetched blocklist via the dnsmasq servers-file ---")

    def test_init_is_a_procd_respawning_loop(self) -> None:
        text = "\n".join(self._lines())
        assert "START=99" in text and "USE_PROCD=1" in text
        assert "procd_set_param command /usr/bin/conwrt-blocklist.sh --loop" in text
        assert "procd_set_param respawn" in text

    def test_blocklist_without_domains_is_not_a_noop(self) -> None:
        assert "nothing to block" not in "\n".join(self._lines())

    def test_null_zones_come_before_the_blocklist(self) -> None:
        lines = _script(block_youtube=True, block_domains=[], blocklist_urls=[HAGEZI]).split("\n")
        assert lines[1].startswith("uci add_list dhcp.@dnsmasq[0].server=")
        assert lines.index("uci commit dhcp") < next(i for i, l in enumerate(lines) if "conwrt-blocklist" in l)

    @pytest.mark.parametrize("bad", [
        "http://x.example/list.txt", "https://x.example/a b", "https://x.example/'q", "x.example/l",
        "https://x.example/l?x=1", "https://x.example/l;y", "https://", "https://x.example/$HOME",
    ])
    def test_urls_must_be_plain_https(self, bad: str) -> None:
        with pytest.raises(ValueError):
            normalize_url(bad)

    def test_good_urls_and_allow_normalised(self) -> None:
        bl = resolve_blocklist({
            "blocklist_urls": ["https://small.oisd.nl/domainswild2", " https://x.example/a/b.txt "],
            "blocklist_allow": ["*.api.z.ai"],
        })
        assert bl == {"urls": ["https://small.oisd.nl/domainswild2", "https://x.example/a/b.txt"],
                      "allow": ["api.z.ai"], "min": 1000, "interval": 21600}
        assert resolve_blocklist({}) is None

    def test_bounds_enforced_by_defaults(self) -> None:
        with pytest.raises(ValueError):
            apply_defaults("content_filter", {"blocklist_update_interval": 60})
        with pytest.raises(ValueError):
            apply_defaults("content_filter", {"blocklist_min_entries": 1})

    def test_fetcher_and_init_are_valid_sh(self, tmp_path) -> None:
        import subprocess
        lines = self._lines()
        for name, start, end in (("fetcher.sh", "<< 'CWBL_FETCHER_EOF'", "CWBL_FETCHER_EOF"), ("init.sh", "<< 'CWBL_INIT_EOF'", "CWBL_INIT_EOF")):
            i = next(k for k, l in enumerate(lines) if l.endswith(start))
            j = next(k for k in range(i + 1, len(lines)) if lines[k].rstrip() == end)
            f = tmp_path / name
            f.write_text("\n".join(lines[i + 1:j]) + "\n")
            r = subprocess.run(["sh", "-n", str(f)], capture_output=True, text=True)
            assert r.returncode == 0, r.stderr
            assert lines[i + 1].startswith("#!/bin/sh")
