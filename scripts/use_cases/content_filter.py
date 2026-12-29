"""content_filter -- network-wide DNS blocklist via dnsmasq null-zones.

Adds ``server='/domain/'`` entries to the main dnsmasq instance. dnsmasq answers
NXDOMAIN for the domain and every subdomain, for every client that uses the
router as its DNS server (DHCP option 6 and the IPv6 RDNSS both point there on a
default OpenWrt lan). Needs no extra packages and no ipset/nftset support: it
works on the plain dnsmasq build.

Scope is network-wide. dnsmasq has no per-client ``server=`` scoping -- the
``@source-ip`` suffix in the man page selects the address dnsmasq queries the
upstream FROM, not the client a rule applies to. A per-device ban needs a second
dnsmasq instance plus a firewall redirect of that client's port-53 traffic to it
(see docs/content-filter.md; designed, not yet proven).

Proven live 2026-12-29 on an EdgeRouter X (OpenWrt 25.12.4, dnsmasq 2.91, plain
build): the YouTube set below stopped the YouTube app on a Samsung TV while
openwrt.org and www.google.com kept resolving.
"""
from __future__ import annotations

import re
from typing import Any

from profile.ops import (
    Comment,
    Op,
    ServiceAction,
    ShellCommand,
    UciAddList,
    UciCommit,
    render_shell,
)

from . import ParamDef, UseCase, register

# dnsmasq matches on complete labels: /youtube.com/ covers youtube.com,
# www.youtube.com, m.youtube.com ... but not superyoutube.com.
YOUTUBE_DOMAINS: tuple[str, ...] = (
    "youtube.com",                # site, apps, music.
    "youtube-nocookie.com",       # privacy embeds
    "youtu.be",                   # short links
    "youtubei.googleapis.com",    # InnerTube -- the TV app's primary API
    "youtube.googleapis.com",     # Data API
    "googlevideo.com",            # video segments (rrN---sn-*.googlevideo.com)
    "ytimg.com",                  # thumbnails and static assets
    "yt3.googleusercontent.com",  # avatars
)

# A domain we hand to uci and dnsmasq: lowercase letters, digits, hyphens, dots.
# At least two labels -- a bare TLD (`com`) would null-zone the whole Internet
# slice. No wildcards, slashes, spaces or quotes: the value lands inside a quoted
# uci list entry and a dnsmasq conf-file line.
_DOMAIN_RE = re.compile(
    r"(?=.{1,253}$)"
    r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
    r"(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+"
)


def normalize_domain(value: Any, field: str = "block_domains") -> str:
    """Return the bare lowercase domain, or raise TypeError/ValueError.

    A leading ``*.`` is accepted and dropped (dnsmasq includes the apex and all
    subdomains anyway); so is a trailing dot.
    """
    if not isinstance(value, str):
        raise TypeError(f"{field} entries must be strings, got {type(value).__name__}")
    domain = value.strip().rstrip(".").lower()
    if domain.startswith("*."):
        domain = domain[2:]
    if not _DOMAIN_RE.fullmatch(domain):
        raise ValueError(
            f"{field} entry {value!r} is not a plain domain of at least two labels "
            "(letters, digits, hyphens, dots; a leading *. is allowed)"
        )
    return domain


def resolve_domains(params: dict[str, Any]) -> list[str]:
    """The ordered, de-duplicated block set for a parameter dict.

    Empty is allowed: the planner renders every selected use case eagerly, so
    an empty set renders a visible no-op instead of raising (see
    _build_content_filter_ops).
    """
    domains: list[str] = []
    if params.get("block_youtube"):
        domains.extend(YOUTUBE_DOMAINS)
    for raw in params.get("block_domains") or []:
        domains.append(normalize_domain(raw))
    seen: set[str] = set()
    unique: list[str] = []
    for domain in domains:
        if domain not in seen:
            seen.add(domain)
            unique.append(domain)
    return unique


def _liveness_gate(domains: list[str]) -> str:
    """A ``set -e``-safe self-revert.

    If dnsmasq does not answer after the restart, lift every null-zone this
    script added, restart, and fail the run. ``nslookup localhost`` is answered
    from /etc/hosts, so the probe needs no upstream connectivity: a WAN outage
    must not look like a broken dnsmasq.
    """
    revert = "; ".join(
        f'uci del_list dhcp.@dnsmasq[0].server="/{domain}/" || true' for domain in domains
    )
    return (
        "sleep 2; nslookup localhost 127.0.0.1 >/dev/null 2>&1 || "
        '{ echo "content_filter: dnsmasq not answering after restart -- reverting blocklist" >&2; '
        f"{revert}; uci commit dhcp; /etc/init.d/dnsmasq restart; false; }}"
    )


def _build_content_filter_ops(params: dict[str, Any]) -> list[Op]:
    domains = resolve_domains(params)
    if not domains:
        # Nothing to block: no commit, no restart -- but say so in the apply log.
        return [
            Comment(text="--- content filter: nothing to block ---"),
            ShellCommand(
                command='echo "content_filter: no block set (block_youtube=false, '
                'block_domains empty) -- nothing changed"'
            ),
        ]
    ops: list[Op] = [
        Comment(
            text="--- content filter: dnsmasq null-zones "
                 "(NXDOMAIN for these domains and their subdomains) ---"
        ),
    ]
    for domain in domains:
        ops.append(
            UciAddList(
                config="dhcp",
                section="@dnsmasq[0]",
                option="server",
                value=f"/{domain}/",
            )
        )
    ops.append(UciCommit(config="dhcp"))
    ops.append(ServiceAction(name="dnsmasq", action="restart"))
    ops.append(ShellCommand(command=_liveness_gate(domains)))
    ops.append(
        ShellCommand(
            command='echo "content filter active: '
            f'{len(domains)} null-zone(s): {" ".join(domains)}"'
        )
    )
    return ops


register(UseCase(
    name="content_filter",
    description=(
        "Network-wide DNS blocklist via dnsmasq null-zones: ban a service "
        "(YouTube) or listed domains for every client that uses the router as "
        "its DNS server. Plain dnsmasq, no extra packages; NXDOMAIN for the "
        "domain and its subdomains. Self-reverts if dnsmasq does not come back."
    ),
    packages=[],
    packages_remove=[],
    params={
        "block_youtube": ParamDef(
            type=bool, default=False,
            description="Null-zone the YouTube service set (site, app API, static, video segments)",
        ),
        "block_domains": ParamDef(
            type=list, default=[],
            description=(
                "Extra domains to null-zone, apex and subdomains "
                "(e.g. [\"tiktok.com\", \"doubleclick.net\"])"
            ),
        ),
    },
    build_configure=lambda p: render_shell(_build_content_filter_ops(p)),
    build_configure_ops=_build_content_filter_ops,
    configure_via="ssh",
    test_status="tested",
    tested_notes=(
        "Live 2026-12-29 on an EdgeRouter X (OpenWrt 25.12.4, dnsmasq 2.91 plain "
        "build, no ipset/nftset): the YouTube set gave NXDOMAIN for "
        "www.youtube.com and youtubei.googleapis.com while openwrt.org and "
        "www.google.com kept resolving; the YouTube app on a Samsung TV stopped. "
        "Committed config read back; no reboot test (single-point-of-failure house "
        "router). The in-script liveness gate is unit-tested; its probe "
        "(nslookup localhost 127.0.0.1) was positive-controlled on the same device."
    ),
    post_install_notes=(
        "Lift a block: `uci del_list dhcp.@dnsmasq[0].server='/<domain>/'` for "
        "each domain, then `uci commit dhcp && /etc/init.d/dnsmasq restart`. "
        "Covers every client that uses the router for DNS (v4 and v6); clients "
        "with hard-coded DNS or DoH bypass it. Already-streaming sessions and "
        "cached answers run until their TTL expires."
    ),
    requires_capabilities=[],
))
