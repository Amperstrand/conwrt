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
    BlankLine,
    Comment,
    Op,
    ServiceAction,
    ShellCommand,
    UciAddList,
    UciCommit,
    UciSet,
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
        "sleep 5; i=0; while [ $i -lt 10 ]; do nslookup localhost 127.0.0.1 >/dev/null 2>&1 && break; "
        "i=$((i+1)); sleep 2; done; [ $i -lt 10 ] || "
        '{ echo "content_filter: dnsmasq not answering after restart -- reverting blocklist" >&2; '
        f"{revert}; uci commit dhcp; /etc/init.d/dnsmasq restart; false; }}"
    )


# -- blocklist fetcher (dnsmasq --servers-file carrier) ----------------------
# Measured on dnsmasq 2.91 (plain build, 2026-12-29): a missing servers-file at
# start is logged ("cannot read ...") and dnsmasq keeps running; a bad line is
# logged ("bad option at line N") and skipped, at start and on SIGHUP alike;
# SIGHUP re-reads the file after an in-place write. ``dnsmasq --test`` does NOT
# read the servers-file, so the fetcher is the only gate: it keeps well-formed
# lines only and refuses a fetch that yields fewer than the minimum.
# The file is bind-mounted into dnsmasq's procd jail as a single file, so it is
# rewritten IN PLACE (same inode); a rename would be invisible inside the jail.

_HTTPS_URL_RE = re.compile(r"^https://[A-Za-z0-9.-]+(/[A-Za-z0-9._~%/-]+)*$")

BLOCKLIST_FILE = "/etc/conwrt-blocklist/all.conf"
FETCHER = "/usr/bin/conwrt-blocklist.sh"
FETCHER_INIT = "/etc/init.d/conwrt-blocklist"

_FETCHER_TEMPLATE = """\
#!/bin/sh
# conwrt content_filter blocklist fetcher -- generated by conwrt use_cases/content_filter.
# Normalises the fetched lists to server=/domain/ lines and rewrites the dnsmasq
# --servers-file IN PLACE (the file is bind-mounted into dnsmasq's jail: a new
# inode would be invisible). dnsmasq re-reads the file on SIGHUP; a bad line is
# skipped and logged, never fatal. A fetch below the minimum keeps the current list.
FILE="__FILE__"
MIN=__MIN__
INTERVAL=__INTERVAL__
URLS="__URLS__"
ALLOW="__ALLOW__"
LOGTAG=conwrt-blocklist

fetch_once() {
\tTMP=/tmp/conwrt-blocklist.new
\t: > "$TMP"
\tfor u in $URLS; do
\t\twget -q -T 30 -O - "$u" 2>/dev/null | tr -d '\\r' | awk '
\t\t\t{ l = tolower($0) }
\t\t\tl ~ /^(server|local)=\\/[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+\\/$/ {
\t\t\t\tsub(/^(server|local)=\\//, "", l); sub(/\\/$/, "", l); print "server=/" l "/"; next }
\t\t\tl ~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/ { print "server=/" l "/" }
\t\t' > "$TMP.one"
\t\tN=$(wc -l < "$TMP.one")
\t\tif [ "$N" -lt "$MIN" ]; then
\t\t\tlogger -t $LOGTAG "$u: $N valid lines (< $MIN) -- keeping the current list"
\t\t\trm -f "$TMP" "$TMP.one"
\t\t\treturn 1
\t\tfi
\t\tcat "$TMP.one" >> "$TMP"
\t\tlogger -t $LOGTAG "$u: $N entries"
\tdone
\tfor d in $ALLOW; do grep -v -x "server=/$d/" "$TMP" > "$TMP.one"; mv "$TMP.one" "$TMP"; done
\tsort -u "$TMP" > "$TMP.one"
\tif cmp -s "$TMP.one" "$FILE"; then
\t\trm -f "$TMP" "$TMP.one"
\t\tlogger -t $LOGTAG "unchanged: $(wc -l < "$FILE") entries"
\t\treturn 0
\tfi
\tcat "$TMP.one" > "$FILE"
\trm -f "$TMP" "$TMP.one"
\tkillall -HUP dnsmasq 2>/dev/null
\t# Re-reading a large list stalls answers for a few seconds: wait, then poll -- never guess.
\tsleep 5
\ti=0
\twhile [ $i -lt 10 ]; do nslookup localhost 127.0.0.1 >/dev/null 2>&1 && break; i=$((i+1)); sleep 2; done
\t[ $i -lt 10 ] || /etc/init.d/dnsmasq restart
\tlogger -t $LOGTAG "applied: $(wc -l < "$FILE") entries"
}

mkdir -p "$(dirname "$FILE")"
[ -e "$FILE" ] || : > "$FILE"
[ "$1" = "--loop" ] || { fetch_once; exit $?; }
while true; do if fetch_once; then sleep "$INTERVAL"; else sleep 300; fi; done
"""

_INIT_TEMPLATE = """\
#!/bin/sh /etc/rc.common
# conwrt content_filter blocklist refresher -- generated by conwrt use_cases/content_filter.
START=99
USE_PROCD=1

start_service() {
\tprocd_open_instance
\tprocd_set_param command /usr/bin/conwrt-blocklist.sh --loop
\tprocd_set_param respawn
\tprocd_set_param stdout 1
\tprocd_set_param stderr 1
\tprocd_close_instance
}
"""


def normalize_url(value: Any, field: str = "blocklist_urls") -> str:
    """Accept https URLs only: the list decides what the whole network cannot reach."""
    if not isinstance(value, str):
        raise TypeError(f"{field} entries must be strings, got {type(value).__name__}")
    url = value.strip()
    if not _HTTPS_URL_RE.fullmatch(url):
        raise ValueError(
            f"{field} entry {value!r} must be a plain https:// URL "
            "(host and path of letters, digits, '.', '-', '_', '~', '%', '/')"
        )
    return url


def resolve_blocklist(params: dict[str, Any]) -> dict[str, Any]:
    """Validated blocklist settings, or ``None`` when no list is configured."""
    urls = [normalize_url(u) for u in (params.get("blocklist_urls") or [])]
    if not urls:
        return None
    allow: list[str] = []
    for raw in params.get("blocklist_allow") or []:
        domain = normalize_domain(raw, field="blocklist_allow")
        if domain not in allow:
            allow.append(domain)
    return {
        "urls": urls,
        "allow": allow,
        "min": int(params.get("blocklist_min_entries", 1000)),
        "interval": int(params.get("blocklist_update_interval", 21600)),
    }


def _blocklist_revert() -> str:
    return (
        "uci -q delete dhcp.@dnsmasq[0].serversfile || true; uci commit dhcp; "
        "/etc/init.d/dnsmasq restart; /etc/init.d/conwrt-blocklist disable 2>/dev/null || true; "
        "/etc/init.d/conwrt-blocklist stop 2>/dev/null || true"
    )


def _build_blocklist_ops(bl: dict[str, Any]) -> list[Op]:
    fetcher = (
        _FETCHER_TEMPLATE.replace("__FILE__", BLOCKLIST_FILE)
        .replace("__MIN__", str(bl["min"]))
        .replace("__INTERVAL__", str(bl["interval"]))
        .replace("__URLS__", " ".join(bl["urls"]))
        .replace("__ALLOW__", " ".join(bl["allow"]))
    )
    init = _INIT_TEMPLATE
    revert = _blocklist_revert()
    return [
        BlankLine(),
        Comment(text="--- content filter: fetched blocklist via the dnsmasq servers-file ---"),
        Comment(text="File rewritten in place (jail bind-mount); HUP re-reads it, no restart."),
        ShellCommand(command="mkdir -p /etc/conwrt-blocklist"),
        ShellCommand(command="touch " + BLOCKLIST_FILE),
        ShellCommand(
            command="cat > " + FETCHER + " << 'CWBL_FETCHER_EOF'\n" + fetcher + "CWBL_FETCHER_EOF"
        ),
        ShellCommand(command="chmod 755 " + FETCHER),
        ShellCommand(
            command="cat > " + FETCHER_INIT + " << 'CWBL_INIT_EOF'\n" + init + "CWBL_INIT_EOF"
        ),
        ShellCommand(command="chmod 755 " + FETCHER_INIT),
        ShellCommand(command="sh -n " + FETCHER + " && sh -n " + FETCHER_INIT),
        Comment(text="First fetch now (the service retries on its interval); a failed fetch leaves the file as is"),
        ShellCommand(
            command="sh " + FETCHER + ' || echo "content_filter: first blocklist fetch failed (see logread) -- the service keeps retrying"'
        ),
        Comment(text="Revert deadman: 300 s, then the servers-file option is lifted and dnsmasq restarted"),
        ShellCommand(
            command="setsid sh -c 'sleep 300; " + revert + "' >/dev/null 2>&1 & echo $! > /tmp/conwrt-cf-deadman.pid"
        ),
        UciSet(config="dhcp", section="@dnsmasq[0]", values={"serversfile": BLOCKLIST_FILE}),
        UciCommit(config="dhcp"),
        ServiceAction(name="dnsmasq", action="restart"),
        ShellCommand(
            command="sleep 5; i=0; while [ $i -lt 10 ]; do nslookup localhost 127.0.0.1 >/dev/null 2>&1 && break; "
            "i=$((i+1)); sleep 2; done; [ $i -lt 10 ] || "
            '{ echo "content_filter: dnsmasq not answering with the servers-file -- reverting" >&2; '
            f"{revert}; false; }}"
        ),
        Comment(text="Proof: the first listed domain must now be NXDOMAIN through the router"),
        ShellCommand(
            command="D=$(sed -n 's#^server=/\\([^/]*\\)/$#\\1#p' " + BLOCKLIST_FILE + " | head -1); "
            '[ -z "$D" ] && echo "content_filter: blocklist file is empty (fetch failed?) -- the service will retry" || '
            '{ nslookup "$D" 127.0.0.1 2>&1 | grep -q NXDOMAIN && echo "content_filter: servers-file active ($D -> NXDOMAIN)" || '
            '{ echo "content_filter: servers-file NOT active ($D resolves) -- reverting" >&2; ' + revert + "; false; }; }"
        ),
        ServiceAction(name="conwrt-blocklist", action="enable"),
        ServiceAction(name="conwrt-blocklist", action="restart"),
        ShellCommand(
            command="kill -- -$(cat /tmp/conwrt-cf-deadman.pid) 2>/dev/null; rm -f /tmp/conwrt-cf-deadman.pid; "
            'echo "content_filter: deadman cancelled -- blocklist refresher enabled (interval ' + str(bl["interval"]) + 's)"'
        ),
    ]


def _build_content_filter_ops(params: dict[str, Any]) -> list[Op]:
    domains = resolve_domains(params)
    blocklist = resolve_blocklist(params)
    if not domains and blocklist is None:
        # Nothing to block: no commit, no restart -- but say so in the apply log.
        return [
            Comment(text="--- content filter: nothing to block ---"),
            ShellCommand(
                command='echo "content_filter: no block set (block_youtube=false, '
                'block_domains empty, blocklist_urls empty) -- nothing changed"'
            ),
        ]
    ops: list[Op] = []
    if domains:
        ops.extend(_null_zone_ops(domains))
    if blocklist is not None:
        ops.extend(_build_blocklist_ops(blocklist))
    return ops


def _null_zone_ops(domains: list[str]) -> list[Op]:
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
        "Network-wide DNS blocklist for every client that uses the router as "
        "its DNS server, on the plain dnsmasq build (no ipset/nftset): ban a "
        "service (YouTube) or listed domains via dnsmasq null-zones, and/or "
        "fetch advertisement blocklists into the dnsmasq servers-file "
        "(refreshed by a procd service, reloaded on SIGHUP with no restart). "
        "NXDOMAIN for the domain and its subdomains, A and AAAA. Self-reverts "
        "if dnsmasq does not come back or the servers-file is not active."
    ),
    packages=["ca-bundle", "libustream-mbedtls"],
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
        "blocklist_urls": ParamDef(
            type=list, default=[],
            description=(
                "https URLs of lists fetched on the device into the dnsmasq "
                "servers-file: dnsmasq format (`local=/d/` or `server=/d/` lines) "
                "or one domain per line (e.g. HaGeZi's dnsmasq lists, an OISD "
                "domains file). Fetched at apply time, then by a procd service"
            ),
        ),
        "blocklist_allow": ParamDef(
            type=list, default=[],
            description="Domains removed from the fetched lists (hosts that must keep resolving)",
        ),
        "blocklist_min_entries": ParamDef(
            type=int, default=1000, min_value=10, max_value=1000000,
            description="A URL yielding fewer valid lines than this leaves the current list untouched",
        ),
        "blocklist_update_interval": ParamDef(
            type=int, default=21600, min_value=3600, max_value=604800,
            description="Seconds between refreshes (default 6 h)",
        ),
    },
    build_configure=lambda p: render_shell(_build_content_filter_ops(p)),
    build_configure_ops=_build_content_filter_ops,
    configure_via="ssh",
    test_status="tested",
    tested_notes=(
        "Null-zones live 2026-12-29 on an EdgeRouter X (OpenWrt 25.12.4, dnsmasq "
        "2.91 plain build, no ipset/nftset): the YouTube set gave NXDOMAIN for "
        "www.youtube.com and youtubei.googleapis.com while openwrt.org and "
        "www.google.com kept resolving; the YouTube app on a Samsung TV stopped. "
        "Blocklist carrier measured on the same device the same day: HaGeZi Light "
        "(101k entries) cost +5.7 MB RSS and no latency; a missing servers-file "
        "and a bad line (at start and on SIGHUP) are logged and skipped, never "
        "fatal; SIGHUP after an in-place write takes effect without a restart. "
        "The generated fetcher and apply scripts were run end to end on that "
        "device (docs/content-filter.md). Committed config read back; no reboot "
        "test (single-point-of-failure house router)."
    ),
    post_install_notes=(
        "Lift a null-zone: `uci del_list dhcp.@dnsmasq[0].server='/<domain>/'` "
        "for each domain, then `uci commit dhcp && /etc/init.d/dnsmasq restart`. "
        "Remove the fetched blocklist: `/etc/init.d/conwrt-blocklist stop; "
        "/etc/init.d/conwrt-blocklist disable; uci -q delete "
        "dhcp.@dnsmasq[0].serversfile; uci commit dhcp; /etc/init.d/dnsmasq "
        "restart; rm -f /etc/init.d/conwrt-blocklist /usr/bin/conwrt-blocklist.sh; "
        "rm -rf /etc/conwrt-blocklist`. Covers every client that uses the router "
        "for DNS (v4 and v6); clients with hard-coded DNS or DoH bypass it. "
        "Already-streaming sessions and cached answers run until their TTL expires."
    ),
    requires_capabilities=[],
))
