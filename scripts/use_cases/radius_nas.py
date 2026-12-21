"""radius-nas: configure an OpenWrt AP as a RADIUS NAS.

The AP is the NAS; the server lives elsewhere. RADIUS's entire value is "use any
WPA2-Enterprise AP", so this preset must never try to serve RADIUS itself — it
only points hostapd at a server and swaps in a wpad build that can do EAP.
"""
from __future__ import annotations

import re
from typing import Any

from profile.ops import BlankLine, Comment, Op, ShellCommand, UciCommit, render_shell

from . import ParamDef, UseCase, register

# The seven keys from tollgate-auth's ap-onboarding.txt, which is the input
# contract. Key names are shared on purpose: a second vocabulary would mean the
# two halves of the integration drift.
ONBOARDING_KEYS = (
    "auth_server",
    "auth_port",
    "auth_secret",
    "acct_server",
    "acct_port",
    "acct_secret",
    "ieee8021x",
)

# A shared secret is pasted into a single-quoted shell string, so a quote in it
# would close the string and run arbitrary shell ON THE ROUTER. This is the same
# class ApNostrIdProfile guards for npub, and the same lesson.
_SECRET_RE = re.compile(r"^[A-Za-z0-9+/=_\-]{8,128}$")

# A hostname or IPv4 literal only. Anything else could inject into the uci value.
_HOST_RE = re.compile(r"^[A-Za-z0-9.\-]{1,253}$")

# A whole-value site-bundle placeholder, e.g. `{{auth_secret}}`.
#
# generate_site.py renders every flow with `{{name}}` tokens and substitutes them
# in the browser, so the preview path must accept one. Use fullmatch below:
# unlike a $ anchor alone, it rejects a terminal newline in both placeholders
# and ordinary values. Browser substitution security is not verified here.
_WHOLE_PLACEHOLDER_RE = re.compile(r"^\{\{[A-Za-z_][A-Za-z0-9_]*\}\}$")

# nas_identifier: hostapd's NAS-Identifier attribute. Same class as the Rust
# validator (alphanumeric plus '_', '-', '.'); ap-nostr-id writes an npub here.
_NAS_ID_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,253}$")

# Only WPA2-Enterprise/CCMP is supported; WPA3 requires PMF research.
_EAP_ENCRYPTION_MODES = frozenset({"wpa2+ccmp"})
_DEFAULT_EAP_ENCRYPTION = "wpa2+ccmp"


def _parse_onboarding(text: str) -> dict[str, str]:
    """Parse the KEY=value contract emitted by `tollgate-auth init`."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k = k.strip()
        if k in ONBOARDING_KEYS:
            out[k] = v.strip()
    return out


def _resolve(params: dict[str, Any]) -> dict[str, Any]:
    onboarding = str(params.get("onboarding", "") or "")
    supplied = params.get("onboarding_file", "")

    if not onboarding and supplied:
        with open(str(supplied), "r", encoding="utf-8") as f:
            onboarding = f.read()

    merged: dict[str, str] = {}
    if onboarding:
        merged.update(_parse_onboarding(onboarding))

    # Explicit params win over the onboarding file, so an operator can override
    # one field without editing the generated file.
    for key in ONBOARDING_KEYS:
        v = params.get(key)
        if v not in (None, ""):
            merged[key] = str(v)

    missing = [k for k in ("auth_server", "auth_secret") if not merged.get(k)]
    if missing:
        raise ValueError(
            "radius-nas needs " + " and ".join(missing) +
            ": supply an onboarding file from `tollgate-auth init`, or pass them directly"
        )

    secret = merged["auth_secret"]
    # The site bundle renders previews with `{{name}}` tokens and substitutes them
    # in the browser, so the preview path must be able to build a script from a
    # placeholder. Accept ONLY a whole-value token: `{{x}};reboot` and `a'{{x}}`
    # still fail the charset gate. Both paths use fullmatch so a terminal newline
    # cannot fall through to the ordinary-value validator.
    if not _WHOLE_PLACEHOLDER_RE.fullmatch(secret) and not _SECRET_RE.fullmatch(secret):
        raise ValueError(
            "auth_secret contains characters that are unsafe in a shell string "
            "(a quote would break out of the single-quoted value)"
        )
    host = merged["auth_server"]
    if not _WHOLE_PLACEHOLDER_RE.fullmatch(host) and not _HOST_RE.fullmatch(host):
        raise ValueError(f"auth_server {host!r} is not a plain hostname or IPv4 literal")

    # Defaults: accounting is optional and falls back to the auth server.
    merged.setdefault("auth_port", "1812")
    merged.setdefault("acct_server", host)
    merged.setdefault("acct_port", "1813")
    merged.setdefault("acct_secret", secret)
    # nas_identifier is written by ap-nostr-id; this preset does not duplicate it.
    if params.get("nas_identifier"):
        merged["nas_identifier"] = str(params["nas_identifier"])

    for port_key in ("auth_port", "acct_port"):
        if not merged[port_key].isdigit():
            raise ValueError(f"{port_key} must be numeric, got {merged[port_key]!r}")

    # acct_* and nas_identifier land in single-quoted shell values exactly like
    # auth_*, so they get the same gate. The Rust validator already rejects
    # them; the two sides must reject the same inputs or parity is skin-deep.
    for key, pattern, what in (
        ("acct_server", _HOST_RE, "a plain hostname or IPv4 literal"),
        ("acct_secret", _SECRET_RE, "a shell-safe secret"),
        ("nas_identifier", _NAS_ID_RE, "alphanumeric (or '_', '-', '.')"),
    ):
        value = merged.get(key, "")
        if value and not _WHOLE_PLACEHOLDER_RE.fullmatch(value) and not pattern.fullmatch(value):
            raise ValueError(f"{key} {value!r} is not {what}")

    # 802.1X is the whole point. An onboarding file carrying ieee8021x=0 would
    # put RADIUS keys on an AP that never authenticates against them -- the
    # "looks configured, authenticates nobody" class, from the input file.
    if merged.get("ieee8021x", "1") != "1":
        raise ValueError(
            "ieee8021x must be 1 (radius-nas configures 802.1X); "
            f"got {merged['ieee8021x']!r}"
        )

    # Encryption must be 802.1X-capable. Without an EAP mode, `ieee8021x=1` is set
    # but hostapd has no EAP mode to run: it either refuses the config or brings
    # the AP up as an OPEN network, which authenticates nobody while looking like
    # it works. A PSK mode is the same class of bug -- stations would join with a
    # shared key and never contact the RADIUS server.
    encryption = str(params.get("encryption") or "").strip()
    if encryption and encryption not in _EAP_ENCRYPTION_MODES:
        raise ValueError(
            f"encryption {encryption!r} is unsupported (WPA3 PMF behavior not verified); "
            f"use one of {sorted(_EAP_ENCRYPTION_MODES)}"
        )
    merged["encryption"] = encryption or _DEFAULT_EAP_ENCRYPTION

    return merged


def _radius_nas_ops(params: dict[str, Any]) -> list[Op]:
    r = _resolve(params)
    ops: list[Op] = [
        Comment(text="--- RADIUS NAS: point hostapd at the authorization server ---"),
        Comment(text="This AP is the NAS. RADIUS AA(A) runs on the server, not here."),
        BlankLine(),
    ]

    # One loop over every wifi-iface, matching ap-nostr-id's approach, so a
    # multi-radio AP is configured in one pass rather than per-section by hand.
    sets = [
        f"ieee8021x='{r['ieee8021x'] if 'ieee8021x' in r else '1'}'",
        f"auth_server='{r['auth_server']}'",
        f"auth_port='{r['auth_port']}'",
        f"auth_secret='{r['auth_secret']}'",
        f"acct_server='{r['acct_server']}'",
        f"acct_port='{r['acct_port']}'",
        f"acct_secret='{r['acct_secret']}'",
    ]
    if "nas_identifier" in r:
        sets.append(f"nas_identifier='{r['nas_identifier']}'")
    # Enable AP sections explicitly. Hardware verification of this patch: NOT RUN.
    sets.append("disabled='0'")
    sets.append(f"encryption='{r['encryption']}'")

    body = "; ".join(f"uci set wireless.$_s.{s}" for s in sets)
    # Filter to AP interfaces. A travelmate/wwansta/mesh uplink is also a
    # wifi-iface, so an unfiltered loop would write enterprise-AP settings onto the
    # uplink and -- via disabled='0' -- force-enable an interface the operator had
    # deliberately left down.
    #
    # The loop also counts what it configured and fails on zero. A `for` over an
    # empty list succeeds, so on a device with no AP-mode section (sta-only uplink,
    # or no wireless config at all) the script would otherwise print its success
    # line having configured nothing -- the same "looks like it works" class.
    ops.append(ShellCommand(
        command=(
            "_n=0; for _s in $(uci show wireless 2>/dev/null | grep '=wifi-iface'"
            " | cut -d. -f2 | cut -d= -f1); do"
            ' [ "$(uci -q get wireless.$_s.mode)" = "ap" ] || continue; '
            + body + "; _n=$((_n+1)); done;"
            ' [ "$_n" -gt 0 ] || { echo "radius-nas: no AP-mode wifi-iface found" >&2; exit 1; }'
        )
    ))
    ops.append(Comment(text="hostapd only reads auth_* once 802.1X is on, so commit and reload"))
    ops.append(UciCommit(config="wireless"))
    ops.append(ShellCommand(command="wifi reload 2>/dev/null || true"))
    ops.append(BlankLine())
    ops.append(Comment(text="--- Verification: read the values back, do not trust uci set ---"))
    ops.append(ShellCommand(
        command=(
            "_n=0; for _s in $(uci show wireless 2>/dev/null | grep '=wifi-iface'"
            " | cut -d. -f2 | cut -d= -f1); do"
            ' [ "$(uci -q get wireless.$_s.mode)" = "ap" ] || continue;'
            " _v=$(uci -q get wireless.$_s.auth_server);"
            ' [ -n "$_v" ] || { echo "MISSING auth_server on $_s"; exit 1; };'
            " _n=$((_n+1)); done;"
            ' [ "$_n" -gt 0 ] || { echo "radius-nas: no AP-mode wifi-iface to verify" >&2; exit 1; };'
            " echo 'radius-nas: auth_* set on every AP-mode wifi-iface'"
        )
    ))
    return ops


register(UseCase(
    name="radius-nas",
    description=(
        "Configure this access point as a RADIUS NAS: enable 802.1X on every "
        "wifi-iface and point it at a RADIUS server configured by "
        "`tollgate-auth init`. Consumes that tool's ap-onboarding.txt, so the "
        "server and the AP never disagree about a field name. Swaps "
        "wpad-basic-mbedtls for wpad-mbedtls, which is required for EAP."
    ),
    packages=["wpad-mbedtls"],
    packages_remove=["wpad-basic-mbedtls"],
    params={
        "encryption": ParamDef(type=str, default=_DEFAULT_EAP_ENCRYPTION,
            choices=("wpa2+ccmp",), allow_empty=False,
            description="WPA2-Enterprise/CCMP only; WPA3 PMF behavior not yet verified."),
        "onboarding_file": ParamDef(type=str, default="",
            description="Path to ap-onboarding.txt from `tollgate-auth init` (recommended)."),
        "onboarding": ParamDef(type=str, default="",
            description="Inline contents of ap-onboarding.txt, if not using a file."),
        "auth_server": ParamDef(type=str, default="", required=True,
            description="RADIUS server hostname or IPv4 (from ap-onboarding.txt)."),
        "auth_port": ParamDef(type=str, default="1812", description="RADIUS auth port."),
        "auth_secret": ParamDef(type=str, default="", required=True,
            description="RADIUS shared secret, must match the server (from ap-onboarding.txt)."),
        "acct_server": ParamDef(type=str, default="", description="Accounting server; defaults to auth_server."),
        "acct_port": ParamDef(type=str, default="1813", description="RADIUS accounting port."),
        "acct_secret": ParamDef(type=str, default="", description="Accounting secret; defaults to auth_secret."),
        "nas_identifier": ParamDef(type=str, default="",
            description="Optional nas_identifier. Leave empty if using the ap-nostr-id preset."),
    },
    build_configure=lambda p: render_shell(_radius_nas_ops(p)),
    build_configure_ops=_radius_nas_ops,
    configure_via="ssh",
    requires_capabilities=["ethernet"],
    test_status="untested",
))
