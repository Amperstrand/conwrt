"""ap-nostr-id -- write the AP's Nostr identity and stamp npub as hostapd nas_identifier.

The keypair is never generated here. The operator supplies it, generated
host-side: ``scripts/generate_nostr_keypair.py`` for one key, or
``scripts/derive_device_secret.py`` for a per-device key derived from a fleet
mnemonic. This mirrors the Rust twin, whose ``ApNostrIdProfile::validate``
rejects an empty pair with "the planner does not generate keys", and the same
boundary vpn-node draws for its nsec.

Why: a preset that generated a keypair when no key was supplied minted a fresh
secret on whatever host rendered it and embedded it in the script. The wizard
bundle renders every flow with default parameters, so every render was a
different identity (never byte-identical, so never fresh), and a committed
bundle would have published a private key.

A key already on the unit is never replaced, and the supplied npub is never
stamped beside one. When either key file on the unit holds something else, the
script names the file and exits before it writes anything: hostapd would
otherwise identify the AP with a public key that does not match the private key
on disk, and nothing at apply time would say so. To replace a key, remove both
files first; that is a deliberate act, not a re-apply.
"""
from __future__ import annotations

import re
from typing import Any

from profile.ops import BlankLine, Comment, Op, ShellCommand, UciCommit, render_shell

from . import ParamDef, UseCase, register

_NPUB_PREFIX = "npub1"
_NSEC_PREFIX = "nsec1"

# Bech32 data charset — the set the Rust validator (BECH32_CHARSET) accepts
# after the prefix. Both values land inside single-quoted shell lines, so a
# quote-bearing "npub" would close the string and run arbitrary shell on the
# router; the prefix check alone let that through.
_BECH32_BODY_RE = re.compile(r"^[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+$")

# A whole-value site-bundle placeholder, e.g. `{{npub}}`.
#
# generate_site.py renders every flow with `{{name}}` tokens and the wizard
# substitutes them in the browser, so the preview path must accept one. Use
# fullmatch below: unlike a $ anchor alone, it rejects a terminal newline in
# both placeholders and ordinary values. Browser substitution security is not
# verified here.
_WHOLE_PLACEHOLDER_RE = re.compile(r"^\{\{[A-Za-z_][A-Za-z0-9_]*\}\}$")

_REQUIRED_MESSAGE = (
    "npub and nsec are required (generate host-side with "
    "scripts/generate_nostr_keypair.py — ap-nostr-id does not generate keys)"
)


def _check_key(name: str, value: str, prefix: str) -> None:
    if _WHOLE_PLACEHOLDER_RE.fullmatch(value):
        return
    if not value.startswith(prefix):
        raise ValueError(f"{name} must start with '{prefix}'")
    if not _BECH32_BODY_RE.fullmatch(value[len(prefix):]):
        raise ValueError(
            f"{name} must be bech32 (charset qpzry9x8gf2tvdw0s3jn54khce6mua7l after "
            f"the prefix; no quotes or metacharacters)"
        )


def _resolve_params(params: dict[str, Any]) -> dict[str, Any]:
    npub = str(params.get("npub", ""))
    nsec = str(params.get("nsec", ""))

    # Same gate order as the Rust validator: both empty is "required", one
    # empty is the both-or-neither error, then prefix and charset per value.
    if not npub and not nsec:
        raise ValueError(_REQUIRED_MESSAGE)
    if not npub or not nsec:
        raise ValueError("npub and nsec must both be provided or both be empty")
    _check_key("npub", npub, _NPUB_PREFIX)
    _check_key("nsec", nsec, _NSEC_PREFIX)

    return {"npub": npub, "nsec": nsec}


def _foreign_key_guard(npub: str, nsec: str) -> str:
    """One shell line, run before anything is written: if a key file on the unit
    holds something else than the pair supplied, say which file and leave."""
    checks = "".join(
        f'[ -f {path} ] && [ "$(cat {path})" != \'{value}\' ]'
        f' && _other="$_other {path}"; '
        for path, value in (("/etc/tollgate/ap-npub", npub), ("/etc/tollgate/ap-nsec", nsec))
    )
    return (
        "_other=''; " + checks
        + 'if [ -n "$_other" ]; then echo "ap-nostr-id: another key is already on this unit:'
        + '$_other. Remove it to replace it; nothing was changed." >&2; exit 1; fi'
    )


def _build_ap_nostr_id_ops(params: dict[str, Any]) -> list[Op]:
    r = _resolve_params(params)
    npub = r["npub"]
    nsec = r["nsec"]

    ops: list[Op] = [
        Comment(text="--- AP Nostr identity ---"),
        Comment(
            text="A key already on the unit is never replaced, and its npub is never stamped "
            "beside another one: if either file holds something else, stop here and change nothing."
        ),
        ShellCommand(command=_foreign_key_guard(npub, nsec)),
        ShellCommand(command="mkdir -p /etc/tollgate"),
        ShellCommand(
            command=f"[ -f /etc/tollgate/ap-nsec ]"
            f" || printf '%s\\n' '{nsec}' > /etc/tollgate/ap-nsec"
        ),
        # The chmod must run when the file exists — including right after the
        # write above. The old `||` form ran only when the file was absent, so a
        # first apply left the private key at the umask's 644 until a second one
        # (review finding on #1128, reproduced on a unit).
        ShellCommand(command="[ -f /etc/tollgate/ap-nsec ] && chmod 600 /etc/tollgate/ap-nsec"),
        ShellCommand(
            command=f"[ -f /etc/tollgate/ap-npub ]"
            f" || printf '%s\\n' '{npub}' > /etc/tollgate/ap-npub"
        ),
        ShellCommand(command="[ -f /etc/tollgate/ap-npub ] && chmod 644 /etc/tollgate/ap-npub"),
        BlankLine(),
        Comment(text="--- Set nas_identifier on all wifi-iface sections ---"),
        ShellCommand(
            command="for _s in $(uci show wireless 2>/dev/null | grep '=wifi-iface'"
            " | cut -d. -f2 | cut -d= -f1); do"
            f" uci set wireless.$_s.nas_identifier='{npub}';"
            " done"
        ),
        UciCommit(config="wireless"),
        ShellCommand(command="wifi reload 2>/dev/null || true"),
        ShellCommand(command=f'echo "AP Nostr identity configured: npub={npub[:24]}..."'),
    ]

    return ops


register(UseCase(
    name="ap-nostr-id",
    description=(
        "Write the AP's Nostr identity: an operator-supplied keypair, generated "
        "host-side. Writes npub as hostapd nas_identifier so RADIUS requests "
        "self-identify the AP, and saves nsec to /etc/tollgate/ap-nsec for future use. "
        "Never generates a key, never replaces one: if either key file on the unit holds "
        "another key, the script names it and changes nothing."
    ),
    packages=[],
    params={
        "npub": ParamDef(type=str, default="", required=True, allow_empty=False,
            description=(
                "The AP's Nostr public key (bech32), paired with nsec. Generate it "
                "host-side with scripts/generate_nostr_keypair.py, or per device with "
                "scripts/derive_device_secret.py. Not generated at render time."
            )),
        "nsec": ParamDef(type=str, default="", required=True, allow_empty=False,
            description=(
                "The AP's Nostr secret key (bech32), the other half of the npub "
                "keypair. Generated host-side; nothing generates a key at render time."
            )),
    },
    build_configure=lambda p: render_shell(_build_ap_nostr_id_ops(p)),
    build_configure_ops=_build_ap_nostr_id_ops,
    configure_via="ssh",
    requires_capabilities=["ethernet"],
    test_status="untested",
))
