"""radius-nas -- turn this access point into a WPA2/WPA3-Enterprise RADIUS NAS.

Flashes stock OpenWrt, gives the AP a Nostr identity so it is distinguishable in
the RADIUS server's logs, then points the AP at an external RADIUS server.

This flow deliberately installs **no local payment gate**. RADIUS's whole point
is that the gate lives on an external server and any WPA2-Enterprise AP can be a
NAS; adding nodogsplash here would put a second, competing gate on the same
network. If you want the payment gate on the router itself, use the `tollgate`
flow instead.

Order matters: `ap-nostr-id` runs first because it writes `nas_identifier` on the
same `wifi-iface` sections that `radius-nas` then configures, so the AP is
identifiable from its first authentication request.

The parameter names mirror the fields `tollgate-auth init` emits in its
`ap-onboarding.txt`, so an operator can copy values across without renaming.

The identity is an operator-supplied keypair (flow params `npub` / `nsec`),
generated host-side and passed to `ap-nostr-id` by name. Nothing is generated
at render time: a preset that minted a key when none was supplied rendered a
different identity on every render, and the wizard bundle — which renders
every flow with default parameters — would have published that private key.
This mirrors the Rust twin, whose planner requires the key ("the planner does
not generate keys").
"""
from __future__ import annotations

from use_cases import ParamDef

from . import Flow, Step, register
from ._gateway import gateway_base_steps, lan_finalize_step


def _nas_base_steps() -> list[Step]:
    """flash + upstream uplink only.

    `gateway_base_steps()` also installs the tollgate payment backend and
    nodogsplash, which a RADIUS NAS must NOT have: the authoritative gate is the
    external RADIUS server, and a local captive portal would compete with it.
    """
    return gateway_base_steps()[:2]


register(
    Flow(
        name="radius-nas",
        description=(
            "Configure this access point as a RADIUS NAS: WPA2/WPA3-Enterprise with "
            "an external auth/acct server. Installs an operator-supplied Nostr identity "
            "first (nas_identifier), then points it at the server. Use 'tollgate' instead "
            "if you want the payment gate running on the router itself."
        ),
        params={
            # The identity must be supplied, never minted by the renderer. Names
            # match ap-nostr-id's own params so the flow params reach the use case.
            "npub": ParamDef(
                type=str,
                required=True,
                allow_empty=False,
                description=(
                    "The AP's Nostr public key (bech32), paired with nsec. Generate "
                    "host-side with `python3 scripts/generate_nostr_keypair.py`, or "
                    "per device with `scripts/derive_device_secret.py`. Never generated "
                    "at render time."
                ),
            ),
            "nsec": ParamDef(
                type=str,
                required=True,
                allow_empty=False,
                description=(
                    "The AP's Nostr secret key (bech32), the other half of the npub "
                    "keypair. Generated host-side; nothing generates a key at render "
                    "time."
                ),
            ),
            "auth_server": ParamDef(
                type=str,
                required=True,
                allow_empty=False,
                description=(
                    "RADIUS authentication server hostname or IP. "
                    "tollgate-auth prints this, and the shared secret, in its "
                    "ap-onboarding.txt after `tollgate-auth init`."
                ),
            ),
            "auth_secret": ParamDef(
                type=str,
                required=True,
                allow_empty=False,
                description=(
                    "Shared secret for the auth server. Must match the server's "
                    "clients.conf entry."
                ),
            ),
            "acct_server": ParamDef(
                type=str,
                default="",
                allow_empty=True,
                description="RADIUS accounting server. Empty reuses auth_server.",
            ),
            "acct_secret": ParamDef(
                type=str,
                default="",
                allow_empty=True,
                description="Accounting shared secret. Empty reuses auth_secret.",
            ),
            # The base steps need an uplink for package installs, and the LAN
            # finalize step takes an optional CGNAT address.
            "upstream_ssid": ParamDef(
                type=str,
                required=False,
                allow_empty=True,
                description="Upstream WiFi SSID the router joins for internet (optional).",
            ),
            "upstream_key": ParamDef(
                type=str,
                required=False,
                allow_empty=True,
                description="Upstream WiFi password (optional).",
            ),
            "lan_ip": ParamDef(
                type=str,
                required=False,
                allow_empty=True,
                description="Optional CGNAT LAN address for this device (100.64.0.0/10).",
            ),
        },
        steps=_nas_base_steps()
        + [
            Step(
                kind="apply_use_case",
                title="Give the AP a Nostr identity",
                detail=(
                    "Writes the operator-supplied keypair (the npub and nsec params) "
                    "and stamps the npub as hostapd nas_identifier, so this AP is "
                    "distinguishable in the RADIUS server's logs. The key is generated "
                    "host-side, never at render time."
                ),
                use_case="ap-nostr-id",
                use_case_params={},
            ),
            Step(
                kind="apply_use_case",
                title="Point the AP at the RADIUS server",
                detail=(
                    "Swaps wpad-basic-mbedtls for the EAP-capable wpad-mbedtls, "
                    "enables ieee8021x, and writes the auth/acct server, port and "
                    "secret. Values come from tollgate-auth's ap-onboarding.txt."
                ),
                use_case="radius-nas",
                use_case_params={},
            ),
            lan_finalize_step(),
        ],
    )
)
