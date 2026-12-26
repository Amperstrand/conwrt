"""radius-nas flow: registered, ordered correctly, and carries no local gate.

The properties worth asserting here are mostly about what the flow does *not* do.
A RADIUS NAS delegates the gate to an external server; a local captive portal
would compete with it, so `install_package tollgate-wrt` / `install_repo_package
nodogsplash` must never appear in this flow.

The other thing it must not do is mint the AP's Nostr identity. The wizard
bundle renders every flow with default parameters; a flow that generated a
keypair when none was supplied rendered a different identity every time (never
byte-identical) and would have published a private key in `docs/wizard-bundle.json`.
The key is an operator-supplied, host-generated flow parameter — the same
boundary as the Rust `ap-nostr-id` twin.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from flows import registry as flow_registry  # noqa: E402
from flows.render import render_flow_markdown, render_flow_shell  # noqa: E402
from generate_nostr_keypair import generate_keypair  # noqa: E402
from model_loader import list_models  # noqa: E402
from use_cases import registry as uc_registry  # noqa: E402


def _flow():
    flows = flow_registry()
    assert "radius-nas" in flows, "radius-nas flow is not registered"
    return flows["radius-nas"]


def test_flow_is_registered():
    assert _flow().name == "radius-nas"


def test_ap_nostr_id_runs_before_radius_nas():
    """nas_identifier should be set before the AP answers RADIUS."""
    applied = [s.use_case for s in _flow().steps if s.kind == "apply_use_case"]
    assert applied == ["ap-nostr-id", "radius-nas"], applied


def test_flow_installs_no_local_payment_gate():
    packages = [
        getattr(s, "package", None)
        for s in _flow().steps
        if s.kind in ("install_package", "install_repo_package")
    ]
    assert packages == [], (
        f"a RADIUS NAS must not install a local gate (tollgate-wrt/nodogsplash); got {packages}"
    )


def test_flow_still_flashes_and_connects_an_uplink():
    kinds = [s.kind for s in _flow().steps]
    assert "flash" in kinds, "the flow must flash the device"
    assert "wifi_sta" in kinds, "an uplink is needed for package installs"


def test_referenced_use_cases_exist():
    known = set(uc_registry())
    for step in _flow().steps:
        if step.kind == "apply_use_case":
            assert step.use_case in known, (
                f"{step.use_case} is not a registered use case; the flow would fail to render"
            )


def test_exposes_the_ap_onboarding_fields():
    """Param names must match tollgate-auth's ap-onboarding.txt so values copy across."""
    params = set(_flow().params)
    for name in ("auth_server", "auth_secret", "acct_server", "acct_secret"):
        assert name in params, f"{name} must be a flow parameter"


# --- The identity is supplied, never minted by the renderer ---

_MODEL = list_models()[0]
_VERSION = "24.10.5"  # a full version: no live lookup of the latest point release


def _default_placeholders() -> dict[str, str]:
    """Exactly what generate_site.py renders every flow with."""
    return {name: "{{" + name + "}}" for name in _flow().params}


def _render(params: dict[str, str]) -> tuple[str, str]:
    """Render on a real model, so the heredoc wrapper is exercised too."""
    flow = _flow()
    return (
        render_flow_shell(flow, _MODEL, params, version=_VERSION),
        render_flow_markdown(flow, _MODEL, params, version=_VERSION),
    )


def test_identity_is_a_required_flow_param():
    """The names match ap-nostr-id's own params, which is how `_apply_use_case_ops`
    passes a flow param through to the use case."""
    params = _flow().params
    for name in ("npub", "nsec"):
        assert name in params, f"{name} must be a flow parameter"
        assert params[name].required, f"{name} must be required — nothing generates it"
    assert set(uc_registry()["ap-nostr-id"].params) <= set(params)


def test_default_render_is_deterministic():
    """Two default renders must be byte-identical, shell and Markdown."""
    first = _render(_default_placeholders())
    second = _render(_default_placeholders())
    assert first == second


def test_default_render_carries_placeholders_not_a_key():
    for text in _render(_default_placeholders()):
        assert "nsec1" not in text and "npub1" not in text, (
            "a default render embedded a Nostr key — a private key in published site data"
        )
        # the script carries printf '%s\\n' — one backslash before the n, as the Rust twin renders it
        assert "printf '%s\\n' '{{nsec}}' > /etc/tollgate/ap-nsec" in text
        assert "nas_identifier='{{npub}}'" in text


def test_default_render_never_reaches_the_key_generator(monkeypatch):
    """Poison the generator: the default render path must not touch it."""
    import generate_nostr_keypair

    def _poisoned():
        raise AssertionError("the radius-nas default render minted a Nostr key")

    monkeypatch.setattr(generate_nostr_keypair, "generate_keypair", _poisoned)
    shell, _markdown = _render(_default_placeholders())
    assert "nsec1" not in shell and "npub1" not in shell


def test_operator_supplied_key_reaches_the_render():
    """The supported path: a keypair generated host-side lands in the script.
    Made in the test, so no key — real or not — lives in the repo."""
    nsec, npub = generate_keypair()
    params = {**_default_placeholders(), "npub": npub, "nsec": nsec}
    shell, _markdown = _render(params)
    assert f"'{nsec}' > /etc/tollgate/ap-nsec" in shell
    assert f"nas_identifier='{npub}'" in shell
    assert "{{npub}}" not in shell and "{{nsec}}" not in shell


def test_render_without_a_key_refuses():
    """An empty key is an error at render time, never a key minted on the host."""
    with pytest.raises(ValueError, match="does not generate keys"):
        _render({**_default_placeholders(), "npub": "", "nsec": ""})


# These tests render and request 24.10.x only for the test's sake (what they
# assert does not depend on the release being supported), so they take the
# product's one way past the minimum supported release — see the fixture.
pytestmark = pytest.mark.usefixtures("allow_unsupported_openwrt")
