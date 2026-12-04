"""radius-nas flow: registered, ordered correctly, and carries no local gate.

The properties worth asserting here are mostly about what the flow does *not* do.
A RADIUS NAS delegates the gate to an external server; a local captive portal
would compete with it, so `install_package tollgate-wrt` / `install_repo_package
nodogsplash` must never appear in this flow.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from flows import registry as flow_registry  # noqa: E402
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
