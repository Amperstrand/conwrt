"""AP enablement and WPA2-only validation. Updated patch hardware verification: NOT RUN."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from use_cases.radius_nas import _radius_nas_ops  # noqa: E402
from use_cases import apply_defaults, get

BASE = {
    "auth_server": "rad.example.net",
    "auth_secret": "abcdefghijklmnopqrstuvwx",
}


def _apply_command(**overrides) -> str:
    params = dict(BASE)
    params.update(overrides)
    ops = _radius_nas_ops(params)
    return [o for o in ops if type(o).__name__ == "ShellCommand"][0].command


def test_enables_the_interface():
    """A disabled wifi-iface means no AP exists at all."""
    cmd = _apply_command()
    assert "disabled='0'" in cmd, (
        "the preset must enable the wifi-iface; otherwise the AP never comes up "
        "and the operator sees no network with no error to explain it"
    )


def test_sets_an_eap_capable_encryption():
    cmd = _apply_command()
    assert "encryption=" in cmd, (
        "ieee8021x=1 without an 802.1X encryption mode makes hostapd either "
        "refuse the config or serve an OPEN network that bypasses RADIUS"
    )
    modes = ("wpa2+ccmp", "wpa2-mixed+ccmp", "wpa3", "wpa3-mixed", "wpa2")
    assert any(m in cmd for m in modes), f"expected an EAP-capable mode in: {cmd}"


def test_public_encryption_default_and_explicit_choice():
    for overrides in ({}, {"encryption": "wpa2+ccmp"}):
        params = apply_defaults("radius-nas", dict(BASE, **overrides))
        assert params["encryption"] == "wpa2+ccmp"
        assert "encryption='wpa2+ccmp'" in get("radius-nas").build_configure(params)


@pytest.mark.parametrize("mode", ["wpa3+ccmp", "wpa3-mixed+ccmp", "wpa3", "none", "psk2"])
def test_public_validation_rejects_unsupported_encryption(mode):
    with pytest.raises(ValueError, match="must be one of"):
        apply_defaults("radius-nas", dict(BASE, encryption=mode))
    with pytest.raises(ValueError, match="unsupported"):
        _radius_nas_ops(dict(BASE, encryption=mode))


def test_rejects_an_encryption_mode_that_cannot_carry_eap():
    """wpa2-psk would serve a pre-shared-key network that never contacts RADIUS."""
    for bad in ("none", "psk2", "wpa2-psk", "sae", "wep"):
        with pytest.raises(ValueError):
            _radius_nas_ops(dict(BASE, encryption=bad))
