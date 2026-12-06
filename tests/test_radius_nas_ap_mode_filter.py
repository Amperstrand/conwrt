"""The RADIUS loop must only touch AP interfaces, never STA/uplink ones.

Found by adversarial review of my own patch, before publication. The loop was:

    for _s in $(uci show wireless | grep '=wifi-iface' | cut -d. -f2 | cut -d= -f1)

which selects EVERY wifi-iface. A travelmate/wwansta/mesh uplink section is also a
wifi-iface, so on a router with both an AP and an uplink this would:

  * set ieee8021x/auth_server/acct_* on the uplink section, and
  * with the `disabled='0'` this patch adds, force-enable an interface the
    operator had deliberately left down.

The result is an upstream client link reconfigured as an enterprise AP — a
regression that also undoes the point of `disabled='0'`.

The filter must therefore require the section to be an AP *and* a wifi-iface.
`uci get` on a missing option returns empty rather than failing, so the check is
an explicit string comparison.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from use_cases.radius_nas import _radius_nas_ops  # noqa: E402

BASE = {
    "auth_server": "rad.example.net",
    "auth_secret": "abcdefghijklmnopqrstuvwx",
}


def _commands() -> list[str]:
    ops = _radius_nas_ops(dict(BASE))
    return [o.command for o in ops if type(o).__name__ == "ShellCommand"]


def test_configure_loop_filters_on_ap_mode():
    """Every loop that mutates or verifies must skip non-AP interfaces."""
    configure = _commands()[0]
    assert "mode" in configure, (
        "the configure loop must filter on mode='ap'; without it an uplink "
        "STA section gets enterprise-AP settings and is force-enabled"
    )
    # An AP-mode guard, however it is spelled, must compare against 'ap'.
    # Rendered form: [ "$(uci -q get wireless.$_s.mode)" = "ap" ] || continue;
    assert re.search(r"""\.mode\)?["']?\s*=\s*["']ap["']""", configure), (
        f"expected an explicit comparison against 'ap' in: {configure}"
    )


def test_verification_loop_filters_on_ap_mode():
    """The verification loop must check the same set it configured."""
    verify = _commands()[-1]
    assert "mode" in verify, (
        "the verification loop must apply the same AP filter, otherwise it "
        "either checks sections it never configured or misses ones it did"
    )


def test_loop_still_targets_wifi_iface_sections():
    """The AP filter must narrow the set, not replace it."""
    for cmd in (_commands()[0], _commands()[-1]):
        assert "wifi-iface" in cmd, f"loop lost its wifi-iface selection: {cmd}"
