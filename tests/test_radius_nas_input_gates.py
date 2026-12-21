"""Every radius-nas input gets a gate, and the loops cannot pass on nothing.

Two defects found by adversarial review of the first cut (#924), neither
reachable through the tests that shipped with it:

  1. acct_server / acct_secret / nas_identifier were interpolated into
     single-quoted shell values WITHOUT the gate auth_server / auth_secret
     got, and the onboarding key ieee8021x was parsed but never checked. A
     quote in any of them closes the shell string and runs arbitrary shell
     ON THE ROUTER. The Rust validator already rejected these; the Python
     side did not -- parity that is only skin-deep.

  2. The AP-mode filter made the configure and verify loops vacuous on a
     device with no AP-mode wifi-iface (sta-only uplink, no wireless at all):
     `for` over an empty list succeeds, so the script printed its success
     line having configured nothing and verified nothing.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from use_cases.radius_nas import _radius_nas_ops  # noqa: E402
from profile.ops import render_shell  # noqa: E402

GOOD = {"auth_server": "rad.example.net", "auth_secret": "abcdefghijklmnopqrstuvwx"}
ONBOARDING = """\
auth_server=rad.example.net
auth_secret=abcdefghijklmnopqrstuvwx
{extra}"""

INJECTIONS = ["x'; reboot; '", "x`id`", "x && id", 'x"y', "x$(id)"]


@pytest.mark.parametrize("field", ["acct_server", "acct_secret", "nas_identifier"])
@pytest.mark.parametrize("payload", INJECTIONS)
def test_shell_metacharacters_rejected_in_every_interpolated_field(field, payload):
    with pytest.raises(ValueError):
        _radius_nas_ops({**GOOD, field: payload})


@pytest.mark.parametrize("field", ["acct_server", "acct_secret", "ieee8021x"])
@pytest.mark.parametrize("payload", INJECTIONS)
def test_shell_metacharacters_rejected_through_the_onboarding_file(field, payload):
    # The onboarding file is the input contract an operator pastes verbatim.
    with pytest.raises(ValueError):
        _radius_nas_ops({"onboarding": ONBOARDING.format(extra=f"{field}={payload}")})


def test_acct_fields_cannot_be_empty_when_supplied_as_placeholders_in_the_middle():
    # A placeholder is accepted only whole; the acct_* gate is the same gate.
    with pytest.raises(ValueError):
        _radius_nas_ops({**GOOD, "acct_secret": "pre{{acct_secret}}post"})


def test_onboarding_ieee8021x_other_than_1_is_rejected():
    # 802.1X is the whole point: keys on an AP with 802.1X off authenticate
    # nobody while looking configured.
    with pytest.raises(ValueError, match="ieee8021x must be 1"):
        _radius_nas_ops({"onboarding": ONBOARDING.format(extra="ieee8021x=0")})
    # And it is not silently coerced back on: the rendered value is the input.
    ops = _radius_nas_ops({"onboarding": ONBOARDING.format(extra="ieee8021x=1")})
    assert "ieee8021x='1'" in render_shell(ops)


def test_nas_identifier_accepts_an_npub():
    ops = _radius_nas_ops({**GOOD, "nas_identifier": "npub1" + "a" * 58})
    assert "nas_identifier='npub1" in render_shell(ops)


# --- the loops must fail on zero AP-mode sections, not pass vacuously -------
#
# A fake `uci`/`wifi` on PATH stands in for the router. The wifi file is
# `<section> <mode> [attr=value ...]`, one wifi-iface per line; `uci set`
# (one `section.option=value` argument) appends to a state file the read-back
# loop reads.

FAKE_UCI = r"""#!/bin/sh
cmd=$1; [ "$cmd" = "-q" ] && shift; cmd=$1
case "$cmd" in
  show)  awk '{print "wireless." $1 "=wifi-iface"}' "$FAKE_WIFI" ;;
  get)   key=${2#wireless.}
         v=$(grep "^$key=" "$FAKE_STATE" 2>/dev/null | tail -1)
         if [ -n "$v" ]; then echo "${v#*=}"; exit 0; fi
         sec=${key%%.*}; attr=${key#*.}
         awk -v s="$sec" -v a="$attr" '$1==s { rest=$0; sub(/^[^ ]+ [^ ]+ /, "", rest); n=split("mode=" $2 " " rest, kv, " "); for (i=1;i<=n;i++) if (index(kv[i], a "=")==1) { print substr(kv[i], length(a)+2); found=1 } } END { exit !found }' "$FAKE_WIFI" ;;
  set)   echo "${2#wireless.}" >> "$FAKE_STATE" ;;
  *)     exit 0 ;;
esac
"""


def _rig(tmp_path: Path, wifi_ifaces: str) -> tuple[dict, Path]:
    """Install the fake router; return the environment to run scripts in."""
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    (bin_ / "uci").write_text(FAKE_UCI)
    (bin_ / "wifi").write_text("#!/bin/sh\nexit 0\n")
    for f in bin_.iterdir():
        f.chmod(0o755)
    wifi = tmp_path / "wifi.txt"
    wifi.write_text(wifi_ifaces)
    state = tmp_path / "state.txt"
    env = {
        **{k: v for k, v in os.environ.items() if k != "PYTHONPATH"},
        "PATH": f"{bin_}:{os.environ['PATH']}",
        "FAKE_WIFI": str(wifi),
        "FAKE_STATE": str(state),
    }
    return env, state


def _run_against(tmp_path: Path, wifi_ifaces: str, params: dict | None = None):
    """Render the real configure script and run it against the fake router."""
    env, state = _rig(tmp_path, wifi_ifaces)
    script = tmp_path / "configure.sh"
    script.write_text(render_shell(_radius_nas_ops(params or dict(GOOD))))
    r = subprocess.run(["sh", str(script)], capture_output=True, text=True, env=env, timeout=60)
    return r, state.read_text() if state.exists() else ""


def test_configures_every_ap_mode_iface_and_passes(tmp_path):
    wifi = "radio0 ap auth_server=\nradio1 ap auth_server=\nwwan0 sta\n"
    r, state = _run_against(tmp_path, wifi)
    assert r.returncode == 0, r.stderr
    assert "auth_* set on every AP-mode wifi-iface" in r.stdout
    configured = {line.split("=")[0].split(".")[0] for line in state.splitlines()}
    assert configured == {"radio0", "radio1"}, "the sta uplink must not be touched"
    # The shell strips the quotes before `uci` sees the value.
    assert "radio0.disabled=0\n" in state and "radio0.encryption=wpa2+ccmp\n" in state
    assert "wwan0." not in state


def test_fails_loudly_when_the_only_wifi_iface_is_an_uplink(tmp_path):
    # The vacuous-pass defect: a sta-only device used to print the success line.
    r, state = _run_against(tmp_path, "wwan0 sta\n")
    assert r.returncode != 0
    assert "no AP-mode wifi-iface found" in r.stderr
    assert "auth_* set" not in r.stdout
    assert state == "", "nothing may be written to the uplink"


def test_fails_loudly_with_no_wireless_config_at_all(tmp_path):
    r, _ = _run_against(tmp_path, "")
    assert r.returncode != 0
    assert "no AP-mode wifi-iface found" in r.stderr
    assert "auth_* set" not in r.stdout


def test_read_back_loop_fails_on_zero_ap_sections(tmp_path):
    # The verification half of the script must not pass vacuously either.
    env, _ = _rig(tmp_path, "wwan0 sta\n")
    verify = [o.command for o in _radius_nas_ops(dict(GOOD)) if type(o).__name__ == "ShellCommand"][-1]
    r = subprocess.run(["sh", "-c", verify], capture_output=True, text=True, timeout=60, env=env)
    assert r.returncode != 0
    assert "no AP-mode wifi-iface to verify" in r.stderr
    assert "auth_* set" not in r.stdout
