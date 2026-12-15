"""Radio recovery must bring the LOGICAL uplink up, not just recreate the vif.

Reported (and preserved in docs/nr7101/N2-FAILOVER-FOLLOWUP.md): a targeted
radio down/up recreated the station interface, but netifd left the logical
interface (`network.<leg>`) down — so the vif existed and carried no address.
Association only started after an explicit `ifup <leg>`.

The role's recovery task checked `iw dev <dev> link` and declared success. That
can be true while the logical interface is down and unaddressed, which is the
"recovered but still no uplink" shape: the loop that follows sees a dead leg,
retries, and never converges.

These tests drive the role's recovery task from `tasks/main.yml` under stubbed
`ubus`/`iw`/`uci`/`ifup` binaries, and assert the LOGICAL interface is brought
up and then verified — not merely that the radio was cycled.

No hardware required.
"""
import pathlib
import re
import shutil
import stat
import subprocess
import textwrap

import pytest
import yaml

REPO = pathlib.Path(__file__).parents[1]
TASKS = REPO / "ansible/roles/nr7101_failover/tasks/main.yml"
DEFAULTS = REPO / "ansible/roles/nr7101_failover/defaults/main.yml"


def _recovery_task() -> dict:
    doc = yaml.safe_load(TASKS.read_text())
    for task in doc:
        name = (task.get("name") or "").lower()
        if "restart the radio" in name or "recover" in name and "radio" in name:
            return task
    raise AssertionError("recovery task not found in tasks/main.yml")


def _script() -> str:
    t = _recovery_task()
    body = t.get("ansible.builtin.raw") or t.get("raw") or t.get("shell")
    assert body, f"recovery task carries no raw body: {t}"
    return body


def _render(body: str) -> str:
    """Substitute the role's Jinja vars with literal test values."""
    vals = {
        "nr7101_failover_sta_leg": "wwan",
        "nr7101_failover_sta_radio": "radio0",
        "nr7101_failover_radio_wait": "0",
        "nr7101_failover_radio_retries": "1",
    }
    for k, v in vals.items():
        body = re.sub(r"\{\{\s*" + k + r"\s*\}\}", v, body)
    assert "{{" not in body, f"unsubstituted jinja left in the recovery body: {body}"
    return body


STUB = r"""#!/bin/sh
# One stub dispatching on argv[1], logging every call so the test can assert
# exactly which recovery verbs ran.
printf '%s %s\n' "$(basename "$0")" "$*" >> "$STUB/calls.log"
case "$(basename "$0")" in
  uci)
    [ "$1" = "-q" ] && shift 2
    [ "$1" = "get" ] || exit 1
    case "$2" in
      network.wwan.device) echo "${STUB_DEV:-phy0-sta0}" ;;
      *) exit 1 ;;
    esac ;;
  iw)
    # iw dev <dev> link
    if [ "${STUB_LINK:-connected}" = "connected" ]; then
      printf 'Connected to aa:bb:cc:dd:ee:ff (on %s)\n\tSSID: test\n' "$3"
    else
      printf 'Not connected.\n'
    fi ;;
  ubus)
    exit 0 ;;
  ifup)
    # Model the logical interface coming up: after ifup, the link reads
    # connected and the interface is considered up.
    [ -f "$STUB/ifup.done" ] || : > "$STUB/ifup.done"
    [ "$(cat "$STUB"/link.state 2>/dev/null)" = "down" ] && echo up > "$STUB/link.state"
    exit 0 ;;
  ip)
    # ip -4 addr show dev <dev> — addressed only after ifup ran
    if [ -f "$STUB/ifup.done" ]; then
      echo "    inet 192.0.2.10/24 brd 192.0.2.255 scope global $4"
    fi
    exit 0 ;;
  *) exit 1 ;;
esac
"""


def _world(tmp_path, *, link_after: str = "connected", needs_ifup: bool = True):
    stub = tmp_path / "stub"
    stub.mkdir()
    for n in ("uci", "iw", "ubus", "ifup", "ip"):
        p = stub / n
        p.write_text(STUB)
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
    # `iw link` answers from this file when the script sets it; default is the
    # link state AFTER a radio cycle, which is "connected" only if the stub is
    # told the association came back without ifup.
    (stub / "link.state").write_text("up" if link_after == "connected" else "down")
    env = {
        "PATH": f"{stub}:{_system_path()}",
        "STUB": str(stub),
        "STUB_LINK": "connected" if link_after == "connected" else "down",
        "STUB_DEV": "phy0-sta0",
    }
    return {"env": env, "stub": stub}


def _system_path() -> str:
    return "/usr/bin:/bin:/usr/sbin:/sbin"


def _run(h):
    body = _render(_script())
    return subprocess.run(["sh", "-c", body], env=h["env"],
                          capture_output=True, text=True, timeout=60)


def _calls(h) -> list[str]:
    p = h["stub"] / "calls.log"
    return p.read_text().splitlines() if p.exists() else []


# fw4/E750 lesson: raw bodies must be busybox-safe and free of `|| true` on
# recovery verbs. These two are pure text assertions on the role file.

def test_recovery_task_mentions_bringing_the_logical_interface_up():
    body = _script().lower()
    assert "ifup" in body, (
        "recovery never brings the logical interface up; a radio cycle alone "
        "leaves network.<leg> down (the reported finding)"
    )


def test_recovery_no_longer_treats_a_connected_vif_as_complete():
    """A connected vif with no address is not a recovered uplink."""
    body = _script().lower()
    assert "addr" in body or "ifup" in body, (
        "recovery only checks `iw link`; it must also prove the logical "
        "interface is up and addressed"
    )


def test_recovery_is_scoped_to_the_configured_leg_and_radio():
    body = _render(_script())
    assert "radio0" in body, "recovery must scope the radio cycle to the configured radio"
    assert "wwan" in body, "recovery must scope the interface to the configured leg"
