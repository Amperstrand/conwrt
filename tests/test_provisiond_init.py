"""Hermetic tests for provisiond's init script — the provision.v1 agent as
an OpenWrt procd service (apps/conwrt-provision-agent/openwrt/provisiond.init,
docs/PROVISION-V1.md P2).

rc.common sources the script and runs an action. A stand-in for the shell
side of rc.common and procd.sh (as OpenWrt 24.10 and 25.12 ship them) does
the same here, under the host's sh and — where it is installed — under
BusyBox ash, the shell of the unit. The REAL init script is sourced with
everything it touches replaced by a recording stub (FakeDoor pattern, the
LAN-election tests' shape): config_get answers from a uci-shaped file,
every procd_* call and logger line lands in one record, ifstatus reports a
canned netifd state, and the boot fallback's sleep waits until the test
releases it — and may change that state on the way out, as the interface
coming up would. The decision logic is provable without hardware; the live
procd proof stays with the QEMU suite (tests/integration/test_provision_vm.py).

What is pinned, and why (COVR-C1200, OpenWrt 25.12.6, 2026-12-27): at boot
the poll loop came up before the mesh interface and logged one
`connect <server>: Connection refused` before its next tick. The agent polls
the moment it starts, so with `interface` set the boot leaves the loop down
while the interface is down and a procd trigger starts it when the interface
comes up. The loop itself is unchanged.
"""
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
INIT = REPO / "apps" / "conwrt-provision-agent" / "openwrt" / "provisiond.init"
CONF = INIT.with_name("provision.conf")

# The script must run under the host's sh and under BusyBox ash, the shell
# of the unit (the wwand tests' rule): where busybox is installed, every
# test runs under both.
SHELLS = ["sh"] + (["busybox sh"] if shutil.which("busybox") else [])
REAL_SLEEP = shutil.which("sleep")

SERVER = "192.168.102.10:18080"
AGENT = "/usr/bin/conwrt-provision-agent"
TRIGGER = f"procd_add_interface_trigger interface.* mesh /etc/init.d/provisiond poll"
BOOT_WAIT = "120"
WAITING = "logger -t provisiond interface mesh is not up yet — the poll loop starts when it comes up, or after 120s whatever it does"
STILL_DOWN = "logger -t provisiond interface mesh is still down after 120s — starting the poll loop anyway"
UNKNOWN = "logger -t provisiond interface mesh is unknown to netifd — starting the poll loop now"
UNCONFIGURED = "logger -t provisiond no server/device_mac in /etc/config/provision — not starting"
COMMAND = f"procd_set_param command {AGENT} --server {SERVER} --device-mac aa:bb:cc:dd:ee:ff " \
          "--device-key /etc/conwrt/device.key --fleet-pubkey /etc/conwrt/fleet.pub " \
          "--state /etc/conwrt/provision.json --interval 30"

# The stubs: everything the init script touches, recording what it asked for.
RC_SH = r"""
# A stand-in for the shell side of rc.common and procd.sh, as OpenWrt 24.10
# and 25.12 ship them: rc.common sources the init script and runs the
# action; start() is rc_procd start_service; procd_close_service runs
# service_triggers and hands the definition to procd.
rec() { printf '%s\n' "$*" >> "$RECORD"; }
extra_command() { rec "extra_command $1"; }
config_load() { rec "config_load $1"; }
config_get() {
    local _v
    _v="$(sed -n "s/^$2\.$3=//p" "$UCI" | head -n 1)"
    [ -n "$_v" ] || _v="$4"
    eval "$1=\$_v"
    rec "config_get $1=$2.$3"
}
procd_open_service() { rec "procd_open_service $*"; }
procd_close_service() { service_triggers; rec "ubus call service ${1:-set}"; }
procd_open_instance() { rec "procd_open_instance $*"; }
procd_set_param() { rec "procd_set_param $*"; }
procd_close_instance() { rec "procd_close_instance $*"; }
procd_add_interface_trigger() { rec "procd_add_interface_trigger $*"; }
rc_procd() {
    procd_open_service "$(basename "${basescript:-$initscript}")" "$initscript"
    "$@"
    procd_close_service set
}
start() { rc_procd start_service "$@"; }
stop() { rec "stop $*"; }
reload() { start "$@"; }
basescript="$(readlink "$initscript")"
"""

RUNNER = r"""
#!/bin/sh
. "{rc}"
initscript="$1"
shift
. "$initscript"
"$@"
# the deferred boot's fallback waits on this; release it, then let it finish
: > "$RELEASE"
wait
"""

STUB_LOGGER = r"""
#!/bin/sh
echo "logger $*" >> "$RECORD"
"""

# netifd's `ifstatus`: the interface's status, or "not found" and exit 1.
STUB_IFSTATUS = r"""
#!/bin/sh
echo "ifstatus $1" >> "$RECORD"
state="$(sed -n "s/^$1 //p" "$IFSTATE" | head -n 1)"
[ -n "$state" ] || { echo "Interface $1 not found" >&2; exit 1; }
[ "$state" = up ] && state=true || state=false
printf '{\n\t"interface": "%s",\n\t"up": %s,\n\t"pending": false\n}\n' "$1" "$state"
"""

# jsonfilter, for the one expression the script uses.
STUB_JSONFILTER = r"""
#!/bin/sh
echo "jsonfilter $*" >> "$RECORD"
sed -n 's/.*"up": \(true\|false\).*/\1/p'
"""

# The boot fallback's sleep: recorded, held until the test releases it, and
# able to change the interface state on the way out ($ON_SLEEP).
STUB_SLEEP = rf"""
#!/bin/sh
echo "sleep $*" >> "$RECORD"
while [ ! -e "$RELEASE" ]; do {REAL_SLEEP} 0.02; done
[ -z "${{ON_SLEEP:-}}" ] || sh -c "$ON_SLEEP"
exit 0
"""


def _write(path: Path, body: str, *, executable: bool = False) -> None:
    path.write_text(body)
    if executable:
        path.chmod(path.stat().st_mode | 0o111)


@dataclass
class Unit:
    """One run of the init script: what it did, in order."""

    record: list[str]
    proc: subprocess.CompletedProcess

    def only(self, prefix: str) -> list[str]:
        return [line for line in self.record if line.startswith(prefix)]

    def count(self, prefix: str) -> int:
        return len(self.only(prefix))

    def phases(self) -> tuple[list[str], list[str]]:
        """The boot's own record — through the definition it sends procd —
        and the fallback's, once the test released its timer."""
        end = self.record.index("ubus call service set")
        return self.record[:end + 1], self.record[end + 1:]


def run(shell: str, tmp: Path, action: str, *, options: dict[str, str] | None = None,
        states: dict[str, str] | None = None, on_sleep: str = "",
        via_rc_d: bool = False) -> Unit:
    """Run `action` of the real init script under `shell` with the stubs."""
    bin_ = tmp / "bin"
    bin_.mkdir(exist_ok=True)
    etc = tmp / "etc"
    (etc / "init.d").mkdir(parents=True, exist_ok=True)
    record = tmp / "record"
    release = tmp / "release"
    uci = tmp / "provision"
    ifstate = tmp / "ifstate"
    opts = {"server": SERVER, "device_mac": "aa:bb:cc:dd:ee:ff", "interval": "30",
            "interface": "mesh"}
    opts.update(options or {})
    uci.write_text("".join(f"agent.{k}={v}\n" for k, v in opts.items() if v != ""))
    ifstate.write_text("".join(f"{k} {v}\n" for k, v in (states or {}).items()))

    script = etc / "init.d" / "provisiond"
    shutil.copyfile(INIT, script)
    script.chmod(0o755)
    initscript = script
    if via_rc_d:
        (etc / "rc.d").mkdir(exist_ok=True)
        initscript = etc / "rc.d" / "S99provisiond"
        initscript.symlink_to("../init.d/provisiond")

    _write(bin_ / "logger", STUB_LOGGER, executable=True)
    _write(bin_ / "ifstatus", STUB_IFSTATUS, executable=True)
    _write(bin_ / "jsonfilter", STUB_JSONFILTER, executable=True)
    _write(bin_ / "sleep", STUB_SLEEP, executable=True)
    _write(tmp / "rc.sh", RC_SH)
    runner = tmp / "run.sh"
    _write(runner, RUNNER.format(rc=tmp / "rc.sh"), executable=True)

    env = dict(os.environ)
    env.update(
        PATH=f"{bin_}:{env['PATH']}",
        RECORD=str(record),
        RELEASE=str(release),
        UCI=str(uci),
        IFSTATE=str(ifstate),
        ON_SLEEP=on_sleep,
    )
    proc = subprocess.run([*shell.split(), str(runner), str(initscript), action],
                          env=env, capture_output=True, text=True, timeout=60)
    lines = record.read_text().splitlines() if record.exists() else []
    return Unit(lines, proc)


def assert_clean(unit: Unit) -> None:
    assert unit.proc.returncode == 0, f"stderr: {unit.proc.stderr}\nrecord: {unit.record}"
    assert unit.proc.stderr == "", unit.proc.stderr


def instances(unit: Unit) -> int:
    return unit.count("procd_open_instance")


@pytest.mark.parametrize("shell", SHELLS)
def test_boot_with_the_interface_up_starts_the_loop_as_before(shell, tmp_path):
    unit = run(shell, tmp_path, "boot", states={"mesh": "up"})
    assert_clean(unit)
    assert instances(unit) == 1
    assert COMMAND in unit.record, "the periodic poll is as it was"
    assert unit.only("logger") == []
    assert unit.count("sleep") == 0


@pytest.mark.parametrize("shell", SHELLS)
def test_boot_defers_while_the_interface_is_down_and_arms_the_trigger(shell, tmp_path):
    # the interface comes up before the fallback timer fires: the trigger's
    # start (not modelled here) would have started the loop already
    unit = run(shell, tmp_path, "boot", states={"mesh": "down"},
               on_sleep='echo "mesh up" > "$IFSTATE"')
    assert_clean(unit)
    boot, fallback = unit.phases()
    assert WAITING in boot
    assert f"sleep {BOOT_WAIT}" in boot, "the fallback's timer is armed by the boot"
    assert instances(Unit(boot, unit.proc)) == 0, "the boot itself opens no instance"
    assert TRIGGER in boot, "the definition still goes out, and registers the trigger"
    assert STILL_DOWN not in fallback
    assert instances(Unit(fallback, unit.proc)) == 1


@pytest.mark.parametrize("shell", SHELLS)
def test_a_deferred_boot_starts_the_loop_anyway_after_the_wait(shell, tmp_path):
    unit = run(shell, tmp_path, "boot", states={"mesh": "down"})
    assert_clean(unit)
    boot, fallback = unit.phases()
    assert WAITING in boot and instances(Unit(boot, unit.proc)) == 0
    assert f"sleep {BOOT_WAIT}" in unit.record
    assert STILL_DOWN in fallback
    assert instances(Unit(fallback, unit.proc)) == 1
    assert COMMAND in fallback


@pytest.mark.parametrize("shell", SHELLS)
def test_boot_reads_an_unknown_interface_as_never_down(shell, tmp_path):
    # a typo, or netifd not answering: today's behaviour, and a warning
    unit = run(shell, tmp_path, "boot", states={"lan": "up"})
    assert_clean(unit)
    assert unit.only("logger") == [UNKNOWN]
    assert instances(unit) == 1
    assert TRIGGER in unit.record
    assert unit.count("sleep") == 0


@pytest.mark.parametrize("shell", SHELLS)
def test_boot_without_the_option_is_the_shape_before_it(shell, tmp_path):
    unit = run(shell, tmp_path, "boot", options={"interface": ""}, states={"mesh": "down"})
    assert_clean(unit)
    assert instances(unit) == 1
    assert unit.count("ifstatus") == 0
    assert unit.only("procd_add_interface_trigger") == []
    assert unit.only("logger") == []
    assert unit.count("sleep") == 0


@pytest.mark.parametrize("shell", SHELLS)
def test_boot_with_an_incomplete_config_defers_nothing(shell, tmp_path):
    unit = run(shell, tmp_path, "boot", options={"server": ""}, states={"mesh": "down"})
    assert_clean(unit)
    assert unit.only("logger") == [UNCONFIGURED]
    assert instances(unit) == 0
    assert unit.count("sleep") == 0
    assert TRIGGER in unit.record


@pytest.mark.parametrize("shell", SHELLS)
def test_the_trigger_action_starts_nothing_while_the_interface_is_down(shell, tmp_path):
    # and resends nothing: a definition without the instance would stop a
    # loop that is running, one with it would start a deferred loop
    unit = run(shell, tmp_path, "poll", states={"mesh": "down"})
    assert_clean(unit)
    assert unit.only("procd_") == [] and unit.only("ubus") == []
    assert unit.only("logger") == []


@pytest.mark.parametrize("shell", SHELLS)
def test_the_trigger_action_starts_the_loop_once_the_interface_is_up(shell, tmp_path):
    unit = run(shell, tmp_path, "poll", states={"mesh": "up"})
    assert_clean(unit)
    assert instances(unit) == 1
    assert TRIGGER in unit.record
    assert unit.only("logger") == []


@pytest.mark.parametrize("shell", SHELLS)
def test_the_trigger_action_without_the_option_just_starts(shell, tmp_path):
    unit = run(shell, tmp_path, "poll", options={"interface": ""})
    assert_clean(unit)
    assert instances(unit) == 1
    assert unit.count("ifstatus") == 0


@pytest.mark.parametrize("shell", SHELLS)
def test_the_trigger_names_the_configured_interface_and_the_init_script(shell, tmp_path):
    unit = run(shell, tmp_path, "boot", options={"interface": "wan"}, states={"wan": "up"})
    assert_clean(unit)
    assert unit.only("procd_add_interface_trigger") == [
        "procd_add_interface_trigger interface.* wan /etc/init.d/provisiond poll"]


@pytest.mark.parametrize("shell", SHELLS)
def test_the_trigger_resolves_the_rc_d_symlink_to_the_init_script(shell, tmp_path):
    unit = run(shell, tmp_path, "boot", via_rc_d=True)
    assert_clean(unit)
    assert instances(unit) == 1
    assert TRIGGER in unit.record


@pytest.mark.parametrize("shell", SHELLS)
def test_reload_resends_the_definition_with_the_instance(shell, tmp_path):
    unit = run(shell, tmp_path, "reload", states={"mesh": "down"})
    assert_clean(unit)
    assert instances(unit) == 1, "only boot defers; reload is start"
    assert unit.count("sleep") == 0


@pytest.mark.skipif(not shutil.which("shellcheck"), reason="shellcheck not installed")
def test_the_init_script_passes_shellcheck_at_the_lint_gate_severity():
    proc = subprocess.run(["shellcheck", "--severity=error", "-s", "sh", str(INIT)],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_the_sample_config_and_the_docs_name_the_option_the_script_reads():
    body = INIT.read_text()
    conf = CONF.read_text()
    docs = (REPO / "docs" / "PROVISION-V1.md").read_text()
    assert "config_get iface agent interface" in body
    assert "option interface 'mesh'" in conf
    assert "option interface 'mesh'" in body, "the header shows the option"
    prose = " ".join(docs.split())
    assert "`interface`" in prose and "procd trigger" in prose
    assert f"after {BOOT_WAIT} s" in conf, "the sample says when the fallback starts the loop anyway"
