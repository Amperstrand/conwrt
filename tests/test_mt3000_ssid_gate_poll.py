"""`mt3000-ssid-gate` daemon behaviour under stubs.

The real daemon functions are sourced from the generated script (everything
before its trailing `case "$MODE"`), then driven for N cycles against fake
`ubus` / `jsonfilter` / `ip` / `ping` / `curl` / `uci`. This is the layer that
proves probe order, debounce transitions, the flap guard, live-metric demotion
and failback, and the conditional-SSID consequence — none of which needs
hardware.
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path

from test_mt3000_ssid_gate import _daemon, _script

_POLL_STUBS = {
    "ubus": r"""#!/bin/sh
# ubus call <object> <method> [json]
case "$2" in
    network.interface.*)
        name=${2#network.interface.}
        [ "$name" = "lan" ] && exit 0
        [ -f "$FAKE/iface-$name.json" ] && { cat "$FAKE/iface-$name.json"; exit 0; }
        exit 1 ;;
    *) exit 1 ;;
esac
""",
    "jsonfilter": r"""#!/bin/sh
# jsonfilter -e EXPR (stdin JSON): resolve the expression's last key.
json=$(cat)
key=$(printf '%s' "$2" | sed 's/.*[.]//')
printf '%s' "$json" | tr -d '\n\t' \
    | sed -n 's/.*"'"$key"'"[ ]*:[ ]*"\{0,1\}\([^",}]*\)"\{0,1\}.*/\1/p' | head -n 1
""",
    "ip": r"""#!/bin/sh
# ip -4 route show [default via GW dev DEV] | ip -4 route {replace,del} default via GW dev DEV metric N
echo "ip $*" >> "$FAKE/ip.log"
[ "$1 $2 $3" = "-4 route show" ] || exit 0
if [ "$4" = "default" ] && [ "$5" = "via" ]; then
    gw="$6"; dev="$8"
    if [ -f "$FAKE/route-$dev" ]; then
        read -r rgw rmet < "$FAKE/route-$dev"
        [ "$rgw" = "$gw" ] && echo "default via $gw dev $dev  metric $rmet"
    fi
    exit 0
fi
for f in "$FAKE"/route-*; do
    [ -f "$f" ] || continue
    d=${f##*/route-}; read -r gw met < "$f"
    echo "default via $gw dev $d  metric $met"
done
exit 0
""",
    "ping": r"""#!/bin/sh
# ping -4 -I DEV -c 1 -W 1 HOST
dev="$3"
echo "ping $dev" >> "$FAKE/probe.log"
[ "$(cat "$FAKE/ping-$dev" 2>/dev/null)" = "ok" ]
""",
    "curl": r"""#!/bin/sh
# curl -4 --interface DEV ... URL
dev=""; prev=""
for a in "$@"; do [ "$prev" = "--interface" ] && dev="$a"; prev="$a"; done
echo "curl $dev" >> "$FAKE/probe.log"
cat "$FAKE/curl-$dev" 2>/dev/null || echo 000
""",
    "uci": r"""#!/bin/sh
# uci -q get wireless.SECTION[.OPT] | uci set wireless.SECTION.OPT=VAL | uci commit wireless
case "$1" in
    -q)
        shift
        case "$1 $2" in "get wireless."*) ;; *) exit 1 ;; esac
        rest=${2#wireless.}
        case "$rest" in
            *.*) section=${rest%%.*}; opt=${rest#*.} ;;
            *) section=$rest; opt="" ;;
        esac
        if [ -z "$opt" ]; then
            [ -f "$FAKE/uci-$section" ] && exit 0
            exit 1
        fi
        [ -f "$FAKE/uci-$section-$opt" ] && { cat "$FAKE/uci-$section-$opt"; exit 0; }
        exit 1 ;;
    set)
        echo "uci $*" >> "$FAKE/uci.log"
        key=${2%%=*}; val=${2#*=}
        rest=${key#wireless.}; section=${rest%%.*}; opt=${rest#*.}
        echo "$val" > "$FAKE/uci-$section-$opt"
        exit 0 ;;
    commit)
        echo "uci $*" >> "$FAKE/uci.log"; exit 0 ;;
esac
exit 0
""",
    "wifi": '#!/bin/sh\necho "wifi $*" >> "$FAKE/uci.log"\nexit 0\n',
    "logger": '#!/bin/sh\necho "$*" >> "$FAKE/logger.log"\nexit 0\n',
}

_UCI_DEFAULTS = {
    "uci-mgmt": "", "uci-mgmt-device": "radio1\n", "uci-mgmt-network": "lan\n",
    "uci-mgmt-mode": "ap\n", "uci-mgmt-ssid": "mt3000-mgmt\n",
    "uci-mgmt-encryption": "psk2\n", "uci-mgmt-key": "testkey\n", "uci-mgmt-disabled": "0\n",
    "uci-default_radio1-key": "testkey\n",
    "uci-ssid5": "", "uci-ssid5-disabled": "0\n", "uci-ssid5-ssid": "5\n",
    "uci-wwan_sta-ssid": "2.4\n",
}


def _iface(dev: str, gw: str | None) -> dict:
    route = [{"target": "0.0.0.0", "mask": 0, "nexthop": gw}] if gw else []
    return {"up": True, "l3_device": dev, "route": route}


def _set_ping(dev: str, result: str) -> str:
    return f'echo {result} > "$FAKE/ping-{dev}"\n'


def _poll(tmp_path: Path, ifaces: dict, routes: dict, *, uplinks="usbwan:20", cycles=3,
          before=None, probes=None) -> dict:
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    for name, body in _POLL_STUBS.items():
        f = stubs / name
        f.write_text(body)
        f.chmod(0o755)
    fake = tmp_path / "fake"
    fake.mkdir()
    for name, status in ifaces.items():
        (fake / f"iface-{name}.json").write_text(json.dumps(status))
    for dev, (gw, metric) in routes.items():
        (fake / f"route-{dev}").write_text(f"{gw} {metric}\n")
    for name, value in _UCI_DEFAULTS.items():
        (fake / name).write_text(value)
    for dev, (ping, http) in (probes or {}).items():
        (fake / f"ping-{dev}").write_text(ping + "\n")
        (fake / f"curl-{dev}").write_text(http + "\n")
    for n, script in (before or {}).items():
        (fake / f"before-{n}").write_text(script)
    state = tmp_path / "state"
    (tmp_path / "daemon-body.sh").write_text(
        _daemon(_script()).split('\ncase "$MODE" in\n', 1)[0] + "\n"
    )
    driver = tmp_path / "driver.sh"
    driver.write_text(
        '#!/bin/sh\n'
        '. "$DAEMON_BODY"\n'
        'init_state\n'
        'n=0\n'
        'while [ "$n" -lt "$CYCLES" ]; do\n'
        '    n=$((n + 1))\n'
        '    if [ -f "$FAKE/before-$n" ]; then . "$FAKE/before-$n"; fi\n'
        '    poll_once\n'
        '    line="cycle=$n"\n'
        '    for spec in $UPLINKS; do\n'
        '        name=${spec%%:*}\n'
        '        eval "line=\\"$line $name=\\$h_$name\\""\n'
        '    done\n'
        '    echo "$line" >> "$FAKE/trace"\n'
        'done\n'
    )
    env = dict(os.environ)
    env["PATH"] = f"{stubs}:{env['PATH']}"
    env["FAKE"] = str(fake)
    env["DAEMON_BODY"] = str(tmp_path / "daemon-body.sh")
    env["CYCLES"] = str(cycles)
    env["GATE_STATE_DIR"] = str(state)
    env["GATE_UPLINKS"] = uplinks
    env["GATE_PROBE_HOSTS"] = "192.0.2.1"
    env["GATE_PROBE_URL"] = "http://example.com/204"
    env["GATE_HEARTBEAT_CYCLES"] = "0"
    proc = subprocess.run(["/bin/sh", str(driver)], env=env,
                          capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr

    def read(name: str) -> str:
        f = fake / name
        return f.read_text() if f.exists() else ""

    return {
        "trace": read("trace"),
        "ip": read("ip.log"),
        "uci": read("uci.log"),
        "logger": read("logger.log"),
        "probe": read("probe.log"),
        "ssid5_disabled": read("uci-ssid5-disabled").strip(),
        "state": (state / "state").read_text() if (state / "state").exists() else "",
    }


def _states(result: dict, iface: str = "usbwan") -> list[str]:
    out = []
    for line in result["trace"].splitlines():
        for token in line.split():
            if token.startswith(f"{iface}="):
                out.append(token.split("=", 1)[1])
    return out


class TestPollLoop:
    def test_steady_healthy_link_comes_up_without_demotion(self, tmp_path):
        r = _poll(tmp_path, {"usbwan": _iface("usb0", "192.0.2.1")},
                  {"usb0": ("192.0.2.1", 20)}, probes={"usb0": ("ok", "000")})
        assert _states(r) == ["unknown", "up", "up"]
        assert "route replace default via 192.0.2.1 dev usb0 metric 1020" not in r["ip"]
        assert r["ssid5_disabled"] == "0"
        assert "conditional_visible=1" in r["state"]
        assert "uplink_usbwan=up base_metric=20 route_metric=20" in r["state"]

    def test_bad_probes_demote_hide_the_ssid_and_recover(self, tmp_path):
        r = _poll(tmp_path, {"usbwan": _iface("usb0", "192.0.2.1")},
                  {"usb0": ("192.0.2.1", 20)}, cycles=6,
                  probes={"usb0": ("ok", "000")},
                  before={3: _set_ping("usb0", "bad"), 5: _set_ping("usb0", "ok")})
        assert _states(r) == ["unknown", "up", "up", "down", "down", "up"]
        assert "route replace default via 192.0.2.1 dev usb0 metric 1020" in r["ip"]
        assert "route del default via 192.0.2.1 dev usb0 metric 20" in r["ip"]
        assert "route replace default via 192.0.2.1 dev usb0 metric 20" in r["ip"]
        assert "route del default via 192.0.2.1 dev usb0 metric 1020" in r["ip"]
        # hide, show (first verified poll), hide (outage), show (recovery) —
        # the daemon always starts fail-safe: hidden until an uplink verifies
        assert [l for l in r["uci"].splitlines() if l.startswith("uci set wireless.ssid5.disabled=")] == [
            "uci set wireless.ssid5.disabled=1",
            "uci set wireless.ssid5.disabled=0",
            "uci set wireless.ssid5.disabled=1",
            "uci set wireless.ssid5.disabled=0",
        ], r["uci"]
        assert r["ssid5_disabled"] == "0"
        assert "unhealthy after 2 probes" in r["logger"]
        assert "uplink usbwan healthy" in r["logger"]

    def test_demotion_targets_the_live_route_metric_not_the_configured_base(self, tmp_path):
        # configured base 20, but netifd installed the route with metric 7
        r = _poll(tmp_path, {"usbwan": _iface("usb0", "192.0.2.1")},
                  {"usb0": ("192.0.2.1", 7)}, cycles=4,
                  probes={"usb0": ("ok", "000")},
                  before={3: _set_ping("usb0", "bad")})
        assert _states(r) == ["unknown", "up", "up", "down"]
        assert "route replace default via 192.0.2.1 dev usb0 metric 1007" in r["ip"]
        assert "route del default via 192.0.2.1 dev usb0 metric 7" in r["ip"]
        assert "route_metric=7" in r["state"]

    def test_flapping_link_is_forced_down_after_the_unresolved_budget(self, tmp_path):
        # alternating good/bad never reaches OK_NEED or FAIL_NEED on its own
        before = {n: _set_ping("usb0", "ok" if n % 2 else "bad") for n in range(1, 7)}
        before[7] = _set_ping("usb0", "ok")   # then two consecutive goods -> up again
        r = _poll(tmp_path, {"usbwan": _iface("usb0", "192.0.2.1")},
                  {"usb0": ("192.0.2.1", 20)}, cycles=8,
                  probes={"usb0": ("ok", "000")}, before=before)
        assert _states(r) == ["unknown", "unknown", "unknown", "down",
                              "down", "down", "down", "up"]
        assert "flapping" in r["logger"], r["logger"]
        assert "route replace default via 192.0.2.1 dev usb0 metric 1020" in r["ip"]
        assert "uci set wireless.ssid5.disabled=1" in r["uci"]
        assert r["ssid5_disabled"] == "0"

    def test_http_204_fallback_is_only_tried_after_ping_fails(self, tmp_path):
        r = _poll(tmp_path, {"usbwan": _iface("usb0", "192.0.2.1")},
                  {"usb0": ("192.0.2.1", 20)}, probes={"usb0": ("bad", "204")})
        assert _states(r) == ["unknown", "up", "up"]
        calls = r["probe"].split()
        # every probe cycle: ping first, curl only after the ping failed
        assert calls == ["ping", "usb0", "curl", "usb0"] * 3, calls

    def test_link_with_no_gateway_is_not_probed_and_counts_as_down(self, tmp_path):
        r = _poll(tmp_path, {"usbwan": _iface("usb0", None)}, {}, probes={"usb0": ("ok", "204")})
        assert _states(r) == ["unknown", "down", "down"]
        assert r["probe"] == ""

    def test_second_uplink_down_does_not_hide_the_ssid_while_one_is_healthy(self, tmp_path):
        before = {3: _set_ping("usb0", "bad")}
        r = _poll(tmp_path,
                  {"wan": _iface("eth0", "192.0.2.254"), "usbwan": _iface("usb0", "192.0.2.1")},
                  {"eth0": ("192.0.2.254", 10), "usb0": ("192.0.2.1", 20)},
                  uplinks="wan:10 usbwan:20", cycles=4,
                  probes={"eth0": ("ok", "000"), "usb0": ("ok", "000")}, before=before)
        assert _states(r, "usbwan") == ["unknown", "up", "up", "down"]
        assert _states(r, "wan") == ["unknown", "up", "up", "up"]
        assert "route replace default via 192.0.2.1 dev usb0 metric 1020" in r["ip"]
        # the healthy uplink keeps its base route; the "del ... metric 1010"
        # line is the idempotent cleanup of a demoted route that never existed
        assert "route replace default via 192.0.2.254 dev eth0 metric 1010" not in r["ip"]
        assert "healthy_uplinks=wan" in r["state"]
        assert "conditional_visible=1" in r["state"]
        assert r["ssid5_disabled"] == "0"


class TestMgmtKeyFile:
    """The daemon reads an explicit key from MGMT_KEY_FILE; it is never
    embedded in the daemon script."""

    @staticmethod
    def _boot_safe(tmp_path: Path, *, key_file: str | None) -> tuple[str, str]:
        stubs = tmp_path / "stubs"
        stubs.mkdir()
        log = tmp_path / "calls.log"
        # No management section and no usable source key: the credential must
        # come from the key file or the gate fails closed.
        (stubs / "uci").write_text(
            "#!/bin/sh\n"
            f'echo "uci $*" >> "{log}"\n'
            'case "$*" in\n'
            '  *"wireless.mgmt"*) exit 1 ;;\n'
            '  *"wireless.default_radio1.key"*) exit 1 ;;\n'
            '  *"wireless.ssid5.disabled"*) echo 1 ;;\n'
            '  *"wireless.ssid5.ssid"*) echo 5 ;;\n'
            '  *"wireless.ssid5"*) exit 0 ;;\n'
            '  *) exit 0 ;;\n'
            "esac\n"
        )
        (stubs / "wifi").write_text(f'#!/bin/sh\necho "wifi $*" >> "{log}"\nexit 0\n')
        (stubs / "ubus").write_text("#!/bin/sh\nexit 0\n")
        (stubs / "logger").write_text(f'#!/bin/sh\necho "$*" >> "{log}"\nexit 0\n')
        for p in stubs.iterdir():
            p.chmod(p.stat().st_mode | stat.S_IEXEC)
        daemon = tmp_path / "gate-daemon.sh"
        daemon.write_text(_daemon(_script({"mgmt_key": "filekey12345"})))
        env = dict(os.environ)
        env["PATH"] = f"{stubs}:{env['PATH']}"
        env["GATE_STATE_DIR"] = str(tmp_path / "state")
        if key_file is not None:
            env["GATE_MGMT_KEY_FILE"] = key_file
        proc = subprocess.run(["/bin/sh", str(daemon), "boot-safe"], env=env,
                              capture_output=True, text=True, timeout=10)
        assert proc.returncode == 0, proc.stderr
        return (log.read_text() if log.exists() else ""), proc.stdout + proc.stderr

    def test_key_file_supplies_the_credential(self, tmp_path):
        key_file = tmp_path / "mgmt.key"
        key_file.write_text("filekey12345\n")
        calls, output = self._boot_safe(tmp_path, key_file=str(key_file))
        assert "uci set wireless.mgmt.key=filekey12345" in calls, calls
        assert calls.count("uci commit") == 1, calls
        assert calls.count("wifi reconf radio1") == 1, calls
        assert "filekey12345" not in output

    def test_without_any_key_it_fails_closed_and_writes_nothing(self, tmp_path):
        calls, _ = self._boot_safe(tmp_path, key_file=None)
        assert "uci commit" not in calls, calls
        assert "no management key" in calls
