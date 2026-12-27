"""End-to-end harness for the ADB tethering hotplug loop.

Runs the exact inner loop shipped in use_cases/usb_tether.py against a
fully stubbed environment — adb, ip, logger and sleep are fakes on PATH
— so the UI-automation retry cycle executes in milliseconds without a
phone, a router, or real delays. The loop body and the awk UI parser are
extracted verbatim from the generated hotplug script; only the installer
preamble, the backgrounding `( ... ) &` wrapper, and the parser file path
(for the test's temp dir) are substituted.
"""
import os
import stat
import subprocess
import tempfile
from pathlib import Path

from use_cases.usb_tether import _adb_hotplug_script

FIXTURES = Path(__file__).parent / "fixtures"

ADB_STUB = r"""#!/bin/sh
echo "adb: $*" >> "$FAKE_ADB_DIR/calls.log"
STATE="$FAKE_ADB_DIR"
MODE=$(cat "$STATE/mode" 2>/dev/null || echo ui)

if [ "$1" = "devices" ]; then
    case "$MODE" in
        dead) exit 1 ;;
        unauthorized)
            printf 'List of devices attached\nFAKESERIAL0001\tunauthorized\n'
            exit 0
            ;;
        *)
            printf '* daemon not running; starting now at tcp:5037\n'
            printf '* daemon started successfully\n'
            printf 'List of devices attached\nFAKESERIAL0001\tdevice\n'
            exit 0
            ;;
    esac
fi

if [ "$1" = "-d" ] && [ "$2" = "shell" ]; then
    shift 2
    case "$1" in
        rm) exit 0 ;;
        am) exit 0 ;;
        input)
            if [ "$2" = "tap" ]; then
                echo "$3 $4" >> "$STATE/taps.log"
                if [ "$MODE" = "ui" ]; then
                    echo enabled > "$STATE/tethered"
                fi
            fi
            exit 0
            ;;
        uiautomator)
            echo "UI hierarchy dumped to: /sdcard/mt3000_ui.xml"
            exit 0
            ;;
        cat)
            cat "$STATE/ui.xml"
            if [ "$MODE" = "checked" ]; then
                echo enabled > "$STATE/tethered"
            fi
            exit 0
            ;;
    esac
fi
exit 0
"""

IP_STUB = r"""#!/bin/sh
# `ip addr show usb0` reports an address only once tethered (state file).
if [ "$1" = "addr" ] && [ "$3" = "usb0" ]; then
    if [ -f "$FAKE_ADB_DIR/tethered" ]; then
        echo "6: usb0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500"
        echo "    inet 192.168.42.2/24 brd 192.168.42.255 scope global usb0"
    fi
fi
exit 0
"""

LOGGER_STUB = r"""#!/bin/sh
echo "$*" >> "$FAKE_ADB_DIR/logger.log"
exit 0
"""

SLEEP_STUB = '#!/bin/sh\necho "sleep: $*" >> "$FAKE_ADB_DIR/calls.log"\nexit 0\n'


def _write_stub(dirpath: Path, name: str, content: str) -> None:
    p = dirpath / name
    p.write_text(content)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)


def _shipped_awk() -> str:
    src = _adb_hotplug_script()
    opener = "cat > /usr/lib/usb-tether-ui.awk << 'UI_AWK_EOF'\n"
    start = src.index(opener) + len(opener)
    end = src.index("\nUI_AWK_EOF", start)
    return src[start:end] + "\n"


def _hotplug_loop_body(awk_path: Path) -> str:
    src = _adb_hotplug_script()
    inner = src.split("<< 'HOTPLUG_EOF'\n", 1)[1].split("\nHOTPLUG_EOF", 1)[0]
    lines = inner.splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.strip() == "(")
    end = next(i for i, ln in enumerate(lines) if ln.strip() == ") &")
    # Drop the `(` / `) &` wrapper: run the body in the foreground.
    body = "\n".join(lines[start + 1 : end])
    # Point the loop at the shipped parser extracted into this test's temp dir.
    assert body.count("UI_AWK=/usr/lib/usb-tether-ui.awk") == 1
    body = body.replace(
        "UI_AWK=/usr/lib/usb-tether-ui.awk", f"UI_AWK={awk_path}"
    )
    return body + "\n"


def _run_hotplug(mode: str, timeout_s: float = 10.0, tmp: Path | None = None) -> dict:
    """*tmp*: the harness's directory — under pytest's temp dir when a test
    passes one, so the stubs it puts first on the child's PATH are the test's
    own stand-ins where the unit tier's host guard looks for them
    (tests/host_guard.py); a scratch directory otherwise."""
    if tmp is None:
        tmp = Path(tempfile.mkdtemp(prefix="adb-harness-"))
    tmp.mkdir(parents=True, exist_ok=True)
    stubs = tmp / "stubs"
    state = tmp / "state"
    stubs.mkdir()
    state.mkdir()
    _write_stub(stubs, "adb", ADB_STUB)
    _write_stub(stubs, "ip", IP_STUB)
    _write_stub(stubs, "logger", LOGGER_STUB)
    _write_stub(stubs, "sleep", SLEEP_STUB)
    (state / "mode").write_text(mode)
    ui = (FIXTURES / "ui_dump_tether_settings.xml").read_text()
    if mode == "norow":
        ui = ui.replace('text="USB tethering"', 'text="USB charging"')
    elif mode == "checked":
        ui = ui.replace(
            'checked="false" bounds="[940,678][1020,726]"',
            'checked="true" bounds="[940,678][1020,726]"',
        )
    (state / "ui.xml").write_text(ui)
    awk_file = tmp / "usb-tether-ui.awk"
    awk_file.write_text(_shipped_awk())
    loop = tmp / "loop.sh"
    loop.write_text(_hotplug_loop_body(awk_file))

    env = dict(os.environ)
    env["PATH"] = f"{stubs}:{env['PATH']}"
    env["FAKE_ADB_DIR"] = str(state)
    env["ACTION"] = "bind"
    env["PRODUCT"] = "18d1/4ee7/5200"

    def out(name: str) -> str:
        p = state / name
        return p.read_text().strip() if p.exists() else ""

    proc = subprocess.run(
        ["/bin/sh", str(loop)], env=env, capture_output=True, text=True,
        timeout=timeout_s,
    )
    return {
        "rc": proc.returncode,
        "stderr": proc.stderr,
        "taps": out("taps.log"),
        "log": out("logger.log"),
        "tethered": out("tethered"),
        "calls": out("calls.log"),
    }


class TestHotplugLoop:
    def test_android15_ui_toggle_path(self, tmp_path):
        # Unchecked switch -> parser returns the real switch center (980 702);
        # the tap enables usb0.
        r = _run_hotplug("ui", tmp=tmp_path)
        assert r["rc"] == 0, r["stderr"]
        assert r["tethered"] == "enabled"
        assert r["taps"] == "980 702", r["taps"]
        assert "ADB UI toggle enabled tethering (attempt 1)" in r["log"]
        assert "gave up" not in r["log"]
        assert "svc usb setFunctions" not in r["calls"]
        assert "adb: -d shell uiautomator dump /sdcard/mt3000_ui.xml" in r["calls"]

    def test_checked_switch_is_not_tapped(self, tmp_path):
        # Switch already checked=true -> ALREADY, no tap; usb0 comes up and
        # the loop exits cleanly.
        r = _run_hotplug("checked", tmp=tmp_path)
        assert r["rc"] == 0, r["stderr"]
        assert r["tethered"] == "enabled"
        assert r["taps"] == ""
        assert "USB tethering already enabled (attempt 1)" in r["log"]
        assert "gave up" not in r["log"]

    def test_missing_row_never_taps_and_gives_up(self, tmp_path):
        r = _run_hotplug("norow", tmp=tmp_path)
        assert r["rc"] == 0, r["stderr"]
        assert r["tethered"] == ""
        assert r["taps"] == ""
        assert "gave up after 7 attempts" in r["log"]
        assert "UI parse failed" in r["log"]
        calls = [l for l in r["calls"].splitlines() if l]
        assert not [c for c in calls if "input tap" in c], calls
        assert len([c for c in calls if "uiautomator dump" in c]) == 7, calls

    def test_dead_or_unauthorized_adb_never_taps_and_gives_up(self, tmp_path):
        for mode in ("dead", "unauthorized"):
            r = _run_hotplug(mode, tmp=tmp_path / mode)       # one harness per mode
            assert r["rc"] == 0, (mode, r["stderr"])
            assert r["taps"] == "", mode
            assert "gave up after 7 attempts" in r["log"], mode
            calls = [l for l in r["calls"].splitlines() if l]
            probes = [i for i, c in enumerate(calls) if c == "adb: devices"]
            assert len(probes) == 7, (mode, calls)
            assert not [c for c in calls if "shell" in c], (mode, calls)
            # Between consecutive probes only sleeps may appear.
            for i in range(len(probes) - 1):
                gap = calls[probes[i] + 1 : probes[i + 1]]
                assert gap and all(c.startswith("sleep:") for c in gap), (
                    mode, i, calls
                )

    def test_extraction_is_the_complete_shipped_pipeline(self):
        # Lockstep on the COMPLETE structure (not fragments): the body
        # under test must carry every stage of the production loop.
        tmp = Path(tempfile.mkdtemp(prefix="adb-struct-"))
        body = _hotplug_loop_body(tmp / "parser.awk")
        for marker in [
            "attempt=$((attempt + 1))",
            "adb devices",
            "open_tether_settings",
            "uiautomator dump",
            'awk -f "$UI_AWK"',
            "input tap \"$TAP_X\" \"$TAP_Y\"",
            "ip addr show usb0",
            'gave up after $attempt attempts',
        ]:
            assert marker in body, f"shipped pipeline lost {marker!r}"
        assert "svc usb setFunctions" not in body
        assert "+ 28" not in body and "+ 65" not in body

    def test_full_script_is_locked_and_installs_the_parser(self):
        src = _adb_hotplug_script()
        assert "exec 9>/tmp/usb-tether-adb.lock" in src
        assert "flock -n 9 || exit 0" in src
        assert "cat > /usr/lib/usb-tether-ui.awk << 'UI_AWK_EOF'" in src
        assert "cat > /etc/hotplug.d/usb/99-usb-tether-adb << 'HOTPLUG_EOF'" in src
        assert "svc usb setFunctions" not in src
