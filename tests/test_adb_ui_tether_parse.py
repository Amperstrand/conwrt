"""Behavioral tests for the ADB UI-automation parser (shipped awk program).

The hotplug script in use_cases/usb_tether.py installs a POSIX/BusyBox awk
parser at /usr/lib/usb-tether-ui.awk and feeds it a fresh uiautomator XML
dump. These tests extract that exact awk program from the shipped hotplug
script and run it against fixture dumps, asserting the computed tap point
is the center of the real switch bounds and that the parser refuses missing
or ambiguous rows instead of guessing coordinates.

There are no layout-offset constants: the tap is derived solely from the
matched switch node's bounds (Pixel 10 fixture switch is [940,678][1020,726]
-> center 980 702).
"""
from __future__ import annotations

import subprocess
from pathlib import Path

from use_cases.usb_tether import _adb_hotplug_script

FIXTURES = Path(__file__).parent / "fixtures"


def _shipped_awk() -> str:
    """Extract the exact awk parser installed by the shipped hotplug script."""
    src = _adb_hotplug_script()
    opener = "cat > /usr/lib/usb-tether-ui.awk << 'UI_AWK_EOF'\n"
    try:
        start = src.index(opener) + len(opener)
        end = src.index("\nUI_AWK_EOF", start)
    except ValueError as e:
        raise AssertionError(
            f"shipped hotplug script lost its UI parser heredoc: {e}"
        ) from e
    return src[start:end] + "\n"


def _run_parser(dump: str, tmp_path: Path) -> subprocess.CompletedProcess:
    awk_file = tmp_path / "usb-tether-ui.awk"
    awk_file.write_text(_shipped_awk())
    return subprocess.run(
        ["awk", "-f", str(awk_file)],
        input=dump,
        capture_output=True,
        text=True,
        timeout=10,
    )


def _fixture() -> str:
    return (FIXTURES / "ui_dump_tether_settings.xml").read_text()


class TestUsbTetherSwitchParsing:
    def test_tether_settings_dump_taps_the_usb_switch_center(self, tmp_path):
        # USB switch bounds [940,678][1020,726] -> center (980, 702).
        # The Bluetooth switch decoy at y=533..581 must not match.
        proc = _run_parser(_fixture(), tmp_path)
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip() == "TAP 980 702 usb=false"
        assert proc.stderr == ""

    def test_checked_switch_reports_already_without_a_tap(self, tmp_path):
        dump = _fixture().replace(
            'checked="false" bounds="[940,678][1020,726]"',
            'checked="true" bounds="[940,678][1020,726]"',
        )
        proc = _run_parser(dump, tmp_path)
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip() == "ALREADY usb=true"

    def test_minified_single_line_xml_parses_identically(self, tmp_path):
        dump = "".join(line.strip() for line in _fixture().splitlines())
        proc = _run_parser(dump, tmp_path)
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip() == "TAP 980 702 usb=false"

    def test_title_case_and_spacing_are_normalized(self, tmp_path):
        dump = _fixture().replace(
            'text="USB tethering"',
            'text="USB   Tethering"',
        )
        proc = _run_parser(dump, tmp_path)
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip() == "TAP 980 702 usb=false"

    def test_dump_without_usb_row_refuses(self, tmp_path):
        dump = _fixture().replace('text="USB tethering"', 'text="USB charging"')
        proc = _run_parser(dump, tmp_path)
        assert proc.returncode == 3
        assert proc.stdout == ""
        assert "not found" in proc.stderr

    def test_misaligned_switch_is_not_tapped(self, tmp_path):
        # Title row remains at y=650..700, but the switch moved far below it
        # (center 900, diff > 60). Must refuse rather than tap a wrong control.
        dump = _fixture().replace(
            'bounds="[940,678][1020,726]"',
            'bounds="[940,874][1020,926]"',
        )
        proc = _run_parser(dump, tmp_path)
        assert proc.returncode == 3
        assert proc.stdout == ""
        assert "not found" in proc.stderr

    def test_ambiguous_two_switches_on_the_row_refuses(self, tmp_path):
        dump = _fixture().replace(
            '      </node>\n    </node>\n  </node>',
            '        <node index="2" text="" resource-id="android:id/switch_widget" '
            'class="android.widget.Switch" content-desc="" checkable="true" '
            'checked="false" bounds="[940,678][1020,726]"/>\n'
            '      </node>\n    </node>\n  </node>',
        )
        proc = _run_parser(dump, tmp_path)
        assert proc.returncode == 3
        assert proc.stdout == ""
        assert "expected 1 matching switch" in proc.stderr

    def test_switch_without_checked_state_refuses(self, tmp_path):
        dump = _fixture().replace(
            'checked="false" bounds="[940,678][1020,726]"',
            'bounds="[940,678][1020,726]"',
        )
        proc = _run_parser(dump, tmp_path)
        assert proc.returncode == 3
        assert proc.stdout == ""
        assert "no checked state" in proc.stderr

    def test_garbage_or_missing_hierarchy_exits_2(self, tmp_path):
        proc = _run_parser("not xml at all", tmp_path)
        assert proc.returncode == 2
        assert proc.stdout == ""
        assert "no hierarchy" in proc.stderr


def test_shipped_awk_has_no_layout_offset_guesses():
    src = _adb_hotplug_script()
    assert "+ 28" not in src
    assert "+ 65" not in src
    assert "svc usb setFunctions" not in src
    assert "USB_ROW" not in src
    assert "SWITCH_CENTER" not in src
