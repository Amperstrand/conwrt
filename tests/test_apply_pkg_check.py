"""Package phase of `conwrt configure` on an apk unit (OpenWrt 25.12).

#1028: the installed-package check ran `opkg list-installed` only and read
its failure as "every package missing". A 25.12 unit has no opkg, so with
all its use-case packages baked into the image it waited 60 s for internet
it did not need and warned "Package install failed".

The fake unit below answers the package probes the way a real one does,
as measured on a COVR-X1860 A1 on 25.12.6: `command -v apk` finds
/usr/bin/apk, `apk info -e <pkg>` exits 0 and prints the name of an
installed package, exits 1 and prints nothing for one that is not.
"""
from __future__ import annotations

import subprocess
from unittest.mock import MagicMock, patch

from config import ConwrtConfig, UseCaseConfig
from profile import apply as apply_mod

apply_plan = apply_mod.apply_plan
_check_missing_packages = apply_mod._check_missing_packages

# The mesh11sd use case as in the issue: five packages, one to remove.
BAKED = ["mesh11sd", "wpad-mbedtls", "ip-full", "kmod-nft-bridge", "vxlan"]
DROP = "wpad-basic-mbedtls"

MESH_PARAMS = {
    "mesh_id": "pkg-check-test",
    "mesh_key": "not-a-real-mesh-key",
    "ssid": "pkg-check-test",
    "encryption": "3",
    "key": "not-a-real-wifi-key",
    "mesh_band": "2g",
    "portal_channel": "11",
    "portal_detect": "0",
    "country": "NO",
    "fast_roaming": "1",
}


def _run(returncode: int, stdout: str = "", stderr: str = "") -> MagicMock:
    m = MagicMock()
    m.returncode = returncode
    m.stdout = stdout
    m.stderr = stderr
    return m


class FakeUnit:
    """Answers the ssh calls of the package phase.

    manager: what `command -v` finds on the unit ("" = neither apk nor opkg).
    installed: the installed package set.
    apk_rc: exit status `apk info -e` returns for these packages instead of
        0/1 — a broken apk database.
    session_rc: non-zero when the ssh session itself fails (255).
    """

    def __init__(self, manager: str = "apk", installed=(), apk_rc: dict[str, int] | None = None,
                 session_rc: int = 0, opkg_list: str = "") -> None:
        self.manager = manager
        self.installed = set(installed)
        self.apk_rc = apk_rc or {}
        self.session_rc = session_rc
        self.opkg_list = opkg_list
        self.commands: list[str] = []

    def __call__(self, cmd, **kwargs):
        remote = cmd[-1] if isinstance(cmd, list) and cmd else ""
        self.commands.append(remote)
        if self.session_rc:
            return _run(self.session_rc, stderr="ssh: connect to host: no route")
        if remote.startswith("command -v apk"):
            return _run(0, stdout=f"{self.manager}\n" if self.manager else "")
        if remote.startswith("opkg list-installed"):
            # A 25.12 unit has no opkg: ash answers 127.
            return _run(0, stdout=self.opkg_list) if self.manager == "opkg" else _run(127)
        if remote.startswith("for p in ") and "apk info -e" in remote:
            names = remote.split(";", 1)[0].split()[3:]
            out = "".join(
                f"{n}={self.apk_rc.get(n, 0 if n in self.installed else 1)}\n" for n in names
            )
            return _run(0, stdout=out)
        return _run(0)


def _logs(log: MagicMock) -> str:
    return "\n".join(str(c.args[0]) for c in log.call_args_list)


def _mesh_plan():
    from profile import build_plan
    return build_plan(ConwrtConfig(use_cases=[UseCaseConfig(name="mesh11sd", params=MESH_PARAMS)]),
                      mode="post_install")


def _apply(unit: FakeUnit, wait: bool | None = None):
    """apply_plan over `unit`; `wait` patches the internet wait (None leaves it
    to fail fast on its own, which it never should when nothing is missing)."""
    log = MagicMock()
    with patch("profile.apply.subprocess.run", side_effect=unit), \
         patch("profile.apply._scp_install_packages", return_value=True) as scp, \
         patch("profile.apply.time.sleep") as sleep:
        if wait is None:
            ctx = patch("profile.apply._wait_for_internet", side_effect=AssertionError("waited"))
        else:
            ctx = patch("profile.apply._wait_for_internet", return_value=wait)
        with ctx as waited:
            result = apply_plan(_mesh_plan(), ip="192.0.2.10", ssh_key="", log=log)
    return result, log, unit.commands, waited, scp, sleep


# --- the issue -----------------------------------------------------------------

def test_baked_packages_on_an_apk_unit_are_not_missing_and_nothing_waits() -> None:
    """"opkg list-installed" answers 127 and "command -v apk" 0: no warning, no wait."""
    unit = FakeUnit(manager="apk", installed=BAKED)
    result, log, commands, waited, scp, sleep = _apply(unit)

    assert result == "192.0.2.10"
    text = _logs(log)
    assert "already installed" in text, text
    assert "may be broken" not in text, text
    assert "installing" not in text, text
    assert "SCP" not in text, text
    waited.assert_not_called()
    scp.assert_not_called()
    sleep.assert_not_called()
    # nothing opkg-flavoured reaches the unit apart from the PATH lookup
    opkg_cmds = [c for c in commands if "opkg" in c and not c.startswith("command -v apk")]
    assert opkg_cmds == [], opkg_cmds


def test_apk_presence_is_asked_per_package_in_one_round_trip() -> None:
    unit = FakeUnit(installed=["kmod-nft-bridge", "mesh11sd", DROP])
    log = MagicMock()
    with patch("profile.apply.subprocess.run", side_effect=unit) as run:
        missing, to_remove = _check_missing_packages(
            "192.0.2.10", "", log, ["mesh11sd", "wpad-mbedtls", "kmod-nft-bridge"],
            remove=[DROP, "nosuch"], manager="apk",
        )

    assert missing == ["wpad-mbedtls"]
    assert to_remove == [DROP]
    assert run.call_count == 1
    (cmd,), _ = run.call_args
    probe = cmd[-1]
    assert 'apk info -e "$p"' in probe
    for name in ("mesh11sd", "wpad-mbedtls", "kmod-nft-bridge", DROP, "nosuch"):
        assert name in probe.split(";", 1)[0], probe
    assert "opkg" not in probe


def test_nothing_to_ask_sends_nothing() -> None:
    with patch("profile.apply.subprocess.run") as run:
        assert _check_missing_packages("192.0.2.10", "", MagicMock(), [], manager="apk") == ([], [])
    run.assert_not_called()


# --- a failed probe is not an answer --------------------------------------------

def test_failed_apk_probe_is_cannot_check_not_missing() -> None:
    """apk exits 99 for one package (broken database): the check says it
    cannot tell, it does not report the package missing."""
    unit = FakeUnit(installed=BAKED, apk_rc={"wpad-mbedtls": 99})
    log = MagicMock()
    with patch("profile.apply.subprocess.run", side_effect=unit):
        pending = _check_missing_packages("192.0.2.10", "", log, BAKED, manager="apk")

    assert pending is None
    assert "cannot check installed packages" in _logs(log)


def test_unreachable_unit_is_cannot_check_not_missing() -> None:
    for exc in (subprocess.TimeoutExpired("ssh", 15), OSError("ssh: not found")):
        log = MagicMock()
        with patch("profile.apply.subprocess.run", side_effect=exc):
            assert _check_missing_packages("192.0.2.10", "", log, BAKED, manager="apk") is None
            assert _check_missing_packages("192.0.2.10", "", log, BAKED, manager="opkg") is None
        assert "cannot check installed packages" in _logs(log)
    log = MagicMock()
    with patch("profile.apply.subprocess.run", return_value=_run(255, stderr="Connection refused")):
        assert _check_missing_packages("192.0.2.10", "", log, BAKED, manager="apk") is None
        assert _check_missing_packages("192.0.2.10", "", log, BAKED, manager="opkg") is None
    assert "cannot check installed packages" in _logs(log)


def test_incomplete_apk_answer_is_cannot_check_not_missing() -> None:
    """The unit answers for four of five packages (a truncated session): not
    one of them is reported missing."""
    unit = FakeUnit(installed=BAKED)
    answer = unit

    def truncated(cmd, **kwargs):
        r = answer(cmd, **kwargs)
        if "apk info -e" in cmd[-1]:
            r.stdout = "".join(r.stdout.splitlines(True)[1:])
        return r

    log = MagicMock()
    with patch("profile.apply.subprocess.run", side_effect=truncated):
        assert _check_missing_packages("192.0.2.10", "", log, BAKED, manager="apk") is None
    assert "cannot check installed packages" in _logs(log)


def test_unknown_manager_says_so_and_installs_nothing() -> None:
    """Neither apk nor opkg on the PATH: the check says it cannot tell, the
    apply does not wait, does not warn, and still runs the use case."""
    unit = FakeUnit(manager="")
    result, log, commands, waited, scp, sleep = _apply(unit)

    text = _logs(log)
    assert result == "192.0.2.10"
    assert "cannot check installed packages" in text, text
    assert "already installed" not in text, text
    assert "may be broken" not in text, text
    waited.assert_not_called()
    scp.assert_not_called()
    sleep.assert_not_called()
    assert "use case 'mesh11sd': applied" in text, text
    assert [c for c in commands if "apk" in c or "opkg" in c] == [unit.commands[0]]


# --- detection reads only a positive answer --------------------------------------

def test_detect_package_manager_needs_a_positive_answer() -> None:
    cases = {
        "apk\n": "apk",
        "opkg\n": "opkg",
        "apk\nopkg\n": "apk",  # the install script prefers apk too
        "": "",
        "/usr/bin/apk\n": "",  # not the token the probe prints
    }
    for stdout, expected in cases.items():
        with patch("profile.apply.subprocess.run", return_value=_run(0, stdout=stdout)):
            assert apply_mod._detect_package_manager("192.0.2.10", "") == expected, repr(stdout)


def test_detect_package_manager_from_a_failed_session_is_unknown() -> None:
    with patch("profile.apply.subprocess.run", return_value=_run(255)):
        assert apply_mod._detect_package_manager("192.0.2.10", "") == ""
    with patch("profile.apply.subprocess.run", side_effect=subprocess.TimeoutExpired("ssh", 15)):
        assert apply_mod._detect_package_manager("192.0.2.10", "") == ""
    with patch("profile.apply.subprocess.run", side_effect=OSError("ssh: not found")):
        assert apply_mod._detect_package_manager("192.0.2.10", "") == ""


def test_detect_package_manager_asks_both_managers_in_one_call() -> None:
    with patch("profile.apply.subprocess.run", return_value=_run(0, stdout="apk\n")) as run:
        assert apply_mod._detect_package_manager("192.0.2.10", "key") == "apk"
    (cmd,), kwargs = run.call_args
    probe = cmd[-1]
    assert "command -v apk" in probe and "command -v opkg" in probe
    assert probe.rstrip().endswith("true")  # a lookup miss never sets the exit status
    assert "-i" in cmd and "key" in cmd


# --- opkg units keep their check --------------------------------------------------

def test_opkg_unit_keeps_the_list_installed_check() -> None:
    unit = FakeUnit(manager="opkg", opkg_list="sqm-scripts - 1.5.1-1\nluci-app-sqm - 1.5.1-1\n")
    log = MagicMock()
    with patch("profile.apply.subprocess.run", side_effect=unit) as run:
        assert _check_missing_packages(
            "192.0.2.10", "", log, ["sqm-scripts", "luci-app-sqm"], manager="opkg") == ([], [])
        assert _check_missing_packages(
            "192.0.2.10", "", log, ["sqm-scripts", "curl"],
            remove=["luci-app-sqm", "nosuch"], manager="opkg") == (["curl"], ["luci-app-sqm"])

    assert run.call_count == 2
    assert [c.args[0][-1] for c in run.call_args_list] == ["opkg list-installed 2>/dev/null"] * 2


def test_opkg_list_installed_failure_keeps_the_historical_answer() -> None:
    """A completed `opkg list-installed` that fails still means "everything
    missing" — the install script re-checks and self-heals that case."""
    log = MagicMock()
    with patch("profile.apply.subprocess.run", return_value=_run(1)):
        assert _check_missing_packages(
            "192.0.2.10", "", log, ["sqm-scripts"], remove=["nosuch"], manager="opkg") \
            == (["sqm-scripts"], ["nosuch"])
    assert log.call_args_list == []


# --- the SCP fallback is opkg-only --------------------------------------------------

def test_apk_install_failure_does_not_try_the_opkg_only_scp_fallback() -> None:
    unit = FakeUnit(installed=())
    install = unit

    def failing_install(cmd, **kwargs):
        r = install(cmd, **kwargs)
        return _run(1, stderr="apk add: failed") if "apk add" in cmd[-1] else r

    log = MagicMock()
    with patch("profile.apply.subprocess.run", side_effect=failing_install), \
         patch("profile.apply._wait_for_internet", return_value=True), \
         patch("profile.apply._scp_install_packages", return_value=True) as scp:
        apply_plan(_mesh_plan(), ip="192.0.2.10", ssh_key="", log=log)

    scp.assert_not_called()
    text = _logs(log)
    assert "opkg-only" in text, text
    assert "may be broken: mesh11sd" in text, text


def test_apk_offline_does_not_try_the_opkg_only_scp_fallback() -> None:
    unit = FakeUnit(installed=())
    result, log, _, waited, scp, _ = _apply(unit, wait=False)

    assert result == "192.0.2.10"
    waited.assert_called_once()
    scp.assert_not_called()
    assert "opkg-only" in _logs(log)
    assert "may be broken: mesh11sd" in _logs(log)


def test_opkg_offline_still_tries_the_scp_fallback() -> None:
    unit = FakeUnit(manager="opkg")
    result, log, _, waited, scp, _ = _apply(unit, wait=False)

    assert result == "192.0.2.10"
    waited.assert_called_once()
    scp.assert_called_once()
    assert scp.call_args.args[1] == BAKED
    assert "may be broken" not in _logs(log)


# --- a removal that is really installed still runs ----------------------------

def test_installed_removal_target_still_runs_the_package_script() -> None:
    """wpad-basic-mbedtls is on the unit next to the baked packages: that is
    not "nothing to do" — the swap script runs and names the removal."""
    unit = FakeUnit(installed=BAKED + [DROP])
    result, log, commands, waited, scp, _ = _apply(unit, wait=True)

    assert result == "192.0.2.10"
    waited.assert_called_once()
    text = _logs(log)
    assert "already installed" not in text, text
    assert "may be broken" not in text, text
    swap = [c for c in commands if "apk del" in c]
    assert len(swap) == 1, commands
    assert f"apk del {DROP}" in swap[0]
