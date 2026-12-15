"""scripts/conwrt-openwrt-install.sh — ``-O`` on both copies, and the unit's package manager (conwrt#1200).

The script is run against stand-ins for ``ssh``, ``scp``, ``opkg``, ``apk`` and
``python3``, each a link to one recording program on a PATH built for the
test. The ``ssh`` stand-in does what ssh does with a command: it joins the
words after the login and runs them through ``sh -c`` on a second PATH, the
unit's, with stdin passed through. The ``scp`` stand-in copies its local
source into the path named by ``login@unit:/path``. Nothing reaches a
network or a router.

What is held here:

1. both copies carry ``-O`` (and ``-r``): since OpenSSH 9.0 scp speaks SFTP
   by default, and OpenWrt's dropbear has no ``sftp-server``;
2. the package manager is the unit's own: ``apk update`` then ``apk add``
   where ``apk`` exists (OpenWrt 25.x), else ``opkg update`` then
   ``opkg install``, each given exactly the requirements' package lines,
   fed over stdin. In the remote branch the host holds the OTHER manager, or
   none, so a choice made on the host is seen; in the local branch the script
   runs on the unit's PATH;
3. a failed update or install still stops the script before anything is
   copied.

Not caught: how a real ``apk``, ``opkg`` or dropbear answers. Nothing here
was run on a router.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = "conwrt-openwrt-install.sh"
REQUIREMENTS = "openwrt-requirements.txt"
REMOTE = "root@unit.example"
# The one program every stand-in is. It records its argv, then plays its tool.
STAND_IN = r'''
import json, os, shutil, subprocess, sys
from pathlib import Path

name = Path(sys.argv[0]).name
argv = sys.argv[1:]
with open(os.environ["STAND_IN_LOG"], "a") as log:
    log.write(json.dumps([name, *argv]) + "\n")
fail = os.environ.get("STAND_IN_FAIL", "")
if fail and " ".join([name, *argv]).startswith(fail):
    sys.exit(1)
if name == "ssh":
    unit = dict(os.environ, PATH=os.environ["STAND_IN_UNIT_BIN"],
                STAND_IN_LOG=os.environ["STAND_IN_UNIT_LOG"])
    command = " ".join(argv[1:])
    sys.exit(subprocess.run([os.environ["STAND_IN_SH"], "-c", command], env=unit,
                            cwd=os.environ["STAND_IN_CWD"]).returncode)
if name == "scp":
    local, remote = [argument for argument in argv if not argument.startswith("-")]
    login, colon, path = remote.partition(":")
    if not colon or not path.startswith("/"):
        sys.exit(2)
    shutil.copytree(Path(local), Path(path), dirs_exist_ok=True)
'''
# What the unit has, what runs there (apk wherever it exists), and what the host has: the other one, or none.
UNITS = {
    "opkg-unit": (("opkg",), "opkg", ("apk",)),
    "apk-unit": (("apk",), "apk", ("opkg",)),
    "both-on-unit": (("apk", "opkg"), "apk", ()),
}
ADD = {"opkg": "install", "apk": "add"}
TOOLS = ("grep", "dirname", "mkdir")


def _where(tool: str) -> str:
    where = shutil.which(tool)
    assert where, f"{tool} is not on this host's PATH"
    return where


def _path(folder: Path, stand_in: Path, names: tuple[str, ...], tools: tuple[str, ...]) -> None:
    """A closed PATH: ``names`` are links to the stand-in, ``tools`` to the host's own."""
    folder.mkdir()
    for name in names:
        (folder / name).symlink_to(stand_in)
    for tool in tools:
        (folder / tool).symlink_to(_where(tool))


def _packages(text: str) -> list[str]:
    """What the script's ``grep -v '^#' | grep -v '^$'`` hands on, one word each."""
    return [word for line in text.splitlines() if line and not line.startswith("#") for word in line.split()]


PACKAGES = _packages((REPO / "scripts" / REQUIREMENTS).read_text())


def _deploy(tmp_path: Path, target: list[str], unit: tuple[str, ...], host: tuple[str, ...] = (), fail: str = ""):
    """The script, run once against the stand-ins. ``unit`` and ``host`` are the package managers each side has.
    A target with an ``@`` is the remote branch and the script runs on the host's PATH; else on the unit's.
    Returns the run, what ran on each side (``ran["unit"]``, ``ran["host"]``, in order) and the paths used."""
    tree = tmp_path / "tree"
    (tree / "scripts").mkdir(parents=True)
    for name in (SCRIPT, REQUIREMENTS):
        shutil.copy2(REPO / "scripts" / name, tree / "scripts" / name)
    (tree / "scripts" / "conwrt.py").write_text('print("the stand-in list")\n')
    (tree / "models").mkdir()
    (tree / "models" / "stand-in.json").write_text("{}\n")
    installed = tmp_path / "installed"

    stand_in = tmp_path / "stand-in.py"
    stand_in.write_text(f"#!{sys.executable}\n" + STAND_IN)
    stand_in.chmod(0o755)
    logs = {side: tmp_path / f"{side}.log" for side in ("unit", "host")}
    unit_bin = tmp_path / "unit-bin"
    _path(unit_bin, stand_in, (*unit, "python3"), TOOLS)
    env = {
        "PATH": str(unit_bin), "LC_ALL": "C", "STAND_IN_LOG": str(logs["unit"]), "STAND_IN_FAIL": fail,
        "STAND_IN_UNIT_BIN": str(unit_bin), "STAND_IN_UNIT_LOG": str(logs["unit"]),
        "STAND_IN_SH": _where("sh"), "STAND_IN_CWD": str(tmp_path),
    }
    if "@" in target[0]:
        host_bin = tmp_path / "host-bin"
        _path(host_bin, stand_in, ("ssh", "scp", *host), TOOLS[:2])
        env |= {"PATH": str(host_bin), "STAND_IN_LOG": str(logs["host"])}
    run = subprocess.run([_where("sh"), str(tree / "scripts" / SCRIPT), *target], env=env,
                         capture_output=True, text=True)
    ran = {side: [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
           for side, log in logs.items()}
    return SimpleNamespace(run=run, ran=ran, installed=installed, scripts=f"{tree}/scripts")


class TestRemote:
    @pytest.mark.parametrize("unit, used, host", UNITS.values(), ids=UNITS)
    def test_the_unit_installs_with_its_own_manager_and_both_copies_take_o(self, tmp_path, unit, used, host):
        deploy = _deploy(tmp_path, [REMOTE, str(tmp_path / "installed")], unit, host)
        assert deploy.run.returncode == 0, deploy.run.stderr
        installed = deploy.installed

        assert deploy.ran["unit"] == [[used, "update"], [used, ADD[used], *PACKAGES],
                                      ["python3", "conwrt.py", "list"]]
        commands = [call for call in deploy.ran["host"] if call[0] == "ssh"]
        assert [call[:2] for call in commands] == [["ssh", REMOTE]] * 3
        assert commands[1:] == [["ssh", REMOTE, f"mkdir -p {installed}"],
                                ["ssh", REMOTE, f"cd {installed}/scripts && python3 conwrt.py list"]]
        assert [call for call in deploy.ran["host"] if call[0] == "scp"] == [
            ["scp", "-O", "-r", f"{deploy.scripts}/", f"{REMOTE}:{installed}/scripts/"],
            ["scp", "-O", "-r", f"{deploy.scripts}/../models/", f"{REMOTE}:{installed}/models/"],
        ]
        # ssh and scp only, in that order: no package manager ran on the host.
        assert [call[0] for call in deploy.ran["host"]] == ["ssh", "ssh", "scp", "scp", "ssh"]


class TestLocal:
    @pytest.mark.parametrize("unit, used, host", UNITS.values(), ids=UNITS)
    def test_on_the_router_the_manager_is_the_router_s_own(self, tmp_path, unit, used, host):
        deploy = _deploy(tmp_path, ["", str(tmp_path / "tree")], unit, host)
        assert deploy.run.returncode == 0, deploy.run.stderr

        assert deploy.ran["unit"] == [[used, "update"], [used, ADD[used], *PACKAGES],
                                      ["python3", "conwrt.py", "list"]]


@pytest.mark.parametrize("branch", ["remote", "local"])
@pytest.mark.parametrize("sub", ["update", "ADD"], ids=["update-fails", "install-fails"])
@pytest.mark.parametrize("unit, used, host", [UNITS["opkg-unit"], UNITS["apk-unit"]], ids=["opkg-unit", "apk-unit"])
def test_a_failed_update_or_install_stops_before_anything_is_copied(tmp_path, branch, sub, unit, used, host):
    fail = f"{used} {ADD[used] if sub == 'ADD' else sub}"
    target = [REMOTE, str(tmp_path / "installed")] if branch == "remote" else ["", str(tmp_path / "tree")]
    deploy = _deploy(tmp_path, target, unit, host, fail)
    assert deploy.run.returncode != 0, deploy.run.stdout

    done = [[used, "update"]] if sub == "update" else [[used, "update"], [used, ADD[used], *PACKAGES]]
    assert deploy.ran["unit"] == done
    # The remote branch sent the one command and stopped; the local one has no host side.
    assert [call[0] for call in deploy.ran["host"]] == (["ssh"] if branch == "remote" else [])


def test_the_expected_packages_are_the_file_s_own_package_lines():
    """The list every assertion above is built from: comments and blank lines out, one word each, and not empty."""
    assert _packages("# a comment\n\npkg-one  \n   \npkg-two\n") == ["pkg-one", "pkg-two"]
    assert PACKAGES and "python3-base" in PACKAGES, PACKAGES
    assert not any("#" in word for word in PACKAGES), PACKAGES
