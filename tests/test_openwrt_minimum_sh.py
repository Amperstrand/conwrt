"""The shell copy of the minimum supported OpenWrt release.

The rule exists four times on purpose — Python (`profile.target`), Rust
(`conwrt-core`, `conwrt-image`) and, for the three standalone flash recipes,
`scripts/lib/openwrt-minimum.sh` — because no shell can import Python. This
module holds the shell copy to the Python one, case for case, and to the same
goldens; `tests/test_version_pins_minimum.py` holds the others. The three
recipes source the library and call it before they download anything.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from profile.target import ALLOW_UNSUPPORTED_OPENWRT_ENV, release_standing, unsupported_release_refusal, unsupported_release_warning

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / "scripts" / "lib" / "openwrt-minimum.sh"
PARITY = ROOT / "tests" / "fixtures" / "parity"

RECIPES = [
    "recipes/linksys-whw03/flash-openwrt.sh",
    "recipes/linksys-mx4200/flash-openwrt.sh",
    "recipes/asus/lyra-map-ac2200/flash-openwrt.sh",
]

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


def _bash(script: str, version: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    with patch.dict(os.environ, env or {}, clear=False):
        os.environ.pop(ALLOW_UNSUPPORTED_OPENWRT_ENV, None)
        os.environ.update(env or {})
        return subprocess.run(
            ["bash", "-c", f'. "{LIB}"; {script} "$1"', "sh", version],
            capture_output=True, text=True, timeout=20, check=False)


CASES = ["25.12.7", "25.12.8", "25.12.10", "25.13.0", "26", "26.1.0", "25", "25.12", " 25.12.7 ",
         "25.12.6", "25.12.0", "25.11.9", "24.10.8", "24.10.2", "24.10", "24", "23.05.5", "24.10-SNAPSHOT",
         "snapshot", "SNAPSHOT", "25.12.7-rc1", "25.12-SNAPSHOT", "r28739-d6b9", "", "25.", "1..2", "08.12.7",
         # a component is a u32 on every side
         "4294967295.0.0", "4294967296.12.7", "0000000025.12.7", "0004294967296.12.7"]


@pytest.mark.parametrize("version", CASES)
def test_the_shell_copy_stands_where_the_python_one_does(version):
    out = _bash("conwrt_openwrt_standing", version)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == release_standing(version), (version, out.stdout, release_standing(version))


def _golden(name: str) -> str:
    return (PARITY / name).read_text().rstrip("\n")


def test_the_shell_refusal_is_the_shared_golden():
    out = _bash("conwrt_require_supported_openwrt", "24.10.2")
    assert out.returncode == 1
    assert out.stderr.rstrip("\n") == _golden("unsupported_openwrt_24.10.2.txt")
    out = _bash("conwrt_require_supported_openwrt", "snapshot")
    assert out.returncode == 1
    assert out.stderr.rstrip("\n") == _golden("unsupported_openwrt_snapshot.txt")


def test_the_shell_override_warns_the_shared_golden_and_only_for_exactly_one():
    env = {ALLOW_UNSUPPORTED_OPENWRT_ENV: "1"}
    out = _bash("conwrt_require_supported_openwrt", "24.10.2", env)
    assert out.returncode == 0, out.stderr
    assert out.stderr.rstrip("\n") == "WARNING: " + _golden("unsupported_openwrt_override_24.10.2.txt")
    for value in ("", "0", "true", "yes", " 1"):
        assert _bash("conwrt_require_supported_openwrt", "24.10.2", {ALLOW_UNSUPPORTED_OPENWRT_ENV: value}).returncode == 1, value
    # a supported release says nothing, override or not
    for env in ({}, {ALLOW_UNSUPPORTED_OPENWRT_ENV: "1"}):
        out = _bash("conwrt_require_supported_openwrt", "25.12.7", env)
        assert out.returncode == 0 and out.stderr == "" and out.stdout == "", (env, out)


def test_the_shell_literal_is_the_one():
    text = LIB.read_text()
    assert re.search(r'^CONWRT_MIN_SUPPORTED_OPENWRT="([^"]+)"', text, re.M).group(1) == "25.12.7"
    assert f'CONWRT_ALLOW_UNSUPPORTED_OPENWRT_ENV="{ALLOW_UNSUPPORTED_OPENWRT_ENV}"' in text
    # and it says, where the rule lives, that it is one of four copies
    for path in ("docs/version-pins-ssot.md", "scripts/profile/target.py", "crates/conwrt-core"):
        assert path in text


def test_the_shell_refusal_and_the_python_one_say_the_same_thing():
    for version in ("25.12.6", "24.10.8", "24", "25.12.0-rc1", "SNAPSHOT"):
        refused = _bash("conwrt_require_supported_openwrt", version)
        assert refused.returncode == 1
        assert refused.stderr.rstrip("\n") == unsupported_release_refusal(version), version
        warned = _bash("conwrt_require_supported_openwrt", version, {ALLOW_UNSUPPORTED_OPENWRT_ENV: "1"})
        assert warned.stderr.rstrip("\n") == f"WARNING: {unsupported_release_warning(version)}", version


@pytest.mark.parametrize("recipe", RECIPES)
def test_every_flash_recipe_gates_its_version_before_it_downloads_anything(recipe):
    """The recipes take an explicit `--version` (or positional) release: an
    old one is refused through the same rule — the override proceeds."""
    text = (ROOT / recipe).read_text()
    assert "openwrt-minimum.sh" in text, recipe
    gate = text.index('conwrt_require_supported_openwrt "$OPENWRT_VERSION" || exit 1')
    first_download = min(i for i, line in enumerate(text.splitlines())
                         if not line.lstrip().startswith("#") and ("curl " in line or "wget " in line))
    assert gate < sum(len(line) + 1 for line in text.splitlines()[:first_download]), \
        "the gate comes before the first download"
    assert 'conwrt_require_supported_openwrt "$OPENWRT_VERSION" || exit 1' in text, recipe


@pytest.mark.parametrize("recipe", RECIPES)
def test_a_recipe_refuses_an_old_version_and_runs_nothing(recipe, tmp_path):
    script = ROOT / recipe
    old = {"recipes/linksys-whw03/flash-openwrt.sh": ["192.168.1.1", "24.10.6"],
           "recipes/linksys-mx4200/flash-openwrt.sh": ["--pin", "12345", "--version", "24.10.0"],
           "recipes/asus/lyra-map-ac2200/flash-openwrt.sh": ["--openwrt-version", "24.10.4"]}[recipe]
    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop(ALLOW_UNSUPPORTED_OPENWRT_ENV, None)
        out = subprocess.run(["bash", str(script), *old], capture_output=True, text=True,
                             timeout=30, check=False, cwd=tmp_path)
    assert out.returncode == 1, (recipe, out.stdout, out.stderr)
    version = old[-1]
    assert out.stderr.rstrip("\n").endswith(unsupported_release_refusal(version)), (recipe, out.stderr)
    assert out.stdout == "", (recipe, out.stdout)
