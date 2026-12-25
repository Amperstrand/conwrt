"""The ucode compile gate and its pin (roadmap U0.2; ADR-0017 decisions 4 and 5).

``make ucode-gate`` compiles every tracked ``.uc`` file with the interpreter OpenWrt
25.12 release images ship, which ``scripts/ucode-toolchain.sh`` builds from
``scripts/ucode-toolchain.json``. A gate is worth only its red, so:

- the pin is held to what it claims: a ucode package version that composes to the
  string a unit reports, the four floor modules switched on, and the same version
  quoted by the ADR and the AGENTS rule that cite it (moving the pin without them is
  red here);
- what the script does without a toolchain is run for real: its environment lines
  (evaluated, so that a child process sees them) and its refusals;
- with a toolchain present, the gate is run on throwaway repositories: a syntax
  error, a file that is not strict, and an import the floor does not have must each
  fail it, by file name, and a well-formed file must pass it.

The last group is skipped when the toolchain has not been built; in CI the ``ucode``
workflow builds it first.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from datetime import date
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "ucode-toolchain.sh"
PINS = REPO / "scripts" / "ucode-toolchain.json"
TOOLCHAIN_DIR = Path(os.environ.get("CONWRT_UCODE_TOOLCHAIN_DIR") or Path.home() / ".cache/conwrt-ucode-toolchain")
FLOOR_MODULES = ("fs", "ubus", "uci", "uloop")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")


@pytest.fixture(scope="module")
def pins() -> dict:
    return json.loads(PINS.read_text())


# --- the pin -------------------------------------------------------------------------


def test_pin_file_is_well_formed(pins: dict) -> None:
    order = pins["build_order"]
    components = pins["components"]
    assert set(order) == set(components), "build_order and components name different sets"
    for name in order:
        component = components[name]
        assert COMMIT.match(component["pkg_source_version"]), name
        date.fromisoformat(component["pkg_source_date"])
        assert SHA256.match(component["pkg_mirror_hash"]), name
        assert component["url"].startswith("https://"), name
        for dependency in component.get("depends", []):
            assert dependency in order, f"{name} depends on {dependency}, which is not built"
            assert order.index(dependency) < order.index(name), f"{name} is built before {dependency}"


def test_the_pinned_version_is_the_string_a_unit_reports(pins: dict) -> None:
    """`apk list` on a unit prints <date with dots>~<first 8 of the commit>-r<release>; the
    pin carries those three fields, so its `floor.package_version` must compose to it."""
    ucode = pins["components"]["ucode"]
    composed = "{}~{}-r{}".format(
        ucode["pkg_source_date"].replace("-", "."), ucode["pkg_source_version"][:8], ucode["pkg_release"]
    )
    assert pins["floor"]["package_version"] == composed


def test_the_floor_modules_are_built(pins: dict) -> None:
    options = pins["components"]["ucode"]["cmake"]
    for module in FLOOR_MODULES:
        assert options.get(f"{module.upper()}_SUPPORT") == "ON", f"ucode-mod-{module} is the floor and is not built"


def test_the_adr_and_the_agents_rule_quote_the_pinned_version(pins: dict) -> None:
    """ADR-0017 decision 4 names the floor by its version and commit; the AGENTS.md rule
    by the full package string a unit reports. Moving the pin without them is red here."""
    package_version = pins["floor"]["package_version"]
    adr = (REPO / "docs" / "adr" / "ADR-0017-ucode-on-device-layer.md").read_text()
    agents = (REPO / "AGENTS.md").read_text()
    date_and_commit = package_version.rsplit("-r", 1)[0]
    assert f"`{date_and_commit}`" in adr, "ADR-0017 does not quote the pinned floor version"
    assert f"`ucode-{package_version}`" in agents, "the AGENTS.md rule does not quote the pinned floor version"


# --- the script, no toolchain needed --------------------------------------------------


def run_script(
    args: list[str], cwd: Path = REPO, toolchain: Path | None = None, script: Path = SCRIPT
) -> subprocess.CompletedProcess[str]:
    """Run a copy of the script: it takes the repository from ITS OWN location, not from
    the working directory, which is what lets a throwaway copy gate a throwaway tree."""
    env = dict(os.environ)
    if toolchain is not None:
        env["CONWRT_UCODE_TOOLCHAIN_DIR"] = str(toolchain)
    return subprocess.run([str(script), *args], cwd=cwd, env=env, capture_output=True, text=True, check=False)


def throwaway_repo(tmp_path: Path, pins_text: str, files: dict[str, str]) -> Path:
    """A one-commit repository with the script and a pin file of its own, so REPO_ROOT
    resolves to it and the gate looks at its .uc files."""
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    shutil.copy2(SCRIPT, repo / "scripts" / SCRIPT.name)
    (repo / "scripts" / PINS.name).write_text(pins_text)
    paths = ["scripts"]
    for name, body in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
        paths.append(name)
    # Staging is enough: the gate enumerates `git ls-files`, which reads the index.
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "add", "--", *paths], cwd=repo, check=True)
    return repo


def in_repo(repo: Path) -> dict:
    """Keyword arguments for run_script that target the throwaway repository."""
    return {"cwd": repo, "script": repo / "scripts" / SCRIPT.name}


def test_env_prints_three_lines_that_reach_a_child_process(tmp_path: Path) -> None:
    toolchain = tmp_path / "toolchain"
    result = run_script(["env"], toolchain=toolchain)
    prefix = toolchain / "prefix"
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        f"export UCODE={prefix}/bin/ucode",
        f"export LD_LIBRARY_PATH={prefix}/lib",
        f"export UCODE_MODULE_PATH={prefix}/lib/ucode",
    ]
    # The contract is `eval "$(scripts/ucode-toolchain.sh env)"`. A NAME=value line does
    # not export unless the variable already was; these lines do.
    child = subprocess.run(
        [
            "bash",
            "-c",
            'eval "$("$1" env)"; sh -c \'printf "%s|%s|%s" "$UCODE" "$LD_LIBRARY_PATH" "$UCODE_MODULE_PATH"\'',
            "bash",
            str(SCRIPT),
        ],
        env=dict(os.environ, CONWRT_UCODE_TOOLCHAIN_DIR=str(toolchain)),
        capture_output=True,
        text=True,
        check=False,
    )
    assert child.returncode == 0, child.stderr
    assert child.stdout == f"{prefix}/bin/ucode|{prefix}/lib|{prefix}/lib/ucode"


@pytest.mark.parametrize("toolchain", ["with space", "meta$(id)", "quote'"], ids=["space", "metacharacter", "quote"])
def test_a_toolchain_directory_the_env_lines_could_not_carry_is_refused(tmp_path: Path, toolchain: str) -> None:
    """The lines are eval'd and pasted into env files: a path that would break either is
    refused up front, not printed and discovered on the device."""
    result = run_script(["env"], toolchain=tmp_path / toolchain)
    assert result.returncode == 2
    assert "the environment lines must survive eval" in result.stderr
    assert result.stdout == ""


@pytest.mark.parametrize("args", [[], ["bogus"]], ids=["no-arguments", "unknown-subcommand"])
def test_usage_is_exit_2(args: list[str]) -> None:
    result = run_script(args)
    assert result.returncode == 2
    assert "build   build and install" in result.stderr  # the usage text, from the header


def _pin(build_order: list[str], **depends: list[str]) -> str:
    """A pin file with this build order; a component named in `depends` depends on that list."""
    return json.dumps(
        {
            "build_order": build_order,
            "components": {
                name: {
                    "url": "https://example.invalid",
                    "pkg_source_version": "0" * 40,
                    "depends": depends.get(name, []),
                }
                for name in build_order
            },
        }
    )


BROKEN_PINS = [
    ("not-json", "{not json", "cannot read pin file"),
    ("dependency-outside-build-order", _pin(["ucode"], ucode=["libubox"]), "which is outside build_order"),
    ("dependency-built-after", _pin(["ucode", "libubox"], ucode=["libubox"]), "is built before its dependency"),
    ("no-components", json.dumps({"build_order": [], "components": {}}), "lists no components"),
]


@pytest.mark.parametrize("label, pins_text, expected", BROKEN_PINS, ids=[case[0] for case in BROKEN_PINS])
def test_a_pin_file_that_does_not_hold_together_is_refused_before_anything_is_built(
    tmp_path: Path, label: str, pins_text: str, expected: str
) -> None:
    """Refused by read_pins, which needs python3 only: before the build tools are looked
    for and before the network is touched."""
    repo = throwaway_repo(tmp_path, pins_text, {})
    for subcommand in ("build", "gate"):
        result = run_script([subcommand], toolchain=tmp_path / "tc", **in_repo(repo))
        assert result.returncode == 2, (subcommand, result.stdout, result.stderr)
        assert expected in result.stderr, (subcommand, result.stderr)
        # It was the throwaway's pin file that was read, not this repository's.
        assert str(repo / "scripts" / PINS.name) in result.stderr, result.stderr
        assert not (tmp_path / "tc").exists(), f"{subcommand} wrote a toolchain directory"


def test_a_gate_with_nothing_to_compile_refuses(tmp_path: Path) -> None:
    """An empty gate is not a pass, and it is refused before anything is built."""
    repo = throwaway_repo(tmp_path, PINS.read_text(), {})
    result = run_script(["gate"], toolchain=tmp_path / "tc", **in_repo(repo))
    assert result.returncode == 2, (result.stdout, result.stderr)
    assert "no tracked *.uc file" in result.stderr
    assert not (tmp_path / "tc").exists()


# --- the gate, with the toolchain ------------------------------------------------------

BUILT = (TOOLCHAIN_DIR / "stamps" / "ucode").is_file() and (TOOLCHAIN_DIR / "prefix" / "bin" / "ucode").is_file()
requires_toolchain = pytest.mark.skipif(
    not BUILT, reason="the pinned toolchain is not built: scripts/ucode-toolchain.sh build"
)


@requires_toolchain
def test_the_real_tree_passes_the_gate() -> None:
    """What `make ucode-gate` runs. On success nothing is printed on stdout."""
    result = run_script(["gate"])
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout == ""
    assert "tracked .uc files compile on ucode" in result.stderr


@requires_toolchain
def test_a_well_formed_file_passes(tmp_path: Path) -> None:
    """The positive control for the three below: the throwaway repository itself is sound."""
    repo = throwaway_repo(tmp_path, PINS.read_text(), {"good.uc": "'use strict';\nprint(\"ok\\n\");\n"})
    result = run_script(["gate"], **in_repo(repo))
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout == ""
    assert "1/1 tracked .uc files compile" in result.stderr, result.stderr  # the throwaway's one file, not this tree's


FILES_THE_FLOOR_CANNOT_RUN = [
    ("syntax-error", "'use strict';\nlet = ;\n", "Syntax error"),
    ("not-strict", "let x = 1;\nlet x = 2;\n", "redeclared"),  # compiles unless the gate compiles it strict
    (
        "import-beyond-the-floor",
        "'use strict';\nimport * as d from 'debug';\n",
        "Unable to resolve path for module",
    ),
]


@requires_toolchain
@pytest.mark.parametrize(
    "label, body, expected", FILES_THE_FLOOR_CANNOT_RUN, ids=[case[0] for case in FILES_THE_FLOOR_CANNOT_RUN]
)
def test_the_gate_fails_a_file_the_floor_cannot_run_by_name(
    tmp_path: Path, label: str, body: str, expected: str
) -> None:
    repo = throwaway_repo(tmp_path, PINS.read_text(), {f"{label}.uc": body})
    result = run_script(["gate"], **in_repo(repo))
    assert result.returncode == 1, result.stdout + result.stderr
    assert f"FAIL {label}.uc (exit 255)" in result.stdout, result.stdout
    assert expected in result.stdout, result.stdout
    assert "0/1 tracked .uc files compile" in result.stderr, result.stderr
