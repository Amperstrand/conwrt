"""The ucode compile gate and its pin (roadmap U0.2; ADR-0017 decisions 4 and 5).

``make ucode-gate`` compiles every tracked ``.uc`` file with the interpreter OpenWrt
25.12.7 ships — the minimum supported release — which ``scripts/ucode-toolchain.sh``
builds from ``scripts/ucode-toolchain.json``. A gate is worth only its red, so:

- the pin is held to its own rule: the pinned interpreter IS the interpreter of the
  minimum supported release (``interpreter_by_release[min_supported_release]``), every
  release in that map composes to the string a unit reports, the gate builds exactly the
  floor's modules, and the ADR and the AGENTS rule quote the pinned version (moving the
  pin without them is red here);
- a pin file that does not hold together is refused before anything is built, by name;
- what the script does without a toolchain is run for real: its environment lines
  (evaluated, so that a child process sees them) and its refusals;
- with a toolchain present, the gate is run for real: on this tree, on throwaway
  repositories (a syntax error, a file that is not strict, and an import the floor does
  not have must each fail it, by file name), and on a copy of the toolchain whose
  interpreter is not the pinned build — the gate must go RED, and say which build it
  met — or whose stamp does not match the pin — which must be rebuilt, not trusted.

The last group is skipped when the toolchain has not been built; in CI the ``ucode``
workflow builds it first.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from datetime import date
from pathlib import Path

import pytest

from ucode_interpreter import toolchain_dir

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "ucode-toolchain.sh"
PINS = REPO / "scripts" / "ucode-toolchain.json"
TOOLCHAIN_DIR = toolchain_dir()
FLOOR_MODULES = ("fs", "ubus", "uci", "uloop")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
# The modules package/utils/ucode/Makefile defines, one UcodeModule row each
# (v25.12.7). The pin must take a position on every one of them: the interpreter's own
# default is ON for most, so a module the pin does not name would be built by accident.
RELEASE_MODULES = (
    "debug",
    "digest",
    "fs",
    "io",
    "log",
    "math",
    "nl80211",
    "resolv",
    "rtnl",
    "socket",
    "struct",
    "ubus",
    "uci",
    "uloop",
    "zlib",
)


@pytest.fixture(scope="module")
def pins() -> dict:
    return json.loads(PINS.read_text())


def package_version(entry: dict) -> str:
    """What `apk list` prints on a unit: <date with dots>~<first 8 of the commit>-r<release>."""
    return "{}~{}-r{}".format(entry["date"].replace("-", "."), entry["commit"][:8], entry["release"])


# --- the pin -------------------------------------------------------------------------


def test_the_pin_file_is_well_formed(pins: dict) -> None:
    order = pins["build_order"]
    components = pins["components"]
    assert set(order) == set(components), "build_order and components name different sets"
    for name in order:
        component = components[name]
        assert COMMIT.match(component["pkg_source_version"]), name
        date.fromisoformat(component["pkg_source_date"])
        assert SHA256.match(component["pkg_mirror_hash"]), f"{name}: pkg_mirror_hash is not a sha256"
        assert component["url"].startswith("https://"), name
        for dependency in component.get("depends", []):
            assert dependency in order, f"{name} depends on {dependency}, which is not built"
            assert order.index(dependency) < order.index(name), f"{name} is built before {dependency}"


def test_the_pin_is_the_interpreter_of_the_minimum_supported_release(pins: dict) -> None:
    """The rule (owner ruling 2026-12-25): the floor is the interpreter shipped by the
    MINIMUM supported release. A newer point release does not move it; it moves only when
    the minimum supported release moves, and that is an owner call."""
    minimum = pins["min_supported_release"]
    shipped = pins["interpreter_by_release"][minimum]
    pinned = pins["components"]["ucode"]
    assert pinned["pkg_source_version"] == shipped["commit"]
    assert pinned["pkg_source_date"] == shipped["date"]
    assert str(pinned["pkg_release"]) == str(shipped["release"])
    assert shipped["package_version"] == package_version(shipped)


def test_every_release_in_the_map_composes_and_no_older_one_is_newer(pins: dict) -> None:
    by_release = pins["interpreter_by_release"]
    minimum = pins["min_supported_release"]
    for release, entry in by_release.items():
        assert COMMIT.match(entry["commit"]), release
        date.fromisoformat(entry["date"])
        assert str(entry["release"]).isdigit(), release
        assert entry["package_version"] == package_version(entry), release
    floor_date = date.fromisoformat(by_release[minimum]["date"])
    older = [r for r in by_release if _point(r) < _point(minimum)]
    assert older, "the map lists no release below the minimum: it is there to show the floor's place"
    for release in older:
        assert date.fromisoformat(by_release[release]["date"]) <= floor_date, (
            f"{release} ships an interpreter newer than the minimum supported release {minimum}"
        )


def _point(release: str) -> tuple[int, ...]:
    return tuple(int(part) for part in release.split("."))


def test_the_gate_builds_exactly_the_floor_modules(pins: dict) -> None:
    """The gate must resolve what a unit can resolve and nothing more. `struct` and
    `math` were built for it before 2026-12-25, so a `.uc` file importing them passed a
    gate that claims to catch imports the floor cannot load."""
    options = pins["components"]["ucode"]["cmake"]
    on = {
        flag[: -len("_SUPPORT")].lower()
        for flag, value in options.items()
        if flag.endswith("_SUPPORT") and value == "ON"
    }
    assert on == set(pins["floor"]["modules"]) | set(pins["gate_extra_modules"]), (
        f"the gate builds {sorted(on)}; floor.modules plus gate_extra_modules is "
        f"{sorted(set(pins['floor']['modules']) | set(pins['gate_extra_modules']))}"
    )
    for module in FLOOR_MODULES:
        assert module in pins["floor"]["modules"], f"ucode-mod-{module} is the floor and the pin does not list it"
    named = {flag[: -len("_SUPPORT")].lower() for flag in options if flag.endswith("_SUPPORT")}
    assert named == set(RELEASE_MODULES), (
        f"the pin takes no position on {sorted(set(RELEASE_MODULES) - named)} "
        f"(or names modules the release Makefile does not: {sorted(named - set(RELEASE_MODULES))})"
    )
    for module in named - on:
        assert options[f"{module.upper()}_SUPPORT"] == "OFF", f"{module} is neither floor nor gate_extra, and not OFF"


def test_the_adr_and_the_agents_rule_quote_the_pinned_version(pins: dict) -> None:
    """ADR-0017 decision 4 names the floor by its version, date and commit; the AGENTS.md
    rule by the full package string a unit reports. Moving the pin without them is red."""
    minimum = pins["min_supported_release"]
    shipped = pins["interpreter_by_release"][minimum]
    package_version_ = shipped["package_version"]
    adr = (REPO / "docs" / "adr" / "ADR-0017-ucode-on-device-layer.md").read_text()
    agents = (REPO / "AGENTS.md").read_text()
    assert f"`{package_version_.rsplit('-r', 1)[0]}`" in adr, "ADR-0017 does not quote the pinned floor version"
    assert f"`ucode-{package_version_}`" in agents, "the AGENTS.md rule does not quote the pinned floor version"
    for text, where in ((adr, "ADR-0017"), (agents, "the AGENTS.md rule")):
        assert minimum in text, f"{where} does not name the minimum supported release {minimum}"


# --- the script, no toolchain needed --------------------------------------------------


def run_script(
    args: list[str], cwd: Path = REPO, toolchain: Path | None = None, script: Path = SCRIPT, env: dict | None = None
) -> subprocess.CompletedProcess[str]:
    """Run a copy of the script: it takes the repository from ITS OWN location, not from
    the working directory, which is what lets a throwaway copy gate a throwaway tree."""
    environment = dict(os.environ)
    if toolchain is not None:
        environment["CONWRT_UCODE_TOOLCHAIN_DIR"] = str(toolchain)
    environment.update(env or {})
    return subprocess.run([str(script), *args], cwd=cwd, env=environment, capture_output=True, text=True, check=False)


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


FAKE_ENTRY = {"date": "2000-01-01", "commit": "a" * 40, "release": "1", "package_version": "2000.01.01~aaaaaaaa-r1"}


def _pin(build_order: list[str], **depends: list[str]) -> str:
    """A pin file with this build order that holds together in every other respect; a
    component named in `depends` depends on that list."""
    return json.dumps(
        {
            "min_supported_release": "9.9.9",
            "interpreter_by_release": {"9.9.9": FAKE_ENTRY},
            "floor": {"modules": [], "evidence": []},
            "gate_extra_modules": [],
            "gate_fingerprints": {"compiles_at_the_floor": "'use strict';\n", "newer_than_the_floor": "// nothing\n"},
            "build_order": build_order,
            "components": {
                name: {
                    "url": "https://example.invalid",
                    "pkg_source_date": FAKE_ENTRY["date"],
                    "pkg_source_version": FAKE_ENTRY["commit"],
                    "pkg_mirror_hash": "b" * 64,
                    "pkg_release": "1",
                    "depends": depends.get(name, []),
                }
                for name in build_order
            },
        }
    )


def _real_pin(**change) -> str:
    """This repository's pin file with the given top-level keys replaced."""
    doc = json.loads(PINS.read_text())
    doc.update(change)
    return json.dumps(doc)


def _real_pin_ucode(**change) -> str:
    doc = json.loads(PINS.read_text())
    doc["components"]["ucode"].update(change)
    return json.dumps(doc)


def _pin_with_broken_ucode(**change) -> str:
    doc = json.loads(_pin(["ucode"], ucode=[]))
    doc["components"]["ucode"].update(change)
    return json.dumps(doc)


_short_commit = dict(FAKE_ENTRY, commit="a" * 39, package_version="2000.01.01~aaaaaaaa-r1")

BROKEN_PINS = [
    ("not-json", "{not json", "cannot read pin file"),
    ("dependency-outside-build-order", _pin(["ucode"], ucode=["libubox"]), "which is outside build_order"),
    ("dependency-built-after", _pin(["ucode", "libubox"], ucode=["libubox"]), "is built before its dependency"),
    ("no-components", json.dumps({"build_order": [], "components": {}}), "lists no components"),
    (
        "pin-is-not-the-interpreter-of-the-minimum-release",
        _pin_with_broken_ucode(pkg_source_version="c" * 40),
        "the floor is the interpreter of the minimum supported release",
    ),
    (
        "minimum-release-not-in-the-map",
        _pin(["ucode"], ucode=[]).replace('"9.9.9"', '"8.8.8"', 1),
        "is not in interpreter_by_release",
    ),
    (
        "a-map-entry-that-does-not-compose",
        _pin(["ucode"], ucode=[]).replace("2000.01.01~aaaaaaaa-r1", "2000.01.01~aaaaaaaa-r2"),
        "does not compose",
    ),
    ("a-39-character-commit", _pin_with_broken_ucode(pkg_source_version="a" * 39), "is not a full commit id"),
    (
        "a-mirror-hash-that-is-not-a-sha256",
        _pin_with_broken_ucode(pkg_mirror_hash="b" * 39),
        "pkg_mirror_hash is not a sha256",
    ),
    (
        "a-module-switched-on-but-not-listed",
        _real_pin_ucode(cmake={**json.loads(PINS.read_text())["components"]["ucode"]["cmake"], "MATH_SUPPORT": "ON"}),
        "a module is switched on without being listed",
    ),
    ("a-module-listed-but-not-switched-on", _real_pin(gate_extra_modules=["math"]), "without being switched on"),
    (
        "no-fingerprint",
        _real_pin(gate_fingerprints={"compiles_at_the_floor": "", "newer_than_the_floor": "// x\n"}),
        "gate_fingerprints.compiles_at_the_floor",
    ),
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


def test_env_prints_two_lines_that_reach_a_child_process(tmp_path: Path) -> None:
    """Two lines, not three: there is no environment variable for the module search
    path. `UCODE_MODULE_PATH`, which the script used to export, is not read by any ucode
    (test_ucode_module_path_is_not_an_environment_variable proves it), so exporting it
    was a control that controlled nothing."""
    toolchain = tmp_path / "toolchain"
    result = run_script(["env"], toolchain=toolchain)
    prefix = toolchain / "prefix"
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        f"export UCODE={prefix}/bin/ucode",
        f"export LD_LIBRARY_PATH={prefix}/lib",
    ]
    # The contract is `eval "$(scripts/ucode-toolchain.sh env)"`. A NAME=value line does
    # not export unless the variable already was; these lines do.
    child = subprocess.run(
        [
            "bash",
            "-c",
            'eval "$("$1" env)"; sh -c \'printf "%s|%s" "$UCODE" "$LD_LIBRARY_PATH"\'',
            "bash",
            str(SCRIPT),
        ],
        env=dict(os.environ, CONWRT_UCODE_TOOLCHAIN_DIR=str(toolchain)),
        capture_output=True,
        text=True,
        check=False,
    )
    assert child.returncode == 0, child.stderr
    assert child.stdout == f"{prefix}/bin/ucode|{prefix}/lib"


def test_nothing_in_the_tree_exports_the_module_path_variable() -> None:
    """The variable is not read by any ucode. A script, a workflow or a doc that exports
    it again would be a control that controls nothing. (The pattern is joined at run time
    so that this test's own source line is not a match.)"""
    exported = "export " + "UCODE_MODULE_PATH"
    listed = subprocess.run(
        ["git", "grep", "-n", "-F", "-e", exported], cwd=REPO, capture_output=True, text=True, check=False
    )
    assert listed.stdout == "", listed.stdout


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


def test_the_usage_text_names_the_tmpdir_and_the_two_subcommands_that_print_the_environment() -> None:
    """A host with a quota on /tmp fails at the gate's scratch directory, and a fresh host
    needs `build`, not `env`: both belong in the text `--help` prints."""
    result = run_script(["help"])
    assert result.returncode == 0
    assert "TMPDIR" in result.stderr
    assert 'scripts/ucode-toolchain.sh build)"      # a fresh host' in result.stderr
    assert "pkg_mirror_hash" in result.stderr


# --- the gate, with the toolchain ------------------------------------------------------

BUILT = (TOOLCHAIN_DIR / "stamps" / "ucode").is_file() and (TOOLCHAIN_DIR / "prefix" / "bin" / "ucode").is_file()
requires_toolchain = pytest.mark.skipif(
    not BUILT, reason="the pinned toolchain is not built: scripts/ucode-toolchain.sh build"
)


def relocated_toolchain(tmp_path: Path) -> Path:
    """A copy of the built toolchain at another path, with stamps that match it. The
    stamps carry absolute paths, so a plain copy is rebuilt in full; rewriting the paths
    gives what a CI runner has after a cache restore: a directory whose stamps claim the
    pin. What stands in the prefix is then the question each test below asks."""
    source, copy = TOOLCHAIN_DIR, tmp_path / "tc"
    copy.mkdir()
    for part in ("prefix", "stamps", "src", "dl"):
        if (source / part).is_dir():
            shutil.copytree(source / part, copy / part, symlinks=True)
    for stamp in (copy / "stamps").iterdir():
        stamp.write_text(stamp.read_text().replace(str(source), str(copy)))
    return copy


def stand_in(copy: Path, older: bool) -> None:
    """Replace the prefix's interpreter with a shell stand-in for ANOTHER build. It
    delegates everything to the pinned binary except one fingerprint program: the older
    build cannot compile the one the floor can, the newer build compiles the one the
    floor cannot."""
    binary = copy / "prefix/bin/ucode"
    real = copy / "prefix/bin/ucode.pinned"
    binary.rename(real)
    fingerprint, status = ("at-floor.uc", 255) if older else ("newer-than-floor.uc", 0)
    binary.write_text(f'#!/bin/sh\ncase " $* " in *{fingerprint}*) exit {status} ;; esac\nexec "{real}" "$@"\n')
    binary.chmod(0o755)  # a stand-in that does not run is "not built", and gets rebuilt over


@requires_toolchain
def test_the_real_tree_passes_the_gate(pins: dict) -> None:
    """What `make ucode-gate` runs. On success nothing is printed on stdout, and the
    interpreter's commit — verified against the pin — is on stderr with the result."""
    result = run_script(["gate"])
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout == ""
    commit = pins["components"]["ucode"]["pkg_source_version"]
    assert f"built from {commit}, which is the pin's commit" in result.stderr, result.stderr
    assert f"OpenWrt {pins['min_supported_release']} ships (the minimum supported release)" in result.stderr
    assert "controls hold" in result.stderr
    assert "tracked .uc files compile on ucode " in result.stderr


@requires_toolchain
def test_a_well_formed_file_passes(tmp_path: Path) -> None:
    """The positive control for the ones below: the throwaway repository itself is sound."""
    repo = throwaway_repo(tmp_path, PINS.read_text(), {"good.uc": "'use strict';\nprint(\"ok\\n\");\n"})
    result = run_script(["gate"], **in_repo(repo))
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout == ""
    assert "1/1 tracked .uc files compile" in result.stderr, result.stderr  # the throwaway's one file, not this tree's


FILES_THE_FLOOR_CANNOT_RUN = [
    ("syntax-error", "'use strict';\nlet = ;\n", "Syntax error"),
    ("not-strict", "let x = 1;\nlet x = 2;\n", "redeclared"),  # compiles unless the gate compiles it strict
    (
        # The control the gate has had from the start, and still has at the 25.12.7 floor:
        # `throw` is not a statement there (measured on the pinned host build and on a
        # 25.12.7 unit, 2026-12-25; upstream added it on 2026-10-19). A gate that passed
        # this would be running a build that is not the floor.
        "throw-is-not-a-statement",
        "'use strict';\nfunction raise(m) { throw m; }\n",
        "Syntax error",
    ),
    (
        "import-beyond-the-floor",
        "'use strict';\nimport * as d from 'debug';\n",
        "Unable to resolve path for module",
    ),
    (
        # built for the gate until 2026-12-25, so this import passed it
        "import-struct-not-in-every-image",
        "'use strict';\nimport * as s from 'struct';\n",
        "Unable to resolve path for module 'struct'",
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


@requires_toolchain
@pytest.mark.parametrize("older, expected", [(True, "OLDER"), (False, "NEWER")], ids=["older-build", "newer-build"])
def test_the_gate_goes_red_when_the_interpreter_in_the_prefix_is_not_the_pinned_build(
    tmp_path: Path, pins: dict, older: bool, expected: str
) -> None:
    """The stamp says the pin; the interpreter is another build — a stale cache, one
    restored from another key, a host build copied in. The fingerprints catch it before
    any file is compiled, so no verdict is given by a build that is not the floor."""
    copy = relocated_toolchain(tmp_path)
    stand_in(copy, older)
    result = run_script(["gate"], toolchain=copy)
    assert result.returncode == 1, result.stdout + result.stderr
    assert result.stdout == "", result.stdout  # nothing was compiled, so nothing was passed
    commit = pins["components"]["ucode"]["pkg_source_version"]
    message = f"control failed: the interpreter in {copy}/prefix"
    assert message in result.stderr, result.stderr
    assert f"it is {expected} than the pinned commit {commit}" in result.stderr, result.stderr
    assert "tracked .uc files compile" not in result.stderr, result.stderr


@requires_toolchain
def test_a_stamp_that_does_not_match_the_pin_is_rebuilt_not_trusted(tmp_path: Path) -> None:
    """A wrong stamp is not a red, it is a rebuild: the gate then runs a build made from
    the pin's own source. A module left over from an earlier pin must not survive it."""
    copy = relocated_toolchain(tmp_path)
    pristine = (copy / "stamps/ucode").read_text()
    (copy / "stamps/ucode").write_text(pristine.replace("commit=", "commit=0", 1))
    stray = copy / "prefix/lib/ucode/struct.so"
    shutil.copy2(copy / "prefix/lib/ucode/fs.so", stray)
    result = run_script(["gate"], toolchain=copy)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "build ucode " in result.stderr, result.stderr
    assert (copy / "stamps/ucode").read_text() == pristine, "the stamp was not rewritten from the pin"
    assert not stray.exists(), "a module of an earlier pin survived the rebuild"
    assert sorted(p.name for p in (copy / "prefix/lib/ucode").glob("*.so")) == [f"{m}.so" for m in FLOOR_MODULES]


CURL_HAS_FILE_PROTOCOL = (
    "file"
    in subprocess.run(["curl", "--version"], capture_output=True, text=True, check=False)
    .stdout.partition("Protocols:")[2]
    .split("\n")[0]
    .split()
)


@requires_toolchain
@pytest.mark.skipif(not CURL_HAS_FILE_PROTOCOL, reason="this curl cannot fetch file:// URLs")
def test_a_mirror_hash_that_does_not_match_openswrt_s_archive_stops_the_build(tmp_path: Path, pins: dict) -> None:
    """pkg_mirror_hash was transcribed but never checked until 2026-12-25. It is the
    sha256 of OpenWrt's own source archive of the pinned commit; `build` fetches the
    archive and compares before anything is compiled, so a mistyped date, commit or
    hash stops there. The archive is served from a directory here (the script's mirror
    override takes a file:// URL), so the test needs no network."""
    copy = relocated_toolchain(tmp_path)
    (copy / "stamps/ucode").unlink()  # forces a rebuild of the interpreter, as a moved pin would
    shutil.rmtree(copy / "dl")
    ucode = pins["components"]["ucode"]
    # the mirror names an archive <package>-<date with dots>~<first 8 of the commit>.tar.zst
    archive = "ucode-{}.tar.zst".format(
        "{}~{}".format(ucode["pkg_source_date"].replace("-", "."), ucode["pkg_source_version"][:8])
    )
    mirror = tmp_path / "mirror"
    mirror.mkdir()
    (mirror / archive).write_bytes(b"not the source OpenWrt built")
    wrong = hashlib.sha256(b"something else again").hexdigest()
    repo = throwaway_repo(tmp_path, _real_pin_ucode(pkg_mirror_hash=wrong), {"good.uc": "'use strict';\n"})
    result = run_script(["gate"], toolchain=copy, env={"CONWRT_UCODE_MIRROR_URL": mirror.as_uri()}, **in_repo(repo))
    assert result.returncode == 3, result.stdout + result.stderr
    assert f"pkg_mirror_hash of ucode in {repo / 'scripts' / PINS.name} is {wrong}" in result.stderr, result.stderr
    assert f"hashes to {hashlib.sha256(b'not the source OpenWrt built').hexdigest()}" in result.stderr, result.stderr
    assert "cmake " not in result.stderr, "the build went on to compile after the hash did not match"
    assert not (copy / "stamps/ucode").exists()


@requires_toolchain
def test_ucode_module_path_is_not_an_environment_variable(tmp_path: Path) -> None:
    """An import resolves through -L patterns, then the path compiled into the
    interpreter, then the importing file's own directory. Setting UCODE_MODULE_PATH to a
    directory without the module does not hide it, and -L is prepended, not substituted:
    `fs` resolves in all three cases (measured on both 25.12 interpreters)."""
    binary = TOOLCHAIN_DIR / "prefix/bin/ucode"
    source = tmp_path / "uses-fs.uc"
    source.write_text("'use strict';\nimport * as fs from 'fs';\n")
    empty = tmp_path / "empty"
    empty.mkdir()
    env = dict(os.environ, LD_LIBRARY_PATH=str(TOOLCHAIN_DIR / "prefix/lib"))

    def compiles(args: list[str], environment: dict) -> bool:
        probe = subprocess.run(
            [str(binary), *args, "-S", "-c", "-o", str(tmp_path / "out.uco"), str(source)],
            env=environment,
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=False,
        )
        return probe.returncode == 0

    assert compiles([], env)
    assert compiles([], dict(env, UCODE_MODULE_PATH=str(empty))), "the variable hid the module: it IS read"
    assert compiles(["-L", str(empty)], env), "-L replaced the search path instead of prepending to it"


@requires_toolchain
def test_imports_resolve_beside_the_importing_file_never_from_the_working_directory(tmp_path: Path) -> None:
    """The compiled-in search path ends in `*.so` and `*.uc` beside the IMPORTING FILE,
    not in the process's working directory, so the gate's verdict does not depend on
    where it was invoked from (measured on both 25.12 interpreters, 2026-12-25). The
    helper uses `export function`, which the pinned interpreter has."""
    binary = TOOLCHAIN_DIR / "prefix/bin/ucode"
    program = tmp_path / "src/program.uc"
    program.parent.mkdir()
    program.write_text("'use strict';\nimport * as h from 'helper';\nprint(h.hi(), '\\n');\n")
    helper = "'use strict';\nexport function hi() { return 1; }\n"
    cwd = tmp_path / "cwd"
    cwd.mkdir()

    def runs(workdir: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(binary), "-S", str(program)],
            env=dict(os.environ, LD_LIBRARY_PATH=str(TOOLCHAIN_DIR / "prefix/lib")),
            cwd=workdir,
            capture_output=True,
            text=True,
            check=False,
        )

    # a helper in the working directory only: not found, from anywhere
    (cwd / "helper.uc").write_text(helper)
    for workdir in (cwd, tmp_path):
        assert runs(workdir).returncode == 255, workdir
        assert "Unable to resolve path for module 'helper'" in runs(workdir).stderr, workdir
    # beside the importing file: found, whatever the working directory holds
    beside = program.with_name("helper.uc")
    beside.write_text(helper)
    (cwd / "helper.uc").write_text("'use strict';\nexport function hi() { return 2; }\n")  # a decoy
    for workdir in (cwd, tmp_path):
        result = runs(workdir)
        assert (result.returncode, result.stdout) == (0, "1\n"), workdir
