"""The minimum supported OpenWrt release: stated once, enforced everywhere.

Owner ruling, 2026-12-25: "we should focus on 25.12.7 or later since it has
important security updates in effect making any previous version no longer
interesting" and "set 25.12.7 as a minimum version across all amperstrand
projects because of the security issue".

Stated in docs/version-pins-ssot.md ("Minimum supported release") and in
scripts/ucode-toolchain.json (``min_supported_release`` — the ucode floor is
the interpreter of the same release). The code holds the same literal on
every side that enforces it; these tests hold the copies to one another.

Enforced with one message, in Python and in Rust:

* plan time — ``profile.target.derive_target_profile`` (every flow render
  and deploy) here; ``conwrt-core::plan::plan_profile`` and the
  ``conwrt-profiles`` compile gate in Rust;
* build time — ``conwrt.image_source.fetch_image`` (``conwrt source-image``,
  ``conwrt flash --source-image``) and the ASU request (``cmd_request``).

A version below the minimum is refused, and so is one that names no stable
release (``snapshot``, an -rc, a git-describe string): a security floor
cannot be verified against it. The way out is one environment variable,
``CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1``, which proceeds with the same
sentence announced as a warning.
"""
from __future__ import annotations

import importlib.util
import os
import json
import re
from pathlib import Path
from unittest.mock import patch

import pytest

from conwrt import image_source
from model_loader import load_model
from profile import target
from profile.target import (
    ALLOW_UNSUPPORTED_OPENWRT_ENV,
    MIN_SUPPORTED_RELEASE,
    UnsupportedRelease,
    allow_unsupported_openwrt,
    release_standing,
    require_supported_release,
)

ROOT = Path(__file__).resolve().parents[1]
SSOT = ROOT / "docs" / "version-pins-ssot.md"
UCODE_PIN = ROOT / "scripts" / "ucode-toolchain.json"
PARITY = ROOT / "tests" / "fixtures" / "parity"

#: The release the ruling names. A test that fails here is the one to read
#: when the minimum moves: the doc row, the ucode pin and this file move in
#: one commit with the code literals.
RULED = "25.12.7"

GOLDEN_REFUSAL = PARITY / "unsupported_openwrt_24.10.2.txt"
GOLDEN_NO_RELEASE = PARITY / "unsupported_openwrt_snapshot.txt"
GOLDEN_OVERRIDE = PARITY / "unsupported_openwrt_override_24.10.2.txt"

BELOW = ["25.12.6", "25.12.5", "25.12.0", "25.11.9", "24.10.8", "24.10.2", "24.10", "24",
         "23.05.5", "24.10-SNAPSHOT"]
NO_RELEASE = ["snapshot", "SNAPSHOT", "25.12.7-rc1", "25.12-SNAPSHOT", "r28739-d6b9", "",
              "v25.12.7", "openwrt-25.12.7"]
AT_OR_ABOVE = ["25.12.7", "25.12.8", "25.12.10", "25.12", "25", "26", "26.1.0", "25.13.0"]


# --- stated once -----------------------------------------------------------

def _golden(path: Path) -> str:
    return path.read_text().rstrip("\n")


def _ssot_row() -> str:
    """The "Minimum supported release" row of the pins SSOT table."""
    rows = [line for line in SSOT.read_text().splitlines()
            if line.startswith("| **Minimum supported release**")]
    assert len(rows) == 1, f"{SSOT.name} must state the minimum in exactly one table row: {rows}"
    return rows[0]


def test_the_ssot_row_the_ucode_pin_and_the_code_literal_name_one_release():
    row = _ssot_row()
    assert f"**{RULED}**" in row, row
    assert "MIN_SUPPORTED_RELEASE" in row and "scripts/profile/target.py" in row, row
    # the reason, in the owner's words, and the date of the ruling
    assert "2026-12-25" in row and "security updates" in row, row
    assert json.loads(UCODE_PIN.read_text())["min_supported_release"] == RULED
    assert MIN_SUPPORTED_RELEASE == RULED
    assert target._minimum_numbers() == (25, 12, 7)


def test_the_override_has_one_name_on_every_side():
    assert ALLOW_UNSUPPORTED_OPENWRT_ENV == "CONWRT_ALLOW_UNSUPPORTED_OPENWRT"
    for text in (_golden(GOLDEN_REFUSAL), _golden(GOLDEN_NO_RELEASE)):
        assert f"{ALLOW_UNSUPPORTED_OPENWRT_ENV}=1" in text
    assert "CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1" in SSOT.read_text()


def _literal(path: Path, pattern: str) -> str:
    match = re.search(pattern, path.read_text(), re.M)
    assert match, f"{path.relative_to(ROOT)}: no {pattern!r}"
    return match.group(1)


def test_the_rust_literals_name_the_same_release_and_the_same_override():
    # conwrt-core is the planner's floor, conwrt-image the vanilla image's;
    # neither can import the other, so each holds the literal — and both
    # are held here, to the doc row and to the ucode pin. Their own tests
    # hold their wording to the same goldens (plan/tests.rs, vanilla.rs).
    core = ROOT / "crates" / "conwrt-core" / "src" / "plan" / "types.rs"
    core_tests = ROOT / "crates" / "conwrt-core" / "src" / "plan" / "tests.rs"
    image = ROOT / "crates" / "conwrt-image" / "src" / "vanilla.rs"
    for path, name in ((core, "MIN_SUPPORTED_OPENWRT"), (image, "MIN_SUPPORTED_RELEASE")):
        assert _literal(path, rf'pub const {name}: &str = "([^"]+)";') == RULED, path
        assert _literal(path, r'pub const ALLOW_UNSUPPORTED_OPENWRT_ENV: &str = "([^"]+)";') == (
            ALLOW_UNSUPPORTED_OPENWRT_ENV), path
    for path in (core_tests, image):
        text = path.read_text()
        for golden in (GOLDEN_REFUSAL, GOLDEN_NO_RELEASE, GOLDEN_OVERRIDE):
            assert golden.name in text, f"{path.name} does not include {golden.name}"


def test_the_harness_the_toolchain_and_the_mipsel_toolchain_are_at_or_above_the_minimum():
    # The defaults that are not a model: the QEMU oracle, the SDK image the
    # mipsel lane builds in, the toolchain tarball cross-mipsel.sh links
    # with. Each is at or above the minimum, and the 24.10 lane is gone.
    import importlib.util

    spec = importlib.util.spec_from_file_location("_pins", ROOT / "tests" / "integration" / "_pins.py")
    pins = importlib.util.module_from_spec(spec)
    with patch.dict("os.environ"):
        os.environ.pop("CONWRT_TEST_OPENWRT_VERSION", None)  # the pin, not a shell override
        spec.loader.exec_module(pins)
    assert release_standing(pins.OPENWRT_VERSION) == "supported", pins.OPENWRT_VERSION
    manifest = json.loads((ROOT / "scripts" / "openwrt-toolchain.json").read_text())["openwrt_sdk"]
    assert set(manifest["releases"]) == {"apk"}, "the only SDK era is the 25.12 one"
    sdk = manifest["releases"]["apk"]
    assert release_standing(sdk["release"]) == "supported", sdk["release"]
    assert release_standing(sdk["series"]) == "supported", sdk["series"]
    assert set(manifest["rust_per_release"]) == {"25.12"}, manifest["rust_per_release"]
    url = _literal(ROOT / "scripts" / "cross-mipsel.sh", r'TOOLCHAIN_URL="[^"]*/releases/(\d+\.\d+\.\d+)/')
    assert release_standing(url) == "supported", url


def test_the_default_release_is_at_least_the_minimum():
    # A default below the floor would make every model without a pin refused.
    assert target.release_standing(image_source.DEFAULT_RELEASE) == "supported"
    assert image_source.is_unsupported_release(image_source.DEFAULT_RELEASE) is False


# --- how a version stands --------------------------------------------------

@pytest.mark.parametrize("version", BELOW)
def test_below_the_minimum_is_older(version):
    assert target.release_standing(version) == "older", version


@pytest.mark.parametrize("version", NO_RELEASE)
def test_nothing_stable_to_order_is_no_release(version):
    assert target.release_standing(version) == "no-release", version


@pytest.mark.parametrize("version", AT_OR_ABOVE)
def test_at_or_above_is_supported(version):
    assert target.release_standing(version) == "supported", version
    assert target.unsupported_release_reason(version) is None
    assert target.unsupported_release_refusal(version) is None
    assert target.unsupported_release_warning(version) is None
    assert image_source.is_unsupported_release(version) is False


@pytest.mark.parametrize("version", BELOW + NO_RELEASE)
def test_everything_else_is_unsupported(version):
    assert image_source.is_unsupported_release(version) is True, version


def test_a_component_is_a_u32_on_every_side():
    # The two Rust copies parse into u32; Python's ints are unbounded, and
    # bash arithmetic is 64-bit. The Python and the shell copies refuse what
    # the Rust ones cannot parse, so all four agree (the shell copy:
    # tests/test_openwrt_minimum_sh.py runs the same cases).
    assert release_standing("4294967295.0.0") == "supported"
    for version in ("4294967296.12.7", "0004294967296.12.7", "99999999999999999999.0.0"):
        assert release_standing(version) == "no-release", version
    assert release_standing("0000000025.12.7") == "supported"


def test_digits_are_ascii():
    # A model file is JSON written in ASCII, and "٢٥" is not the track "25".
    assert target.release_standing("٢٥.١٢.٧") == "no-release"
    assert target.release_standing("２５.１２.７") == "no-release"


# --- the message -----------------------------------------------------------

def test_the_refusal_is_the_shared_golden_and_names_all_three_things():
    # One golden for every implementation: crates/conwrt-core/src/plan/types.rs
    # and crates/conwrt-image/src/vanilla.rs include the same files, so a
    # rewording on any side fails all of them.
    refusal = target.unsupported_release_refusal("24.10.2")
    assert refusal == _golden(GOLDEN_REFUSAL)
    assert "OpenWrt 24.10.2" in refusal              # the version found
    assert MIN_SUPPORTED_RELEASE in refusal          # the minimum
    assert f"{ALLOW_UNSUPPORTED_OPENWRT_ENV}=1" in refusal  # the way out


def test_a_version_with_no_release_has_its_own_golden():
    refusal = target.unsupported_release_refusal("snapshot")
    assert refusal == _golden(GOLDEN_NO_RELEASE)
    assert "'snapshot'" in refusal and "names no stable release" in refusal


def test_the_override_warning_is_the_same_reason_announced():
    warning = target.unsupported_release_warning("24.10.2")
    assert warning == _golden(GOLDEN_OVERRIDE)
    reason = target.unsupported_release_reason("24.10.2")
    assert warning == f"{ALLOW_UNSUPPORTED_OPENWRT_ENV}=1 is set: proceeding anyway. {reason}"
    assert target.unsupported_release_refusal("24.10.2") == (
        f"{reason} Refusing. To proceed anyway, set {ALLOW_UNSUPPORTED_OPENWRT_ENV}=1: "
        f"it warns and continues."
    )


# --- the one check ---------------------------------------------------------

@pytest.mark.parametrize("version", AT_OR_ABOVE)
def test_supported_versions_pass_silently_with_and_without_the_override(version):
    said = []
    target.require_supported_release(version, environ={}, warn=said.append)
    target.require_supported_release(version, environ={ALLOW_UNSUPPORTED_OPENWRT_ENV: "1"},
                                     warn=said.append)
    assert said == []


@pytest.mark.parametrize("version", BELOW + NO_RELEASE)
def test_unsupported_versions_are_refused_with_the_message(version):
    said = []
    with pytest.raises(UnsupportedRelease) as caught:
        target.require_supported_release(version, environ={ALLOW_UNSUPPORTED_OPENWRT_ENV: ""},
                                         warn=said.append)
    assert str(caught.value) == target.unsupported_release_refusal(version)
    assert said == []


@pytest.mark.parametrize("version", BELOW + NO_RELEASE)
def test_the_override_passes_and_warns(version):
    said = []
    target.require_supported_release(version, environ={ALLOW_UNSUPPORTED_OPENWRT_ENV: "1"},
                                     warn=said.append)
    assert said == [target.unsupported_release_warning(version)]


@pytest.mark.parametrize("value", ["", "0", "true", "yes", " 1", "1 "])
def test_only_exactly_one_is_the_override(value):
    # "explicit": a truthy-looking value is not the operator saying so.
    assert allow_unsupported_openwrt({ALLOW_UNSUPPORTED_OPENWRT_ENV: value}) is False
    with pytest.raises(UnsupportedRelease):
        target.require_supported_release("24.10.2", environ={ALLOW_UNSUPPORTED_OPENWRT_ENV: value},
                                         warn=lambda _text: None)


def test_the_warning_goes_to_stderr_by_default(capsys):
    target.require_supported_release("24.10.2", environ={ALLOW_UNSUPPORTED_OPENWRT_ENV: "1"})
    err = capsys.readouterr().err
    assert err == f"WARNING: {target.unsupported_release_warning('24.10.2')}\n"


def test_the_developer_shell_cannot_leak_the_override_into_a_test(monkeypatch):
    monkeypatch.delenv(ALLOW_UNSUPPORTED_OPENWRT_ENV, raising=False)
    with pytest.raises(UnsupportedRelease):
        target.require_supported_release("25.12.6")
    monkeypatch.setenv(ALLOW_UNSUPPORTED_OPENWRT_ENV, "1")
    target.require_supported_release("25.12.6")  # warns on stderr, proceeds


# --- plan time: every render and deploy ------------------------------------

def _live_module():
    """The module as it ships, in a copy of its own: the tier's freeze
    replaces ``target.*`` attributes, and these tests set the listing. Its
    ``UnsupportedRelease`` is the copy's class: catch ``live.UnsupportedRelease``."""
    spec = importlib.util.spec_from_file_location("profile.target", target.__file__)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _freeze(live, releases):
    live.openwrt_releases = lambda: list(releases)
    live.latest_openwrt_version = lambda track: live.newest_release(releases, str(track))
    live.release_images = lambda release, target_dir: None


def test_an_explicit_track_is_judged_by_the_release_it_resolves_to():
    live = _live_module()
    _freeze(live, ["24.10.8", "25.12.7"])
    pi = load_model("raspberrypi-4b")  # qualified on "24.10"
    with pytest.raises(live.UnsupportedRelease) as caught:
        live.derive_target_profile(pi, version="24", firmware=False)
    assert "OpenWrt 24.10.8 is below the minimum" in str(caught.value)
    # the same model on the supported track renders
    profile = live.derive_target_profile(pi, version="25.12.7", firmware=False)
    assert profile["version"] == "25.12.7" and profile["pkg_manager"] == "apk"
    profile = live.derive_target_profile(pi, version="25", firmware=False)
    assert profile["version"] == "25.12.7"


def test_plan_time_refuses_25126_25120_and_every_2410(monkeypatch):
    monkeypatch.delenv(ALLOW_UNSUPPORTED_OPENWRT_ENV, raising=False)
    live = _live_module()
    _freeze(live, ["25.12.7"])
    mt3000 = load_model("glinet-mt3000")
    assert live.derive_target_profile(mt3000, version="25.12.7", firmware=False)["version"] == "25.12.7"
    for version in ("25.12.6", "25.12.0", "24.10.2", "24.10.8"):
        with pytest.raises(live.UnsupportedRelease) as caught:
            live.derive_target_profile(mt3000, version=version, firmware=False)
        assert f"OpenWrt {version} is below the minimum" in str(caught.value), version


def test_plan_time_refuses_a_version_that_names_no_release(monkeypatch):
    monkeypatch.delenv(ALLOW_UNSUPPORTED_OPENWRT_ENV, raising=False)
    live = _live_module()
    _freeze(live, ["25.12.7"])
    gs1920 = load_model("zyxel-gs1920-24")  # openwrt.version: "snapshot"
    with pytest.raises(live.UnsupportedRelease) as caught:
        live.derive_target_profile(gs1920, firmware=False)
    # its own label: the model-label refusal, which says it names no release
    assert isinstance(caught.value, live.ModelLabelUnsupported)
    assert str(caught.value).startswith(
        "zyxel-gs1920-24 is qualified on OpenWrt snapshot, on a version that names no stable release")
    # an explicit version that names none: the generic wording
    with pytest.raises(live.UnsupportedRelease) as explicit:
        live.derive_target_profile(gs1920, version="snapshot", firmware=False)
    assert str(explicit.value) == target.unsupported_release_refusal("snapshot")
    # a model file's own release string with a suffix is not a stable release either
    with pytest.raises(live.UnsupportedRelease):
        live.derive_target_profile(gs1920, version="25.12.7-rc1", firmware=False)


def test_plan_time_override_warns_and_renders(monkeypatch, capsys):
    monkeypatch.setenv(ALLOW_UNSUPPORTED_OPENWRT_ENV, "1")
    live = _live_module()
    _freeze(live, ["25.12.7"])
    profile = live.derive_target_profile(load_model("glinet-mt3000"), version="25.12.6", firmware=False)
    assert profile["version"] == "25.12.6"
    assert capsys.readouterr().err == f"WARNING: {target.unsupported_release_warning('25.12.6')}\n"


# --- build time: the vanilla image -----------------------------------------

def _model(release=None):
    openwrt = {"target": "mediatek/filogic", "profile": "glinet_gl-mt3000"}
    if release is not None:
        openwrt["release"] = release
    return {"id": "x", "openwrt": openwrt}


def _fetch(tmp_path, *, model=None, release=None, env=None):
    """``fetch_image`` with the wire replaced by recorders: what it asked
    for, what it said, and what it raised."""
    asked, said = [], []
    sums = "deadbeef *openwrt-{release}-mediatek-filogic-glinet_gl-mt3000-squashfs-sysupgrade.bin"

    def get_text(url, timeout=30.0):
        asked.append(url)
        return sums.format(release=url.split("/releases/")[1].split("/")[0])

    def download(url, dest, timeout=300.0):
        asked.append(url)
        Path(dest).write_bytes(b"FIRMWARE")

    outcome = {}
    with patch.dict("os.environ", env or {}, clear=False), \
         patch.object(image_source, "_http_get_text", side_effect=get_text), \
         patch.object(image_source, "_download_file", side_effect=download), \
         patch.object(image_source, "sha256_file", return_value="deadbeef"):
        try:
            outcome["path"] = image_source.fetch_image(
                model or _model(), release=release, dest_dir=str(tmp_path), log_fn=said.append)
        except ValueError as exc:  # UnsupportedRelease is one
            outcome["error"] = exc
    return outcome, asked, said


def test_the_minimum_release_is_sourced_silently(tmp_path):
    outcome, asked, said = _fetch(tmp_path, release=MIN_SUPPORTED_RELEASE)
    assert "error" not in outcome, outcome
    assert outcome["path"].endswith(f"openwrt-{MIN_SUPPORTED_RELEASE}-mediatek-filogic-glinet_gl-mt3000-squashfs-sysupgrade.bin")
    assert asked and all(f"/releases/{MIN_SUPPORTED_RELEASE}/" in url for url in asked)
    assert [line for line in said if line.startswith("WARNING")] == []


@pytest.mark.parametrize("version", ["25.12.6", "25.12.0", "24.10.2", "24.10.8"])
def test_an_older_release_is_refused_before_anything_is_fetched(tmp_path, version):
    outcome, asked, said = _fetch(tmp_path, release=version)
    assert isinstance(outcome.get("error"), UnsupportedRelease), outcome
    assert str(outcome["error"]) == target.unsupported_release_refusal(version)
    assert asked == [], "nothing is fetched for a refused release"
    assert said == []
    assert list(tmp_path.iterdir()) == []


def test_a_model_pin_below_the_minimum_is_refused_too(tmp_path):
    outcome, asked, _said = _fetch(tmp_path, model=_model(release="24.10.2"))
    assert isinstance(outcome.get("error"), UnsupportedRelease)
    assert "OpenWrt 24.10.2 is below the minimum" in str(outcome["error"])
    assert asked == []


def test_an_explicit_release_at_the_minimum_beats_a_model_pin_below_it(tmp_path):
    outcome, asked, _said = _fetch(tmp_path, model=_model(release="24.10.2"), release=MIN_SUPPORTED_RELEASE)
    assert "error" not in outcome, outcome
    assert asked and all(f"/releases/{MIN_SUPPORTED_RELEASE}/" in url for url in asked), asked


def test_the_override_sources_an_older_release_and_warns_first(tmp_path):
    outcome, asked, said = _fetch(tmp_path, release="24.10.2",
                                  env={ALLOW_UNSUPPORTED_OPENWRT_ENV: "1"})
    assert "error" not in outcome, outcome
    assert any("/releases/24.10.2/" in url for url in asked)
    assert said[0] == f"WARNING: {target.unsupported_release_warning('24.10.2')}"
    assert [line.split(":")[0] for line in said[:3]] == ["WARNING", "Fetching checksums", "Downloading"]
    assert sum(line.startswith("WARNING") for line in said) == 1


# --- build time: the ASU request -------------------------------------------

class _PastTheGate(Exception):
    """Raised by the config stub: the request cleared every gate before it."""


def _cmd_request(version: str, env=None, profile="glinet-mt3000"):
    """``firmware-manager.py request`` up to ``_load_config``: the exit code,
    what was said on stderr, and whether the request got that far — the
    gate under test is the first thing the command decides, so a request
    that is refused never reaches the config, the plan, the cache or ASU."""
    spec = importlib.util.spec_from_file_location(
        "firmware-manager", ROOT / "scripts" / "firmware-manager.py")
    fm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fm)
    import argparse
    import contextlib
    import io

    args = argparse.Namespace(profile=profile, version=version, dry_run=True, offline=True,
                              target=None, packages=None, ssh_key=None)
    err = io.StringIO()
    reached = []
    def config() -> None:
        reached.append(1)
        raise _PastTheGate

    code = None
    with patch.dict("os.environ", {}, clear=False), \
         contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()), \
         patch.object(fm, "_load_config", side_effect=config), \
          patch.object(fm, "_http_post_json", side_effect=AssertionError("the wire is never reached")):
        os.environ.pop(ALLOW_UNSUPPORTED_OPENWRT_ENV, None)   # the shell never answers
        os.environ.update(env or {})
        try:
            code = fm.cmd_request(args)
        except _PastTheGate:
            pass
    lines = [line for line in err.getvalue().splitlines() if line.strip()]
    return code, lines, bool(reached)


def test_asu_is_asked_for_the_minimum_release():
    code, lines, reached = _cmd_request(MIN_SUPPORTED_RELEASE)
    assert reached and code is None, lines  # past the gate, stopped by the config stub
    assert lines == [], lines


@pytest.mark.parametrize("version", ["25.12.6", "25.12.0", "24.10.2", "24", "24.10"])
def test_asu_is_never_asked_to_build_an_older_release(version):
    code, lines, reached = _cmd_request(version)
    assert code == 1, lines
    assert not reached, "a refused request goes no further"
    assert lines == [f"ERROR: {target.unsupported_release_refusal(version)}"], lines


def test_asu_is_never_asked_for_a_snapshot():
    code, lines, reached = _cmd_request("SNAPSHOT")
    assert code == 1 and not reached
    assert lines == [f"ERROR: {target.unsupported_release_refusal('SNAPSHOT')}"], lines


def test_asu_override_passes_the_gate_and_warns():
    code, lines, reached = _cmd_request("24.10.2", env={ALLOW_UNSUPPORTED_OPENWRT_ENV: "1"})
    # past the gate, on to the config: there is nothing special about the
    # rest of the request once the override is set — only the warning is,
    # said the way the gate says it (``loud``: "WARNING: …" on stderr).
    assert reached, "the override lets the request through"
    assert code is None
    assert lines == [f"WARNING: {target.unsupported_release_warning('24.10.2')}"], lines


# --- the model-label refusal ------------------------------------------------

#: The species the goldens are written for: qualified on 24, its image pin at
#: the minimum. The Rust tests build the same model.
FIXTURE_SPECIES = {"id": "fixture-species",
                   "openwrt": {"target": "x/y", "device": "t,d", "profile": "t_d",
                               "version": "24", "release": "25.12.7"}}
GOLDEN_MODEL_LABEL = PARITY / "unsupported_model_label.txt"
GOLDEN_MODEL_LABEL_NO_FLAG = PARITY / "unsupported_model_label_no_flag.txt"


def test_the_model_label_refusal_is_the_shared_golden_in_both_of_its_shapes():
    with_flag = target.unsupported_model_label(FIXTURE_SPECIES, has_version_flag=True)
    without = target.unsupported_model_label(FIXTURE_SPECIES, has_version_flag=False)
    assert with_flag.refusal == _golden(GOLDEN_MODEL_LABEL)
    assert without.refusal == _golden(GOLDEN_MODEL_LABEL_NO_FLAG)
    # one reason, two doors: the first sentence of the doors differs only
    assert with_flag.reason == without.reason
    assert with_flag.doors != without.doors
    assert with_flag.refusal.replace(with_flag.doors, without.doors) == without.refusal
    # and what the override says is the reason, announced
    assert with_flag.warning == f"{ALLOW_UNSUPPORTED_OPENWRT_ENV}=1 is set: proceeding anyway. {with_flag.reason}"
    for text in (with_flag.refusal, without.refusal):
        assert "OpenWrt 24" in text and MIN_SUPPORTED_RELEASE in text
        assert "docs/UPGRADE-TO-25.12.md" in text and ALLOW_UNSUPPORTED_OPENWRT_ENV in text
    assert "`--version 25.12.7` targets the species unqualified" in with_flag.refusal
    assert "this command has no --version" in without.refusal and "--version 25.12.7" not in without.refusal


def test_the_model_label_refusal_says_what_is_known_about_the_species():
    # a species on a track below the minimum whose pin is the minimum's image
    ar150 = target.unsupported_model_label(load_model("glinet-gl-ar150"), has_version_flag=True)
    assert ar150.reason.startswith("glinet-gl-ar150 is qualified on OpenWrt 24, below the minimum supported release")
    assert "A 25.12.7 image is published for its profile (its openwrt.release pin)." in ar150.reason
    # one whose pin is below the minimum too: no image is claimed
    blocked = target.unsupported_model_label(dict(FIXTURE_SPECIES, openwrt=dict(
        FIXTURE_SPECIES["openwrt"], release="24.10.2")), has_version_flag=True)
    assert ("No image at or above the minimum is published for its profile "
            "(its openwrt.release pin stays at 24.10.2).") in blocked.reason
    # one with no pin at all: the default is named, not an image
    unpinned = target.unsupported_model_label(dict(FIXTURE_SPECIES, openwrt=dict(
        FIXTURE_SPECIES["openwrt"], release=None)), has_version_flag=True)
    assert "It has no openwrt.release pin: its image follows the repo default." in unpinned.reason
    # a label that names no stable release
    snapshot = target.unsupported_model_label(load_model("zyxel-gs1920-24"), has_version_flag=True)
    assert snapshot.reason.startswith(
        "zyxel-gs1920-24 is qualified on OpenWrt snapshot, on a version that names no stable release")


@pytest.mark.parametrize("version", AT_OR_ABOVE)
def test_a_species_on_a_supported_line_has_no_model_label_refusal(version):
    species = dict(FIXTURE_SPECIES, openwrt=dict(FIXTURE_SPECIES["openwrt"], version=version))
    assert target.unsupported_model_label(species, has_version_flag=True) is None
    target.require_supported_model_label(species, has_version_flag=True, environ={}, warn=lambda text: None)


def test_the_whole_corpus_is_either_supported_or_carries_a_model_label_refusal():
    # ties the refusal to the recorded set: exactly the species in
    # BELOW_MINIMUM_QUALIFICATION (tests/test_default_release.py) get one
    from model_loader import list_models
    refused = {m["id"] for m in list_models() if target.unsupported_model_label(m, has_version_flag=True)}
    assert refused == {
        "asus-lyra-map-ac2200", "extreme-networks-ws-ap3915i", "glinet-gl-ar150", "glinet-gl-ar300m-lite",
        "glinet-gl-ar300m-nand", "glinet-gl-ar300m-nor", "glinet-mt6000", "linksys-mx4200-v1",
        "linksys-whw03-v1", "linksys-whw03-v2", "raspberrypi-4b", "ubnt-edgerouter-x", "virtual-x86-64",
        "zyxel-wx5600-t0", "zyxel-gs1920-24",
    }


def test_plan_time_refuses_a_species_on_its_own_line_by_name_and_names_the_doors(monkeypatch, capsys):
    monkeypatch.delenv(ALLOW_UNSUPPORTED_OPENWRT_ENV, raising=False)
    ar150 = load_model("glinet-gl-ar150")
    expected = target.unsupported_model_label(ar150, has_version_flag=True).refusal
    # without --version: the species' record is refused, with its doors
    with pytest.raises(target.ModelLabelUnsupported) as caught:
        target.derive_target_profile(ar150, firmware=False)
    assert str(caught.value) == expected
    # --version at the minimum: the door — it renders (the species unqualified)
    assert target.derive_target_profile(ar150, version="25.12.7", firmware=False)["version"] == "25.12.7"
    # an explicit old --version is the generic refusal, as for any release
    with pytest.raises(target.UnsupportedRelease) as explicit:
        target.derive_target_profile(ar150, version="24.10.2", firmware=False)
    assert str(explicit.value) == target.unsupported_release_refusal("24.10.2")
    # the override: the same reason, announced, and the species' own track
    # renders (the listing is the test's own: the tier's freeze records 25.x only)
    monkeypatch.setenv(ALLOW_UNSUPPORTED_OPENWRT_ENV, "1")
    live = _live_module()
    _freeze(live, ["24.10.8", "25.12.7"])
    assert live.derive_target_profile(ar150, firmware=False)["version"] == "24.10.8"
    assert capsys.readouterr().err == (
        "WARNING: "
        + target.unsupported_model_label(ar150, has_version_flag=True).warning + "\n")


def test_the_asu_request_refuses_a_species_on_its_own_line_by_name():
    # the model's own version is what `flash --request-image` asks for when
    # --version is not given: refused as the species' record, with --version
    # as the first door — before the config, the plan, the cache or ASU
    code, lines, reached = _cmd_request("24", profile="glinet-gl-ar150")
    assert code == 1 and not reached
    assert lines == [f"ERROR: {target.unsupported_model_label(load_model('glinet-gl-ar150'), has_version_flag=True).refusal}"]
    # ... and --version at the minimum is that door
    code, _lines, reached = _cmd_request(MIN_SUPPORTED_RELEASE, profile="glinet-gl-ar150")
    assert reached, "past the gate"
    # an explicit old --version is the generic refusal
    code, lines, reached = _cmd_request("24.10.2", profile="glinet-gl-ar150")
    assert code == 1 and not reached
    assert lines == [f"ERROR: {target.unsupported_release_refusal('24.10.2')}"]


def test_the_asu_override_warns_the_model_label_reason():
    code, lines, reached = _cmd_request("24", profile="glinet-gl-ar150",
                                        env={ALLOW_UNSUPPORTED_OPENWRT_ENV: "1"})
    assert reached, "the override lets the request past the gate"
    assert code is None
    assert lines == [
        "WARNING: "
        + target.unsupported_model_label(load_model("glinet-gl-ar150"), has_version_flag=True).warning]

