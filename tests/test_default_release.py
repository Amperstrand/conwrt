"""The vanilla-image default release, and the models that follow it.

Contract (docs/DEPRECATION-24.10.md):

* the repo default (``DEFAULT_RELEASE``) is the OpenWrt 25.12 line;
* a model without ``openwrt.release`` inherits the default, so the default
  must lie inside the family the species is qualified on
  (``openwrt.version``). A species qualified on another line pins
  ``openwrt.release``: that pin is what keeps it from flipping silently when
  the default moves;
* only a species still qualified on 24.x may resolve to the deprecated
  24.10 line, plus the documented exceptions in ``KNOWN_2410_PINS_OFF_24X``.
  Those species are the migration queue, and each one leaves it in its own
  per-model PR (#607);
* a pinned ``openwrt.release`` is on the line the species is qualified on
  (``openwrt.version``). The two fields move together, or the vanilla image
  and the ASU bake come from different lines (#1139).

Every test here runs over the real ``models/`` corpus, so removing a pin or
adding an unpinned model from another line fails here, not on a device.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

from conwrt.image_source import (
    DEFAULT_RELEASE,
    deprecation_warning,
    is_deprecated_release,
    resolve_release,
)
from model_loader import list_models, load_model

ROOT = Path(__file__).resolve().parents[1]
MODELS = ROOT / "models"
GOLDEN = ROOT / "tests" / "fixtures" / "parity" / "deprecation_warning_24.10.2.txt"

#: Neither env override may leak in from the developer's shell.
_NO_ENV_OVERRIDE = {"CONWRT_OPENWRT_RELEASE": "", "OPENWRT_RELEASE": ""}

#: Species declared off 24.x that still source 24.10.x on purpose, each with
#: the blocker a per-model PR has to clear. The test asserts this equals what
#: the corpus holds, so clearing one forces its removal here.
KNOWN_2410_PINS_OFF_24X = {
    "zyxel-gs1900-24e": (
        "25.12 renames the image profile to zyxel_gs1900-24e-a1; the pin keeps "
        "the image that exists until profile and version move in one PR"
    ),
}


def _corpus() -> list[dict]:
    return [json.loads(path.read_text()) for path in sorted(MODELS.glob("*.json"))]


def _components(version: str) -> tuple[int, ...] | None:
    """Numeric components of ``openwrt.version``; ``snapshot`` has none."""
    if version == "snapshot":
        return None
    return tuple(int(part) for part in version.split("."))


def _inherits(model: dict) -> bool:
    """``True`` when *model* has no ``openwrt.release`` and follows the default."""
    return not model["openwrt"].get("release")


def test_default_is_a_full_release_on_the_2512_line() -> None:
    # Moving the default line is a deliberate act: this test, its Rust twin
    # and the model pins move together.
    assert _components(DEFAULT_RELEASE) is not None
    assert DEFAULT_RELEASE.startswith("25.12."), DEFAULT_RELEASE
    assert not is_deprecated_release(DEFAULT_RELEASE)


def test_unpinned_models_inherit_the_default_inside_their_qualified_family() -> None:
    default = _components(DEFAULT_RELEASE)
    assert default is not None
    strays = []
    for model in _corpus():
        openwrt = model["openwrt"]
        if not _inherits(model):
            continue
        qualified = _components(openwrt["version"])
        if qualified is None:
            continue  # snapshot species: no release family to compare
        if default[: len(qualified)] != qualified:
            strays.append(
                f"{model['id']}: openwrt.version {openwrt['version']!r} but no "
                f"openwrt.release — it would silently source {DEFAULT_RELEASE}. "
                f"Pin `release` to the line it is qualified on "
                f"(docs/DEPRECATION-24.10.md)."
            )
    assert not strays, "\n".join(strays)


def test_every_model_resolves_to_its_pin_or_the_default() -> None:
    # Through the real loader and resolver: a pin wins, no pin inherits.
    resolved: dict[str, str] = {}
    inheritors = 0
    for model in _corpus():
        openwrt = model["openwrt"]
        expected = openwrt.get("release") or DEFAULT_RELEASE
        inheritors += _inherits(model)
        with patch.dict(os.environ, _NO_ENV_OVERRIDE):
            actual = resolve_release(load_model(model["id"]))
        assert actual == expected, model["id"]
        resolved[model["id"]] = actual
    assert inheritors > 0, "no model follows the default any more"
    assert DEFAULT_RELEASE in resolved.values()


def test_only_species_qualified_on_24x_resolve_to_the_deprecated_line() -> None:
    # Before the default moved, every model without a pin sourced 24.10.2 —
    # including species qualified on 25.x. A 24.10 pin is now a "not
    # requalified yet" marker and nothing else; a species declared off 24.x
    # may carry one only while its named blocker stands.
    off_24x = {}
    for model in _corpus():
        openwrt = model["openwrt"]
        release = openwrt.get("release") or DEFAULT_RELEASE
        if is_deprecated_release(release) and not openwrt["version"].startswith("24"):
            off_24x[model["id"]] = release
    assert set(off_24x) == set(KNOWN_2410_PINS_OFF_24X), (
        f"24.10 pins on species declared off 24.x: {sorted(off_24x)} vs "
        f"known blockers {sorted(KNOWN_2410_PINS_OFF_24X)}"
    )


def test_a_release_pin_sits_on_the_line_the_species_is_qualified_on() -> None:
    # `version` is the qualification and `release` is the image, and the two
    # move together (docs/DEPRECATION-24.10.md, "How a species leaves 24.10").
    # A pin from another line is the two fields disagreeing: the vanilla path
    # sources the pin while the planner's floors and the ASU bake follow
    # `version`. The COVR-X1860 A1 ran 25.12.6 on that pin and would have been
    # baked a 24.10 image (#1139). A species off 24.x may keep a 24.10 pin
    # only under a named blocker.
    strays = []
    for model in _corpus():
        openwrt = model["openwrt"]
        release = openwrt.get("release")
        qualified = _components(openwrt["version"])
        if not release or qualified is None:
            continue
        pinned = _components(release)
        assert pinned is not None, (model["id"], release)
        off_line = pinned[: len(qualified)] != qualified
        if off_line and model["id"] not in KNOWN_2410_PINS_OFF_24X:
            strays.append(
                f"{model['id']}: openwrt.version {openwrt['version']!r} but "
                f"openwrt.release {release!r} — the image pin is on another "
                f"line than the qualification. Move both fields together, or "
                f"name the blocker in KNOWN_2410_PINS_OFF_24X."
            )
    assert not strays, "\n".join(strays)


def test_deprecation_warning_matches_the_rust_golden() -> None:
    # One golden for both implementations: crates/conwrt-image/src/vanilla.rs
    # includes the same file, so a rewording on either side fails both.
    golden = GOLDEN.read_text().rstrip("\n")
    assert deprecation_warning("24.10.2") == golden
    assert f"--release {DEFAULT_RELEASE}" in golden


def test_model_census_is_loaded_from_every_file() -> None:
    # The corpus helper and the loader agree on what a model is, so the
    # loops above cannot silently skip a file.
    assert {m["id"] for m in _corpus()} == {m["id"] for m in list_models()}
