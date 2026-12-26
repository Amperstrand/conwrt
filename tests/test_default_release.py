"""The vanilla-image default release, the models that follow it, and the floor.

Contract (docs/version-pins-ssot.md; docs/DEPRECATION-24.10.md):

* the repo default (``DEFAULT_RELEASE``) is the OpenWrt 25.12 line and is
  never below the minimum supported release;
* a model without ``openwrt.release`` inherits the default;
* every model resolves to a SUPPORTED release — at or above the minimum —
  except the species recorded in ``BELOW_MINIMUM_IMAGE``: their pin names a
  release the minimum does not publish an image for, they carry
  ``openwrt.below_minimum`` saying so, and ``source-image`` refuses them;
* ``openwrt.version`` is the qualification claim. A species still qualified
  below the minimum (``BELOW_MINIMUM_QUALIFICATION``) carries
  ``openwrt.below_minimum``, is refused by the planner and the ASU path, and
  may pin a supported ``openwrt.release`` — the image the upgrade path
  flashes. Anywhere else the two fields are on one line (#1139: the ASU bake
  follows ``version``, the vanilla image follows ``release``).

Every test here runs over the real ``models/`` corpus, so removing a pin,
dropping a note or adding a model from another line fails here, not on a
device. Clearing one — a 25.12.7 flash and apply on hardware — forces its
removal from these lists.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from unittest.mock import patch

from conwrt.image_source import DEFAULT_RELEASE, is_unsupported_release, resolve_release
from model_loader import list_models, load_model
from profile.target import MIN_SUPPORTED_RELEASE, UnsupportedRelease, require_supported_release, release_standing

ROOT = Path(__file__).resolve().parents[1]
MODELS = ROOT / "models"

#: Neither env override may leak in from the developer's shell.
_NO_ENV_OVERRIDE = {"CONWRT_OPENWRT_RELEASE": "", "OPENWRT_RELEASE": "", "CONWRT_ALLOW_UNSUPPORTED_OPENWRT": ""}

#: Species whose image pin stays below the minimum because the minimum
#: release publishes no image for their profile — the blocker each one has
#: to clear. The tests assert this equals what the corpus resolves to.
BELOW_MINIMUM_IMAGE = {
    "zyxel-gs1900-24e": (
        "25.12 renames the image profile to zyxel_gs1900-24e-a1; the pin keeps the image that exists "
        "until profile and pin move in one PR"
    ),
    "zyxel-lte3316-m604": "no 25.12.x release lists profile zyxel_lte3316-m604 on ramips/mt7620",
}

#: Species whose qualification (``openwrt.version``) is still below the
#: minimum: refused by the planner and the ASU path until a 25.12.7 flash and
#: apply is recorded on hardware (docs/DEPRECATION-24.10.md).
BELOW_MINIMUM_QUALIFICATION = {
    "asus-lyra-map-ac2200", "extreme-networks-ws-ap3915i", "glinet-gl-ar150",
    "glinet-gl-ar300m-lite", "glinet-gl-ar300m-nand", "glinet-gl-ar300m-nor",
    "glinet-mt6000", "linksys-mx4200-v1", "linksys-whw03-v1", "linksys-whw03-v2",
    "raspberrypi-4b", "ubnt-edgerouter-x", "virtual-x86-64", "zyxel-wx5600-t0",
    "zyxel-gs1920-24",  # snapshot: in no stable release
}

RECORDED = set(BELOW_MINIMUM_IMAGE) | BELOW_MINIMUM_QUALIFICATION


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


def test_default_is_a_full_release_at_or_above_the_minimum() -> None:
    # Moving the default is a deliberate act: this test, its Rust twin
    # (crates/conwrt-image/src/vanilla.rs) and the model pins move together.
    assert _components(DEFAULT_RELEASE) is not None
    assert DEFAULT_RELEASE.startswith("25.12."), DEFAULT_RELEASE
    assert release_standing(DEFAULT_RELEASE) == "supported", DEFAULT_RELEASE
    assert not is_unsupported_release(DEFAULT_RELEASE)
    assert MIN_SUPPORTED_RELEASE == "25.12.7"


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
                f"Pin `release` to the line it is qualified on, or record the species "
                f"below the minimum (openwrt.below_minimum)."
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


def test_every_model_resolves_to_a_supported_release_except_the_recorded_ones() -> None:
    # The minimum everywhere: what `source-image` would download is
    # supported for every species but the recorded ones, each with its note.
    below = {}
    for model in _corpus():
        openwrt = model["openwrt"]
        release = openwrt.get("release") or DEFAULT_RELEASE
        if release_standing(release) != "supported":
            below[model["id"]] = release
    assert set(below) == set(BELOW_MINIMUM_IMAGE), (
        f"image pins below the minimum: {sorted(below)} vs recorded {sorted(BELOW_MINIMUM_IMAGE)}"
    )


def test_the_qualification_below_the_minimum_is_exactly_the_recorded_list() -> None:
    below = {m["id"]: m["openwrt"]["version"] for m in _corpus()
             if release_standing(m["openwrt"]["version"]) != "supported"}
    assert set(below) == BELOW_MINIMUM_QUALIFICATION, (
        f"qualified below the minimum: {sorted(below)} vs recorded {sorted(BELOW_MINIMUM_QUALIFICATION)}"
    )
    for model_id, version in below.items():
        assert release_standing(version) in ("older", "no-release"), (model_id, version)


def test_a_below_minimum_note_is_present_exactly_where_it_is_owed() -> None:
    # Owed by every species below the minimum in either field; stale
    # anywhere else — a note on a supported species is a lie about it.
    noted = {m["id"]: m["openwrt"]["below_minimum"] for m in _corpus() if "below_minimum" in m["openwrt"]}
    assert set(noted) == RECORDED, (
        f"below_minimum notes: {sorted(noted)} vs owed {sorted(RECORDED)}"
    )
    for model_id, note in noted.items():
        assert isinstance(note, str) and note.strip(), model_id
        assert "minimum" in note.lower(), (model_id, note)


def test_a_release_pin_sits_on_the_line_the_species_is_qualified_on_unless_it_is_the_way_up() -> None:
    # `version` is the qualification and `release` is the image. Off the
    # minimum they move together (#1139). A species qualified BELOW the
    # minimum may pin a supported release: that pin is the image the upgrade
    # path flashes (docs/version-pins-ssot.md, "Policy floors").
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
        if off_line and model["id"] not in RECORDED:
            strays.append(
                f"{model['id']}: openwrt.version {openwrt['version']!r} but "
                f"openwrt.release {release!r} — the image pin is on another "
                f"line than the qualification. Move both fields together, or "
                f"record the species in BELOW_MINIMUM_QUALIFICATION."
            )
    assert not strays, "\n".join(strays)


def test_source_image_refuses_the_recorded_pins_and_sources_the_rest() -> None:
    # Through the floor itself (fetch_image checks nothing else first): the
    # recorded pins are refused with the shared message; every other
    # resolution passes, and the override passes the recorded ones.
    for model in _corpus():
        openwrt = model["openwrt"]
        release = openwrt.get("release") or DEFAULT_RELEASE
        if model["id"] in BELOW_MINIMUM_IMAGE:
            with patch.dict(os.environ, _NO_ENV_OVERRIDE):
                try:
                    require_supported_release(release)
                except UnsupportedRelease as refused:
                    assert release in str(refused), (model["id"], release)
                else:
                    raise AssertionError(f"{model['id']} pins {release} and is not refused")
            require_supported_release(
                release, environ={"CONWRT_ALLOW_UNSUPPORTED_OPENWRT": "1"},
                warn=lambda _text: None)
        else:
            with patch.dict(os.environ, _NO_ENV_OVERRIDE):
                require_supported_release(release, warn=lambda text: None)


def test_every_release_url_a_model_names_is_supported() -> None:
    """An image URL inside a model — the NOR recovery firmware today — is an
    image a tool downloads and writes, so it is judged like a pin: at or
    above the minimum. (The tool gates it too; this keeps the corpus from
    carrying an old one in the first place.)"""
    strays = []
    for path in sorted(MODELS.glob("*.json")):
        for release in re.findall(r"/releases/([^/]+)/", path.read_text()):
            if "<" in release:
                continue  # a placeholder in a template, not a release
            if release_standing(release) != "supported":
                strays.append(f"{path.name}: /releases/{release}/")
    assert not strays, "\n".join(strays)


def test_model_census_is_loaded_from_every_file() -> None:
    # The corpus helper and the loader agree on what a model is, so the
    # loops above cannot silently skip a file.
    assert {m["id"] for m in _corpus()} == {m["id"] for m in list_models()}
