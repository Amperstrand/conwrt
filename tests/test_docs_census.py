"""The hand-written model census must match models/*.json.

`docs/DEPRECATION-24.10.md` and `docs/UPGRADE-TO-25.12.md` name every pinned,
default-following and below-minimum species and count them in prose. Those counts had
drifted from the corpus more than once before 2026-12-23 (the census said 17
species pinned to 24.10.2 while the models held 15, and named a species that
had already moved). A stale registry is itself a hazard: the next reader
trusts it. This derives the census from the models and fails on drift.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODELS = ROOT / "models"
sys.path.insert(0, str(ROOT / "scripts"))

from profile.target import release_standing  # noqa: E402


def _doc(name: str) -> str:
    """The document as one line, so a re-wrap cannot break a phrase match."""
    return " ".join((ROOT / "docs" / name).read_text().split())


def _census() -> tuple[list[str], list[str], list[str], list[str]]:
    pinned_2410: list[str] = []
    pinned_2512: list[str] = []
    unpinned: list[str] = []
    below: list[str] = []
    for path in sorted(MODELS.glob("*.json")):
        openwrt = json.loads(path.read_text())["openwrt"]
        if "below_minimum" in openwrt:
            below.append(path.stem)
        release = openwrt.get("release")
        if release and release.startswith("24.10."):
            pinned_2410.append(path.stem)
        elif release and release.startswith("25.12."):
            pinned_2512.append(path.stem)
        elif not release:
            unpinned.append(path.stem)
    return pinned_2410, pinned_2512, unpinned, below


def _below_by_qualification() -> list[str]:
    """The species whose `openwrt.version` stands below the minimum."""
    return [path.stem for path in sorted(MODELS.glob("*.json"))
            if release_standing(json.loads(path.read_text())["openwrt"]["version"]) != "supported"]


def test_every_model_is_in_exactly_one_census_group() -> None:
    """A pin outside 24.10.x/25.12.x would otherwise vanish from the counts."""
    pinned_2410, pinned_2512, unpinned, _below = _census()
    every = pinned_2410 + pinned_2512 + unpinned
    assert len(every) == len(set(every)), "a model landed in two groups"
    assert len(every) == len(list(MODELS.glob("*.json"))), sorted(
        {p.stem for p in MODELS.glob("*.json")} - set(every))


def test_deprecation_doc_census_matches_the_corpus() -> None:
    doc = _doc("DEPRECATION-24.10.md")
    pinned_2410, pinned_2512, unpinned, below = _census()
    assert f"**24.10.2 pins: {len(pinned_2410)} species" in doc
    assert f"**25.12.x pins: {len(pinned_2512)} species**" in doc
    assert f"**Following the default: {len(unpinned)} species**" in doc
    assert f"**Below the minimum: {len(below)} species**" in doc
    for group, what in ((pinned_2410, "24.10.2 pins"), (pinned_2512, "25.12.x pins"),
                        (unpinned, "default-followers"), (below, "below-minimum species")):
        missing = [m for m in group if f"`{m}`" not in doc]
        assert not missing, f"docs/DEPRECATION-24.10.md does not name {what}: {missing}"


def test_upgrade_doc_tracks_the_same_below_minimum_census() -> None:
    """The upgrade page is the queue: one species per PR, after a 25.12.7
    flash and apply. Its count is of the species whose qualification stands
    below the minimum (it was the 24.10.2 pins before 2026-12-26, when the
    image pins moved and the qualifications did not)."""
    doc = _doc("UPGRADE-TO-25.12.md")
    below = _below_by_qualification()
    assert f"current census is {len(below)} species below the minimum" in doc
    assert f"All {len(below)} species still below the minimum" in doc
    for stem in below:
        assert f"`{stem}`" in doc, f"docs/UPGRADE-TO-25.12.md does not name {stem}"
