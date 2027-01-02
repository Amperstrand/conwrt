"""The device / vendor / preset counts the hand-maintained docs state must
match the tree.

llms.txt, llms-full.txt and docs/index.html carry those counts as prose and
nothing generates them, so this is what keeps them from going stale again
(they said 21 devices / 7 vendors / 21 presets while the tree had 29 / 11 /
51 — ops #671 E1)."""
from __future__ import annotations

import re
from pathlib import Path

from model_loader import list_models
from use_cases import registry as use_case_registry

ROOT = Path(__file__).resolve().parents[1]


def _counts() -> tuple[int, int, int]:
    """(models, vendors, use-case presets), read the way the CLI reads them."""
    models = list_models()
    return len(models), len({m.get("vendor") for m in models}), len(use_case_registry())


def test_llms_txt_counts_match_the_tree():
    models, vendors, _presets = _counts()
    text = (ROOT / "llms.txt").read_text()
    assert f"{models} devices supported across {vendors} vendors" in text
    assert f"all {models} supported devices" in text
    assert f"{models} device JSON files" in text
    # and no other device count that disagrees
    for claimed in re.findall(r"\b(\d+) (?:devices|device JSON files|supported devices)\b", text):
        assert int(claimed) == models, claimed


def test_llms_full_counts_match_the_tree():
    models, _vendors, presets = _counts()
    text = (ROOT / "llms-full.txt").read_text()
    assert f"SUPPORTED DEVICES ({models} models)" in text
    assert f"USE CASE PRESETS ({presets} presets)" in text
    assert f"all {models} models" in text
    assert f"# {models} device model JSON files" in text
    assert f"# {presets} use case preset plugins" in text


def test_index_html_counts_match_the_tree():
    models, vendors, presets = _counts()
    text = (ROOT / "docs" / "index.html").read_text()
    assert f"{models} devices supported across {vendors} vendors" in text
    assert f"{models} Supported Devices" in text
    assert f"{presets} Pre-configured Presets" in text
