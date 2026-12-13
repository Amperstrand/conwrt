"""Guard AGENTS.md lab single-source-of-truth rules (ADR-0005, #1037).

ADR-0005 retired Amperstrand/conwrt-lab and data/lab.yaml in favor of
Amperstrand/conwrt-bench (registry/devices/<id>.yaml + labgrid/seed.yaml).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
AGENTS_MD = REPO_ROOT / "AGENTS.md"

_RETIRED_TOKEN = re.compile(r"\b(?:conwrt-lab|CONWRT_LAB)\b|(?:\bdata/)?lab\.yaml\b")
_RETIREMENT_CUE = re.compile(
    r"\b(?:retired|read-only|archived|superseded)\b"
    r"|\b(?:do not|don't|never)\s+(?:update|write|use|add|commit|touch)\b",
    re.IGNORECASE,
)
_ACTIVE_RETIRED_DIRECTIVE = re.compile(
    r"(?:"
    r"writable\s+registry"
    r"|ends\s+by\s+updating\s+`?(?:data/)?lab\.yaml`?"
    r"|declared\s+in\b[^.\n]*conwrt-lab"
    r"|lab\.yaml\s+must\s+reflect"
    r"|registry\s+commit\*\*?\s+in\s+`?conwrt-lab`?"
    r"|CONWRT_LAB="
    r")",
    re.IGNORECASE,
)
_HEADING = re.compile(r"^##\s+(.+)$", re.MULTILINE)


def _h2_sections(text: str) -> list[tuple[str, str]]:
    matches = list(_HEADING.finditer(text))
    sections: list[tuple[str, str]] = []
    for idx, match in enumerate(matches):
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
        sections.append((match.group(1).strip(), text[start:end].strip()))
    return sections


def _sentences(text: str) -> list[str]:
    units: list[str] = []
    paragraph_lines: list[str] = []

    def flush() -> None:
        if not paragraph_lines:
            return
        collapsed = " ".join(line.strip() for line in paragraph_lines)
        units.extend(s.strip() for s in re.split(r"(?<=[.!?])\s+|;\s+", collapsed) if s.strip())
        paragraph_lines.clear()

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            flush()
        elif stripped.startswith("#"):
            flush()
            units.append(stripped)
        else:
            paragraph_lines.append(stripped)
    flush()
    return units


def _retired_lab_ssot_directives(text: str) -> list[str]:
    findings: list[str] = []
    for sentence in _sentences(text):
        if not _RETIRED_TOKEN.search(sentence):
            continue
        if sentence.startswith("#"):
            findings.append(sentence)
        elif _ACTIVE_RETIRED_DIRECTIVE.search(sentence) or not _RETIREMENT_CUE.search(sentence):
            findings.append(sentence)
    return findings


def test_agents_has_single_adr0005_lab_ssot_section() -> None:
    text = AGENTS_MD.read_text(encoding="utf-8")
    ssot_sections = [
        (heading, body)
        for heading, body in _h2_sections(text)
        if "single source of truth" in heading.lower() and "lab" in heading.lower()
    ]
    assert len(ssot_sections) == 1, f"expected 1 lab SSOT section, found {[h for h, _ in ssot_sections]}"
    heading, body = ssot_sections[0]
    assert "conwrt-bench" in heading
    assert "ADR-0005" in heading

    lower = body.lower()
    for required in (
        "Amperstrand/conwrt-bench",
        "CONWRT_BENCH",
        "registry/devices/<id>.yaml",
        "labgrid/seed.yaml",
        "tools/validate.sh",
        "history:",
        "last_seen:",
        "Amperstrand/conwrt-lab",
        "data/lab.yaml",
        "data/inventory.jsonl",
    ):
        assert required in body, f"missing {required!r} in AGENTS.md lab SSOT section"

    assert "before the first write" in lower
    assert "owner policies" in lower
    assert "same session" in lower
    assert "never" in lower and "rebase" in lower and "force-push" in lower


def test_agents_has_no_retired_lab_registry_directives() -> None:
    text = AGENTS_MD.read_text(encoding="utf-8")
    findings = _retired_lab_ssot_directives(text)
    assert not findings, "AGENTS.md still directs agents to retired lab registries:\n" + "\n".join(findings)


@pytest.mark.parametrize(
    "prose",
    [
        "## Lab Single Source of Truth (2026-09-28): data/lab.yaml + generated labgrid",
        "**data/lab.yaml is the ONE writable registry** (gitignored — contains MACs).",
        "1. Every state-changing operation ENDS by updating data/lab.yaml.",
        "All lab hardware is declared in the **private repo `Amperstrand/conwrt-lab`** (`lab.yaml`).",
        "Resolve from the registry: `CONWRT_LAB=<conwrt-lab checkout>`.",
        "4. **State changes end with a registry commit** in conwrt-lab — lab.yaml must reflect it.",
        "Env: `CONWRT_LAB` (this registry checkout) and `CONWRT_BENCH`.",
        "Retired data/lab.yaml is still the ONE writable registry.",
        "Do not update data/lab.yaml. Commit changes in conwrt-lab instead.",
        "Do not update data/lab.yaml; commit to conwrt-lab instead.",
        "Update data/lab.yaml (never skip this).",
    ],
)
def test_detector_flags_retired_registry_instructions(prose: str) -> None:
    assert _retired_lab_ssot_directives(prose), f"expected retired directive to be flagged: {prose!r}"


@pytest.mark.parametrize(
    "prose",
    [
        (
            "**Retired registries (do not write):** `Amperstrand/conwrt-lab` (archived,\n"
            "read-only) and `data/lab.yaml` were retired as duplicate registries on\n"
            "2026-09-28 (ADR-0005). Do not update `data/lab.yaml` or commit to `conwrt-lab`."
        ),
        "Update `$CONWRT_BENCH/registry/devices/<id>.yaml` and run `tools/validate.sh`.",
        "## Lab Single Source of Truth — conwrt-bench (ADR-0005)",
    ],
)
def test_detector_accepts_adr0005_retirement_notices(prose: str) -> None:
    assert _retired_lab_ssot_directives(prose) == []
