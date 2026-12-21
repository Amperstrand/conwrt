"""A doc that cites `make <target>` must cite a target that EXISTS.

Hit 2026-12-21. The N1b blocker paragraph in the cellular roadmap ended
"`make failover-verify` has no target". That target is in the Makefile and is
pinned by `test_makefile_exposes_the_lifecycle`; what was missing was a UNIT to
point it at. Read as written, the sentence sends the next reader to write a
target that already exists (and, worse, to believe the gate is unbuilt when the
blocker is hardware).

The direction pinned here is the one nothing else covered: docs -> Makefile.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAKEFILE = ROOT / "Makefile"

# The docs a reader follows when they go to run the gate.
CITED_DOCS = (
    ROOT / "docs" / "roadmap" / "nr7101-cellular-roadmap.md",
    ROOT / "docs" / "nr7101" / "FAILOVER-PBR.md",
)

# `make the` / `make a` are prose, not targets. Any other bare word after `make`
# in these docs is a citation the reader will paste into a shell.
PROSE = {"the", "a", "an", "it", "them", "sure", "this", "that", "one", "and"}


def makefile_targets() -> set[str]:
    body = MAKEFILE.read_text()
    return set(re.findall(r"(?m)^([A-Za-z0-9_.-]+):", body))


def cited_targets(path: Path) -> set[str]:
    body = path.read_text()
    found = set(re.findall(r"make ([a-z][a-z0-9_.-]*)", body))
    return {t for t in found if t not in PROSE}


def test_every_make_target_cited_in_the_nr7101_docs_exists():
    """A renamed or removed target must not leave a doc pointing at nothing."""
    targets = makefile_targets()
    missing = {}
    for doc in CITED_DOCS:
        assert doc.is_file(), f"cited doc is gone: {doc}"
        gone = sorted(t for t in cited_targets(doc) if t not in targets)
        if gone:
            missing[doc.name] = gone
    assert not missing, f"docs cite make targets that do not exist: {missing}"
    # The two the gate path depends on, named so a rename cannot pass silently
    # by simply deleting the citation.
    assert {"failover-verify", "failover-dataplane"} <= targets


def test_no_doc_calls_an_existing_target_missing():
    """The defect: a doc claiming a target has "no target".

    `make failover-verify` needs `HOST=`; without it the recipe prints usage and
    exits 1. That is a missing UNIT, and saying "no target" is a different and
    false claim about the Makefile.
    """
    targets = makefile_targets()
    offenders = []
    for doc in CITED_DOCS:
        body = doc.read_text()
        for match in re.finditer(r"`make ([a-z][a-z0-9_.-]*)`", body):
            name = match.group(1)
            if name not in targets:
                continue
            window = body[match.start(): match.start() + 220]
            if re.search(r"has no target", window):
                offenders.append(f"{doc.name}: `make {name}` called missing")
    assert not offenders, offenders
