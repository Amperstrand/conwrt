"""The gate order is a contract: docs/ESIM-GATE-ORDER.md must match the script.

The order of the gates in tools/nadanada/nr7101-esim-gates.sh was paid for
once already (a gate that aborted on an empty eUICC, a re-power aimed at the
wrong slot namespace). A document that drifts from the script is worse than
no document, so this test pins the two against each other: every gate listed
in the doc table exists, and the doc's order is the script's run_all order.

It also pins the two statements that were corrected after a consultant
review, because both were repeated in prose elsewhere: local eUICC
provisioning does not require QMI UIM Remote, and an lpac AT timeout under an
unqualified runtime environment is not evidence that the APDU channel is
broken.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
GATES = REPO / "tools" / "nadanada" / "nr7101-esim-gates.sh"
DOC = REPO / "docs" / "ESIM-GATE-ORDER.md"


def _run_all_order() -> list[str]:
    text = GATES.read_text()
    body = text.split("\nrun_all() {", 1)[1].split("\n}", 1)[0]
    # the first occurrence of each gate, in the order run_all calls them
    seen: list[str] = []
    for name in re.findall(r"gate_[a-z_]+", body):
        if name not in seen:
            seen.append(name)
    return seen


def _doc_order() -> list[str]:
    text = DOC.read_text()
    # backticked gate names in the first column of the table, in table order
    return re.findall(r"^\| \d+[a-z]? \| `(gate_[a-z_]+)`", text, flags=re.M)


def test_doc_exists_and_names_the_script():
    assert DOC.exists()
    assert "tools/nadanada/nr7101-esim-gates.sh" in DOC.read_text()


def test_every_gate_in_the_doc_is_a_real_function():
    text = GATES.read_text()
    for name in _doc_order():
        assert f"\n{name}() {{" in text, f"documented gate {name} is not defined"


def test_doc_order_equals_run_all_order():
    script = _run_all_order()
    doc = _doc_order()
    # gate_cold_repower is inside the --repower branch of run_all; it is a
    # gate the operator opts into, and the doc lists it as its own row.
    assert doc[: len(script)] == script, (doc, script)
    assert "gate_cold_repower" in doc


def test_run_all_still_stops_at_the_first_failure():
    body = GATES.read_text().split("\nrun_all() {", 1)[1].split("\n}", 1)[0]
    assert "|| return 1" in body


def test_diagnostics_is_not_part_of_run_all():
    body = GATES.read_text().split("\nrun_all() {", 1)[1].split("\n}", 1)[0]
    assert "gate_diagnostics" not in body
    assert "gate_diagnostics" in DOC.read_text()


def test_doc_keeps_the_two_corrections():
    text = DOC.read_text()
    assert "does not require QMI UIM Remote" in text
    assert "not evidence" in text and "APDU channel" in text


def test_doc_does_not_present_e750_provisioning_as_proven():
    text = DOC.read_text()
    assert "no `lpac`" in text
    assert "before spending anything on that unit" in text
