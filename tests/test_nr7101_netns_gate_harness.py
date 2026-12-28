"""Pin the netns failover gate's setup-noise flake (conwrt#1443).

The gate in ``tests/test_nr7101_failover_netns_e2e.py`` counts datagrams at a
real UDP socket in the "world" namespace. It used to start counting on a COLD
topology: the first burst is sent while one side's neighbour entry is still in
``DELAY``, one datagram is lost after the router's forward counter (which
recorded it), and the gate goes red on setup noise — measured 1 run in 5, and
always on a *forward* phase, never on the failover it exists to measure (#1443).

A gate that goes red on setup noise is worse than useless: it trains the
operator to re-run until green, which is exactly how a real regression hides.

These tests are hermetic (no namespaces, no sudo, unit tier: they read the
harness source). They pin the two halves of the fix and prove both pins can go
red by mutating the source in memory:

  * the counted phases start from a PRIMED path — one datagram, required to
    arrive, its receipt recorded as the baseline;
  * no receipt assertion compares an absolute total to a literal, so a later
    edit cannot reintroduce the cold-start assumption by arithmetic.

The real proof that the flake is gone is a repeated run of the gate itself; this
file only stops the shape from coming back silently.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).parents[1]
GATE = REPO / "tests/test_nr7101_failover_netns_e2e.py"


def _body(src: str, name: str) -> str:
    """The body of a method/function, up to the next same-indent def."""
    m = re.search(rf"^(\s*)def {name}\(.*?(?=^\1(?:def |@)|\Z)", src, re.S | re.M)
    return m.group(0) if m else ""


def _defects(src: str) -> list[str]:
    """Every cold-start/counting defect the source still carries."""
    out: list[str] = []

    start_sink = _body(src, "start_sink")
    if "self.prime_path(" not in start_sink:
        out.append(
            "start_sink does not prime the path: the counted phases would begin on a "
            "cold topology and lose the first datagram to neighbour resolution (#1443)"
        )

    primer = _body(src, "prime_path")
    if not primer:
        out.append("there is no prime_path(): nothing establishes a known-good baseline")
    elif "self.primed" not in primer:
        out.append("prime_path() does not record the primed baseline (self.primed)")

    # An absolute receipt total is the other half of the defect: the phases may
    # all be delta-based and one summary line still asserts `== 3 * BURST`,
    # which is true only if nothing was primed.
    for n, line in enumerate(src.splitlines(), 1):
        stripped = line.split("#", 1)[0]
        if re.search(r"received\(\)\s*==\s*\d", stripped):
            out.append(
                f"line {n} compares an absolute receipt count to a literal: {stripped.strip()!r}"
            )

    if not re.search(r"received\(\)\s*-\s*\w+\.primed\s*==", src):
        out.append(
            "the total-receipt witness does not subtract the primed baseline, so it "
            "cannot be true on a primed path"
        )
    return out


def test_the_gate_never_counts_on_a_cold_topology_and_the_total_is_primed():
    defects = _defects(GATE.read_text())
    assert not defects, "the netns gate can go red on setup noise:\n  " + "\n  ".join(defects)


def test_the_pin_goes_red_when_the_primer_is_removed():
    """The mutation the pin exists for: a phase that counts from a cold path."""
    src = GATE.read_text()
    mutated = src.replace("        self.prime_path()\n", "", 1)
    assert mutated != src, "no unindented self.prime_path() call to remove; update the mutation"
    defects = _defects(mutated)
    assert any("does not prime the path" in d for d in defects), defects


def test_the_pin_goes_red_when_an_absolute_receipt_total_returns():
    """The other mutation: a summary line that assumes nothing was primed."""
    src = GATE.read_text()
    lines = src.splitlines(keepends=True)
    target = next(
        (n for n, line in enumerate(lines) if re.search(r"received\(\)\s*-\s*\w+\.primed\s*==", line)),
        None,
    )
    assert target is not None, "the primed total assertion is not where the mutation expects it"
    indent = lines[target][: len(lines[target]) - len(lines[target].lstrip())]
    lines[target] = f"{indent}assert topo.received() == 3 * BURST\n"
    mutated = "".join(lines)
    defects = _defects(mutated)
    assert any("absolute receipt count" in d for d in defects), defects
    assert any("does not subtract the primed baseline" in d for d in defects), defects
