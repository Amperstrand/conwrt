"""Attempt-scoped evidence for the card cold reset.

The problem this solves
-----------------------
`check_cold_reset()` decides whether a "ready / {} / ready" sequence proves the
card was really power-cycled. That is necessary but not sufficient: the three
strings are just JSON, and anything that can write a file can produce them. The
independent review reproduced exactly that — a stale or hand-written
`g3-state.json` authorized a download on a different unit, and an ignored SSH
failure left the caller believing a query had succeeded.

So this module does not ask "does the JSON look right". It asks
"was this evidence produced on this unit, in this boot, for this attempt, by a
collector that saw every command succeed, and is it recent".

Design
------
A record is bound to:

* **unit**      — board name plus the MAC of the management interface. Both are
                  read on the device, so a record from another box cannot be
                  replayed here.
* **boot**      — `/proc/sys/kernel/random/boot_id`. Identical before and after
                  the reset (a card reset is not a host reboot), and it changes
                  on reboot, so a record cannot outlive the boot it describes.
* **attempt**   — a UUID minted per collection, quoted in the log line the
                  operator sees, so evidence is never silently reused for a
                  second paid attempt.
* **steps**     — every query's *status* is recorded alongside its output. A
                  failed query is a failed step; it can never be read as an
                  observation, which is how "empty" used to masquerade as
                  "measured".
* **time**      — collection wall-clock, checked against a max age.

The digest covers the canonical form of all of the above, so editing any field
invalidates the record. This is not a signature and does not defend against an
attacker with control of this code — its job is to stop accidental and casual
acceptance of wrong-unit, stale, or fabricated evidence, which is the class the
review actually demonstrated.

The collector is pure in the sense that matters for testing: it takes the raw
command results as data and returns a verdict. The SSH driving lives in the
runbook, so every rule here is testable offline.
"""

from __future__ import annotations

import hashlib
import json
import math
import time
from dataclasses import dataclass, field

# Every step must succeed. The names are the record's keys.
REQUIRED_STEPS = ("baseline", "power_off", "during_off", "power_on", "after")

SCHEMA_VERSION = 1

# A record older than this is not evidence of the unit's CURRENT session state.
DEFAULT_MAX_AGE_S = 900


class EvidenceError(RuntimeError):
    """Raised when evidence cannot authorize a paid download."""


@dataclass
class Step:
    """One command's outcome. `rc` is authoritative; `out` is only payload."""

    name: str
    rc: int
    out: str = ""

    def as_dict(self) -> dict:
        return {"name": self.name, "rc": self.rc, "out": self.out}


@dataclass
class Unit:
    board: str
    mac: str

    def as_dict(self) -> dict:
        return {"board": self.board, "mac": self.mac}


def _canonical(payload: dict) -> bytes:
    """Stable serialization: sorted keys, no incidental whitespace."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def digest(payload: dict) -> str:
    """SHA-256 over the canonical form of the record minus its own digest."""
    body = {k: v for k, v in payload.items() if k != "digest"}
    return hashlib.sha256(_canonical(body)).hexdigest()


def build_record(
    unit: Unit,
    boot_id: str,
    steps: list[Step],
    attempt_id: str,
    collected_at: float | None = None,
) -> dict:
    """Assemble a record. Ordering does not matter; missing steps do."""
    payload = {
        "schema": SCHEMA_VERSION,
        "unit": unit.as_dict(),
        "boot_id": boot_id,
        "attempt_id": attempt_id,
        "collected_at": time.time() if collected_at is None else collected_at,
        "steps": [s.as_dict() for s in steps],
    }
    payload["digest"] = digest(payload)
    return payload


@dataclass
class Verdict:
    ok: bool
    reasons: list[str] = field(default_factory=list)

    def require(self) -> None:
        if not self.ok:
            raise EvidenceError("; ".join(self.reasons))

    def __str__(self) -> str:  # pragma: no cover - formatting only
        return "ok" if self.ok else "BLOCKED: " + "; ".join(self.reasons)


def verify_record(
    record: dict | str | None,
    expected_unit: Unit,
    expected_boot_id: str,
    now: float | None = None,
    max_age_s: int = DEFAULT_MAX_AGE_S,
) -> Verdict:
    """Decide whether `record` authorizes a download on `expected_unit` NOW.

    Every check is a separate reason so a blocked run says which one failed.
    """
    reasons: list[str] = []

    if isinstance(record, str):
        try:
            record = json.loads(record)
        except ValueError:
            return Verdict(False, ["evidence is not valid JSON"])
    if not isinstance(record, dict):
        return Verdict(False, ["no evidence record"])

    if record.get("schema") != SCHEMA_VERSION:
        reasons.append(f"unknown evidence schema {record.get('schema')!r}")

    # Integrity first: nothing else matters if the record was edited.
    if record.get("digest") != digest(record):
        reasons.append("digest does not match the record (edited or truncated)")

    # Unit binding: this is what stops another box's record being replayed.
    unit = record.get("unit") or {}
    if not isinstance(unit, dict):
        reasons.append("unit identity missing")
    else:
        if unit.get("board") != expected_unit.board:
            reasons.append(
                f"evidence is from a different board ({unit.get('board')!r} != "
                f"{expected_unit.board!r})"
            )
        if unit.get("mac") != expected_unit.mac:
            reasons.append(
                f"evidence is from a different unit (MAC {unit.get('mac')!r} != "
                f"{expected_unit.mac!r})"
            )

    # Boot binding: a record cannot outlive the boot it describes.
    if not expected_boot_id:
        reasons.append("current boot id unknown — cannot bind evidence to this boot")
    elif record.get("boot_id") != expected_boot_id:
        reasons.append("evidence was collected in a different boot")

    # Age. Two crafted-input escapes the first version had, both found by
    # review: Python's json.loads accepts `NaN`/`Infinity` (json.dumps emits
    # them), and a NaN stamp compares False against BOTH age bounds, so it
    # slipped past the freshness check entirely; and an int too large for
    # float() raises OverflowError instead of blocking. A stamp that is not a
    # finite real number is not a stamp.
    stamp_age: float | None = None
    raw_stamp = record.get("collected_at")
    if not isinstance(raw_stamp, bool) and isinstance(raw_stamp, (int, float)):
        try:
            stamp = float(raw_stamp)
        except (OverflowError, ValueError):  # a number too large for float
            stamp = None
        stamp_age = stamp if stamp is not None and math.isfinite(stamp) else None
    if stamp_age is None:
        reasons.append("evidence has no collection timestamp")
    else:
        current = time.time() if now is None else now
        age = current - stamp_age
        if age < 0:
            reasons.append("evidence timestamp is in the future")
        elif age > max_age_s:
            reasons.append(f"evidence is {int(age)}s old (max {max_age_s}s)")

    if not record.get("attempt_id"):
        reasons.append("evidence has no attempt id")

    # Steps: presence, status, and then the actual observation.
    steps = record.get("steps")
    if not isinstance(steps, list) or not steps:
        return Verdict(False, reasons + ["evidence has no steps"])
    seen: dict[str, Step] = {}
    for raw in steps:
        if not isinstance(raw, dict) or "name" not in raw:
            reasons.append("a step is malformed")
            continue
        # `False == 0` in Python, so an `"rc": false` in a crafted file read
        # as a SUCCEEDED step (review finding on the collector's record). A
        # status that is not a real integer is malformed, never a success.
        raw_rc = raw.get("rc", -1)
        if isinstance(raw_rc, bool) or not isinstance(raw_rc, int):
            reasons.append(f"step {raw['name']} has a malformed status (rc={raw_rc!r})")
            raw_rc = -1
        seen[raw["name"]] = Step(raw["name"], raw_rc, raw.get("out", ""))

    missing = [n for n in REQUIRED_STEPS if n not in seen]
    if missing:
        reasons.append(f"missing steps: {', '.join(missing)}")
    for name in REQUIRED_STEPS:
        step = seen.get(name)
        if step is not None and step.rc != 0:
            # The review's finding: an ignored failure used to look like an
            # observation. A non-zero status is not evidence of anything.
            reasons.append(f"step {name} failed (rc={step.rc})")

    # Only now interpret the payloads, and only from steps that succeeded.
    if not missing and all(seen[n].rc == 0 for n in REQUIRED_STEPS):
        def parse(name: str) -> dict | None:
            try:
                value = json.loads(seen[name].out)
            except (ValueError, TypeError):
                return None
            return value if isinstance(value, dict) else None

        before, during, after = parse("baseline"), parse("during_off"), parse("after")
        if before is None or after is None:
            reasons.append("baseline/after payload is not a JSON object")
        elif before.get("card_application_state") != "ready" or "error" in before:
            reasons.append("card not ready at baseline")
        else:
            if during is None:
                reasons.append("powered-off state is not a JSON object")
            elif during != {}:
                # The card must be GONE. This is the whole point of the reset.
                reasons.append(
                    "card still reported while powered off — no reset occurred"
                )
            if after.get("card_application_state") != "ready" or "error" in after:
                reasons.append("card did not return to ready")

    return Verdict(not reasons, reasons)
