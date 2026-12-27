#!/usr/bin/env python3
"""Validate all conwrt model JSON files against schemas/model.schema.json."""
from __future__ import annotations

import json
import sys
from pathlib import Path

try:
    from jsonschema import Draft7Validator
except ImportError:
    print("ERROR: jsonschema is required for model validation.", file=sys.stderr)
    print("  Install with: pip install jsonschema", file=sys.stderr)
    raise SystemExit(1) from None


ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT / "models"
SCHEMA_PATH = ROOT / "schemas" / "model.schema.json"

try:
    # a sibling of this script: the join, door-grounding and refusal rules
    # a schema cannot see because they need the whole model (ADR-0018)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import transitions_table
except ImportError as exc:  # pragma: no cover - a broken checkout
    print(f"ERROR: cannot import scripts/transitions_table.py: {exc}", file=sys.stderr)
    raise SystemExit(1) from None


def main() -> int:
    schema = json.loads(SCHEMA_PATH.read_text())
    validator = Draft7Validator(schema)
    failed = False
    loaded = []
    for path in sorted(MODELS_DIR.glob("*.json")):
        data = json.loads(path.read_text())
        loaded.append(data)
        errors = sorted(validator.iter_errors(data), key=lambda e: list(e.path))
        stem = path.stem
        if data.get("id") != stem:
            failed = True
            print(f"FAIL: {path.name}: id '{data.get('id')}' must match filename stem '{stem}'", file=sys.stderr)
        ow = data.get("openwrt", {})
        if not ow.get("device"):
            print(f"WARN: {path.name}: missing openwrt.device", file=sys.stderr)
        if not ow.get("profile"):
            failed = True
            print(f"FAIL: {path.name}: missing openwrt.profile (ASU ImageBuilder name)", file=sys.stderr)
        # the transition table's cross-model rules: one row per flash method,
        # every rung a door this model's record carries, X only with a reason
        table = [f"transitions: {problem}" for problem in transitions_table.table_problems(data)]
        if errors or table:
            failed = True
            print(f"FAIL: {path}", file=sys.stderr)
            for error in errors:
                location = ".".join(str(p) for p in error.path) or "<root>"
                print(f"  {location}: {error.message}", file=sys.stderr)
                # a oneOf says "not valid under any of the given schemas" and
                # nothing of what was wanted: say it here
                hint = _HINTS.get(str(error.path[-1]) if error.path else "", "")
                if hint and "is not valid under any of the given schemas" in error.message:
                    print(f"    {hint}", file=sys.stderr)
            for problem in table:
                print(f"  {problem}", file=sys.stderr)
        else:
            tested = data.get("tested_hardware", {})
            methods = set(data.get("flash_methods", {}).keys())
            untested = methods - set(tested.keys())
            if untested:
                print(f"  note: {path.name}: flash methods without tested_hardware: {', '.join(sorted(untested))}")
            print(f"OK: {path.name}")
    if not failed and loaded:
        counts = transitions_table.census(loaded)
        by_class = counts["by_class"]
        why = counts["why_x"]
        print(
            f"transition tables: {counts['models']} models, {counts['rows']} rows "
            f"(R {by_class['R']}, C {by_class['C']}, B {by_class['B']}, X {by_class['X']}); "
            f"{counts['unknown_times']} unknown times, {counts['unknown_rungs']} unknown rungs; "
            f"X because: {why['unknown time']} unknown time, {why['unknown rung']} unknown rung, "
            f"{why['empty ladder']} empty ladder, {why['untested method']} untested method, "
            f"{why['no proven rung']} no proven rung, {why['too few escape hatches']} too few escape hatches, "
            f"{why['known-broken']} known-broken (a row may have more than one reason)"
        )
    return 1 if failed else 0


#: What a `oneOf` wanted, for the two places it hides it.
_HINTS = {
    "expected_time": "an expected_time is {seconds, kind, source} or {unknown: true, resolves_by}; "
    "a source or resolves_by is no placeholder, and a measured time cites tested_hardware",
    "recovery_ladder": "a rung is {door, proven, source[, via, proven_by, note]} or {door: 'unknown', resolves_by}; "
    "a door the record cannot show is never proven",
}


if __name__ == "__main__":
    raise SystemExit(main())
