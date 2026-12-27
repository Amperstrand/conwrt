"""The per-model transition table: vocabulary, joins and refusal rules.

ADR-0018 ("Transitions as data, per model") and step S2 of
docs/roadmap/state-fabric-roadmap.md. Every model carries a `transitions`
array; schemas/model.schema.json types one row and states the structural
rules (an unknown time or rung forces class X, a B or C row needs a ladder,
an R row's ladder is empty). This module holds what a schema cannot see
because it needs the whole model:

- the join: one boot-layer row per flash method (`via`), exactly one row per
  config verb; the method's `resources_required` and `envelope` are that
  row's resource and envelope preconditions and are not repeated on it;
- door grounding: a ladder rung of a kind the record can show (serial
  console, TFTP, recovery HTTP, stock SSH/FTP/web) is refused when the
  model's own record does not carry that door; a rung that claims PROVEN
  through a flash method is refused when the record does not mark the
  method tested;
- the refusal: `refusal_reasons` says why a row is class X, so `make
  validate-models` fails a row that is X for a reason the table does not
  name, and a later reader never has to guess.

Read-only: nothing here writes a model, and nothing here touches a unit.
"""
from __future__ import annotations

from typing import Any

CLASSES = ("R", "C", "B", "X")

#: The firmware and boot layer's names (ADR-0018, "The model").
BOOT_STATES = ("stock", "fresh", "initramfs", "bootloader", "wedged", "dark")
BOOT_STATES_OR_ANY = BOOT_STATES + ("any",)

#: The config layer's states: `role` is safe-base plus one role delta.
CONFIG_STATES = ("safe-base", "role", "any")
CONFIG_VERBS = ("converge", "apply-role")

#: Door kinds a rung may name. The grounded ones are checked against the
#: model's record by `table_problems` (`_method_shows_door`); the rest rest
#: on the rung's `source`.
GROUNDED_DOORS = (
    "serial-console",
    "tftp",
    "recovery-http",
    "multicast",
    "netboot",
    "host-media",
    "stock-ssh",
    "stock-ftp",
    "stock-web-admin",
)
UNGROUNDED_DOORS = ("vendor-reimage", "second-slot", "deadman", "link-local", "failsafe")
DOORS = GROUNDED_DOORS + UNGROUNDED_DOORS

#: The deadman window a config transition is bounded by: `--deadman-window`
#: on the provision builder, default CONWRT_DEADMAN_WINDOW (docs/PROVISION-V1.md).
DEADMAN_WINDOW_SECONDS = 300
DEADMAN_WINDOW_SOURCE = "docs/PROVISION-V1.md: --deadman-window, default CONWRT_DEADMAN_WINDOW, 300 s"

#: Envelope elements that make a method unrunnable, not merely gated.
BROKEN_ENVELOPE = ("known-broken",)

#: The envelope element that says a bank must exist before the write.
BACKUP_ENVELOPE = "partition-backup"


def flash_methods(model: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The model's flash methods, by name (never None)."""
    return model.get("flash_methods") or {}


def transitions(model: dict[str, Any]) -> list[dict[str, Any]]:
    """The model's transition rows (never None)."""
    return model.get("transitions") or []


def method_tested(model: dict[str, Any], method: str) -> bool:
    """Whether conwrt's record marks this flash method exercised on a unit:
    an entry under the model's `tested_hardware`, a `tested_hardware` on
    the method itself, or `known_good: true` on it."""
    methods = flash_methods(model)
    entry = (model.get("tested_hardware") or {}).get(method)
    if isinstance(entry, dict) and entry.get("tested", True) is True:
        return True
    own = methods.get(method) or {}
    if "tested_hardware" in own:
        return True
    return own.get("known_good") is True


def rows_for(model: dict[str, Any], via: str) -> list[dict[str, Any]]:
    """Every row whose `via` is this method or verb (one, in a valid table)."""
    return [row for row in transitions(model) if row.get("via") == via]


def backup_required(model: dict[str, Any], method: str) -> bool:
    """Whether a bank must exist before this method's write: its row's
    precondition, which for a method row is the method's envelope carrying
    `partition-backup`. A method the model does not have keeps the old
    default of the one reader (`scripts/flash/device_profile.py`): required."""
    own = flash_methods(model).get(method)
    if own is None:
        return True
    return BACKUP_ENVELOPE in (own.get("envelope") or [])


def _method_shows_door(name: str, own: dict[str, Any], door: str) -> bool:
    """Whether one flash method of a model is a door of this kind, by what
    the method declares: its resources, its recovery coordinates, its name.
    Never its prose: a description that says 'no serial entry' must not
    ground a serial door (the MF286D is case-sealed)."""
    resources = set(own.get("resources_required") or [])
    if door == "serial-console":
        return "serial-console" in resources or "serial" in name
    if door == "tftp":
        return "tftp-server" in resources
    if door == "recovery-http":
        return bool(own.get("recovery_ip") and own.get("upload_endpoint"))
    if door == "multicast":
        return "multicast-l2" in resources
    if door == "netboot":
        return bool({"rescue-boot-tree", "boot-fat"} & resources)
    if door == "host-media":
        return bool({"sd-card", "usb-storage"} & resources)
    return door in resources  # stock-ssh, stock-ftp, stock-web-admin


def _has_door(model: dict[str, Any], door: str) -> bool:
    """Whether the model's record carries a door of this kind anywhere."""
    methods = flash_methods(model)
    if any(_method_shows_door(name, own, door) for name, own in methods.items()):
        return True
    if door == "serial-console":
        return "serial" in set(model.get("capabilities") or []) or "serial_console" in model
    return False


def _missing(what: str, resolves_by: Any) -> str:
    """One refusal reason: what is unknown and what would resolve it."""
    how = str(resolves_by or "").strip()
    return f"{what} unknown; resolves by: {how}" if how else f"{what} unknown (no resolving read is named)"


def refusal_reasons(model: dict[str, Any], row: dict[str, Any]) -> list[str]:
    """Why this row is refused for unattended use; empty when nothing in the
    table refuses it. Every reason names what is missing and what would
    resolve it. A row is class X exactly when this is non-empty."""
    reasons: list[str] = []
    when = row.get("expected_time") or {}
    if when.get("unknown"):
        reasons.append(_missing("expected time", when.get("resolves_by")))
    for rung in row.get("recovery_ladder") or []:
        if rung.get("door") == "unknown":
            reasons.append(_missing("recovery rung", rung.get("resolves_by")))
    if row.get("class") != "R" and not (row.get("recovery_ladder") or []):
        reasons.append("recovery ladder is empty: no door is recorded for this model")
    own = flash_methods(model).get(row.get("via") or "")
    broken = [item for item in BROKEN_ENVELOPE if own and item in (own.get("envelope") or [])]
    for item in broken:
        reasons.append(f"method {row['via']} is {item} in its envelope")
    return reasons


def table_problems(model: dict[str, Any]) -> list[str]:
    """The cross-model rules the schema cannot see. Empty means valid."""
    problems: list[str] = []
    rows = transitions(model)
    methods = flash_methods(model)

    seen: set[str] = set()
    for row in rows:
        rid = row.get("id") or "<no id>"
        if rid in seen:
            problems.append(f"transitions.{rid}: id is not unique")
        seen.add(rid)

    # the join: one boot-layer row per flash method, one row per config verb
    for method in methods:
        joined = [row for row in rows if row.get("layer") == "boot" and row.get("via") == method]
        if not joined:
            problems.append(f"transitions: flash method {method} has no row (add one with via {method!r})")
        elif len(joined) > 1:
            problems.append(f"transitions: flash method {method} has {len(joined)} rows; exactly one is allowed")
    for verb in CONFIG_VERBS:
        joined = [row for row in rows if row.get("layer") == "config" and row.get("via") == verb]
        if len(joined) != 1:
            problems.append(f"transitions: config verb {verb} has {len(joined)} rows; exactly one is required")

    for row in rows:
        rid = row.get("id") or "<no id>"
        layer = row.get("layer")
        via = row.get("via") or ""
        klass = row.get("class")
        if layer == "boot":
            if via not in methods:
                problems.append(f"transitions.{rid}: via {via!r} is not a flash method of this model")
            elif klass == "C":
                problems.append(f"transitions.{rid}: class C is the config class; a boot-layer row is B, R or X")
        elif layer == "config":
            if via not in CONFIG_VERBS:
                problems.append(f"transitions.{rid}: a config-layer row's via is one of {CONFIG_VERBS}, not {via!r}")
            elif klass == "B":
                problems.append(f"transitions.{rid}: class B is the boot-media class; a config-layer row is C, R or X")
        else:
            problems.append(f"transitions.{rid}: layer {layer!r} is not boot or config")

        # class X names its reasons, and only X carries them
        reasons = refusal_reasons(model, row)
        if reasons and klass != "X":
            problems.append(
                f"transitions.{rid}: class {klass} with {len(reasons)} reason(s) to refuse it — class X, or resolve: "
                + "; ".join(reasons)
            )

        for rung in row.get("recovery_ladder") or []:
            door = rung.get("door")
            if door == "unknown":
                continue
            rung_via = rung.get("via")
            if rung_via and rung_via not in methods:
                problems.append(f"transitions.{rid}: rung {door!r} via {rung_via!r} is not a flash method of this model")
            if door in GROUNDED_DOORS:
                if rung_via and rung_via in methods and not _method_shows_door(rung_via, methods[rung_via], door):
                    problems.append(
                        f"transitions.{rid}: rung {door!r} via {rung_via!r}: that method does not show a {door} door"
                    )
                if not rung_via and not _has_door(model, door):
                    problems.append(
                        f"transitions.{rid}: rung {door!r} names a door this model's record does not carry "
                        "(no capability, resource or method shows it)"
                    )
            if rung.get("proven") == "proven" and rung_via and rung_via in methods and not method_tested(model, rung_via):
                problems.append(
                    f"transitions.{rid}: rung {door!r} claims proven via {rung_via!r}, which the record does not mark tested"
                )
    return problems


def census(models: list[dict[str, Any]]) -> dict[str, Any]:
    """The tables in numbers: rows by class, the explicit unknowns, per
    model. `make validate-models` is the gate; this is the report."""
    by_class = {klass: 0 for klass in CLASSES}
    per_model: dict[str, dict[str, int]] = {}
    unknown_times = 0
    unknown_rungs = 0
    refused = 0
    for model in models:
        mid = model.get("id", "?")
        counts = {"rows": 0, "R": 0, "C": 0, "B": 0, "X": 0, "unknown_times": 0, "unknown_rungs": 0}
        for row in transitions(model):
            counts["rows"] += 1
            klass = row.get("class")
            if klass in counts:
                counts[klass] += 1
                by_class[klass] += 1
            if (row.get("expected_time") or {}).get("unknown"):
                counts["unknown_times"] += 1
            counts["unknown_rungs"] += sum(
                1 for rung in row.get("recovery_ladder") or [] if rung.get("door") == "unknown"
            )
            refused += bool(refusal_reasons(model, row))
        unknown_times += counts["unknown_times"]
        unknown_rungs += counts["unknown_rungs"]
        per_model[mid] = counts
    return {
        "models": len(models),
        "rows": sum(by_class.values()),
        "by_class": by_class,
        "unknown_times": unknown_times,
        "unknown_rungs": unknown_rungs,
        "refused_for_unattended_use": refused,
        "per_model": per_model,
    }
