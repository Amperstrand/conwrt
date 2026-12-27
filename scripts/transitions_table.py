"""The per-model transition table: vocabulary, joins and refusal rules.

ADR-0018 ("Transitions as data, per model") and step S2 of
docs/roadmap/state-fabric-roadmap.md. Every model carries a `transitions`
array; schemas/model.schema.json types one row and states the structural
rules (an unknown time or rung forces class X, a B or C row needs a ladder,
an R row's ladder is empty and says `writes: "nothing"`, a door the record
cannot show is a rumor). This module holds what a schema cannot see
because it needs the whole model:

- the join: one boot-layer row per flash method (`via`), exactly one row per
  config verb; the method's `resources_required` and `envelope` are that
  row's resource and envelope preconditions and are not repeated on it;
- door grounding: a ladder rung of a kind the record can show (serial
  console, TFTP, recovery HTTP, multicast, netboot, host media, stock
  SSH/FTP/web) is refused when the model's own record does not carry that
  door — never through prose: the MF286D's "no-serial entry" must not
  ground a serial door;
- what is proven: a rung is `proven` only through a flash method of the
  model that the record marks tested (`tested_hardware` with `tested:
  true`; `known_good` is not a test);
- the bar for class B: a tested method and at least one proven rung;
- what `writes: "nothing"` cannot sit on: a method that requires a write
  resource, or a destination that is an installed system (`fresh`,
  `stock`) — class R is a read, or a RAM-only boot that ends in
  `initramfs`; and, for the two ungrounded doors that name a method, that
  the method reaches the unit through the vendor's own machinery;
- the refusal: `refusal_reasons` says why a row is X, so `make
  validate-models` fails a row that is X for a reason the table does not
  name — and a row that is X with no reason at all.

The rules a reader cannot check (what grounds the five doors the record
cannot show, what moves a row from X to B, and which of these are the
owner's to reverse) are in docs/STATE-VERDICT.md.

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
#: model's record by `table_problems` (`_method_shows_door`); the ungrounded
#: ones are rumors in the table (the schema forces `proven: rumor`), and
#: what would ground each is stated in docs/STATE-VERDICT.md.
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

#: Ungrounded doors that are a method of this model or nothing: the
#: vendor's own loader, the method whose record shows a fallback slot.
UNGROUNDED_DOORS_NEEDING_VIA = ("vendor-reimage", "second-slot")

#: What a flash method requires when it reaches the unit through the
#: vendor's own machinery, as opposed to OpenWrt's own shell (`ssh-service`
#: alone) or a boot medium written on the host: a stock door (the vendor's
#: running system), the vendor's multicast loader, or the vendor's
#: bootloader (its recovery server, its TFTP, its console). The `via` of a
#: `vendor-reimage` or `second-slot` rung must name such a method: the
#: vendor's own image goes through the vendor's loader, and a slot that
#: stays as it was is left by a write made from outside it. Membership
#: alone accepted `vendor-reimage` via `sysupgrade` (second review of
#: PR #1463, N5). Never a method's prose: what it requires.
VENDOR_OR_RECOVERY_RESOURCES = (
    "stock-ssh",
    "stock-ftp",
    "stock-web-admin",
    "multicast-l2",
    "recovery-subnet",
    "serial-console",
)

#: The deadman window a config transition is bounded by: `--deadman-window`
#: on the provision builder, default CONWRT_DEADMAN_WINDOW (docs/PROVISION-V1.md).
DEADMAN_WINDOW_SECONDS = 300
DEADMAN_WINDOW_SOURCE = "docs/PROVISION-V1.md: --deadman-window, default CONWRT_DEADMAN_WINDOW, 300 s"

#: Envelope elements that make a method unrunnable, not merely gated.
BROKEN_ENVELOPE = ("known-broken",)

#: The envelope element that says a bank must exist before the write.
BACKUP_ENVELOPE = "partition-backup"

#: Resources that mean the method writes to the unit or to what it boots
#: from. A row that says `writes: "nothing"` cannot have a method that
#: requires one of them.
WRITE_RESOURCES = frozenset({"bootenv-write", "usb-storage", "sd-card", "usb-data-link"})

#: The destinations that are an installed system. A row that says
#: `writes: "nothing"` cannot end in one, whatever its method declares: an
#: installed system was written (the second review of PR #1463, N1 — a class R
#: row was accepted on `recovery-http` because that method declares no write
#: resource). A RAM-only boot ends in `initramfs`.
INSTALLED_STATES = ("fresh", "stock")

#: Doors that reach a unit after a failed config write, beyond the link-local
#: door every OpenWrt unit has (ADR-0018 D3, invariant 6): a serial console,
#: a bootloader's network door, a boot medium written on the host. AGENTS.md,
#: "Escape-Hatch Discipline" rule 1: fewer than two verified doors means
#: stop — so a config row is refused for unattended use on a species whose
#: record holds fewer than two.
HATCH_DOORS = ("serial-console", "tftp", "recovery-http", "multicast", "netboot", "host-media")


def flash_methods(model: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The model's flash methods, by name (never None)."""
    return model.get("flash_methods") or {}


def transitions(model: dict[str, Any]) -> list[dict[str, Any]]:
    """The model's transition rows (never None)."""
    return model.get("transitions") or []


def method_tested(model: dict[str, Any], method: str) -> bool:
    """Whether conwrt's record marks this flash method exercised on a unit:
    an entry under the model's `tested_hardware` keyed by the method, or a
    `tested_hardware` on the method itself, and in either case `tested:
    true`. Nothing else is a test: `known_good` says a method worked, an
    entry without `tested` is a note, and both read as not tested."""
    record = (model.get("tested_hardware") or {}).get(method)
    if _says_tested(record):
        return True
    return _says_tested((flash_methods(model).get(method) or {}).get("tested_hardware"))


def _says_tested(entry: Any) -> bool:
    return isinstance(entry, dict) and entry.get("tested") is True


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
        # the bootloader's recovery server: reached by a button at power-on,
        # on a recovery subnet. A stock web UI's upload endpoint is not one
        # (linksys-jnap-cve has both coordinates and requires stock-web-admin)
        return bool(
            own.get("recovery_ip")
            and own.get("upload_endpoint")
            and "button" in resources
            and "recovery-subnet" in resources
        )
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
        if "serial" in set(model.get("capabilities") or []):
            return True
        # a console the record marks `conditional` is a door only under the
        # condition its note states — a VM's ttyS0 is one only when the VM
        # is started with an interactive serial backend, and conwrt's own
        # fixture starts it with a log. Named in the record, never counted.
        console = model.get("serial_console")
        return isinstance(console, dict) and console.get("conditional") is not True
    return False


def method_reaches_vendor(name: str, own: dict[str, Any]) -> bool:
    """Whether one flash method of a model reaches the unit through the
    vendor's own machinery — a stock door, the vendor's multicast loader,
    or the vendor's bootloader — by what it requires, never its prose."""
    return bool(set(own.get("resources_required") or []) & set(VENDOR_OR_RECOVERY_RESOURCES))


def escape_hatches(model: dict[str, Any]) -> list[str]:
    """The doors a unit of this model keeps after a failed config write, by
    the model's own record: the link-local door, then one entry per other
    door kind the record carries."""
    hatches = ["link-local"]
    hatches += [door for door in HATCH_DOORS if _has_door(model, door)]
    return hatches


def writes_nothing(row: dict[str, Any]) -> bool:
    """Whether the row says, in the table, that it writes nothing (class R)."""
    return row.get("writes") == "nothing"


def _lack(what: str, resolves_by: Any) -> str:
    """One refusal reason: what is unknown or unproven — the caller's words,
    with their own verb — and the read that would resolve it."""
    how = str(resolves_by or "").strip()
    return f"{what}; resolves by: {how}" if how else f"{what} (no resolving read is named)"


def refusal_reasons(model: dict[str, Any], row: dict[str, Any]) -> list[str]:
    """Why this row is refused for unattended use; empty when nothing in the
    table refuses it. A row is class X exactly when this is non-empty, and
    `table_problems` holds both directions. Every reason names what is
    missing and what would resolve it.

    The bar for class B (the conservative reading of ADR-0018 D1 and D7 —
    unattended only when the envelope is complete, and an unexercised
    recovery rung is not a rung): a boot-media write needs a time budget, a
    ladder with no unknown or missing rung, a method the record marks
    tested, and at least one proven rung. A config transition needs a
    deadman's budget and two escape hatches in the model's record."""
    reasons: list[str] = []
    via = row.get("via") or ""
    methods = flash_methods(model)
    own = methods.get(via)
    ladder = row.get("recovery_ladder") or []
    when = row.get("expected_time") or {}
    if when.get("unknown"):
        reasons.append(_lack("expected time unknown", when.get("resolves_by")))
    for rung in ladder:
        if rung.get("door") == "unknown":
            reasons.append(_lack("recovery rung unknown", rung.get("resolves_by")))
    nothing_written = writes_nothing(row)
    if not nothing_written and not ladder:
        reasons.append("recovery ladder is empty: no door is recorded for this model")

    broken = [item for item in BROKEN_ENVELOPE if own and item in (own.get("envelope") or [])]
    for item in broken:
        reasons.append(f"method {via} is {item} in its envelope")

    if row.get("layer") == "boot" and not nothing_written:
        # the bar for B: the method exercised, and one door exercised
        if own is not None and not method_tested(model, via):
            reasons.append(
                _lack(
                    f"method {via} is not marked tested in the record",
                    f"run {via} on a unit of this model and bank the result in its tested_hardware",
                )
            )
        if ladder and all(rung.get("door") != "unknown" for rung in ladder) and not any(
            rung.get("proven") == "proven" for rung in ladder
        ):
            reasons.append(
                _lack(
                    "no recovery rung is proven",
                    "exercise one door end to end on this model (a from-flash recovery drill) and "
                    "mark it proven through the method the record then marks tested",
                )
            )

    if row.get("layer") == "config":
        hatches = escape_hatches(model)
        if len(hatches) < 2:
            reasons.append(
                _lack(
                    f"only {len(hatches)} escape hatch(es) in the record for this species ({', '.join(hatches)})",
                    "record a second door for this species in its model, exercised: a serial console, "
                    "a bootloader network door, or a boot medium written on the host",
                )
            )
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

        # X exactly when the table names a reason: both directions
        reasons = refusal_reasons(model, row)
        if reasons and klass != "X":
            problems.append(
                f"transitions.{rid}: class {klass} with {len(reasons)} reason(s) to refuse it — class X, or resolve: "
                + "; ".join(reasons)
            )
        if klass == "X" and not reasons:
            problems.append(
                f"transitions.{rid}: class X with no reason the table names — an unknown time, an unknown or "
                "missing rung, an untested method, no proven rung, too few escape hatches, or a known-broken envelope"
            )

        # a row that says it writes nothing must not sit on a method that
        # writes, nor end in an installed system (something was written)
        if writes_nothing(row):
            if via in methods:
                writes = sorted(WRITE_RESOURCES & set(methods[via].get("resources_required") or []))
                if writes:
                    problems.append(
                        f"transitions.{rid}: says writes nothing, but method {via} requires {', '.join(writes)}"
                    )
            if row.get("to") in INSTALLED_STATES:
                problems.append(
                    f"transitions.{rid}: says writes nothing, but the row ends in {row['to']}, an installed "
                    "system — something was written; class R is a read or a RAM-only boot (ends in initramfs)"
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
            if door in UNGROUNDED_DOORS_NEEDING_VIA:
                if not rung_via:
                    problems.append(
                        f"transitions.{rid}: rung {door!r} must name via the flash method that is this door"
                    )
                elif rung_via in methods and not method_reaches_vendor(rung_via, methods[rung_via]):
                    # membership is not enough: OpenWrt's own shell or a boot
                    # medium written on the host is not the vendor's loader
                    problems.append(
                        f"transitions.{rid}: rung {door!r} via {rung_via!r}: that method is not a vendor or recovery "
                        "method of this model — name one that reaches the unit through the vendor's own machinery "
                        "(a stock door: stock-ssh, stock-ftp, stock-web-admin; the vendor's multicast loader: "
                        "multicast-l2; the vendor's bootloader: recovery-subnet, serial-console)"
                    )
            # proven only through a method the record marks tested
            if rung.get("proven") == "proven":
                if rung_via and rung_via in methods and not method_tested(model, rung_via):
                    problems.append(
                        f"transitions.{rid}: rung {door!r} claims proven via {rung_via!r}, which the record does not mark tested"
                    )
                if not rung_via:
                    # no method named as the door: the proof must be a tested
                    # method of this model — and, for a grounded door, one
                    # that shows that door
                    proof = rung.get("proven_by")
                    shows = proof in methods and (
                        door not in GROUNDED_DOORS or _method_shows_door(proof, methods[proof], door)
                    )
                    if not (shows and method_tested(model, proof)):
                        problems.append(
                            f"transitions.{rid}: rung {door!r} claims proven with proven_by {proof!r}: "
                            "that is not a flash method of this model that shows this door and that the record marks tested"
                        )
    return problems


def census(models: list[dict[str, Any]]) -> dict[str, Any]:
    """The tables in numbers: rows by class, the explicit unknowns, why
    rows are X — in total and per model. `make validate-models` is the gate;
    this is the report."""
    by_class = {klass: 0 for klass in CLASSES}
    why_x = {"unknown time": 0, "unknown rung": 0, "empty ladder": 0, "untested method": 0, "no proven rung": 0, "too few escape hatches": 0, "known-broken": 0}
    per_model: dict[str, dict[str, int]] = {}
    unknown_times = 0
    unknown_rungs = 0
    for model in models:
        mid = model.get("id", "?")
        counts = {"rows": 0, "R": 0, "C": 0, "B": 0, "X": 0, "unknown_times": 0, "unknown_rungs": 0}
        for row in transitions(model):
            counts["rows"] += 1
            klass = row.get("class")
            if klass in counts:
                counts[klass] += 1
                by_class[klass] += 1
            when = row.get("expected_time") or {}
            if when.get("unknown"):
                counts["unknown_times"] += 1
            counts["unknown_rungs"] += sum(
                1 for rung in row.get("recovery_ladder") or [] if rung.get("door") == "unknown"
            )
            if klass == "X":
                for reason in refusal_reasons(model, row):
                    for key, needle in (
                        ("unknown time", "expected time unknown"),
                        ("unknown rung", "recovery rung unknown"),
                        ("empty ladder", "ladder is empty"),
                        ("untested method", "not marked tested"),
                        ("no proven rung", "no recovery rung is proven"),
                        ("too few escape hatches", "escape hatch"),
                        ("known-broken", "known-broken"),
                    ):
                        if needle in reason:
                            why_x[key] += 1
        unknown_times += counts["unknown_times"]
        unknown_rungs += counts["unknown_rungs"]
        per_model[mid] = counts
    return {
        "models": len(models),
        "rows": sum(by_class.values()),
        "by_class": by_class,
        "unknown_times": unknown_times,
        "unknown_rungs": unknown_rungs,
        "refused_for_unattended_use": by_class["X"],
        "why_x": why_x,
        "per_model": per_model,
    }
