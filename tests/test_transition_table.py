"""The per-model transition table (ADR-0018 "Transitions as data, per
model"; docs/roadmap/state-fabric-roadmap.md, step S2).

Two halves. The corpus: every model's table validates, it is complete by
construction (one row per flash method plus the two config verbs), the four
keys that stood in for parts of a row are gone and their facts are in the
table. The rules: each refusal `make validate-models` gives, on synthetic
models kept here and not under tests/fixtures/schema-negative/ — that
directory is the Rust parity contract, and the Rust projection preserves
`transitions` untyped by decision (#118), so it is not asked to reject them.

The review of PR #1463 fixed the bar (docs/STATE-VERDICT.md): class B is
earned — a tested method, a proven rung, a time, a ladder with nothing
unknown; a door the record cannot show is a rumor; X only with a reason the
table names, and a reason never without X; a precondition names only doors
the model has.

Its follow-up (the second review of PR #1463): R never ends in an installed
system and a RAM-only boot is R; `via` on an ungrounded door names a vendor
or recovery method; a serial console marked conditional is named in the
record and not counted as an escape hatch.

Its second follow-up (the review of the projection lane): class R stands on
a fact the record states — `ram_only: true` on the method — never on the
absence of a write resource (the NR7101's `zycast` and the Lyra's
`wifi-sta-flash` declare none and flash a RAM-only image into flash); and a
serial console marked conditional carries the note that states its
condition.

This file starts no process and imports nothing from the flash package.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import transitions_table as tt  # noqa: E402

MODELS = sorted((ROOT / "models").glob("*.json"))
SCHEMA = json.loads((ROOT / "schemas" / "model.schema.json").read_text())
VALIDATOR = Draft7Validator(SCHEMA)


def _load(path: Path) -> dict:
    return json.loads(path.read_text())


def _model(path: str) -> dict:
    return _load(ROOT / "models" / f"{path}.json")


def _schema_errors(model: dict) -> list[str]:
    """Every message, including the ones a oneOf/if-then hides in a context."""
    out: list[str] = []

    def walk(error: object) -> None:
        out.append(error.message)  # type: ignore[attr-defined]
        for sub in getattr(error, "context", None) or []:
            walk(sub)

    for error in VALIDATOR.iter_errors(model):
        walk(error)
    return out


# ---- the corpus -----------------------------------------------------------


def test_every_model_has_a_table_and_it_validates() -> None:
    for path in MODELS:
        model = _load(path)
        assert model["transitions"], f"{path.name}: no table"
        assert not _schema_errors(model), f"{path.name}: {_schema_errors(model)}"
        assert not tt.table_problems(model), f"{path.name}: {tt.table_problems(model)}"


def test_one_row_per_flash_method_and_one_per_config_verb() -> None:
    for path in MODELS:
        model = _load(path)
        via = [row["via"] for row in tt.transitions(model)]
        for method in tt.flash_methods(model):
            assert via.count(method) == 1, f"{path.name}: {method} has {via.count(method)} rows"
        for verb in tt.CONFIG_VERBS:
            assert via.count(verb) == 1, f"{path.name}: {verb}"


def test_the_tables_are_complete_by_count() -> None:
    methods = sum(len(tt.flash_methods(_load(p))) for p in MODELS)
    rows = sum(len(tt.transitions(_load(p))) for p in MODELS)
    assert (len(MODELS), methods) == (29, 68)
    assert rows == methods + 2 * len(MODELS), "one row per method, plus converge and apply-role per model"


def test_no_standing_in_key_remains_on_a_flash_method() -> None:
    # `risk`, `doors_kept`, `rollback` and `backup_required` each stood in
    # for a class or a ladder rung on one flash method; each fact now lives
    # in the model's transition table, in one place
    for path in MODELS:
        model = _load(path)
        for name, own in tt.flash_methods(model).items():
            for key in ("risk", "doors_kept", "rollback", "backup_required"):
                assert key not in own, f"{path.name}: flash_methods.{name}.{key}"
        assert "rollback" not in (model.get("backup") or {}), f"{path.name}: backup.rollback"


def test_the_migrated_facts_live_in_the_table() -> None:
    def row(model: dict, via: str) -> dict:
        return tt.rows_for(model, via)[0]

    def rung(a_row: dict, door: str) -> dict:
        return next(r for r in a_row["recovery_ladder"] if r["door"] == door)

    # lte3316 stock-linux-mtd: `doors_kept` is a rung, `risk` is the row's worst case
    lte = _model("zyxel-lte3316-m604")
    mtd = row(lte, "stock-linux-mtd")
    assert "stock telnet survives if slot 2 is rejected" in rung(mtd, "second-slot")["note"]
    assert rung(mtd, "second-slot")["via"] == "stock-linux-mtd"
    assert any("boot loop until serial" in n for n in mtd["preconditions"]["notes"])
    # the rung that says serial describes the method the species has: the
    # Z-Loader `atnr` flash, no initramfs stage
    serial = rung(mtd, "serial-console")
    assert serial["via"] == "uboot-tftp" and "atnr" in serial["note"]
    assert "initramfs" not in serial["note"].replace("no initramfs stage", "")

    # mf286d zte-suf-root-uimage: `rollback` is a rung through the same
    # method — a rumor: known_good is not a test
    mf = _model("zte-mf286d")
    back = rung(row(mf, "zte-suf-root-uimage"), "vendor-reimage")
    assert back["via"] == "zte-suf-root-uimage" and back["proven"] == "rumor"
    assert "stock root_uImage" in back["note"]

    # lte5388 zycast: backup.rollback is a rung, honestly a rumor (a header was verified)
    lte5 = _model("zyxel-lte5388-m804")
    resend = rung(row(lte5, "zycast"), "vendor-reimage")
    assert "V1.00(ABSQ.6)C0" in resend["note"] and resend["proven"] == "rumor"

    # ap3915i extreme-rdwr-tftp-initramfs: backup_required is the precondition
    ap = _model("extreme-networks-ws-ap3915i")
    assert row(ap, "extreme-rdwr-tftp-initramfs")["preconditions"]["backups"] is True


def test_backup_required_is_derived_from_the_preconditions() -> None:
    ap = _model("extreme-networks-ws-ap3915i")
    assert tt.backup_required(ap, "extreme-rdwr-tftp-initramfs") is True  # envelope partition-backup
    assert tt.backup_required(ap, "sysupgrade") is False
    assert tt.backup_required(ap, "no-such-method") is True  # the one reader's old default
    # and the reader that consumed the flag now consumes the table. Read from
    # its source rather than by importing it: `flash.device_profile` imports
    # the flash package, which imports `platform_utils`, and this test starts
    # no process and imports none of that. The reader's own behaviour is
    # exercised by tests/test_extreme_ap391x.py, on CI's runner.
    reader = (ROOT / "scripts" / "flash" / "device_profile.py").read_text()
    assert "from transitions_table import backup_required" in reader
    assert "needs_backup = backup_required(model, method_name)" in reader
    assert "backup_required=needs_backup," in reader
    assert 'fm.get("backup_required"' not in reader


def test_class_x_exactly_when_the_table_names_a_reason() -> None:
    for path in MODELS:
        model = _load(path)
        for a_row in tt.transitions(model):
            reasons = tt.refusal_reasons(model, a_row)
            assert (a_row["class"] == "X") == bool(reasons), f"{path.name}: {a_row['id']}: {reasons}"
            for reason in reasons:
                assert "resolves by" in reason or "known-broken" in reason, reason


def test_an_unknown_is_explicit_and_names_its_resolving_read() -> None:
    for path in MODELS:
        model = _load(path)
        for a_row in tt.transitions(model):
            when = a_row["expected_time"]
            if when.get("unknown"):
                assert when["resolves_by"].strip(), f"{path.name}: {a_row['id']}"
                assert a_row["class"] == "X"
            for rung in a_row["recovery_ladder"]:
                if rung["door"] == "unknown":
                    assert rung["resolves_by"].strip(), f"{path.name}: {a_row['id']}"
                    assert a_row["class"] == "X"


def test_the_census_counts_what_the_tables_hold() -> None:
    counts = tt.census([_load(p) for p in MODELS])
    assert counts["models"] == 29 and counts["rows"] == 126
    # before the review: R 1, C 58, B 22, X 44. B is now earned (a tested
    # method and a proven rung), a config row needs two escape hatches in
    # the record, and every X has a reason; the follow-up moved the
    # WS-AP3915i's RAM-only TFTP boot from B to R, and gave the LTE5388's
    # stage-2 sysupgrade its method and row (one more X)
    assert counts["by_class"] == {"R": 2, "C": 46, "B": 6, "X": 72}
    assert counts["refused_for_unattended_use"] == 72
    assert counts["unknown_times"] == 36, "68 method entries, 32 with a flash_time_seconds"
    assert counts["unknown_rungs"] == 14
    why = counts["why_x"]
    assert (why["unknown time"], why["unknown rung"]) == (36, 14)
    assert (why["untested method"], why["no proven rung"]) == (46, 34)
    assert (why["too few escape hatches"], why["known-broken"]) == (12, 1)
    assert counts["per_model"]["dlink-covr-x1860-a1"]["X"] == 2
    assert counts["per_model"]["zyxel-gs1900-8hp-a1"]["unknown_rungs"] == 0
    # six species hold one escape hatch only: both their config rows are X
    one_hatch = sorted(m for m, c in counts["per_model"].items() if c["C"] == 0)
    assert one_hatch == [
        "glinet-gl-ar150", "linksys-mx4200-v1", "linksys-whw03-v1",
        "linksys-whw03-v2", "virtual-x86-64", "zyxel-ex5700-telenor",
    ]


def test_class_b_is_earned_not_declared() -> None:
    # every B row: a method the record marks tested, at least one proven
    # rung, a time, and nothing unknown — the same evidence on every model
    b_rows = [(m["id"], r) for p in MODELS for m in [_load(p)] for r in tt.transitions(m) if r["class"] == "B"]
    assert len(b_rows) == 6
    for mid, a_row in b_rows:
        assert tt.method_tested(_load(ROOT / "models" / f"{mid}.json"), a_row["via"]), (mid, a_row["id"])
        assert any(r.get("proven") == "proven" for r in a_row["recovery_ladder"]), (mid, a_row["id"])
        assert "seconds" in a_row["expected_time"], (mid, a_row["id"])
    # the same evidence never yields two classes: every tested method with a
    # time and a proven rung is B wherever it occurs
    for path in MODELS:
        model = _load(path)
        for a_row in tt.transitions(model):
            if a_row["layer"] != "boot" or tt.writes_nothing(a_row):
                continue
            earned = (
                "seconds" in a_row["expected_time"]
                and tt.method_tested(model, a_row["via"])
                and any(r.get("proven") == "proven" for r in a_row["recovery_ladder"])
                and all(r["door"] != "unknown" for r in a_row["recovery_ladder"])
                and "known-broken" not in (tt.flash_methods(model)[a_row["via"]].get("envelope") or [])
            )
            assert (a_row["class"] == "B") == earned, f"{path.name}: {a_row['id']}"


def test_a_ram_only_boot_is_r() -> None:
    # the class table's own example of R is "a RAM-only boot". The second
    # review of PR #1463 (N2) found the WS-AP3915i's TFTP boot of the
    # initramfs class B: by its destination (the in-RAM system), its method
    # (no write resource) and its row (no bank), it is R, as the Pi's
    # netboot-rescue is
    ap = _model("extreme-networks-ws-ap3915i")
    tftp = tt.rows_for(ap, "tftp")[0]
    assert (tftp["id"], tftp["from"], tftp["to"]) == ("bootloader-to-initramfs.tftp", ["bootloader"], "initramfs")
    assert (tftp["class"], tftp["writes"], tftp["recovery_ladder"]) == ("R", "nothing", [])
    assert not tt.WRITE_RESOURCES & set(ap["flash_methods"]["tftp"]["resources_required"])
    assert tftp["preconditions"]["backups"] is False
    assert not tt.table_problems(ap) and tt.refusal_reasons(ap, tftp) == []
    # and the rule over the corpus: every R row is a RAM-only boot — it ends
    # in the in-RAM system, writes nothing, has nothing to recover, its
    # method declares no write resource, and the record says so
    r_rows = [(m["id"], r) for p in MODELS for m in [_load(p)] for r in tt.transitions(m) if r["class"] == "R"]
    assert sorted(mid for mid, _ in r_rows) == ["extreme-networks-ws-ap3915i", "raspberrypi-4b"]
    for mid, a_row in r_rows:
        model = _model(mid)
        assert a_row["to"] == "initramfs" and tt.writes_nothing(a_row), (mid, a_row["id"])
        assert a_row["recovery_ladder"] == [], (mid, a_row["id"])
        assert not tt.WRITE_RESOURCES & set(tt.flash_methods(model)[a_row["via"]]["resources_required"]), (mid, a_row["id"])
        assert tt.flash_methods(model)[a_row["via"]][tt.RAM_ONLY] is True, (mid, a_row["id"])
    # the destination alone does not make a boot RAM-only: the NR7101's
    # zycast also ends in the in-RAM system, but it writes the kernel to
    # flash (Kernel and Kernel2) and is B on its own evidence
    zycast = tt.rows_for(_model("zyxel-nr7101"), "zycast")[0]
    assert (zycast["to"], zycast["class"]) == ("initramfs", "B")


def test_no_row_claims_fresh_for_a_method_whose_record_says_ram_only() -> None:
    # a stage-1 payload that runs from RAM ends in initramfs, and the
    # species' route to a durable fresh starts there
    for path in MODELS:
        model = _load(path)
        for name, own in tt.flash_methods(model).items():
            post = str(own.get("post_flash") or "").upper()
            if "RAM-ONLY" in post:
                assert tt.rows_for(model, name)[0]["to"] == "initramfs", f"{path.name}: {name}"
    nr = _model("zyxel-nr7101")
    zycast = tt.rows_for(nr, "zycast")[0]
    assert (zycast["to"], zycast["from"]) == ("initramfs", ["stock", "fresh", "wedged"])
    assert "initramfs" in tt.rows_for(nr, "sysupgrade")[0]["from"]
    assert tt.rows_for(_model("zyxel-lte5388-m804"), "zycast")[0]["to"] == "initramfs"
    assert tt.rows_for(_model("extreme-networks-ws-ap3915i"), "tftp")[0]["to"] == "initramfs"
    assert tt.rows_for(_model("asus-lyra-map-ac2200"), "wifi-sta-flash")[0]["to"] == "initramfs"


def test_every_species_that_ends_in_ram_has_its_leg_to_a_durable_system() -> None:
    # the second review's N4: the LTE5388's zycast ends in the in-RAM system
    # and the species had no sysupgrade method, so the leg from there to a
    # durable one had no row. Its record documents it (stock → zycast →
    # initramfs → sysupgrade, run on a unit 2026-12-13) and the release
    # publishes the image. The row is X by the rules — time unknown, the run
    # not banked in tested_hardware, no rung proven — never by choice
    lte = _model("zyxel-lte5388-m804")
    assert sorted(tt.flash_methods(lte)) == ["sysupgrade", "zycast"]
    assert tt.rows_for(lte, "zycast")[0]["to"] == "initramfs"
    leg = tt.rows_for(lte, "sysupgrade")[0]
    assert (leg["id"], leg["from"], leg["to"], leg["class"]) == (
        "fresh-initramfs-to-fresh.sysupgrade", ["fresh", "initramfs"], "fresh", "X"
    )
    reasons = tt.refusal_reasons(lte, leg)
    for needle in ("expected time unknown", "method sysupgrade is not marked tested", "no recovery rung is proven"):
        assert any(needle in r for r in reasons), needle
    assert not _schema_errors(lte) and not tt.table_problems(lte)
    assert not (lte.get("tested_hardware") or {}).get("sysupgrade"), "the 2026-12-13 run is named, not banked as a test"
    # and over the corpus: every species with a row that ends in the in-RAM
    # system has a row that goes from there to a durable one
    for path in MODELS:
        model = _load(path)
        boot = [a_row for a_row in tt.transitions(model) if a_row["layer"] == "boot"]
        if not any(a_row["to"] == "initramfs" for a_row in boot):
            continue
        legs = [
            a_row for a_row in boot
            if a_row["to"] == "fresh" and ("initramfs" in a_row["from"] or a_row["from"] == ["any"])
        ]
        assert legs, f"{path.name}: a row ends in initramfs, none goes from there to fresh"


def test_a_door_the_record_cannot_show_is_a_rumor_everywhere() -> None:
    for path in MODELS:
        model = _load(path)
        for a_row in tt.transitions(model):
            for rung in a_row["recovery_ladder"]:
                if rung["door"] in tt.UNGROUNDED_DOORS:
                    assert rung["proven"] == "rumor", f"{path.name}: {a_row['id']}: {rung['door']}"
                if rung.get("proven") == "proven":
                    proof = rung.get("via") or rung.get("proven_by")
                    assert tt.method_tested(model, proof), f"{path.name}: {a_row['id']}: {rung}"


def test_a_precondition_names_only_doors_the_model_has() -> None:
    # "a TFTP lifeline" appears only on a model with a TFTP door
    for path in MODELS:
        model = _load(path)
        converge = tt.rows_for(model, "converge")[0]
        notes = " ".join(converge["preconditions"]["notes"])
        if "TFTP lifeline" in notes:
            assert tt._has_door(model, "tftp"), path.name
        if not tt._has_door(model, "tftp"):
            assert "TFTP lifeline" not in notes, path.name
        hatches = tt.escape_hatches(model)
        if len(hatches) < 2:
            assert converge["class"] == "X" and "escape hatch" in converge["note"], path.name


def test_a_case_sealed_species_is_never_given_a_serial_door() -> None:
    # the MF286D's record says 'EXACTLY ONE no-serial entry'; the word
    # 'serial' in that prose must not ground a serial rung
    mf = _model("zte-mf286d")
    for a_row in tt.transitions(mf):
        assert all(r["door"] != "serial-console" for r in a_row["recovery_ladder"]), a_row["id"]
    blank = tt.rows_for(mf, "tftp-blank-download")[0]
    assert blank["class"] == "X"
    assert blank["recovery_ladder"] == [
        {"door": "unknown", "resolves_by": blank["recovery_ladder"][0]["resolves_by"]}
    ]


def test_a_stock_web_upload_is_not_a_bootloader_recovery_server() -> None:
    # linksys-jnap-cve has recovery_ip and an upload_endpoint, on the stock
    # web UI: it is no recovery-http door, so the species holds one hatch
    mx = _model("linksys-mx4200-v1")
    assert not tt._has_door(mx, "recovery-http")
    assert tt.escape_hatches(mx) == ["link-local"]
    assert tt.rows_for(mx, "converge")[0]["class"] == "X"


def test_the_vm_names_its_serial_console_and_does_not_count_it() -> None:
    # the second review's N3: the x86 VM was single-hatch by a record gap —
    # x86 OpenWrt runs its console on ttyS0. The record names it now, with
    # its sources; but it is a door only when the VM is started with an
    # interactive serial backend, and conwrt's own fixture starts it with a
    # log (`-serial file:`), so it is marked conditional and is not counted
    vm = _model("virtual-x86-64")
    console = vm["serial_console"]
    assert (console["baud"], console["console_device"], console["conditional"]) == (115200, "ttyS0", True)
    assert "Config-images.in" in console["verified_from"] and "inittab" in console["verified_from"]
    assert "conftest.py" in console["note"] and "-serial file:" in console["note"]
    assert "serial" not in vm["capabilities"]
    assert not _schema_errors(vm)
    assert not tt._has_door(vm, "serial-console")
    assert tt.escape_hatches(vm) == ["link-local"]
    for via in tt.CONFIG_VERBS:
        assert tt.rows_for(vm, via)[0]["class"] == "X"
        assert any("only 1 escape hatch" in r for r in tt.refusal_reasons(vm, tt.rows_for(vm, via)[0]))
    # the condition governs: once the console is a door without condition,
    # the species holds two hatches, nothing refuses the config rows, and X
    # is refused — the rows would have to become C
    unconditional = {**vm, "serial_console": {**console, "conditional": False}}
    assert tt.escape_hatches(unconditional) == ["link-local", "serial-console"]
    for via in tt.CONFIG_VERBS:
        assert tt.refusal_reasons(unconditional, tt.rows_for(unconditional, via)[0]) == []
    assert sum("class X with no reason" in p for p in tt.table_problems(unconditional)) == 2
    # and on the fixture (no recovery-http door, no serial capability): a
    # conditional console is not a hatch either
    conditional = _fixture()
    del conditional["flash_methods"]["recovery-http"]
    conditional["transitions"].pop(1)
    conditional["capabilities"] = ["ethernet", "ssh"]
    conditional["tested_hardware"] = {"sysupgrade": {"tested": True}}
    assert tt.escape_hatches(conditional) == ["link-local"]
    conditional["serial_console"] = {
        "baud": 115200, "console_device": "ttyS0", "verified_from": "s", "conditional": True
    }
    assert tt.escape_hatches(conditional) == ["link-local"]
    conditional["serial_console"]["conditional"] = False
    assert tt.escape_hatches(conditional) == ["link-local", "serial-console"]


def test_the_x1860_time_is_the_bound_not_an_expectation() -> None:
    when = tt.rows_for(_model("dlink-covr-x1860-a1"), "recovery-http")[0]["expected_time"]
    assert (when["seconds"], when["kind"]) == (1500, "upper-bound")
    assert "90 s" in when["source"] and "15 to 20 minutes" in when["source"]


# ---- the rules, on synthetic models ---------------------------------------


def _fixture(**over: object) -> dict:
    model = {
        "id": "x",
        "vendor": "v",
        "description": "d",
        "openwrt": {"target": "t/t", "device": "d", "profile": "p", "version": "1"},
        "capabilities": ["ethernet", "ssh", "serial"],
        "flash_methods": {
            "sysupgrade": {"description": "x", "resources_required": ["ssh-service"],
                           "envelope": ["board-name-match"]},
            "recovery-http": {"description": "y", "recovery_ip": "192.168.0.1", "upload_endpoint": "/f",
                              "resources_required": ["power", "button", "recovery-subnet"],
                              "envelope": ["image-type-factory"]},
        },
        "tested_hardware": {"recovery-http": {"tested": True}, "sysupgrade": {"tested": True}},
        "transitions": [
            {"id": "fresh-to-fresh.sysupgrade", "layer": "boot", "from": ["fresh"], "to": "fresh",
             "via": "sysupgrade", "class": "B",
             "expected_time": {"seconds": 90, "kind": "declared", "source": "a timing"},
             "preconditions": {"backups": False},
             "recovery_ladder": [{"door": "recovery-http", "via": "recovery-http", "proven": "proven",
                                  "source": "flash_methods.recovery-http"}]},
            {"id": "any-to-fresh.recovery-http", "layer": "boot", "from": ["any"], "to": "fresh",
             "via": "recovery-http", "class": "B",
             "expected_time": {"seconds": 120, "kind": "declared", "source": "a timing"},
             "preconditions": {"backups": False},
             "recovery_ladder": [{"door": "recovery-http", "via": "recovery-http", "proven": "proven",
                                  "source": "tested_hardware.recovery-http: survives its own failure"}]},
            {"id": "any-to-safe-base.converge", "layer": "config", "from": ["any"], "to": "safe-base",
             "via": "converge", "class": "C",
             "expected_time": {"seconds": 300, "kind": "upper-bound", "source": "docs/PROVISION-V1.md"},
             "preconditions": {"notes": ["a deadman"]},
             "recovery_ladder": [{"door": "deadman", "proven": "rumor", "source": "docs/PROVISION-V1.md"}]},
            {"id": "safe-base-to-role.apply-role", "layer": "config", "from": ["safe-base"], "to": "role",
             "via": "apply-role", "class": "C",
             "expected_time": {"seconds": 300, "kind": "upper-bound", "source": "docs/PROVISION-V1.md"},
             "preconditions": {"notes": ["a deadman"]},
             "recovery_ladder": [{"door": "deadman", "proven": "rumor", "source": "docs/PROVISION-V1.md"}]},
        ],
    }
    model.update(over)
    return model


def _edited(f: dict, which: str, **changes: object) -> dict:
    """The fixture with one row — the one whose `via` is `which` — changed.
    A change may itself be `via=…`, so this parameter is not called that."""
    import copy

    model = copy.deepcopy(f)
    next(r for r in model["transitions"] if r["via"] == which).update(changes)
    return model


def test_the_fixture_itself_is_valid() -> None:
    assert not _schema_errors(_fixture())
    assert not tt.table_problems(_fixture())


def test_x_needs_a_reason_and_a_reason_needs_x() -> None:
    # X with nothing to refuse: the table claims a refusal it cannot name
    problems = tt.table_problems(_edited(_fixture(), "sysupgrade", **{"class": "X"}))
    assert any("class X with no reason the table names" in p for p in problems), problems
    # a lower class with a reason to refuse it
    unknown_time = {"unknown": True, "resolves_by": "time it on a unit"}
    problems = tt.table_problems(_edited(_fixture(), "sysupgrade", expected_time=unknown_time))
    assert any("reason(s) to refuse it" in p and "expected time unknown" in p for p in problems), problems
    assert _schema_errors(_edited(_fixture(), "sysupgrade", expected_time=unknown_time)), "the schema refuses it too"
    # and the same on a config row
    problems = tt.table_problems(_edited(_fixture(), "converge", **{"class": "X"}))
    assert any("class X with no reason" in p for p in problems), problems


@pytest.mark.parametrize(
    ("change", "needle"),
    [
        ({"recovery_ladder": [{"door": "unknown", "resolves_by": "a drill"}]}, "recovery rung unknown"),
        ({"recovery_ladder": []}, "recovery ladder is empty"),
    ],
)
def test_an_unknown_rung_or_an_empty_ladder_refuses_a_b_row(change: dict, needle: str) -> None:
    problems = tt.table_problems(_edited(_fixture(), "sysupgrade", **change))
    assert any(needle in p for p in problems), problems
    assert _schema_errors(_edited(_fixture(), "sysupgrade", **change))


def test_class_b_needs_a_tested_method() -> None:
    untested = _fixture()
    untested["tested_hardware"] = {"recovery-http": {"tested": True}}
    problems = tt.table_problems(untested)
    assert any("method sysupgrade is not marked tested" in p and "class B with" in p for p in problems), problems
    # the row is X until the method is run and banked
    fixed = _edited(untested, "sysupgrade", **{"class": "X"})
    assert not tt.table_problems(fixed)
    assert any("run sysupgrade on a unit of this model" in r for r in tt.refusal_reasons(fixed, tt.rows_for(fixed, "sysupgrade")[0]))
    # tested: false is not tested
    says_false = _fixture()
    says_false["tested_hardware"] = {"recovery-http": {"tested": True}, "sysupgrade": {"tested": False}}
    assert any("method sysupgrade is not marked tested" in p for p in tt.table_problems(says_false))


def test_class_b_needs_a_proven_rung() -> None:
    rumors = _edited(
        _fixture(), "sysupgrade",
        recovery_ladder=[{"door": "recovery-http", "via": "recovery-http", "proven": "rumor", "source": "s"}],
    )
    problems = tt.table_problems(rumors)
    assert any("no recovery rung is proven" in p and "class B with" in p for p in problems), problems
    fixed = _edited(rumors, "sysupgrade", **{"class": "X"})
    assert not tt.table_problems(fixed)
    assert any("exercise one door end to end" in r for r in tt.refusal_reasons(fixed, tt.rows_for(fixed, "sysupgrade")[0]))


def test_a_config_row_needs_two_escape_hatches_in_the_record() -> None:
    # a model with one method and no serial console: the link-local door is
    # the only hatch its record holds, and both config rows are refused
    one_hatch = _fixture()
    del one_hatch["flash_methods"]["recovery-http"]
    one_hatch["tested_hardware"] = {"sysupgrade": {"tested": True}}
    one_hatch["transitions"] = one_hatch["transitions"][:1] + one_hatch["transitions"][2:]
    one_hatch["transitions"][0].update(
        {"class": "X", "recovery_ladder": [{"door": "unknown", "resolves_by": "a drill"}]}
    )
    assert tt.escape_hatches(one_hatch) == ["link-local", "serial-console"]
    no_serial = {**one_hatch, "capabilities": ["ethernet", "ssh"]}
    assert tt.escape_hatches(no_serial) == ["link-local"]
    problems = tt.table_problems(no_serial)
    assert sum("escape hatch(es) in the record" in p for p in problems) == 2, problems
    assert any("class C with" in p and "1 escape hatch" in p for p in problems), problems
    # X names it; a serial console is the second hatch, and the rows are C again
    for via in tt.CONFIG_VERBS:
        refused = {**no_serial, "transitions": [dict(r, **({"class": "X"} if r["via"] == via else {})) for r in no_serial["transitions"]]}
        assert any("escape hatch" in r for r in tt.refusal_reasons(refused, tt.rows_for(refused, via)[0])), via
    assert not tt.table_problems(one_hatch)


def test_a_known_broken_method_must_be_class_x() -> None:
    model = _fixture()
    model["flash_methods"]["sysupgrade"]["envelope"].append("known-broken")
    problems = tt.table_problems(model)
    assert any("known-broken" in p for p in problems), problems
    fixed = _edited(model, "sysupgrade", **{"class": "X"})
    assert not tt.table_problems(fixed)
    assert tt.refusal_reasons(fixed, tt.rows_for(fixed, "sysupgrade")[0]) == [
        "method sysupgrade is known-broken in its envelope"
    ]


def test_the_join_is_enforced() -> None:
    f = _fixture()
    # a method without a row
    f["flash_methods"]["tftp"] = {"description": "z", "resources_required": ["tftp-server"], "envelope": []}
    assert any("tftp has no row" in p for p in tt.table_problems(f))
    # two rows for one method
    twice = _fixture()
    twice["transitions"].append(dict(twice["transitions"][0], id="again"))
    assert any("sysupgrade has 2 rows" in p for p in tt.table_problems(twice))
    # a config verb without its row
    once = _fixture()
    once["transitions"] = once["transitions"][:3]
    assert any("config verb apply-role has 0 rows" in p for p in tt.table_problems(once))
    # a boot row whose via is not a method of the model
    assert any("is not a flash method" in p for p in tt.table_problems(_edited(_fixture(), "sysupgrade", via="tftp")))
    # a config row whose via is a method
    assert any("apply-role" in p for p in tt.table_problems(_edited(_fixture(), "converge", via="sysupgrade")))


def test_a_class_belongs_to_its_layer() -> None:
    assert any("class C is the config class" in p for p in tt.table_problems(_edited(_fixture(), "sysupgrade", **{"class": "C"})))
    assert any("class B is the boot-media class" in p for p in tt.table_problems(_edited(_fixture(), "converge", **{"class": "B"})))


def test_a_rung_names_a_door_the_record_carries() -> None:
    no_serial = _fixture()
    no_serial["capabilities"] = ["ethernet", "ssh"]
    bare = _edited(
        no_serial, "recovery-http",
        recovery_ladder=[{"door": "serial-console", "proven": "rumor", "source": "s"}],
    )
    problems = tt.table_problems(bare)
    assert any("rung 'serial-console' names a door this model's record does not carry" in p for p in problems), problems
    # ...or shows it through the method it names
    wrong_via = _edited(
        _fixture(), "recovery-http",
        recovery_ladder=[{"door": "tftp", "via": "recovery-http", "proven": "rumor", "source": "s"}],
    )
    assert any("does not show a tftp door" in p for p in tt.table_problems(wrong_via))
    # a via that is no method at all
    ghost = _edited(
        _fixture(), "recovery-http",
        recovery_ladder=[{"door": "recovery-http", "via": "ghost", "proven": "rumor", "source": "s"}],
    )
    assert any("via 'ghost' is not a flash method" in p for p in tt.table_problems(ghost))


def test_proven_is_only_claimed_through_a_tested_method() -> None:
    untested = _fixture()
    untested["tested_hardware"] = {}
    problems = tt.table_problems(untested)
    assert any("claims proven via 'recovery-http', which the record does not mark tested" in p for p in problems), problems
    # known_good is not a test
    known = _fixture()
    known["tested_hardware"] = {}
    known["flash_methods"]["recovery-http"]["known_good"] = True
    assert any("does not mark tested" in p for p in tt.table_problems(known))
    # a method-level tested_hardware with tested: true is
    own = _fixture()
    own["tested_hardware"] = {"sysupgrade": {"tested": True}}
    own["flash_methods"]["recovery-http"]["tested_hardware"] = {"tested": True, "date": "2026-01-01"}
    assert not tt.table_problems(own)
    # proven with no via: proven_by must name a tested method of the model
    trust_me = _edited(
        _fixture(), "recovery-http",
        recovery_ladder=[{"door": "recovery-http", "proven": "proven", "proven_by": "trust me", "source": "s"}],
    )
    problems = tt.table_problems(trust_me)
    assert any("proven_by 'trust me'" in p and "not a flash method of this model" in p for p in problems), problems
    by_method = _edited(
        _fixture(), "recovery-http",
        recovery_ladder=[{"door": "recovery-http", "proven": "proven", "proven_by": "recovery-http", "source": "s"}],
    )
    assert not tt.table_problems(by_method)
    # a tested method that is not that kind of door proves nothing
    wrong_kind = _edited(
        _fixture(), "recovery-http",
        recovery_ladder=[{"door": "tftp", "proven": "proven", "proven_by": "sysupgrade", "source": "s"}],
    )
    problems = tt.table_problems(wrong_kind)
    assert any("proven_by 'sysupgrade'" in p and "shows this door" in p for p in problems), problems
    # proven with no via and no proven_by at all: the schema says so
    bare = _edited(
        _fixture(), "recovery-http",
        recovery_ladder=[{"door": "recovery-http", "proven": "proven", "source": "s"}],
    )
    assert any("proven_by" in m for m in _schema_errors(bare))


def test_a_door_the_record_cannot_show_is_never_proven() -> None:
    # the case the review planted: PROVEN on a door no record can show
    for door in ("vendor-reimage", "second-slot", "deadman", "link-local", "failsafe"):
        planted = _edited(
            _fixture(), "recovery-http",
            recovery_ladder=[{"door": door, "proven": "proven", "proven_by": "trust me", "source": "x"}],
        )
        assert any("'rumor' was expected" in m for m in _schema_errors(planted)), door
    # a rumor is accepted, with what the record says of it in the note
    rumor = _edited(
        _fixture(), "recovery-http",
        recovery_ladder=[{"door": "link-local", "proven": "rumor", "source": "ADR-0018 D3", "note": "a platform door"}],
    )
    assert not _schema_errors(rumor)
    # the vendor's loader and a fallback slot are a method of the model or nothing
    for door in ("vendor-reimage", "second-slot"):
        orphan = _edited(
            _fixture(), "recovery-http",
            recovery_ladder=[{"door": door, "proven": "rumor", "source": "x"}],
        )
        assert any(f"rung '{door}' must name via the flash method" in p for p in tt.table_problems(orphan)), door


def test_via_on_an_ungrounded_door_names_a_vendor_or_recovery_method() -> None:
    # the second review of PR #1463 (N5): `via` was checked for membership
    # only. The vendor's own image goes through the vendor's loader, and a
    # slot that stays as it was is left by a write made from outside it, so
    # the method must reach the unit through the vendor's own machinery
    import copy

    def with_rung(f: dict, door: str, via: str) -> dict:
        model = copy.deepcopy(f)
        row = next(r for r in model["transitions"] if r["via"] == "recovery-http")
        row["recovery_ladder"].append({"door": door, "via": via, "proven": "rumor", "source": "s"})
        return model

    # OpenWrt's own shell and a boot medium written on the host are not
    vendor = _fixture()
    for name, resources in (
        ("oem-http", ["stock-web-admin", "recovery-subnet"]),  # the stock web UI
        ("stock-linux-mtd", ["ssh-service", "stock-ssh"]),  # the stock shell
        ("zycast", ["power", "multicast-l2"]),  # the vendor's multicast loader
        ("sd-image", ["power", "sd-card"]),  # a boot medium written on the host
    ):
        vendor["flash_methods"][name] = {"description": "z", "resources_required": resources, "envelope": []}
        vendor["transitions"].append(
            {"id": f"fresh-to-fresh.{name}", "layer": "boot", "from": ["fresh"], "to": "fresh", "via": name,
             "class": "X", "expected_time": {"unknown": True, "resolves_by": "time it on a unit"},
             "preconditions": {"backups": False},
             "recovery_ladder": [{"door": "unknown", "resolves_by": "a from-flash recovery drill"}]}
        )
    assert not tt.table_problems(vendor)
    for door in ("vendor-reimage", "second-slot"):
        for via in ("sysupgrade", "sd-image"):
            problems = tt.table_problems(with_rung(vendor, door, via))
            assert any(f"rung '{door}' via '{via}': that method is not a vendor or recovery method" in p for p in problems), (door, via)
        # a stock door, the vendor's multicast loader and the vendor's
        # bootloader (its recovery server) are
        for via in ("recovery-http", "oem-http", "stock-linux-mtd", "zycast"):
            assert not tt.table_problems(with_rung(vendor, door, via)), (door, via)
    # what the predicate reads: the resources, never the prose
    assert tt.method_reaches_vendor("zycast", {"resources_required": ["power", "multicast-l2"]})
    assert not tt.method_reaches_vendor("sysupgrade", {"resources_required": ["ssh-service"], "description": "the vendor's loader"})
    assert not tt.method_reaches_vendor("sysupgrade", {})
    # the corpus: every such rung names a vendor or recovery method
    for path in MODELS:
        for a_row in tt.transitions(_load(path)):
            for rung in a_row["recovery_ladder"]:
                if rung["door"] in tt.UNGROUNDED_DOORS_NEEDING_VIA:
                    assert tt.method_reaches_vendor(rung["via"], tt.flash_methods(_load(path))[rung["via"]]), (path.name, a_row["id"])


def _ram_only_boot(f: dict, **over: object) -> dict:
    """The fixture with its sysupgrade row made a RAM-only boot: from the
    bootloader into the in-RAM system, writing nothing, and the method
    marked as the record must mark it for R (the WS-AP3915i's TFTP boot, the
    Pi's netboot-rescue)."""
    model = _edited(
        f, "sysupgrade",
        **{"id": "bootloader-to-initramfs.sysupgrade", "from": ["bootloader"], "to": "initramfs",
           "class": "R", "recovery_ladder": [], "writes": "nothing", **over},
    )
    model["flash_methods"]["sysupgrade"][tt.RAM_ONLY] = True
    return model


def test_a_row_that_writes_nothing_says_so_and_cannot_sit_on_a_method_that_writes() -> None:
    # R without the proof: the schema refuses; with it, and ending in the
    # in-RAM system: complete (R never ends in an installed system — next test)
    bare = _edited(_fixture(), "sysupgrade", **{"class": "R", "recovery_ladder": []})
    assert any("'writes' is a required property" in m for m in _schema_errors(bare))
    read_only = _ram_only_boot(_fixture())
    assert not _schema_errors(read_only)
    assert not tt.table_problems(read_only)
    assert tt.refusal_reasons(read_only, tt.rows_for(read_only, "sysupgrade")[0]) == []
    # the proof on a method that writes: a contradiction, refused wherever
    # the row says it ends
    writer = _fixture()
    writer["flash_methods"]["sysupgrade"]["resources_required"].append("bootenv-write")
    writer["transitions"][0].update({"class": "R", "recovery_ladder": [], "writes": "nothing"})
    assert any("says writes nothing, but method sysupgrade requires bootenv-write" in p for p in tt.table_problems(writer))
    assert any("requires bootenv-write" in p for p in tt.table_problems(_ram_only_boot(writer)))
    # and writes on any other class: a contradiction, the schema refuses
    assert any("'R' was expected" in m for m in _schema_errors(_edited(_fixture(), "sysupgrade", writes="nothing")))


def test_r_never_ends_in_an_installed_system() -> None:
    # the second review of PR #1463 (N1): the write-resource rule fired only
    # on a method that declares one, so `class: R` + `writes: "nothing"` was
    # accepted on recovery-http, which declares none. A row that ends in an
    # installed system wrote something, whatever its method declares
    for via in ("sysupgrade", "recovery-http"):
        for to in ("fresh", "stock"):
            planted = _edited(_fixture(), via, to=to, **{"class": "R", "recovery_ladder": [], "writes": "nothing"})
            problems = tt.table_problems(planted)
            assert any(f"the row ends in {to}, an installed system" in p for p in problems), (via, to, problems)
    # the schema admits the shape: the table is the one that refuses it
    planted = _edited(_fixture(), "recovery-http", **{"class": "R", "recovery_ladder": [], "writes": "nothing"})
    assert not _schema_errors(planted)
    assert tt.table_problems(planted)
    # the same row ending in the in-RAM system is right once the record says
    # the method is RAM-only: a RAM-only boot writes nothing, and its record
    # says so — the destination alone is not the fact (next test)
    ram_only = _edited(
        planted, "recovery-http", **{"id": "bootloader-to-initramfs.recovery-http", "from": ["bootloader"], "to": "initramfs"}
    )
    assert any("does not say the method is RAM-only" in p for p in tt.table_problems(ram_only))
    ram_only["flash_methods"]["recovery-http"][tt.RAM_ONLY] = True
    assert not tt.table_problems(ram_only)


@pytest.mark.parametrize(
    ("via", "change", "needle"),
    [
        ("sysupgrade", {"preconditions": {"notes": ["x"]}}, "backups"),  # a boot row states backups
        ("converge", {"preconditions": {"backups": True}}, "notes"),  # a config row states its preconditions
        ("sysupgrade", {"to": "safe-base"}, "'safe-base' is not one of"),  # config name on the boot layer
        ("converge", {"from": ["fresh"]}, "'fresh' is not one of"),  # boot name on the config layer
        ("sysupgrade", {"to": "any"}, "'any' is not one of"),  # a destination is a state
        ("sysupgrade", {"from": ["any", "stock"]}, "is too long"),  # any stands alone
        ("sysupgrade", {"from": []}, "non-empty"),  # from is never empty
        ("sysupgrade", {"from": ["fresh", "fresh"]}, "unique"),  # nor repeated
        ("sysupgrade", {"class": "R"}, "'writes' is a required property"),  # R proves it writes nothing
        ("sysupgrade", {"expected_time": {"seconds": 1, "kind": "guess", "source": "s"}}, "guess"),
        ("sysupgrade", {"expected_time": {"unknown": True}}, "resolves_by"),  # an unknown names its read
        ("sysupgrade", {"expected_time": {"seconds": 1, "kind": "declared", "source": "TODO"}}, "TODO"),
        ("sysupgrade", {"expected_time": {"seconds": 1, "kind": "measured", "source": "a bench timing"}}, "tested_hardware"),
        ("sysupgrade", {"extra": 1}, "extra"),  # no undeclared key on a row
    ],
)
def test_the_schema_states_the_structural_rules(via: str, change: dict, needle: str) -> None:
    errors = _schema_errors(_edited(_fixture(), via, **change))
    assert any(needle in m for m in errors), (change, errors)


def test_an_absent_class_is_reported_once_and_as_itself() -> None:
    # an `if` on a key that is absent must not fire: the missing key is the fault
    import copy

    model = copy.deepcopy(_fixture())
    del model["transitions"][0]["class"]
    errors = _schema_errors(model)
    assert errors == ["'class' is a required property"], errors


def test_an_r_row_is_complete_with_an_empty_ladder() -> None:
    read_only = _ram_only_boot(_fixture())
    assert not _schema_errors(read_only)
    assert not tt.table_problems(read_only)
    assert tt.refusal_reasons(read_only, tt.rows_for(read_only, "sysupgrade")[0]) == []


def test_class_r_needs_the_record_to_say_the_method_is_ram_only() -> None:
    # The write-resource rule fired only on a method that declares one, so
    # `class: R` + `writes: "nothing"` was accepted on any method that
    # declares none. The NR7101's `zycast` and the Lyra's `wifi-sta-flash`
    # declare none, end in initramfs, and flash a RAM-only image into
    # Kernel+Kernel2: R there was one edit away. R stands on a fact the
    # record states.
    import copy

    planted = _edited(
        _fixture(), "recovery-http",
        **{"id": "bootloader-to-initramfs.recovery-http", "from": ["bootloader"], "to": "initramfs",
           "class": "R", "recovery_ladder": [], "writes": "nothing"},
    )
    assert not _schema_errors(planted)  # the schema admits the shape: the table refuses it
    problems = tt.table_problems(planted)
    assert sum("does not say the method is RAM-only" in p for p in problems) == 1, problems
    assert any("flash_methods.recovery-http.ram_only is None" in p for p in problems), problems
    # the fact, said: nothing refuses the row
    said = copy.deepcopy(planted)
    said["flash_methods"]["recovery-http"][tt.RAM_ONLY] = True
    assert not tt.table_problems(said)
    assert tt.refusal_reasons(said, tt.rows_for(said, "recovery-http")[0]) == []
    # the record says the method writes: refused, in those words
    writes = copy.deepcopy(said)
    writes["flash_methods"]["recovery-http"][tt.RAM_ONLY] = False
    assert sum("the record says the method writes" in p for p in tt.table_problems(writes)) == 1
    assert any("ram_only is False" in p for p in tt.table_problems(writes))
    # only true is the fact
    for not_true in (False, "yes", 1):
        other = copy.deepcopy(said)
        other["flash_methods"]["recovery-http"][tt.RAM_ONLY] = not_true
        assert any("class R needs it true" in p for p in tt.table_problems(other)), not_true
    # a method's write resource and the fact are checked each on its own: a
    # RAM-only method that also requires a write resource is refused twice
    both = copy.deepcopy(said)
    both["flash_methods"]["recovery-http"]["resources_required"].append("sd-card")
    assert sum("says writes nothing, but method recovery-http" in p for p in tt.table_problems(both)) == 1
    assert sum("says writes nothing, but the record" in p for p in tt.table_problems(both)) == 0

    # the corpus: every R row stands on a method the record marks true, and
    # every method whose row ends in the in-RAM system states the fact
    marked = []
    for path in MODELS:
        model = _load(path)
        for a_row in tt.transitions(model):
            own = tt.flash_methods(model).get(a_row["via"], {})
            if a_row["class"] == "R":
                assert own.get(tt.RAM_ONLY) is True, (path.name, a_row["id"])
            if a_row["layer"] == "boot" and a_row["to"] == "initramfs":
                assert tt.RAM_ONLY in own, (path.name, a_row["via"], "says whether it is RAM-only")
        marked += [(model["id"], name, own[tt.RAM_ONLY]) for name, own in tt.flash_methods(model).items() if tt.RAM_ONLY in own]
    assert marked == [
        ("asus-lyra-map-ac2200", "wifi-sta-flash", False),
        ("extreme-networks-ws-ap3915i", "tftp", True),
        ("raspberrypi-4b", "netboot-rescue", True),
        ("raspberrypi-4b", "rpiboot-usb", False),
        ("zyxel-lte5388-m804", "zycast", False),
        ("zyxel-nr7101", "zycast", False),
    ]
    # and the planted R on each method that writes: refused by its record
    # (the schema refuses some of these rows on its own counts — an unknown
    # time — which is no reason for the table to be silent)
    for mid, name in (("zyxel-nr7101", "zycast"), ("asus-lyra-map-ac2200", "wifi-sta-flash"), ("zyxel-lte5388-m804", "zycast"), ("raspberrypi-4b", "rpiboot-usb")):
        model = copy.deepcopy(_model(mid))
        next(r for r in model["transitions"] if r["via"] == name).update(
            {"class": "R", "writes": "nothing", "recovery_ladder": []}
        )
        assert any(f"flash_methods.{name}.ram_only is False" in p for p in tt.table_problems(model)), (mid, name)


def test_method_tested_reads_the_record_and_nothing_else() -> None:
    record = {
        "flash_methods": {
            "m1": {"tested_hardware": {}},
            "m2": {"tested_hardware": False},
            "m3": {"known_good": True},
            "m4": {"tested_hardware": {"tested": True}},
            "m5": {},
        },
        "tested_hardware": {
            "m5": {"tested": False},
            "m6": {"notes": "never ran"},
            "m7": {"tested": True},
        },
    }
    assert [tt.method_tested(record, f"m{i}") for i in range(1, 8)] == [False, False, False, True, False, False, True]
    f = _fixture()
    assert tt.method_tested(f, "recovery-http") and tt.method_tested(f, "sysupgrade")
    f["tested_hardware"]["recovery-http"]["tested"] = False
    assert not tt.method_tested(f, "recovery-http")


def test_census_on_the_fixture() -> None:
    counts = tt.census([_fixture()])
    assert counts["rows"] == 4 and counts["by_class"] == {"R": 0, "C": 2, "B": 2, "X": 0}
    assert not any(counts["why_x"].values())
    assert counts["per_model"]["x"]["rows"] == 4


def test_a_conditional_console_carries_the_note_that_states_its_condition() -> None:
    # `_has_door` counts a console unless it is marked conditional: the mark
    # says "a door only under the condition its note states". Without the
    # note that is a door nobody can open on purpose — the schema refuses it
    base = {"baud": 115200, "console_device": "ttyS0", "verified_from": "inittab"}

    def console(**over: object) -> dict:
        return {**_fixture(), "serial_console": {**base, **over}}

    assert not _schema_errors(console())  # unconditional: a door, no condition to state
    assert not _schema_errors(console(conditional=False))
    assert not _schema_errors(console(conditional=True, note="a door only with an interactive serial backend"))
    missing = console(conditional=True)
    assert any("'note' is a required property" in m for m in _schema_errors(missing)), _schema_errors(missing)
    for blank in ("", "   "):
        assert any("does not match" in m for m in _schema_errors(console(conditional=True, note=blank))), repr(blank)
    # the corpus: every console marked conditional states its condition
    conditional = []
    for path in MODELS:
        block = _load(path).get("serial_console")
        if isinstance(block, dict) and block.get("conditional") is True:
            assert str(block.get("note") or "").strip(), path.name
            conditional.append(_load(path)["id"])
    assert conditional == ["virtual-x86-64"]
