"""The per-model transition table (ADR-0018 "Transitions as data, per
model"; docs/roadmap/state-fabric-roadmap.md, step S2).

Two halves. The corpus: every model's table validates, it is complete by
construction (one row per flash method plus the two config verbs), the four
keys that stood in for parts of a row are gone and their facts are in the
table. The rules: each refusal `make validate-models` gives, on synthetic
models kept here and not under tests/fixtures/schema-negative/ — that
directory is the Rust parity contract, and the Rust projection preserves
`transitions` untyped by decision (#118), so it is not asked to reject them.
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
    assert (len(MODELS), methods) == (29, 67)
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
    assert any("boot loop until serial" in n for n in mtd["preconditions"]["notes"])
    assert rung(mtd, "serial-console")["door"] == "serial-console"  # the risk's last resort is a rung

    # mf286d zte-suf-root-uimage: `rollback` is a proven rung through the same method
    mf = _model("zte-mf286d")
    suf = row(mf, "zte-suf-root-uimage")
    back = rung(suf, "vendor-reimage")
    assert back["via"] == "zte-suf-root-uimage" and back["proven"] == "proven"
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
    assert counts["models"] == 29 and counts["rows"] == 125
    assert counts["by_class"]["C"] == 2 * 29, "the two config rows are complete on every model"
    assert counts["refused_for_unattended_use"] == counts["by_class"]["X"]
    assert counts["unknown_times"] == 35, "67 method entries, 32 with a flash_time_seconds"
    assert counts["unknown_rungs"] == 14
    # the unknowns are per model, and the models with none are named
    assert counts["per_model"]["dlink-covr-x1860-a1"]["X"] == 2
    assert counts["per_model"]["zyxel-gs1900-8hp-a1"]["unknown_rungs"] == 0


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
                              "resources_required": ["power", "recovery-subnet"], "envelope": ["image-type-factory"]},
        },
        "tested_hardware": {"recovery-http": {"tested": True}},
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
             "recovery_ladder": [{"door": "serial-console", "proven": "rumor", "source": "capabilities.serial"}]},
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


def test_a_class_x_row_with_nothing_to_refuse_is_not_a_problem_but_a_b_with_a_reason_is() -> None:
    # class X is always allowed (the table may refuse more than it must);
    # a lower class with a reason to refuse it is the mistake the gate catches
    assert not tt.table_problems(_edited(_fixture(), "sysupgrade", **{"class": "X"}))
    unknown_time = {"unknown": True, "resolves_by": "time it on a unit"}
    problems = tt.table_problems(_edited(_fixture(), "sysupgrade", expected_time=unknown_time))
    assert any("reason(s) to refuse it" in p and "expected time unknown" in p for p in problems), problems
    assert _schema_errors(_edited(_fixture(), "sysupgrade", expected_time=unknown_time)), "the schema refuses it too"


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
    problems = tt.table_problems(no_serial)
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


def test_proven_is_only_claimed_through_a_tested_method_or_a_named_proof() -> None:
    untested = _fixture()
    untested["tested_hardware"] = {}
    problems = tt.table_problems(untested)
    assert any("claims proven via 'recovery-http', which the record does not mark tested" in p for p in problems), problems
    # known_good counts as tested
    known = _fixture()
    known["tested_hardware"] = {}
    known["flash_methods"]["recovery-http"]["known_good"] = True
    assert not tt.table_problems(known)
    # proven with no method behind it needs proven_by — the schema says so
    bare = _edited(
        _fixture(), "recovery-http",
        recovery_ladder=[{"door": "deadman", "proven": "proven", "source": "s"}],
    )
    assert any("proven_by" in m for m in _schema_errors(bare))


@pytest.mark.parametrize(
    ("via", "change", "needle"),
    [
        ("sysupgrade", {"preconditions": {"notes": ["x"]}}, "backups"),  # a boot row states backups
        ("sysupgrade", {"to": "safe-base"}, "'safe-base' is not one of"),  # config name on the boot layer
        ("converge", {"from": ["fresh"]}, "'fresh' is not one of"),  # boot name on the config layer
        ("sysupgrade", {"class": "R"}, "expected to be"),  # R with a rung
        ("sysupgrade", {"expected_time": {"seconds": 1, "kind": "guess", "source": "s"}}, "guess"),
        ("sysupgrade", {"expected_time": {"unknown": True}}, "resolves_by"),  # an unknown names its read
        ("sysupgrade", {"extra": 1}, "extra"),  # no undeclared key on a row
        ("sysupgrade", {"from": []}, "non-empty"),  # from is never empty
        ("sysupgrade", {"from": ["fresh", "fresh"]}, "unique"),  # nor repeated
    ],
)
def test_the_schema_states_the_structural_rules(via: str, change: dict, needle: str) -> None:
    errors = _schema_errors(_edited(_fixture(), via, **change))
    assert any(needle in m for m in errors), (change, errors)


def test_an_r_row_is_complete_with_an_empty_ladder() -> None:
    read_only = _edited(
        _fixture(), "sysupgrade",
        **{"class": "R", "recovery_ladder": []},
    )
    assert not _schema_errors(read_only)
    assert not tt.table_problems(read_only)
    assert tt.refusal_reasons(read_only, tt.rows_for(read_only, "sysupgrade")[0]) == []


def test_method_tested_reads_the_record() -> None:
    f = _fixture()
    assert tt.method_tested(f, "recovery-http")
    assert not tt.method_tested(f, "sysupgrade")
    f["tested_hardware"]["recovery-http"]["tested"] = False
    assert not tt.method_tested(f, "recovery-http")
    f["flash_methods"]["sysupgrade"]["tested_hardware"] = {"date": "2026-01-01"}
    assert tt.method_tested(f, "sysupgrade")


def test_census_on_the_fixture() -> None:
    counts = tt.census([_fixture()])
    assert counts["rows"] == 4 and counts["by_class"] == {"R": 0, "C": 2, "B": 2, "X": 0}
    assert counts["per_model"]["x"]["rows"] == 4
