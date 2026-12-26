"""Fleet-wide secret material never travels to a public image builder.

The ``fleet_identity`` preset derives every unit's root password and
management key from one fleet salt and the unit's MAC, and its script — salt
in place — used to be POSTed as the ASU ``defaults`` to whatever
``CONWRT_ASU_BASE`` names (the public instance by default) and written, in
clear, into the cached build's ``build.metadata.json``.

The plan layer is where such a step is recognised, and nothing here touches
a wire or a device (every network seam of firmware-manager is stubbed at
module level):

* the predicate — ``profile.plan.carries_fleet_secret`` names exactly the
  steps whose ASU first-boot script carries such a value, and a generated
  script says so itself: ``FLEET_SECRET_MARKER`` is its first line;
* the display — every renderer that shows a plan (``configure --dry-run``
  included) replaces the salt with a marker, and a script that carries it
  counts as a secret where a cache key would be shown;
* the gate — ``cmd_request`` refuses the v1 plan for a public builder before
  the ASU is contacted, proceeds for a builder the operator declared their
  own in ``CONWRT_SELF_HOSTED_ASU``, and warns under
  ``CONWRT_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU=1``; the flash path and the
  offline preview inherit both;
* "self-hosted" is an exact origin whose host a socket dials as written: a
  look-alike of a public instance, listed as itself, is no origin at all;
* the cache — a build's ``build.metadata.json`` holds the sha256 of its
  first-boot script where it used to hold the script, and what the flash
  and the inventory take from that file is unchanged.

The Rust gate (``conwrt image --defaults <file>``, crates/conwrt-image
``fleet_gate``) is this one's twin; ``crates/conwrt-image/tests/
fixtures/fleet_gate.json`` is one table of cases both are held to, and a few
tests read its source as text to hold the spellings equal — nothing is
compiled here.

Placeholders only, never a real salt, password or key.
"""

from __future__ import annotations

import base64
import hashlib
import importlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

fm = importlib.import_module("firmware-manager")

from config import ConwrtConfig, UseCaseConfig  # noqa: E402
from conwrt import asu_preview, firmware  # noqa: E402
from conwrt import asu_preview as ap  # noqa: E402
from conwrt.device_inventory import _record_inventory  # noqa: E402
from flash.context import RecoveryContext, State, Timeline  # noqa: E402
from profile import build_plan, print_plan, ssh_steps_preview  # noqa: E402
from profile.target import MIN_SUPPORTED_RELEASE  # noqa: E402
from profile.plan import (  # noqa: E402
    FLEET_DOMAIN_VERSION,
    FLEET_SALT_IN_SCRIPT,
    FLEET_SECRET_MARKER,
    ProfileStep,
    StepKind,
    carries_fleet_secret,
    fleet_secret_steps,
    has_marker_line,
    undeclared_fleet_secret,
)
from profile.render import (  # noqa: E402
    FLEET_SALT_REDACTED,
    names_a_secret,
    without_fleet_secrets,
    without_named_secrets,
    without_secrets,
)
from use_cases import registry  # noqa: E402

SALT = "salthatismorethan8"
PASSWORD = "example-password"
OWN_ASU = "https://asu.example.org"
MODEL = "virtual-x86-64"
PROFILE = "generic"  # the registry's openwrt.profile for MODEL: the cache dir name
KEY_TEXT = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIUnitTestUnitTestUnitTestUnitTestUnitTestUni test\n"

IMG_BYTES = b"IMAGEDATA-0123456789"
IMG_SHA = hashlib.sha256(IMG_BYTES).hexdigest()

# The Rust gate (`conwrt image --defaults <file>`, crates/conwrt-image
# `fleet_gate`) is this gate's twin for the one ASU path that passes no plan.
# Its tests and these read ONE table of cases, and a few tests below read its
# source as text to hold the spellings equal — nothing is compiled.
CRATES = ROOT / "crates" / "conwrt-image"
GATE_TABLE = CRATES / "tests" / "fixtures" / "fleet_gate.json"
FLEET_GATE_RS = CRATES / "src" / "fleet_gate.rs"


def _gate_table(section: str) -> list[dict]:
    return json.loads(GATE_TABLE.read_text())[section]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _fleet_cfg(salt: str = SALT, **params) -> ConwrtConfig:
    return ConwrtConfig(use_cases=[UseCaseConfig(name="fleet_identity", params={"salt": salt, **params})])


def _fleet_step(plan):
    """The plan's fleet_identity step."""
    (step,) = [s for s in plan.steps if s.use_case_name == "fleet_identity"]
    return step


# --- what a request needs ---------------------------------------------------


def _write_config(tmp_path: Path, monkeypatch) -> None:
    """An operator config.toml that enables fleet_identity — what the flash
    and the preview read through CONWRT_CONFIG."""
    cfg = tmp_path / "config.toml"
    cfg.write_text(f'[use_cases]\nenabled = ["fleet_identity"]\n\n[use_cases.fleet_identity]\nsalt = "{SALT}"\n')
    monkeypatch.setenv("CONWRT_CONFIG", str(cfg))


def _key(tmp_path: Path) -> str:
    key = tmp_path / "id_test.pub"
    key.write_text(KEY_TEXT)
    return str(key)


MINIMUM = MIN_SUPPORTED_RELEASE


def _args(**kw) -> SimpleNamespace:
    base = dict(
        profile=MODEL,
        version=MINIMUM,
        target=None,
        packages=None,
        ssh_key=None,
        password=None,
        wan_ssh=False,
        tofb=False,
        model_capabilities=None,
        dry_run=False,
        netconsole=None,
    )
    base.update(kw)
    return SimpleNamespace(**base)


def _own_builder(monkeypatch, listed: str = OWN_ASU) -> None:
    """CONWRT_ASU_BASE names the operator's own ASU, declared as such."""
    monkeypatch.setattr(fm, "ASU_BASE", OWN_ASU)
    monkeypatch.setenv(fm.ENV_SELF_HOSTED_ASU, listed)


class _FakeResp:
    """Streaming-shaped: read(n) yields the NEXT chunk, b"" at EOF."""

    def __init__(self, body: bytes):
        self._body = body
        self._pos = 0

    def read(self, n=-1):
        if self._pos >= len(self._body):
            return b""
        chunk = self._body[self._pos :] if n < 0 else self._body[self._pos : self._pos + n]
        self._pos += len(chunk)
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _stub_network(monkeypatch, tmp_path: Path):
    """Stub every network seam of firmware-manager; returns the call logs."""
    posts, gets, downloads = [], [], []

    def fake_post(url, data, timeout=30):
        posts.append((url, data))
        return {"request_hash": "rq1"}

    def fake_get(url, timeout=15):
        gets.append(url)
        return {
            "status": "done",
            "bin_dir": "bd",
            "images": [{"name": "fw-sysupgrade.bin", "sha256": IMG_SHA, "size": len(IMG_BYTES)}],
        }

    def fake_urlopen(req, timeout=120):
        downloads.append(req.full_url)
        return _FakeResp(IMG_BYTES)

    monkeypatch.setattr(fm, "_http_post_json", fake_post)
    monkeypatch.setattr(fm, "_http_get_json", fake_get)
    monkeypatch.setattr(fm.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(fm, "IMAGES_DIR", tmp_path / "images")
    monkeypatch.setattr(firmware, "IMAGES_DIR", tmp_path / "images")
    monkeypatch.setattr(fm.time, "sleep", lambda s: None)
    return posts, gets, downloads


def _build_dir(capsys) -> Path:
    """The cache dir cmd_request prints as its last stdout line."""
    return Path(capsys.readouterr().out.strip().splitlines()[-1])


@pytest.fixture(autouse=True)
def _public_builder(monkeypatch):
    """Every test starts from the default — the public ASU, nothing declared
    self-hosted, no override — whatever the host running the tests has in
    its environment; and from a process that has announced no cache entry
    yet."""
    monkeypatch.setattr(fm, "ASU_BASE", fm.DEFAULT_ASU_BASE)
    monkeypatch.delenv(fm.ENV_SELF_HOSTED_ASU, raising=False)
    monkeypatch.delenv(fm.ENV_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU, raising=False)
    monkeypatch.setattr(fm, "_warned_plaintext_defaults", set())


# ---------------------------------------------------------------------------
# The predicate
# ---------------------------------------------------------------------------


class TestCarriesFleetSecret:
    def test_the_v1_plan_is_caught_whenever_its_script_goes_into_the_image(self):
        for mode in ("asu_build", "preview"):
            plan = build_plan(_fleet_cfg(), mode=mode)
            (step,) = fleet_secret_steps(plan)
            assert step.kind is StepKind.USE_CASE
            assert step.use_case_name == "fleet_identity"
            assert step.label == "use case: fleet_identity"
            assert step.fleet_secrets == (SALT,)
            assert SALT in plan.asu_defaults_script()

    @pytest.mark.parametrize("salt", ["ab12CD_-", "0123456789abcdef" * 8])
    def test_the_shape_admits_the_salts_the_preset_does(self, salt):
        """The by-shape net follows ``fleet_secrets.SALT_RE`` — 8 to 128 chars
        of ``[A-Za-z0-9_-]``, every class of them — so a legal salt is never
        missed. (The preset raises on anything else before it renders.)"""
        import fleet_secrets

        assert fleet_secrets.SALT_RE.match(salt)
        caught = _fleet_step(build_plan(_fleet_cfg(salt), mode="asu_build"))
        assert carries_fleet_secret(
            ProfileStep(kind=StepKind.USE_CASE, label="by shape", firstboot_script=caught.firstboot_script)
        ), "no plan declared it: the shape alone is enough"

    def test_a_step_delivered_over_ssh_only_is_no_image_concern(self):
        """Post-install mode puts the salt in the configure script — one unit,
        over a channel the operator holds. That is the alternative the
        refusal names, so it must not be refused."""
        plan = build_plan(_fleet_cfg(), mode="post_install")
        assert fleet_secret_steps(plan) == []
        step = _fleet_step(plan)
        assert step.firstboot_script == "" and not step.include_in_asu
        assert SALT in step.configure_script

    def test_a_plan_with_no_fleet_secret_has_no_such_step(self):
        """A root password is per image, not per fleet: one leak of it is one
        unit's door. Whether it should travel to the builder at all is a
        separate decision; the predicate does not make it."""
        plan = build_plan(ConwrtConfig(), mode="asu_build", password=PASSWORD)
        blob = base64.b64encode(PASSWORD.encode()).decode()
        assert blob in plan.asu_defaults_script(), "it is baked into the image, as ever"
        assert fleet_secret_steps(plan) == []
        assert not any(s.fleet_secrets for s in plan.steps)

    def test_the_salt_is_declared_fleet_wide_and_nothing_else_is_today(self):
        """The declaration is the general mechanism (``ParamDef.fleet_wide``);
        the list of what carries it today is pinned, so adding to it is a
        decision and not an accident."""
        assert registry()["fleet_identity"].params["salt"].fleet_wide is True
        assert registry()["fleet_identity"].params["hostname_prefix"].fleet_wide is False
        declared = sorted(
            f"{name}.{param}" for name, uc in registry().items() for param, pdef in uc.params.items() if pdef.fleet_wide
        )
        assert declared == ["fleet_identity.salt"]

    def test_the_shape_catches_a_salt_no_plan_declared(self):
        """A net under the declaration: the v1 derivation line is recognised
        by what it looks like, salt in place."""
        step = ProfileStep(
            kind=StepKind.USE_CASE,
            label="use case: undeclared",
            firstboot_script=("_pw=$(printf '%s' \"conwrt-fleet-v1:root:undeclared-salt-value:$_m\" | sha256sum)"),
        )
        assert carries_fleet_secret(step)
        step.include_in_asu = False
        assert not carries_fleet_secret(step), "what stays out of the image is not sent"
        step.include_in_asu = True
        step.firstboot_script = ""
        assert not carries_fleet_secret(step)

    def test_a_declared_secret_counts_only_where_it_is_written_into_the_image(self):
        secret = "declared-fleet-secret-value"
        step = ProfileStep(
            kind=StepKind.USE_CASE,
            label="use case: declared",
            fleet_secrets=(secret,),
            firstboot_script="uci set system.@system[0].hostname='declared'",
            configure_script=f"echo {secret}",
        )
        assert not carries_fleet_secret(step), "the value is not in what the image bakes"
        step.firstboot_script = f"echo {secret}"
        assert carries_fleet_secret(step)
        step.include_in_asu = False
        assert not carries_fleet_secret(step)

    def test_the_secrets_free_marker_is_no_secret(self):
        """The preset's own marker line names the derivation and no salt."""
        marker = (
            "printf 'derivation=%s\\nmac=%s\\nhostname=%s-%s\\n' "
            "'conwrt-fleet-v1' '$_mac' 'fleet' '$_m' > /etc/fleet/identity"
        )
        step = ProfileStep(kind=StepKind.USE_CASE, label="use case: fleet_identity", firstboot_script=marker)
        assert not carries_fleet_secret(step) and not names_a_secret(marker)

    def test_the_shape_tracks_the_derivation_version(self):
        """The plan layer does not import the deprecated module; a test keeps
        the two from drifting apart."""
        import fleet_secrets

        assert FLEET_DOMAIN_VERSION == fleet_secrets.DOMAIN_VERSION


class TestTheShapeIsTheSaltClassOverEveryCharacter:
    """``FLEET_SALT_IN_SCRIPT``'s salt is ``fleet_secrets.SALT_RE``'s — 8 to
    128 of ``[A-Za-z0-9_-]`` — so a legal salt is never missed and nothing
    else is taken for one. Held together character by character and at both
    length ends, not by two samples."""

    @staticmethod
    def _admits(salt: str) -> tuple[bool, bool]:
        import fleet_secrets

        by_rule = fleet_secrets.SALT_RE.match(salt) is not None
        by_shape = carries_fleet_secret(
            ProfileStep(
                kind=StepKind.USE_CASE,
                label="by shape",
                firstboot_script=f"_pw=$(printf '%s' \"conwrt-fleet-v1:root:{salt}:$_m\" | sha256sum)",
            )
        )
        return by_rule, by_shape

    @pytest.mark.parametrize("code", range(32, 127))
    def test_every_printable_ascii_character(self, code):
        rule, shape = self._admits("aaaaaaa" + chr(code))
        assert rule is shape, repr(chr(code))

    @pytest.mark.parametrize("character", ["é", "­s", "ｓ", "。", " ü", "π"])
    def test_nothing_outside_ascii(self, character):
        rule, shape = self._admits("aaaaaaa" + character)
        assert rule is shape is False

    @pytest.mark.parametrize("length,admitted", [(1, False), (7, False), (8, True), (64, True), (128, True), (129, False)])
    def test_both_length_ends(self, length, admitted):
        rule, shape = self._admits("a" * length)
        assert rule is shape is admitted

    def test_the_classes_are_the_same_characters_in_the_same_order(self):
        """And as text, so neither spelling moves without the other."""
        import fleet_secrets

        assert fleet_secrets.SALT_RE.pattern == r"^[A-Za-z0-9_-]{8,128}$"
        assert r"(?P<salt>[A-Za-z0-9_-]{8,128})(?=:\$_m)" in FLEET_SALT_IN_SCRIPT.pattern


# ---------------------------------------------------------------------------
# A generated script says what it carries
# ---------------------------------------------------------------------------


class TestTheMarker:
    """``asu_defaults_script`` writes :data:`FLEET_SECRET_MARKER` first when
    the plan has a fleet-wide step. It is what a reader that has no plan —
    the Rust ``conwrt image --defaults <file>`` — refuses on."""

    @pytest.mark.parametrize("mode", ["asu_build", "preview"])
    def test_a_script_with_a_fleet_step_starts_with_it(self, mode):
        script = build_plan(_fleet_cfg(), mode=mode).asu_defaults_script()
        assert script.splitlines()[0] == FLEET_SECRET_MARKER
        assert script.startswith(FLEET_SECRET_MARKER + "\n("), "then the first block, as ever"
        assert SALT in script and has_marker_line(script)

    def test_nothing_but_that_line_is_added(self):
        plan = build_plan(_fleet_cfg(), mode="asu_build")
        blocks = "\n\n".join(
            f"(\n{step.firstboot_script.strip()}\n) || exit 1"
            for step in plan.steps
            if step.include_in_asu and step.firstboot_script
        )
        assert plan.asu_defaults_script() == FLEET_SECRET_MARKER + "\n" + blocks

    def test_the_script_of_a_plan_without_a_fleet_step_carries_no_marker(self):
        """A root password is per image, not per fleet; a step delivered over
        SSH alone is not in the script at all."""
        for plan in (
            build_plan(ConwrtConfig(), mode="asu_build", password=PASSWORD),
            build_plan(_fleet_cfg(), mode="post_install"),
        ):
            script = plan.asu_defaults_script()
            assert not has_marker_line(script), "written only for a fleet-wide step"
            assert undeclared_fleet_secret(script) == ""

    def test_it_is_no_secret_and_the_renderers_leave_it_alone(self):
        assert not names_a_secret(FLEET_SECRET_MARKER)
        assert without_secrets(FLEET_SECRET_MARKER) == FLEET_SECRET_MARKER
        assert without_named_secrets(FLEET_SECRET_MARKER) == FLEET_SECRET_MARKER
        script = FLEET_SECRET_MARKER + "\nuci set network.guest.key='placeholder-psk'\n"
        assert without_secrets(script) == FLEET_SECRET_MARKER + "\nuci set network.guest.key='<redacted>'\n"

    def test_it_counts_on_a_line_of_its_own_only(self):
        indented = "uci set x=y\n  # conwrt-fleet-secret: yes  \r\nuci set z=w\r\n"
        assert has_marker_line(FLEET_SECRET_MARKER) and has_marker_line(indented)
        # a byte-order mark in front of it (an editor's) is no other line
        assert has_marker_line("\ufeff" + FLEET_SECRET_MARKER + "\nuci set x=y\n")
        for text in ("", "uci set x=y\n", "# conwrt-fleet-secret: no\n", FLEET_SECRET_MARKER + ", really\n",
                     f'echo "{FLEET_SECRET_MARKER}"\n', f"# see {FLEET_SECRET_MARKER} above\n"):
            assert not has_marker_line(text), text
            assert undeclared_fleet_secret(text) == "", text

    def test_undeclared_names_the_line_that_carries_it(self):
        v1 = f"(\nprintf '%s' \"conwrt-fleet-v1:root:{SALT}:$_m\" | sha256sum\n) || exit 1"
        assert undeclared_fleet_secret(v1) == "the defaults script (a v1 fleet derivation line no step of the plan declared)"
        marked = undeclared_fleet_secret(FLEET_SECRET_MARKER + "\nuci set x=y\n")
        assert marked == f"the defaults script (it carries the marker line {FLEET_SECRET_MARKER}; no step of the plan declared it)"
        assert undeclared_fleet_secret("") == ""

    def test_the_text_is_checked_for_it_too_not_only_the_plan(self, monkeypatch, tmp_path, capsys):
        """The POST body is what leaves. A defaults script that says it
        carries fleet-wide secret material is refused even when no step of
        the plan was there to name it."""
        monkeypatch.setattr(fm, "_load_config", lambda: ConwrtConfig())
        monkeypatch.setattr(
            fm,
            "build_plan",
            lambda *a, **kw: SimpleNamespace(
                steps=[],
                asu_defaults_script=lambda: FLEET_SECRET_MARKER + "\nuci set x=y\n",
                all_packages=lambda: [],
                all_packages_remove=lambda: [],
                ssh_key_cleaned="",
                ssh_key_source="none",
            ),
        )
        posts, _, _ = _stub_network(monkeypatch, tmp_path)

        assert fm.cmd_request(_args()) == 1
        assert not posts
        err = capsys.readouterr().err
        assert "step(s) carrying it: the defaults script" in err and FLEET_SECRET_MARKER in err


def test_the_gate_table_is_the_rust_gates_table_too():
    """One file two test suites read; no production module does."""
    assert sorted(_gate_table("origins")[0]) == ["base", "id", "listed", "self_hosted"]
    assert sorted(_gate_table("scripts")[0]) == ["carries", "id", "text"]
    rust_tests = (CRATES / "tests" / "fleet_gate.rs").read_text()
    assert 'include_str!("fixtures/fleet_gate.json")' in rust_tests


@pytest.mark.parametrize("case", _gate_table("scripts"), ids=lambda case: case["id"])
def test_a_defaults_text_says_whether_it_carries_fleet_secret_material(case):
    """Every script case of the shared table, through the reader of a defaults
    text. The Rust gate's own tests hold its
    ``conwrt_image::fleet_gate::defaults_carry_fleet_secret`` to the same rows."""
    assert (undeclared_fleet_secret(case["text"]) != "") is case["carries"], case["id"]


# ---------------------------------------------------------------------------
# The Rust gate spells the marker and the two variables the same
# ---------------------------------------------------------------------------


def _rust_string_const(path: Path, declaration: str) -> str:
    """The string a ``pub const <declaration> = "...";`` holds in a Rust
    source file, read as text (nothing is compiled — the way
    tests/test_json_get_ucode.py reads the planner's copy of json_get)."""
    match = re.search(rf'^pub const {re.escape(declaration)}.*? = ("[^"\n]*");$', path.read_text(), re.M)
    assert match, f"{declaration} not found in {path.relative_to(ROOT)}"
    return json.loads(match.group(1))


@pytest.mark.parametrize(
    "ours,declaration",
    [
        (FLEET_SECRET_MARKER, "FLEET_SECRET_MARKER: &str"),
        (fm.ENV_SELF_HOSTED_ASU, "ENV_SELF_HOSTED_ASU: &str"),
        (fm.ENV_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU, "ENV_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU: &str"),
    ],
)
def test_the_rust_gate_spells_the_marker_and_the_two_variables_the_same(ours, declaration):
    assert _rust_string_const(FLEET_GATE_RS, declaration) == ours


def test_the_rust_gate_knows_the_same_public_instances():
    assert _rust_string_const(CRATES / "src" / "client.rs", "DEFAULT_ASU_BASE: &str") == fm.DEFAULT_ASU_BASE
    match = re.search(
        r'^pub const PUBLIC_ASU_ORIGINS: \[&str; 2\] = \[DEFAULT_ASU_BASE, ("[^"\n]*")\];$',
        FLEET_GATE_RS.read_text(),
        re.M,
    )
    assert match, "PUBLIC_ASU_ORIGINS not found in fleet_gate.rs"
    assert sorted([fm.DEFAULT_ASU_BASE, json.loads(match.group(1))]) == sorted(fm.PUBLIC_ASU_ORIGINS)


# ---------------------------------------------------------------------------
# The display: no dry run prints the salt
# ---------------------------------------------------------------------------


class TestTheDisplayNeverShowsTheSalt:
    @pytest.mark.parametrize("configure_ap,lines_with_salt", [("1", 2), ("0", 1)])
    def test_the_redactor_replaces_the_salt_of_every_derivation_line(self, configure_ap, lines_with_salt):
        """Built from what the preset really renders, so it cannot drift from
        it: the root line, and the wifi line when the AP is configured."""
        script = _fleet_step(build_plan(_fleet_cfg(configure_ap=configure_ap))).firstboot_script
        assert script.count(SALT) == lines_with_salt
        assert without_fleet_secrets(script) == script.replace(SALT, FLEET_SALT_REDACTED)
        assert SALT not in without_secrets(script)
        assert without_secrets(script).count(FLEET_SALT_REDACTED) == lines_with_salt

    @pytest.mark.parametrize("mode", ["post_install", "preview", "asu_build"])
    def test_the_plan_renderers_neither_print_nor_count_it_as_shown(self, capsys, mode):
        plan = build_plan(_fleet_cfg(), mode=mode)
        assert any(SALT in s.configure_script for s in plan.steps), "the plan holds it"

        print_plan(plan)
        shown = capsys.readouterr().out + "\n".join(ssh_steps_preview(plan))

        assert SALT not in shown
        assert FLEET_SALT_REDACTED in shown

    def test_a_script_with_the_salt_counts_as_a_secret(self):
        """The ASU cache key is a hash over the defaults script; one with the
        salt in it can be checked against guesses. So the salt is treated
        like a PSK or a VPN key an operator chose."""
        with_salt = build_plan(_fleet_cfg(), mode="asu_build").asu_defaults_script()
        assert names_a_secret(with_salt)
        assert not names_a_secret(without_named_secrets(with_salt))
        plain = build_plan(ConwrtConfig(), mode="asu_build").asu_defaults_script()
        assert plain and not names_a_secret(plain)

    def test_a_line_without_a_salt_is_left_alone(self):
        for line in (
            "printf 'derivation=%s\\n' 'conwrt-fleet-v1' > /etc/fleet/identity",
            "_pw=$(printf '%s' \"conwrt-fleet-v1:root:$_salt:$_m\" | sha256sum)",  # a variable
            "uci set system.@system[0].hostname='conwrt-fleet-v1'",
        ):
            assert without_fleet_secrets(line) == line and not names_a_secret(line)


# ---------------------------------------------------------------------------
# "Self-hosted" is an exact origin, listed by the operator
# ---------------------------------------------------------------------------


def _table_params(*ids: str) -> list:
    """Rows of the shared origin table as parametrize entries — every row,
    or the named ones."""
    return [
        pytest.param(case["base"], case["listed"], case["self_hosted"], id=case["id"])
        for case in _gate_table("origins")
        if not ids or case["id"] in ids
    ]


# The spellings the #1453 independent review ran past the gate: a public
# instance written as a look-alike of itself and listed as itself.
_LOOKALIKES = (
    "public-soft-hyphen",
    "public-ideographic-dot",
    "public-fullwidth-letter",
    "public-percent-encoded-dot",
    "public-percent-encoded-trailing-dot",
)


@pytest.mark.parametrize(
    "base,listed,self_hosted",
    [
        (fm.DEFAULT_ASU_BASE, "", False),
        # the public instances stay public, listed or not
        (fm.DEFAULT_ASU_BASE, fm.DEFAULT_ASU_BASE, False),
        ("https://asu.openwrt.org", "https://asu.openwrt.org", False),
        ("https://ASU.openwrt.org:443", "https://asu.openwrt.org", False),
        # ... on any scheme or port, and under the DNS root's dot
        ("http://sysupgrade.openwrt.org", "http://sysupgrade.openwrt.org", False),
        ("https://sysupgrade.openwrt.org:8443", "https://sysupgrade.openwrt.org:8443", False),
        ("https://asu.openwrt.org.", "https://asu.openwrt.org.", False),
        ("https://sysupgrade.openwrt.org.", "http://sysupgrade.openwrt.org:80", False),
        # anything else is public until its origin is listed
        (OWN_ASU, "", False),
        (OWN_ASU, OWN_ASU, True),
        (OWN_ASU, OWN_ASU + "/", True),
        (OWN_ASU, "https://ASU.example.org:443", True),  # case and default port are not the origin's
        (OWN_ASU + ".", OWN_ASU, True),  # nor is the DNS root's dot
        (OWN_ASU, "https://asu.example.org.:443/", True),
        (OWN_ASU, "https://other.example.org, " + OWN_ASU, True),  # a list
        (OWN_ASU, "https://other.example.org\n" + OWN_ASU, True),
        ("https://asu.example.org/asu", OWN_ASU, True),  # the base may carry a path
        ("http://[::1]:8000", "http://[::1]:8000", True),
        # near-misses are not matches
        ("https://asu.example.org:8443", OWN_ASU, False),
        ("http://asu.example.org", OWN_ASU, False),
        ("https://asu.example.org.evil.example", OWN_ASU, False),
        ("https://evil.example/?next=" + OWN_ASU, OWN_ASU, False),
        # a listing that is not an origin lists nothing
        (OWN_ASU, "asu.example.org", False),
        (OWN_ASU, OWN_ASU + "/asu", False),
        (OWN_ASU, "https://operator:placeholder@" + "asu.example.org", False),
        (OWN_ASU, "::", False),
        (OWN_ASU, "https://./", False),  # a dot is no host
        # nor is a base that is not one trusted
        ("asu.example.org", "asu.example.org", False),
        ("https://operator:placeholder@asu.example.org", OWN_ASU, False),
        ("https://./", "https://./", False),
        # A host is compared only when a socket dials it as written. The
        # review's look-alikes of the public instance, listed as themselves —
        # a soft hyphen is IDNA-encoded to the public host by the client, an
        # ideographic dot and a full-width letter read as it, `%2e` is a dot
        # to a decoder — are no origin at all; so is one's own builder
        # spelled that way, and a look-alike listing lists nothing. These and
        # the rest of the shared table (which the Rust gate is held to too):
        *_table_params(),
    ],
)
def test_self_hosted_is_an_exact_origin_match(base, listed, self_hosted):
    assert fm.asu_is_self_hosted(base, {fm.ENV_SELF_HOSTED_ASU: listed}) is self_hosted


def test_the_review_spellings_are_in_the_list():
    """Every spelling the #1453 review ran past the gate is a named case of
    the shared table, so it is run against both gates."""
    ids = {case["id"] for case in _gate_table("origins")}
    assert set(_LOOKALIKES) <= ids


class TestALookalikeHostIsNoOrigin:
    """The message says which host was written and why it counts for
    nothing — a soft hyphen is invisible, so it is shown as an escape."""

    @pytest.mark.parametrize(
        "base,fault",
        [
            ("https://sysupgrade.openwrt\u00ad.org", "not plain ASCII"),
            ("https://sysupgrade\u3002openwrt.org", "not plain ASCII"),
            ("https://\uff53ysupgrade.openwrt.org", "not plain ASCII"),
            ("https://sysupgrade%2eopenwrt.org", "percent-encoded"),
            ("https://sysupgrade.openwrt.org%2e", "percent-encoded"),
            ("https://sysupgrade.openwrt.org\\.evil.example", "built of characters no host name has"),
            ("https://sysupgrade.openwrt.org .evil.example", "built of characters no host name has"),
            ("http://[fe80::1%25eth0]:8000", "percent-encoded"),
        ],
    )
    def test_the_fault_of_a_host(self, base, fault):
        assert fm._origin_of_url(base) is None
        assert fm._host_fault_of(base) == (fault, fm._host_of(fm._split_url(base)[0]))

    def test_the_refusal_for_a_lookalike_public_host(self, monkeypatch, tmp_path, capsys):
        base = "https://sysupgrade.openwrt\u00ad.org"
        monkeypatch.setattr(fm, "_load_config", _fleet_cfg)
        monkeypatch.setattr(fm, "ASU_BASE", base)
        monkeypatch.setenv(fm.ENV_SELF_HOSTED_ASU, base)
        posts, gets, _ = _stub_network(monkeypatch, tmp_path)

        assert fm.cmd_request(_args()) == 1

        assert not posts and not gets
        err = capsys.readouterr().err
        assert "public image builder (<not a plain http(s) URL>)." in err
        assert (
            "  CONWRT_ASU_BASE's host is not a valid origin: it is not plain ASCII "
            "(sysupgrade.openwrt\\xad.org). A host is a name in plain ASCII"
        ) in err
        assert err.rstrip().endswith("a look-alike of a public instance is never self-hosted.")
        assert "https://<your-asu-host>" in err, "way (a) is still an own ASU to name"
        assert fm.ENV_SELF_HOSTED_ASU + "=https://sysupgrade" not in err, "never: list this one"
        assert SALT not in err

    def test_a_lookalike_listing_is_named_and_counts_for_nothing(self):
        listed = "https://other.example.org, https://asu%2eexample.org, https://asu\u00ad.example.org"
        monkey = {fm.ENV_SELF_HOSTED_ASU: listed}
        assert not fm.asu_is_self_hosted(OWN_ASU, monkey)
        assert fm._host_notes(OWN_ASU, monkey) == [
            "CONWRT_SELF_HOSTED_ASU lists a host that is not a valid origin: it is percent-encoded "
            "(asu%2eexample.org). The entry lists nothing.",
            "CONWRT_SELF_HOSTED_ASU lists a host that is not a valid origin: it is not plain ASCII "
            "(asu\\xad.example.org). The entry lists nothing.",
        ]
        text = fm.fleet_secret_refusal("use case: fleet_identity", OWN_ASU, fm._host_notes(OWN_ASU, monkey))
        assert fm.ENV_SELF_HOSTED_ASU + "=" + OWN_ASU in text, "the valid listing is still what to set"
        assert text.count("lists a host that is not a valid origin") == 2

    def test_valid_hosts_draw_no_note_and_userinfo_is_never_repeated(self):
        assert fm._host_notes(OWN_ASU, {fm.ENV_SELF_HOSTED_ASU: OWN_ASU + ", http://[::1]:8000"}) == []
        secret = "https://operator:placeholder-password@asu\u00ad.example.org"
        assert fm._host_notes(secret, {fm.ENV_SELF_HOSTED_ASU: secret}) == []
        assert fm._host_fault_of("https://./") is None, "no host is no look-alike"

    def test_the_warning_under_the_override_carries_the_notes_too(self):
        notes = fm._host_notes("https://sysupgrade.openwrt\u00ad.org", {})
        text = fm.fleet_secret_warning("use case: fleet_identity", "https://sysupgrade.openwrt\u00ad.org", notes)
        assert text.rstrip().endswith("a look-alike of a public instance is never self-hosted.")
        assert fm.fleet_secret_warning("use case: fleet_identity", fm.DEFAULT_ASU_BASE).count("\n") == 2, "no note, the three lines as ever"

    def test_the_rust_gate_holds_the_same_rule(self):
        """Its tests read the same table; its code reads the host the same
        way. The rule's words are there, so a change on one side is seen on
        the other."""
        rust = FLEET_GATE_RS.read_text()
        for phrase in ("is_ascii()", "contains('%')", "is_ascii_alphanumeric()"):
            assert phrase in rust, phrase


def test_self_hosted_reads_the_environment_by_default(monkeypatch):
    monkeypatch.setenv(fm.ENV_SELF_HOSTED_ASU, OWN_ASU)
    assert fm.asu_is_self_hosted(OWN_ASU)
    assert not fm.asu_is_self_hosted(fm.DEFAULT_ASU_BASE)


def test_the_two_public_instances_are_the_ones_named():
    assert sorted(fm.PUBLIC_ASU_ORIGINS) == [
        "https://asu.openwrt.org",
        "https://sysupgrade.openwrt.org",
    ]
    assert fm.DEFAULT_ASU_BASE in fm.PUBLIC_ASU_ORIGINS
    assert fm._PUBLIC_HOSTS == {"asu.openwrt.org", "sysupgrade.openwrt.org"}


class TestTheMessages:
    def test_the_public_builder_is_told_how_to_name_an_own_one(self):
        text = fm.fleet_secret_refusal("use case: fleet_identity", fm.DEFAULT_ASU_BASE)
        assert "step(s) carrying it: use case: fleet_identity" in text
        assert "one leak" in text and "every unit's credentials" in text
        assert "CONWRT_ASU_BASE=" in text and fm.ENV_SELF_HOSTED_ASU + "=" in text
        assert fm.ENV_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU + "=1" in text
        # and never as a listing of a public instance
        assert "https://<your-asu-host>" in text
        assert fm.ENV_SELF_HOSTED_ASU + "=" + fm.DEFAULT_ASU_BASE not in text

    def test_an_unlisted_base_is_told_its_exact_origin(self):
        """The common slip: CONWRT_ASU_BASE already names your own ASU and
        the listing is missing (or names another port, or a path)."""
        text = fm.fleet_secret_refusal("use case: fleet_identity", OWN_ASU + "/")
        assert fm.ENV_SELF_HOSTED_ASU + "=" + OWN_ASU in text
        assert "<your-asu-host>" not in text

    def test_the_warning_names_the_consequence(self):
        text = fm.fleet_secret_warning("use case: fleet_identity", fm.DEFAULT_ASU_BASE)
        assert "one leak yields every unit's credentials" in text
        assert "PUBLIC" in text and fm.DEFAULT_ASU_BASE in text
        assert "step(s) carrying it: use case: fleet_identity" in text
        assert fm.ENV_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU in text

    @pytest.mark.parametrize("make", [fm.fleet_secret_refusal, fm.fleet_secret_warning])
    def test_userinfo_of_a_base_is_neither_shown_nor_trusted(self, make):
        base = "https://operator:placeholder-password@asu.example.org"
        text = make("use case: fleet_identity", base)
        assert "placeholder-password" not in text and "operator:" not in text
        assert not fm.asu_is_self_hosted(base, {fm.ENV_SELF_HOSTED_ASU: OWN_ASU})


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


class TestTheGate:
    def test_the_v1_plan_is_refused_for_the_public_builder_and_the_asu_is_never_contacted(
        self, monkeypatch, tmp_path, capsys
    ):
        monkeypatch.setattr(fm, "_load_config", _fleet_cfg)
        posts, gets, downloads = _stub_network(monkeypatch, tmp_path)

        rc = fm.cmd_request(_args())

        assert rc == 1
        assert not posts and not gets and not downloads, "a refused request must not touch the network"
        assert not (tmp_path / "images").exists(), "nothing is cached for a refused request"
        shown = capsys.readouterr()
        assert shown.out == ""
        err = shown.err
        assert err.startswith("ERROR: REFUSED: ")
        assert fm.fleet_secret_refusal("use case: fleet_identity", fm.DEFAULT_ASU_BASE) in err
        assert "step(s) carrying it: use case: fleet_identity" in err
        assert fm.ENV_SELF_HOSTED_ASU in err and "CONWRT_ASU_BASE" in err
        assert "(b)" in err and "adoption" in err
        assert fm.ENV_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU in err
        assert err.count("REFUSED") == 1 and err.count("ERROR") == 1, "one message"
        assert SALT not in err

    @pytest.mark.parametrize("version", ["25", "25.12", MINIMUM])
    def test_no_version_is_resolved_for_a_refused_request(self, monkeypatch, tmp_path, version):
        """A branch track asks ASU for latest.json. The plan is checked
        before that, so even that GET never happens for a refused request."""
        monkeypatch.setattr(fm, "_load_config", _fleet_cfg)
        posts, gets, _ = _stub_network(monkeypatch, tmp_path)

        assert fm.cmd_request(_args(version=version)) == 1
        assert not posts and not gets

    def test_the_dry_run_is_refused_too_and_shows_nothing(self, monkeypatch, tmp_path, capsys):
        """`--dry-run` answers "what would be sent"; for a plan the live path
        refuses, the answer is the refusal — also where a script reads the
        exit code to decide whether to go ahead."""
        monkeypatch.setattr(fm, "_load_config", _fleet_cfg)
        posts, gets, _ = _stub_network(monkeypatch, tmp_path)

        rc = fm.cmd_request(_args(dry_run=True))

        shown = capsys.readouterr()
        assert rc == 1 and not posts and not gets
        assert shown.out == ""
        assert "ERROR: REFUSED" in shown.err and "use case: fleet_identity" in shown.err
        assert SALT not in shown.err

    def test_the_texts_are_left_on_the_args_for_a_caller_that_reports_them(self, monkeypatch, tmp_path, capsys):
        monkeypatch.setattr(fm, "_load_config", _fleet_cfg)
        _stub_network(monkeypatch, tmp_path)
        args = _args(dry_run=True)

        assert fm.cmd_request(args) == 1
        assert args.fleet_secret_refusal and not args.fleet_secret_warning
        assert not hasattr(args, "dry_run_summary"), "nothing of a refused request is summarised"

    def test_a_builder_declared_self_hosted_receives_the_build(self, monkeypatch, tmp_path, capsys):
        monkeypatch.setattr(fm, "_load_config", _fleet_cfg)
        _own_builder(monkeypatch, listed=OWN_ASU + "/")  # the origin, not the string
        posts, _, _ = _stub_network(monkeypatch, tmp_path)

        rc = fm.cmd_request(_args())

        assert rc == 0
        assert len(posts) == 1 and SALT in posts[0][1]["defaults"]
        assert posts[0][1]["defaults"].startswith(FLEET_SECRET_MARKER + "\n"), "the builder is told what the script carries"
        shown = capsys.readouterr()
        assert "REFUSED" not in shown.err
        assert fm.fleet_secret_warning("use case: fleet_identity", OWN_ASU) not in shown.err
        build_dir = Path(shown.out.strip().splitlines()[-1])
        assert build_dir.is_dir()

    def test_the_override_sends_the_build_and_warns_once(self, monkeypatch, tmp_path, capsys):
        monkeypatch.setattr(fm, "_load_config", _fleet_cfg)
        posts, _, _ = _stub_network(monkeypatch, tmp_path)
        monkeypatch.setenv(fm.ENV_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU, "1")

        rc = fm.cmd_request(_args())

        assert rc == 0 and len(posts) == 1
        err = capsys.readouterr().err
        assert err.startswith("WARNING: ")
        assert fm.fleet_secret_warning("use case: fleet_identity", fm.DEFAULT_ASU_BASE) in err
        assert "one leak yields every unit's credentials" in err and "PUBLIC" in err
        assert err.count("WARNING") == 1, "loud, and said once"
        assert SALT not in err

    @pytest.mark.parametrize("value", ["true", "yes", "on", "0", "", " 1 x", "11"])
    def test_nothing_but_1_is_the_override(self, monkeypatch, tmp_path, value):
        monkeypatch.setattr(fm, "_load_config", _fleet_cfg)
        posts, _, _ = _stub_network(monkeypatch, tmp_path)
        monkeypatch.setenv(fm.ENV_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU, value)

        assert fm.cmd_request(_args()) == 1
        assert not posts

    @pytest.mark.parametrize(
        "base",
        sorted(fm.PUBLIC_ASU_ORIGINS)
        # the same instances, spelled otherwise
        + ["http://sysupgrade.openwrt.org", "https://asu.openwrt.org:8443", "https://sysupgrade.openwrt.org."],
    )
    def test_a_public_instance_stays_public_when_listed(self, monkeypatch, tmp_path, capsys, base):
        """Listing the public instance is a slip, not a statement that it is
        yours — on another scheme or port, or under the DNS root's dot, as
        well; the loud override is the only way past the gate."""
        monkeypatch.setattr(fm, "_load_config", _fleet_cfg)
        monkeypatch.setattr(fm, "ASU_BASE", base)
        monkeypatch.setenv(fm.ENV_SELF_HOSTED_ASU, base)
        posts, _, _ = _stub_network(monkeypatch, tmp_path)

        assert fm.cmd_request(_args()) == 1

        assert not posts
        assert "REFUSED" in capsys.readouterr().err

    def test_the_message_for_a_public_host_names_no_listing_of_it(self, monkeypatch, tmp_path, capsys):
        """The refusal for a public host on another port offers way (a) as for
        the default builder: an own ASU to name — never "list this one"."""
        monkeypatch.setattr(fm, "_load_config", _fleet_cfg)
        monkeypatch.setattr(fm, "ASU_BASE", "https://sysupgrade.openwrt.org:8443")
        monkeypatch.setenv(fm.ENV_SELF_HOSTED_ASU, "https://sysupgrade.openwrt.org:8443")
        posts, _, _ = _stub_network(monkeypatch, tmp_path)

        assert fm.cmd_request(_args()) == 1

        err = capsys.readouterr().err
        assert not posts
        assert "https://<your-asu-host>" in err
        assert fm.ENV_SELF_HOSTED_ASU + "=https://sysupgrade.openwrt.org" not in err
        assert "which is not listed as yours" not in err

    def test_a_plan_without_fleet_secrets_is_not_asked(self, monkeypatch, tmp_path, capsys):
        """The default flow — a key and a per-image password — is untouched.
        (Whether a per-image password should travel to the builder is a
        separate decision; this gate is about one secret every unit shares.)"""
        monkeypatch.setattr(fm, "_load_config", lambda: ConwrtConfig())
        posts, _, _ = _stub_network(monkeypatch, tmp_path)

        assert fm.cmd_request(_args(password=PASSWORD)) == 0
        assert len(posts) == 1
        err = capsys.readouterr().err
        assert "REFUSED" not in err and "WARNING" not in err

    def test_the_text_is_checked_too_not_only_the_plan(self, monkeypatch, tmp_path, capsys):
        """The POST body is what leaves. A v1 derivation line in it is
        refused even when no step of the plan was there to name it."""
        monkeypatch.setattr(fm, "_load_config", lambda: ConwrtConfig())
        monkeypatch.setattr(
            fm,
            "build_plan",
            lambda *a, **kw: SimpleNamespace(
                steps=[],
                asu_defaults_script=lambda: f"printf '%s' \"conwrt-fleet-v1:root:{SALT}:$_m\" | sha256sum\n",
                all_packages=lambda: [],
                all_packages_remove=lambda: [],
                ssh_key_cleaned="",
                ssh_key_source="none",
            ),
        )
        posts, _, _ = _stub_network(monkeypatch, tmp_path)

        assert fm.cmd_request(_args()) == 1
        assert not posts
        assert "step(s) carrying it: the defaults script" in capsys.readouterr().err

    def test_a_plan_the_gate_cannot_inspect_sends_nothing(self, monkeypatch, tmp_path):
        """Fail closed: a plan without steps is not one the gate can vouch
        for. That is a programming error, and the request dies here — not at
        the builder."""
        monkeypatch.setattr(fm, "_load_config", lambda: ConwrtConfig())
        monkeypatch.setattr(
            fm,
            "build_plan",
            lambda *a, **kw: SimpleNamespace(
                asu_defaults_script=lambda: "# d\n",
                all_packages=lambda: [],
                all_packages_remove=lambda: [],
                ssh_key_cleaned="",
                ssh_key_source="none",
            ),
        )
        posts, _, _ = _stub_network(monkeypatch, tmp_path)

        with pytest.raises(AttributeError, match="steps"):
            fm.cmd_request(_args())
        assert not posts

    def test_the_flash_path_stops_before_it_has_an_image(self, monkeypatch, tmp_path, capsys):
        """`conwrt flash --request-image` asks for the image first and touches
        the unit only once it has one. The `conwrt` CLI configures no
        logging: the refusal reaches stderr regardless."""
        _write_config(tmp_path, monkeypatch)
        posts, gets, _ = _stub_network(monkeypatch, tmp_path)

        image_path, metadata = firmware._request_custom_image(
            MODEL, _key(tmp_path), None, False, "sysupgrade", lambda m: None, version=MINIMUM
        )

        assert image_path is None and metadata == {}
        assert not posts and not gets
        err = capsys.readouterr().err
        assert err.count("ERROR: REFUSED: ") == 1
        assert "step(s) carrying it: use case: fleet_identity" in err
        assert SALT not in err

    def test_the_flash_path_gets_its_image_from_a_self_hosted_builder(self, monkeypatch, tmp_path):
        _write_config(tmp_path, monkeypatch)
        _own_builder(monkeypatch)
        _stub_network(monkeypatch, tmp_path)

        image_path, metadata = firmware._request_custom_image(
            MODEL, _key(tmp_path), None, False, "sysupgrade", lambda m: None, version=MINIMUM
        )

        assert image_path and image_path.endswith("fw-sysupgrade.bin")
        assert metadata["cache_key"] == Path(image_path).parent.name


# ---------------------------------------------------------------------------
# The request dry run, where the gate lets the request through
# ---------------------------------------------------------------------------


class TestTheRequestDryRunUnderTheGate:
    @pytest.mark.parametrize("own", [True, False], ids=["self-hosted", "override"])
    def test_it_shows_the_marker_withholds_the_cache_key_and_never_the_salt(self, monkeypatch, tmp_path, capsys, own):
        monkeypatch.setattr(fm, "_load_config", _fleet_cfg)
        _stub_network(monkeypatch, tmp_path)
        if own:
            _own_builder(monkeypatch)
        else:
            monkeypatch.setenv(fm.ENV_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU, "1")

        assert fm.cmd_request(_args(dry_run=True)) == 0

        shown = capsys.readouterr()
        assert SALT not in shown.out + shown.err
        # the request (JSON) and the printed defaults script each carry both
        # derivation lines with the marker
        assert shown.out.count(FLEET_SALT_REDACTED) >= 4
        assert shown.out.count(FLEET_SECRET_MARKER) >= 2, "the script says what it carries"
        assert "cache_key=<withheld" in shown.out, "the cache key is a hash over the salt"
        assert ("WARNING: " in shown.err) is not own


# ---------------------------------------------------------------------------
# A dry run renders as a live request does, and sends nothing to the builder
# ---------------------------------------------------------------------------


def _stub_provider_apis(monkeypatch) -> dict[str, int]:
    """The APIs two presets contact while they render, stubbed the way the
    parity tests stub them (tests/test_parity_rust_plan.py: a fixture must
    never touch a live API) — and counted."""
    calls = {"credentials": 0, "endpoint": 0, "fx": 0}
    nordvpn = importlib.import_module("use_cases.vpn_providers.nordvpn")
    monkeypatch.setattr(
        nordvpn,
        "_fetch_credentials",
        lambda basic: calls.__setitem__("credentials", calls["credentials"] + 1)
        or {
            "username": "svcuser1234",
            "password": "svcpass5678abcd",
            "nordlynx_private_key": "STUBPRIVKEYbase64filledfortestonly0000=",
            "nordlynx_public_key": "STUBPUBKEYbase64filledfortestonly0000=",
        },
    )
    monkeypatch.setattr(
        nordvpn,
        "_resolve_endpoint",
        lambda value, token, tech="wireguard_udp": calls.__setitem__("endpoint", calls["endpoint"] + 1)
        or ("193.29.107.10", "51820", "STUBPUBKEYbase64filledfortestonly0000="),
    )
    tollgate = importlib.import_module("use_cases.tollgate")
    monkeypatch.setattr(tollgate, "_fetch_fx_sats_per_usd", lambda: calls.__setitem__("fx", calls["fx"] + 1) or 2000)
    return calls


@pytest.fixture()
def _no_real_socket(monkeypatch):
    """No test here may reach the network: outside a guard a socket call
    fails the test instead."""

    def never(*_args, **_kwargs):
        raise AssertionError("a test reached the socket layer")

    monkeypatch.setattr(fm.socket, "getaddrinfo", never)
    monkeypatch.setattr(fm.socket, "create_connection", never)


TOKEN_NORDVPN = UseCaseConfig(name="vpn-nordvpn", params={"access_token": "placeholder-token"})
DERIVED_TOLLGATE = UseCaseConfig(name="tollgate", params={"upstream_usd_per_gb": 1.0})


class TestADryRunRendersAsALiveRequestDoes:
    """The guarantee, accurately: a dry run submits no build request, and the
    gate refuses before any request to the builder. The plan itself is
    rendered as for a live request — a preset that contacts its OWN
    provider's API while rendering does so in a dry run too, because the dry
    run is the operator's look at that plan.

    For one day (#1454, before its revert) every dry run rendered inside the
    offline guard, and a token-mode NordVPN or a price-deriving tollgate plan
    could not be previewed at all: ``request --dry-run``, ``configure
    --dry-run`` and ``profile plan`` all stopped with exit 1. Blocking the
    operator's safety step made those users less safe, and the fetch it
    blocked — their own token going to its own provider — is outside the
    exposure the gate is for. Master's behaviour is pinned here."""

    @pytest.mark.parametrize(
        "use_case,asked",
        [
            pytest.param(TOKEN_NORDVPN, {"credentials", "endpoint"}, id="vpn-nordvpn-token"),
            pytest.param(DERIVED_TOLLGATE, {"fx"}, id="tollgate-derived-price"),
        ],
    )
    def test_the_plan_is_shown_and_nothing_goes_to_the_builder(self, monkeypatch, tmp_path, capsys, use_case, asked):
        monkeypatch.setattr(fm, "_load_config", lambda: ConwrtConfig(use_cases=[use_case]))
        calls = _stub_provider_apis(monkeypatch)
        posts, gets, downloads = _stub_network(monkeypatch, tmp_path)

        assert fm.cmd_request(_args(dry_run=True, version=MINIMUM)) == 0

        shown = capsys.readouterr()
        assert "ASU build request (dry run):" in shown.out
        assert f"use case: {use_case.name}" in shown.out, "the plan is the operator's to see"
        assert "placeholder-token" not in shown.out + shown.err
        assert not posts and not gets and not downloads, "a dry run sends nothing to the builder"
        # (the builder renders a use case's script more than once per plan:
        # which APIs were asked is the fact, not how often)
        assert {name for name, n in calls.items() if n} == asked, "rendered through the provider's own API, as a live request is"

    def test_configure_and_profile_plan_show_it_too(self, monkeypatch, tmp_path, capsys):
        cfg = tmp_path / "config.toml"
        cfg.write_text(
            '[use_cases]\nenabled = ["vpn-nordvpn"]\n\n[use_cases.vpn-nordvpn]\naccess_token = "placeholder-token"\n'
        )
        monkeypatch.setenv("CONWRT_CONFIG", str(cfg))
        calls = _stub_provider_apis(monkeypatch)
        from conwrt import commands_configure, commands_profile, postflash

        assert commands_profile.cmd_profile_plan(SimpleNamespace(model_id=None)) == 0
        assert "use case: vpn-nordvpn" in capsys.readouterr().out

        seen = {}
        monkeypatch.setattr(commands_configure, "_resolve_configure_options", lambda args, cfg: ("", "", "", "", False))
        monkeypatch.setattr(commands_configure, "auto_detect_interface", lambda: "")
        monkeypatch.setattr(
            commands_configure,
            "_apply_profile_post_flash",
            lambda *a, **kw: seen.update(kw) or postflash._apply_profile_post_flash(*a, **kw),
        )
        args = SimpleNamespace(
            ip="192.0.2.1", model_id=None, interface=None, ssh_key=None, password=None, no_password=False,
            wan_ssh=False, hostname=None, wifi_disable=False, verify=False, lan_ip_mode=None,
            hostname_pattern=None, serial=None, dry_run=True, transport="ssh", ubus_user="root",
            ubus_password="", sta_ssid=None, sta_key=None, sta_band=None, sta_encryption=None,
        )

        assert commands_configure.cmd_configure(args) == 0
        assert seen.get("dry_run") is True
        assert "use case: vpn-nordvpn" in capsys.readouterr().out
        assert calls["credentials"] == calls["endpoint"] > 0 and calls["fx"] == 0

    def test_the_offline_preview_stays_offline_as_it_always_was(self, tmp_path, monkeypatch, capsys):
        """`conwrt asu-preview` promises that nothing is fetched, and master
        guarded its whole request for that: a plan that cannot render without
        a fetch cannot be previewed there. Unchanged here — the one dry run
        for which that holds, and the only place the guard lives."""
        cfg = tmp_path / "config.toml"
        cfg.write_text(
            '[use_cases]\nenabled = ["vpn-nordvpn"]\n\n[use_cases.vpn-nordvpn]\naccess_token = "placeholder-token"\n'
        )
        monkeypatch.setenv("CONWRT_CONFIG", str(cfg))

        def no_builder_request(*_args, **_kwargs):
            raise AssertionError("the preview reached the builder")

        monkeypatch.setattr(fm, "_http_post_json", no_builder_request)
        monkeypatch.setattr(fm, "_http_get_json", no_builder_request)

        with pytest.raises(ap.PreviewError, match="the offline preview stayed offline"):
            # the model's own line is below the minimum (it is qualified on
            # 24.x): the preview asks for the minimum, as an operator would
            ap.build_preview(MODEL, ssh_key_path=_key(tmp_path), no_password=True, flash_method="sysupgrade",
                             version=MINIMUM)

        assert "placeholder-token" not in capsys.readouterr().err


# ---------------------------------------------------------------------------
# The offline preview
# ---------------------------------------------------------------------------


_PREVIEW_ARGS = dict(
    all=False,
    model_id=MODEL,
    ssh_key=None,
    password=None,
    no_password=True,
    wan_ssh=False,
    flash_method="sysupgrade",
    # the model's own track is below the minimum (it is qualified on 24.x):
    # the preview asks for the minimum, as an operator would
    version=MINIMUM,
    router_mac="",
    json_out=False,
    script=False,
)


class TestTheOfflinePreview:
    def _prepare(self, tmp_path, monkeypatch):
        _write_config(tmp_path, monkeypatch)
        _stub_network(monkeypatch, tmp_path)
        return _key(tmp_path)

    def _preview(self, tmp_path, monkeypatch):
        key = self._prepare(tmp_path, monkeypatch)
        return ap.build_preview(MODEL, ssh_key_path=key, no_password=True, flash_method="sysupgrade",
                                version=MINIMUM)

    def test_a_refused_request_is_refused_by_name(self, tmp_path, monkeypatch, capsys):
        with pytest.raises(ap.PreviewError, match="use case: fleet_identity") as raised:
            self._preview(tmp_path, monkeypatch)

        assert "REFUSED" in str(raised.value)
        assert SALT not in str(raised.value)
        shown = capsys.readouterr()
        assert shown.out == "", "nothing of a refused request is previewed"
        assert shown.err == "", "the preview itself stays silent; its CLI prints the error"

    def test_the_cli_prints_the_refusal_once(self, tmp_path, monkeypatch, capsys):
        self._prepare(tmp_path, monkeypatch)

        assert ap.cmd_asu_preview(SimpleNamespace(**{**_PREVIEW_ARGS, "ssh_key": _key(tmp_path)})) == 1

        shown = capsys.readouterr()
        assert shown.out == ""
        assert shown.err.startswith("ERROR: REFUSED: ")
        assert shown.err.count("REFUSED: this image request carries") == 1
        assert "step(s) carrying it: use case: fleet_identity" in shown.err
        assert SALT not in shown.err

    def test_the_own_builder_is_previewed_without_the_salt_and_the_cache_key(self, tmp_path, monkeypatch):
        _own_builder(monkeypatch)

        p = self._preview(tmp_path, monkeypatch)

        assert SALT not in json.dumps(p) + ap.render(p)
        assert FLEET_SALT_REDACTED in p["request"]["defaults"]
        assert p["cache_key"] is None and p["cache_key_basis"] == "withheld"
        (fleet,) = [s for s in p["steps"] if s["label"] == "use case: fleet_identity"]
        assert fleet["in_asu"], "the step is in the image; only what it prints is hidden"

    def test_the_preview_under_the_override_warns_on_stderr_once(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv(fm.ENV_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU, "1")

        p = self._preview(tmp_path, monkeypatch)

        shown = capsys.readouterr()
        assert shown.err.count("one leak yields every unit's credentials") == 1
        assert "PUBLIC" in shown.err
        assert SALT not in shown.err + json.dumps(p) + ap.render(p)


# ---------------------------------------------------------------------------
# The cached build holds a digest, not the script
# ---------------------------------------------------------------------------


def _metadata_of(capsys) -> tuple[Path, dict]:
    """The cache dir cmd_request printed, and the metadata it wrote there."""
    build_dir = _build_dir(capsys)
    return build_dir, json.loads((build_dir / "build.metadata.json").read_text())


class TestTheCacheHoldsNoSecret:
    def test_the_metadata_file_holds_a_digest_where_the_script_used_to_be(self, monkeypatch, tmp_path, capsys):
        monkeypatch.setattr(fm, "_load_config", _fleet_cfg)
        _own_builder(monkeypatch)
        posts, _, _ = _stub_network(monkeypatch, tmp_path)
        blob = base64.b64encode(PASSWORD.encode()).decode()

        assert fm.cmd_request(_args(password=PASSWORD)) == 0

        # the builder was asked for exactly this — that is what self-hosted means
        sent = posts[0][1]["defaults"]
        assert SALT in sent and blob in sent and "passwd root" in sent
        build_dir, meta = _metadata_of(capsys)
        text = (build_dir / "build.metadata.json").read_text()
        assert "defaults" not in meta
        assert meta["defaults_sha256"] == hashlib.sha256(sent.encode()).hexdigest()
        for secret in (SALT, PASSWORD, blob, "passwd root", "conwrt-fleet-v1"):
            assert secret not in text, secret
        # the non-secret build request fields are still there
        for key in ("cache_key", "request_hash", "distro", "version", "target", "profile", "packages"):
            assert key in meta, key
        # and it is still the file the cache answers from
        assert fm._find_cached_firmware(PROFILE, build_dir.name) == build_dir

    def test_no_defaults_script_is_an_empty_digest(self, monkeypatch, tmp_path, capsys):
        monkeypatch.setattr(
            fm,
            "_load_config",
            lambda: ConwrtConfig(password_mode="key-only", disable_lan_dhcp=False, lan_ip_mode="keep"),
        )
        posts, _, _ = _stub_network(monkeypatch, tmp_path)

        assert fm.cmd_request(_args()) == 0

        assert "defaults" not in posts[0][1]
        _, meta = _metadata_of(capsys)
        assert "defaults" not in meta and meta["defaults_sha256"] == ""

    def test_show_prints_the_metadata_and_no_script(self, monkeypatch, tmp_path, capsys):
        monkeypatch.setattr(fm, "_load_config", _fleet_cfg)
        _own_builder(monkeypatch)
        _stub_network(monkeypatch, tmp_path)
        assert fm.cmd_request(_args(password=PASSWORD)) == 0
        build_dir, _meta = _metadata_of(capsys)

        assert fm.cmd_show(SimpleNamespace(profile=PROFILE, hash=build_dir.name)) == 0

        shown = capsys.readouterr().out
        assert SALT not in shown and PASSWORD not in shown and "passwd root" not in shown
        assert json.loads(shown)["defaults_sha256"] == _meta["defaults_sha256"]

    def test_show_never_prints_the_script_of_an_entry_written_before(self, monkeypatch, tmp_path, capsys):
        """A build cached before 2026-12-25 still holds its script in clear on
        disk. Reading it stays compatible; showing it is no way to read the
        script. A read does not rewrite the file — that is the operator's."""
        monkeypatch.setattr(fm, "IMAGES_DIR", tmp_path / "images")
        script = "(\nprintf '%s\\n%s\\n' \"$(echo 'cGxhY2Vob2xkZXI=' | base64 -d)\" x | passwd root\n) || exit 1"
        build = tmp_path / "images" / PROFILE / ("a" * 64)
        build.mkdir(parents=True)
        entry = build / "build.metadata.json"
        entry.write_text(json.dumps({"cache_key": "a" * 64, "version": "24.10.2", "defaults": script, "images": []}))

        assert fm.cmd_show(SimpleNamespace(profile=PROFILE, hash="a" * 64)) == 0

        shown = capsys.readouterr().out
        assert "passwd root" not in shown and "cGxhY2Vob2xkZXI" not in shown
        meta = json.loads(shown)
        assert "defaults" not in meta and meta["version"] == "24.10.2"
        assert meta["defaults_sha256"] == hashlib.sha256(script.encode()).hexdigest()
        on_disk = json.loads(entry.read_text())
        assert on_disk["defaults"] == script, "a read rewrites nothing"
        assert firmware.defaults_digest(on_disk) == meta["defaults_sha256"]

    def test_the_cache_readers_still_find_the_build(self, monkeypatch, tmp_path, capsys):
        monkeypatch.setattr(fm, "_load_config", _fleet_cfg)
        _own_builder(monkeypatch)
        posts, _, _ = _stub_network(monkeypatch, tmp_path)
        assert fm.cmd_request(_args()) == 0
        build_dir, _ = _metadata_of(capsys)
        cache_key = build_dir.name

        assert fm._find_cached_firmware(PROFILE, cache_key) == build_dir
        choice = firmware.select_cached_image(PROFILE, "sysupgrade", cache_key=cache_key)
        assert choice.path == str(build_dir / "fw-sysupgrade.bin")
        # and a second request is a cache hit: nothing new is sent
        assert fm.cmd_request(_args()) == 0
        assert len(posts) == 1

    def test_the_flash_path_is_handed_the_digest(self, monkeypatch, tmp_path, capsys):
        _write_config(tmp_path, monkeypatch)
        _own_builder(monkeypatch)
        _stub_network(monkeypatch, tmp_path)
        key = _key(tmp_path)

        image_path, metadata = firmware._request_custom_image(
            MODEL, key, None, False, "sysupgrade", lambda m: None, version=MINIMUM)

        assert image_path
        assert "defaults" not in metadata
        assert len(metadata["defaults_sha256"]) == 64
        assert SALT not in json.dumps(metadata)
        # and it is the digest of what was sent: the dry run of the SAME
        # request (same args, through the seam the flash uses) reports it
        dry = firmware.build_asu_request_args(MODEL, key, None, False, "sysupgrade", dry_run=True,
                                              version=MINIMUM)
        assert fm.cmd_request(dry) == 0
        assert metadata["defaults_sha256"] == dry.dry_run_summary["defaults_sha256"]


# ---------------------------------------------------------------------------
# An entry written before still holds its script in clear
# ---------------------------------------------------------------------------

# What a build cached before 2026-12-26 (#1453) keeps under ``defaults``: the whole
# first-boot script, the root password in it.
OLD_SCRIPT = "(\nprintf '%s\\n%s\\n' \"$(echo 'cGxhY2Vob2xkZXI=' | base64 -d)\" x | passwd root\n) || exit 1"
OLD_SECRET_PARTS = ("passwd root", "cGxhY2Vob2xkZXI", OLD_SCRIPT)
OLD_KEY = "a" * 64
NEW_KEY = "b" * 64


def _old_entry(tmp_path: Path, monkeypatch, profile: str = PROFILE, cache_key: str = OLD_KEY,
               name: str = "build.metadata.json", **fields) -> Path:
    """A cache entry as firmware-manager wrote it before 2026-12-26, with an
    image beside it so `find` and the flash have something to return."""
    monkeypatch.setattr(fm, "IMAGES_DIR", tmp_path / "images")
    monkeypatch.setattr(firmware, "IMAGES_DIR", tmp_path / "images")
    build = tmp_path / "images" / profile / cache_key
    build.mkdir(parents=True, exist_ok=True)
    (build / "fw-sysupgrade.bin").write_bytes(IMG_BYTES)
    meta = {"cache_key": cache_key, "version": "24.10.2", "defaults": OLD_SCRIPT, "images": [
        {"type": "sysupgrade", "name": "fw-sysupgrade.bin", "sha256": IMG_SHA, "size_bytes": len(IMG_BYTES), "verified": True},
    ]}
    meta.update(fields)
    entry = build / name
    entry.write_text(json.dumps(meta, indent=2) + "\n")
    return entry


def _new_entry(tmp_path: Path, profile: str = PROFILE, cache_key: str = NEW_KEY) -> Path:
    build = tmp_path / "images" / profile / cache_key
    build.mkdir(parents=True, exist_ok=True)
    entry = build / "build.metadata.json"
    entry.write_text(json.dumps({"cache_key": cache_key, "version": "25.12.6", "defaults_sha256": "c" * 64, "images": []}, indent=2) + "\n")
    return entry


ANNOUNCED = "WARNING: a cached build still holds its first-boot script in clear: "


class TestAnEntryWrittenBeforeIsAnnounced:
    def test_show_says_so_and_shows_only_the_digest(self, monkeypatch, tmp_path, capsys):
        entry = _old_entry(tmp_path, monkeypatch)

        assert fm.cmd_show(SimpleNamespace(profile=PROFILE, hash=OLD_KEY)) == 0

        shown = capsys.readouterr()
        assert shown.err.startswith(ANNOUNCED + f"images/{PROFILE}/{OLD_KEY}/build.metadata.json\n")
        assert "written before 2026-12-26" in shown.err
        assert "`firmware-manager.py scrub --apply`" in shown.err and "rotate it" in shown.err
        assert shown.err.count("WARNING") == 1
        for part in OLD_SECRET_PARTS:
            assert part not in shown.err and part not in shown.out, part
        meta = json.loads(shown.out)
        assert "defaults" not in meta
        assert meta["defaults_sha256"] == hashlib.sha256(OLD_SCRIPT.encode()).hexdigest()
        assert json.loads(entry.read_text())["defaults"] == OLD_SCRIPT, "a read rewrites nothing"

    def test_it_is_said_once_per_file_however_often_the_entry_is_read(self, monkeypatch, tmp_path, capsys):
        _old_entry(tmp_path, monkeypatch)

        for _ in range(3):
            assert fm._read_metadata(PROFILE, OLD_KEY)["defaults"] == OLD_SCRIPT

        shown = capsys.readouterr()
        assert shown.err.count(ANNOUNCED) == 1

    def test_find_says_so_and_still_prints_the_image(self, monkeypatch, tmp_path, capsys):
        _old_entry(tmp_path, monkeypatch)

        assert fm.cmd_find(SimpleNamespace(profile=PROFILE, type=None)) == 0

        shown = capsys.readouterr()
        assert shown.out.strip().endswith("fw-sysupgrade.bin")
        assert shown.err.count(ANNOUNCED) == 1

    def test_the_flash_path_hears_it(self, monkeypatch, tmp_path, capsys):
        """The flash picks the cached image through `select_cached_image`:
        the one door every reader of a cache entry passes."""
        _old_entry(tmp_path, monkeypatch)

        choice = firmware.select_cached_image(PROFILE, "sysupgrade", cache_key=OLD_KEY)

        assert choice.path and choice.path.endswith("fw-sysupgrade.bin")
        shown = capsys.readouterr()
        assert shown.err.count(ANNOUNCED) == 1
        assert "passwd root" not in shown.err

    def test_the_legacy_file_name_is_announced_by_its_own_name(self, monkeypatch, tmp_path, capsys):
        _old_entry(tmp_path, monkeypatch, name=f"{OLD_KEY}.metadata.json")

        assert fm._read_metadata(PROFILE, OLD_KEY)["defaults"] == OLD_SCRIPT

        assert ANNOUNCED + f"images/{PROFILE}/{OLD_KEY}/{OLD_KEY}.metadata.json\n" in capsys.readouterr().err

    @pytest.mark.parametrize(
        "fields", [{}, {"defaults": None}, {"defaults": ""}, {"defaults_sha256": "c" * 64}]
    )
    def test_an_entry_without_a_script_is_not(self, monkeypatch, tmp_path, capsys, fields):
        """What is written since 2026-12-26: a digest, or nothing — and a
        null or empty script is no script."""
        monkeypatch.setattr(fm, "IMAGES_DIR", tmp_path / "images")
        build = tmp_path / "images" / PROFILE / OLD_KEY
        build.mkdir(parents=True)
        entry = {"cache_key": OLD_KEY, "version": "25.12.6", "images": [], **fields}
        (build / "build.metadata.json").write_text(json.dumps(entry))

        assert fm._read_metadata(PROFILE, OLD_KEY) == entry

        assert capsys.readouterr().err == ""


class TestScrub:
    def test_it_lists_and_changes_nothing(self, monkeypatch, tmp_path, capsys):
        old = _old_entry(tmp_path, monkeypatch)
        _new_entry(tmp_path)
        posts, gets, downloads = _stub_network(monkeypatch, tmp_path)
        before = old.read_bytes()

        assert fm.cmd_scrub(SimpleNamespace(profile=None, apply=False)) == 0

        out = capsys.readouterr().out
        assert f"images/{PROFILE}/{OLD_KEY}/build.metadata.json  first-boot script in clear: {len(OLD_SCRIPT.encode())} bytes\n" in out
        assert NEW_KEY not in out, "an entry written since is not one of them"
        assert "1 cached build(s) hold their first-boot script in clear." in out
        assert "`firmware-manager.py scrub --apply` replaces each script with its sha256 digest" in out
        assert "rotate it" in out
        for part in OLD_SECRET_PARTS:
            assert part not in out, part
        assert old.read_bytes() == before
        assert not posts and not gets and not downloads
        assert sorted(p.name for p in old.parent.iterdir()) == ["build.metadata.json", "fw-sysupgrade.bin"]

    def test_apply_replaces_the_script_with_its_digest(self, monkeypatch, tmp_path, capsys):
        entry = _old_entry(
            tmp_path, monkeypatch, cache_key=OLD_KEY, request_hash="rq1", enqueued_at="2026-12-01T00:00:00+00:00",
        )
        new = _new_entry(tmp_path)
        new_before = new.read_bytes()
        entry.chmod(0o640)
        posts, gets, downloads = _stub_network(monkeypatch, tmp_path)
        digest = hashlib.sha256(OLD_SCRIPT.encode()).hexdigest()

        assert fm.cmd_scrub(SimpleNamespace(profile=None, apply=True)) == 0

        out = capsys.readouterr().out
        assert f"images/{PROFILE}/{OLD_KEY}/build.metadata.json  scrubbed: first-boot script ({len(OLD_SCRIPT.encode())} bytes) -> defaults_sha256 {digest}\n" in out
        assert "scrubbed 1 of 1 cached build(s)" in out
        assert NEW_KEY not in out
        text = entry.read_text()
        on_disk = json.loads(text)
        assert "defaults" not in on_disk and on_disk["defaults_sha256"] == digest
        # the digest stands where the script was; the rest is as it was
        assert list(on_disk) == ["cache_key", "version", "defaults_sha256", "images", "request_hash", "enqueued_at"]
        assert on_disk["request_hash"] == "rq1" and on_disk["images"][0]["verified"] is True
        assert text == json.dumps(on_disk, indent=2) + "\n"
        for part in OLD_SECRET_PARTS:
            assert part not in text and part not in out, part
        assert stat.S_IMODE(entry.stat().st_mode) == 0o640, "the file's mode is kept"
        assert new.read_bytes() == new_before
        assert sorted(p.name for p in entry.parent.iterdir()) == ["build.metadata.json", "fw-sysupgrade.bin"], "no temporary file is left"
        assert not posts and not gets and not downloads

    def test_after_a_scrub_the_readers_agree_and_nothing_is_announced(self, monkeypatch, tmp_path, capsys):
        entry = _old_entry(tmp_path, monkeypatch)
        assert fm.cmd_scrub(SimpleNamespace(profile=None, apply=True)) == 0
        capsys.readouterr()
        digest = hashlib.sha256(OLD_SCRIPT.encode()).hexdigest()

        assert fm._read_metadata(PROFILE, OLD_KEY)["defaults_sha256"] == digest
        assert firmware.defaults_digest(fm._read_metadata(PROFILE, OLD_KEY)) == digest
        assert fm._find_cached_firmware(PROFILE, OLD_KEY) == entry.parent, "still the file the cache answers from"
        assert fm.cmd_show(SimpleNamespace(profile=PROFILE, hash=OLD_KEY)) == 0

        shown = capsys.readouterr()
        assert shown.err == ""
        assert json.loads(shown.out)["defaults_sha256"] == digest

    def test_an_entry_whose_digest_disagrees_is_left_as_it_is(self, monkeypatch, tmp_path, capsys):
        entry = _old_entry(tmp_path, monkeypatch, defaults_sha256="f" * 64)
        before = entry.read_bytes()

        assert fm.cmd_scrub(SimpleNamespace(profile=None, apply=True)) == 1

        out = capsys.readouterr().out
        assert "NOT scrubbed: it carries a defaults_sha256 that is not its script's" in out
        assert "scrubbed 0 of 1 cached build(s)" in out
        assert entry.read_bytes() == before

    def test_the_legacy_file_name_is_rewritten_in_place(self, monkeypatch, tmp_path, capsys):
        entry = _old_entry(tmp_path, monkeypatch, name=f"{OLD_KEY}.metadata.json")

        assert fm.cmd_scrub(SimpleNamespace(profile=None, apply=True)) == 0

        assert sorted(p.name for p in entry.parent.iterdir()) == [f"{OLD_KEY}.metadata.json", "fw-sysupgrade.bin"]
        on_disk = json.loads(entry.read_text())
        assert "defaults" not in on_disk
        assert on_disk["defaults_sha256"] == hashlib.sha256(OLD_SCRIPT.encode()).hexdigest()

    def test_the_profile_filter(self, monkeypatch, tmp_path, capsys):
        _old_entry(tmp_path, monkeypatch, profile=PROFILE)
        _old_entry(tmp_path, monkeypatch, profile="other_prof", cache_key="e" * 64)

        assert fm.cmd_scrub(SimpleNamespace(profile="other_prof", apply=True)) == 0

        out = capsys.readouterr().out
        assert "images/other_prof/" in out and f"images/{PROFILE}/" not in out

    def test_nothing_to_do(self, monkeypatch, tmp_path, capsys):
        monkeypatch.setattr(fm, "IMAGES_DIR", tmp_path / "images")

        assert fm.cmd_scrub(SimpleNamespace(profile=None, apply=True)) == 0

        assert "no cached build holds its first-boot script in clear." in capsys.readouterr().out

    def test_an_undeclared_flag_is_no_apply(self, monkeypatch, tmp_path, capsys):
        """`main` always sets both; a caller that hands a bare namespace
        gets the listing, never a rewrite."""
        old = _old_entry(tmp_path, monkeypatch)
        before = old.read_bytes()

        assert fm.cmd_scrub(SimpleNamespace()) == 0

        assert "first-boot script in clear" in capsys.readouterr().out
        assert old.read_bytes() == before

    # --- a link is no way around it ---

    def test_apply_follows_a_symbolic_link_to_the_file_it_leads_to(self, monkeypatch, tmp_path, capsys):
        """Replacing the link with a new file — what a plain rename does —
        printed "scrubbed" and left the whole script in the target, where no
        later scrub looks."""
        entry = _old_entry(tmp_path, monkeypatch)
        real = tmp_path / "elsewhere" / "real.json"
        real.parent.mkdir()
        real.write_bytes(entry.read_bytes())
        entry.unlink()
        entry.symlink_to(os.path.relpath(real, entry.parent))
        digest = hashlib.sha256(OLD_SCRIPT.encode()).hexdigest()

        assert fm.cmd_scrub(SimpleNamespace(profile=None, apply=True)) == 0

        out = capsys.readouterr().out
        link = f"images/{PROFILE}/{OLD_KEY}/build.metadata.json -> {os.path.relpath(real, entry.parent)}"
        assert f"{link}  scrubbed: first-boot script ({len(OLD_SCRIPT.encode())} bytes) -> defaults_sha256 {digest}" in out
        assert "scrubbed 1 of 1 cached build(s)" in out
        on_disk = json.loads(real.read_text())
        assert "defaults" not in on_disk and on_disk["defaults_sha256"] == digest
        assert entry.is_symlink() and entry.resolve() == real.resolve(), "the link leads to the scrubbed file"
        assert fm._read_metadata(PROFILE, OLD_KEY)["defaults_sha256"] == digest
        for part in OLD_SECRET_PARTS:
            assert part not in out and part not in real.read_text(), part

    def test_apply_scrubs_a_hard_linked_file_under_every_name(self, monkeypatch, tmp_path, capsys):
        entry = _old_entry(tmp_path, monkeypatch)
        other = tmp_path / "snapshot" / "other-name.json"
        other.parent.mkdir()
        os.link(entry, other)
        inode = entry.stat().st_ino
        digest = hashlib.sha256(OLD_SCRIPT.encode()).hexdigest()

        assert fm.cmd_scrub(SimpleNamespace(profile=None, apply=True)) == 0

        out = capsys.readouterr().out
        assert f"images/{PROFILE}/{OLD_KEY}/build.metadata.json  scrubbed in place (2 names): " in out
        for name in (entry, other):
            on_disk = json.loads(name.read_text())
            assert "defaults" not in on_disk and on_disk["defaults_sha256"] == digest
            assert OLD_SCRIPT not in name.read_text(), "no name keeps the script"
        assert entry.stat().st_ino == other.stat().st_ino == inode, "the one inode, rewritten"

    def test_the_listing_says_which_file_a_link_leads_to(self, monkeypatch, tmp_path, capsys):
        entry = _old_entry(tmp_path, monkeypatch)
        real = tmp_path / "real.json"
        real.write_bytes(entry.read_bytes())
        entry.unlink()
        entry.symlink_to(os.path.relpath(real, entry.parent))

        assert fm.cmd_scrub(SimpleNamespace(profile=None, apply=False)) == 0

        out = capsys.readouterr().out
        assert f"images/{PROFILE}/{OLD_KEY}/build.metadata.json -> {os.path.relpath(real, entry.parent)}  first-boot script in clear:" in out
        assert real.read_bytes() == entry.read_bytes(), "a listing rewrites nothing"

    def test_a_link_to_something_that_is_not_a_file_scrubs_nothing(self, monkeypatch, tmp_path):
        (tmp_path / "adir").mkdir()
        link = tmp_path / "link.json"
        link.symlink_to(tmp_path / "adir")

        target, note, problem = fm._scrub_target(link)

        assert target is None and note.startswith(" -> ") and "not a file" in problem
        assert (tmp_path / "adir").is_dir(), "scrubbed nothing: there was nothing to scrub"

    def test_one_bad_entry_does_not_stop_the_sweep(self, monkeypatch, tmp_path, capsys):
        """A stale temporary file in one entry's way, an unreadable one,
        then a good one: the sweep goes on, each failure is said, the end
        says how many of how many, and the exit is 1."""
        stale = _old_entry(tmp_path, monkeypatch, profile="aaa_stale", cache_key=OLD_KEY)
        leftover = stale.parent / "build.metadata.json.scrub-tmp"
        leftover.write_text("left by an interrupted scrub")
        unreadable = _old_entry(tmp_path, monkeypatch, profile="bbb_unreadable", cache_key=OLD_KEY)
        unreadable.write_text("{not json")
        good = _old_entry(tmp_path, monkeypatch, profile=PROFILE, cache_key=OLD_KEY)
        untouched = {p: p.read_bytes() for p in (stale, unreadable, leftover)}
        digest = hashlib.sha256(OLD_SCRIPT.encode()).hexdigest()

        assert fm.cmd_scrub(SimpleNamespace(profile=None, apply=True)) == 1

        out = capsys.readouterr().out
        assert "images/aaa_stale/" in out and "NOT scrubbed: a stale temporary file is in the way" in out
        assert "images/bbb_unreadable/" in out and "NOT scrubbed: cannot be read" in out
        assert f"images/{PROFILE}/{OLD_KEY}/build.metadata.json  scrubbed:" in out, "the sweep went on"
        assert "scrubbed 1 of 2 cached build(s) that held their first-boot script in clear; 2 not scrubbed, each said above." in out
        for path, content in untouched.items():
            assert path.read_bytes() == content, path
        on_disk = json.loads(good.read_text())
        assert "defaults" not in on_disk and on_disk["defaults_sha256"] == digest

    @pytest.mark.parametrize("digest_first", [False, True], ids=["script-then-empty-digest", "empty-digest-then-script"])
    def test_an_empty_digest_is_no_digest_and_the_scripts_takes_its_place(self, monkeypatch, tmp_path, capsys, digest_first):
        """``defaults`` and an EMPTY ``defaults_sha256`` is no shape conwrt
        writes — but ``show`` used to print ``""`` and a scrub dropped the
        script while keeping ``""`` (the digest lost). The Rust
        ``digested()`` fills an empty digest; so does this now, whichever
        key comes first."""
        digest = hashlib.sha256(OLD_SCRIPT.encode()).hexdigest()
        entry = _old_entry(tmp_path, monkeypatch, cache_key=OLD_KEY, defaults_sha256="")
        if digest_first:
            meta = json.loads(entry.read_text())
            reordered = {k: meta[k] for k in ("cache_key", "defaults_sha256", "version", "defaults", "images")}
            entry.write_text(json.dumps(reordered))
        meta = json.loads(entry.read_text())
        assert meta["defaults_sha256"] == ""
        shown = fm._scrubbed_entry(meta)
        assert shown["defaults_sha256"] == digest and "defaults" not in shown
        # the entry's own keys, the script gone, one digest in the earlier of the two places
        assert sorted(shown) == sorted(key for key in meta if key != "defaults")

        assert fm.cmd_show(SimpleNamespace(profile=PROFILE, hash=OLD_KEY)) == 0
        assert json.loads(capsys.readouterr().out)["defaults_sha256"] == digest

        assert fm.cmd_scrub(SimpleNamespace(profile=None, apply=True)) == 0

        on_disk = json.loads(entry.read_text())
        assert "defaults" not in on_disk and on_disk["defaults_sha256"] == digest
        assert "scrubbed 1 of 1 cached build(s) that held their first-boot script in clear." in capsys.readouterr().out


# ---------------------------------------------------------------------------
# What the flash and the inventory take from that file is unchanged
# ---------------------------------------------------------------------------


def _ctx(**overrides) -> RecoveryContext:
    defaults = dict(
        profile=SimpleNamespace(openwrt_ip="192.168.1.1", recovery_ip="192.168.1.1", name="test-model"),
        image_path="/tmp/fw.bin",
        interface="en0",
        pcap_path="",
        timeline=Timeline(),
        state=State.COMPLETE,
    )
    defaults.update(overrides)
    return RecoveryContext(**defaults)


class TestWhatTheFlashTakesFromTheFileIsUnchanged:
    SCRIPT = "(\nuci set system.@system[0].hostname='probe'\n) || exit 1"

    def test_either_form_of_the_cache_entry_gives_the_same_digest(self):
        """A cache entry written before 2026-12-25 carries the script; one
        written since carries its digest. The flash gets the same answer
        from both, and the script of an old entry is hashed, not shown."""
        digest = hashlib.sha256(self.SCRIPT.encode()).hexdigest()
        legacy = {"defaults": self.SCRIPT}
        redacted = {"defaults_sha256": digest}

        assert firmware.defaults_digest(legacy) == firmware.defaults_digest(redacted) == digest
        assert self.SCRIPT not in firmware.defaults_digest(legacy)
        for empty in ({}, {"defaults": None}, {"defaults": ""}, {"defaults_sha256": ""}):
            assert firmware.defaults_digest(empty) == ""

    def test_the_two_questions_the_flash_asks_of_it(self):
        digest = hashlib.sha256(self.SCRIPT.encode()).hexdigest()
        with_script = _ctx(defaults_sha256=digest)
        without = _ctx()

        # was a first-boot script baked? (the verification expects a management WiFi then)
        assert with_script.defaults_baked and not without.defaults_baked
        # its short digest, for the inventory
        assert with_script.defaults_digest16() == digest[:16]
        assert without.defaults_digest16() == ""

    def test_the_verification_is_told_a_script_was_baked(self):
        seen: list[dict] = []
        ctx = _ctx(defaults_sha256="a" * 64)
        ctx._say_fn = lambda message: None

        ctx.mark_success("router recovered.", verify_fn=lambda ip, **kw: seen.append(kw))

        assert seen == [{"wan_ssh_expected": False, "mgmt_wifi_expected": True}]

    @patch("conwrt.device_inventory._append_to_inventory")
    @patch("conwrt.device_inventory.save_fingerprint", return_value=Path("/tmp/fp.json"))
    @patch("conwrt.device_inventory.load_model", return_value={})
    @patch("conwrt.device_inventory._load_config", return_value=MagicMock(ssh_all_keys=[]))
    @patch("conwrt.device_inventory.fingerprint_router")
    @patch("conwrt.device_inventory.log")
    def test_the_inventory_records_the_digest_from_the_redacted_entry(
        self, mock_log, mock_fp, mock_cfg, mock_model, mock_save, mock_append
    ):
        mock_fp.return_value = {
            "identity": {"hostname": "h", "board": "b", "serial": "s"},
            "firmware": {},
            "network": {"macs": {}},
            "security": {},
            "diagnostics": {},
        }
        digest = hashlib.sha256(self.SCRIPT.encode()).hexdigest()

        _record_inventory(_ctx(defaults_sha256=digest))

        entry = mock_append.call_args[0][0]
        assert entry["defaults_script_hash"] == digest[:16]

# The request these tests send is for the minimum supported release (it was
# 24.10.0 until 2026-12-26): in `cmd_request` a version BELOW the minimum is
# refused before anything else (the minimum itself is what passes), so a
# 24.10.x default would have answered every test with the wrong refusal.
# tests/test_version_pins_minimum.py has that gate.
