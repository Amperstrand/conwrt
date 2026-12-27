"""The plan reference ``secret://kms/<id>/<purpose>``: carried, shown, and
resolved in one place only.

The fleet key service derives any device's key from an identifier and a
purpose (``conwrt/kms.py`` is the client; ``tests/test_kms_client.py`` is
its own file). This file is about the plan and the applier:

* the plan layer accepts the reference as a secret-valued field — a use
  case parameter, a Wi-Fi key — and never bakes one into an image;
* every dry run, plan print and preview shows it AS THE REFERENCE: what a
  renderer hides is a value, and a reference holds none;
* the Python applier behind ``conwrt configure`` is the ONE consumer path:
  every reference of the plan is resolved BEFORE anything is sent — the
  endpoint read first, then one request per distinct reference — the
  value travels on stdin and in no command line, and no log line carries
  it;
* without a resolver (a router ipk), or when the endpoint is not
  configured, or the service refuses or is down, nothing is sent and the
  run fails with one line; a step that carried a key and then fails on
  the unit fails the run too, by its name.

Nothing here dials and nothing is derived: the "transport" is a stub with
plain words for answers, and the assertions are about the REQUESTS it
received. Placeholders only — no key material, no Nostr key.
"""

from __future__ import annotations

import io
import subprocess
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from config import ConwrtConfig, UseCaseConfig, WifiAPConfig, WifiSTAConfig  # noqa: E402
from profile import apply as profile_apply  # noqa: E402
from profile import build_plan, print_plan, ssh_steps_preview  # noqa: E402
from profile.apply import SecretResolution, apply_plan, apply_ubus  # noqa: E402
from profile.ops import render_shell  # noqa: E402
from profile.plan import (  # noqa: E402
    KMS_ID_PATTERN,
    KMS_PURPOSE_PATTERN,
    KMS_REFERENCE_PREFIX,
    SECRET_SCHEME_PREFIX,
    KmsReferenceError,
    ProfilePlan,
    ProfileStep,
    StepKind,
    check_kms_reference,
    is_secret_reference,
    kms_reference_steps,
    kms_references,
)
from profile.render import names_a_secret, without_named_secrets, without_secrets  # noqa: E402
from use_cases import apply_defaults  # noqa: E402

pytestmark = pytest.mark.usefixtures("no_dial_leaves")

ID = "mac:020000000001"  # the service's published test identifier: on no unit
REF_WG = f"secret://kms/{ID}/wg"
REF_WIFI = f"secret://kms/{ID}/wifi:guest"
STUB_WG = "stub-wg-value"
STUB_WIFI = "stub-wifi-value"
MODEL = "virtual-x86-64"


# ---------------------------------------------------------------------------
# Doubles
# ---------------------------------------------------------------------------


class StubTransport:
    """Answers from a table; records the requests — what is asserted."""

    def __init__(self, values: dict[str, str], fail: Exception | None = None) -> None:
        self.values, self.fail, self.requests = dict(values), fail, []

    def request(self, request: dict) -> dict:
        self.requests.append(request)
        if self.fail is not None:
            raise self.fail
        return {"scheme": "conwrt-bip85-v1", "values": {
            purpose: {"app": 128169, "path": "m/83696968'/128169'/32'/0'", "value": self.values[purpose], "public": None}
            for purpose in request["purposes"]
        }}


def _resolver(**values):
    from conwrt.kms import ReferenceResolver
    stub = StubTransport(values)
    return ReferenceResolver(transport_factory=lambda: stub), stub


def _wireguard_cfg(private_key: str = REF_WG, **params) -> ConwrtConfig:
    return ConwrtConfig(use_cases=[UseCaseConfig(name="wireguard-client", params={
        "private_key": private_key, "peer_public_key": "stub-peer",
        "endpoint_host": "vpn.example.org", **params})])


def _plan(cfg: ConwrtConfig | None = None, mode: str = "post_install") -> ProfilePlan:
    return build_plan(cfg if cfg is not None else _wireguard_cfg(), mode=mode, model_id=MODEL)


def _use_case_step(plan: ProfilePlan) -> ProfileStep:
    return next(step for step in plan.steps if step.kind == StepKind.USE_CASE)


def _wifi_step(plan: ProfilePlan) -> ProfileStep:
    return next(step for step in plan.steps if step.kind == StepKind.WIFI_AP)


class FakeSsh:
    """Stands where ``subprocess.run`` stands for the applier: records each
    call's argv and stdin, and answers by what the command says. Given
    *events*, notes ``"unit"`` there on every call — to be read in order
    against what the key service stub notes."""

    def __init__(self, by_substring: dict[str, tuple[str, int, str]] | None = None,
                 default: tuple[str, int, str] = ("", 0, ""), events: list | None = None) -> None:
        # answers are (stdout, returncode, stderr)
        self.by_substring, self.default, self.events = by_substring or {}, default, events
        self.calls: list[tuple[list[str], str | None]] = []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs.get("input")))
        if self.events is not None:
            self.events.append("unit")
        command = " ".join(str(argument) for argument in argv)
        stdout, returncode, stderr = next(
            (answer for needle, answer in self.by_substring.items() if needle in command), self.default)
        return subprocess.CompletedProcess(argv, returncode, stdout, stderr)

    def sent(self) -> list[str]:
        """What reached the unit, as text: the command argument, or stdin."""
        return [stdin if stdin is not None else argv[-1] for argv, stdin in self.calls]


class Log(list):
    """A log that is also the list of its lines. True while empty: the
    applier takes a false log for "no log given" and replaces it."""

    def __bool__(self) -> bool:
        return True

    def __call__(self, message: str) -> None:
        self.append(message)


# ---------------------------------------------------------------------------
# The grammar, in the plan layer
# ---------------------------------------------------------------------------


class TestTheReferenceGrammar:
    def test_the_patterns_are_the_services(self):
        # The service's own (BIP85KMS src/fleet/scheme.ts), spelled here and
        # held to the Rust planner's literals by tests/test_kms_client.py.
        assert KMS_ID_PATTERN == r"mac:[0-9a-f]{12}(?:#[1-9][0-9]*)?"
        assert KMS_PURPOSE_PATTERN.endswith("|wifi:[a-z0-9_-]{1,16})")
        assert KMS_REFERENCE_PREFIX == "secret://kms/"

    def test_references_are_found_whole_and_distinct_in_order(self):
        text = (f"a='{REF_WG}' b=\"{REF_WIFI}\" c='{REF_WG}' "
                f"d='secret://kms/{ID}#2/wg_psk' e='secret://kms/{ID}/wg'")
        assert kms_references(text) == [REF_WG, REF_WIFI, f"secret://kms/{ID}#2/wg_psk"]

    @pytest.mark.parametrize("text", [
        f"secret://kms/{ID}/wgx", f"secret://kms/{ID}/wg/extra", f"secret://kms/{ID}/wg_psk2",
        f"secret://kms/{ID}#0/wg", f"secret://kms/{ID.upper()}/wg", "secret://kms//wg",
        "secret://env/WIFI_PSK", "secret://file/etc/example.psk", "secret://kms", "secret://kms/",
        "https://example.org/secret://kms/x", "",
    ])
    def test_what_is_no_reference_is_not_found(self, text):
        assert kms_references(text) == []

    def test_a_reference_ends_where_a_character_that_cannot_belong_begins(self):
        # `wg` is a prefix of `wg_psk`: the shorter one never claims the longer.
        text = f"a='secret://kms/{ID}/wg_psk' b='secret://kms/{ID}/wg'"
        assert kms_references(text) == [f"secret://kms/{ID}/wg_psk", f"secret://kms/{ID}/wg"]

    def test_a_plain_value_passes_and_a_reference_passes(self):
        assert check_kms_reference("example-password", "[network.ap] key") == "example-password"
        assert check_kms_reference(REF_WIFI, "[network.ap] key") == REF_WIFI

    def test_the_scheme_prefix_is_what_every_guard_asks_of_a_value(self):
        # One predicate behind the parameter check and the root password's
        # guards: a value of ANY `secret://` scheme is looked at, and only a
        # well-formed key service reference passes.
        assert SECRET_SCHEME_PREFIX == "secret://"
        assert KMS_REFERENCE_PREFIX == SECRET_SCHEME_PREFIX + "kms/"
        assert is_secret_reference(REF_WG) and is_secret_reference("prefix secret://env/X suffix")
        assert not is_secret_reference("example-password") and not is_secret_reference("")

    @pytest.mark.parametrize("value", [
        "secret://kms/bad", f"secret://kms/{ID}", f"secret://kms/{ID}/", f"secret://kms/{ID}/nope",
        f"prefix-{REF_WG}", f"{REF_WG}-suffix", f"{REF_WG} {REF_WIFI}", "secret://kms/", "secret://kms//",
        "secret://kms/mac:020000000001/wifi:has.dot", "secret://kms/mac:020000000001/wifi:",
        # A reference of another scheme (the Rust apply paths', ADR-0006):
        # nothing on this path resolves it, so it is refused the same way.
        "secret://env/EXAMPLE_PSK", "secret://file/etc/example.psk", "secret://", "secret://kms",
        "secret://other/x", "https://example.org/secret://kms/x",
    ])
    def test_anything_else_that_spells_a_secret_is_refused_by_name_not_by_value(self, value):
        with pytest.raises(KmsReferenceError) as raised:
            check_kms_reference(value, "[network.ap] key")
        message = str(raised.value)
        assert isinstance(raised.value, ValueError)
        assert message.startswith('[network.ap] key: a value that contains "secret://" must be exactly one')
        assert "mac:<12 lowercase hex>" in message and "wifi:<net>" in message
        assert "no other secret:// scheme is resolved where this plan is applied" in message
        # The scheme appears as often as the rule itself names it, and the
        # value that broke it no further time.
        assert message.count(SECRET_SCHEME_PREFIX) == 3, message
        assert message.count(KMS_REFERENCE_PREFIX) == 1, message


class TestThePlannerAcceptsTheReference:
    def test_a_use_case_parameter_that_is_a_reference_is_carried_as_one(self):
        plan = _plan()
        step = _use_case_step(plan)
        assert step.kms_references == (REF_WG,)
        assert REF_WG in step.configure_script and REF_WG in render_shell(step.ops)
        assert not step.skipped_reason and step.include_in_post_install
        assert kms_reference_steps(plan) == [step]

    def test_two_parameters_two_references_one_step(self):
        plan = _plan(_wireguard_cfg(peer_psk=f"secret://kms/{ID}/wg_psk"))
        assert _use_case_step(plan).kms_references == (REF_WG, f"secret://kms/{ID}/wg_psk")

    @pytest.mark.parametrize("mode", ["asu_build", "preview", "post_install"])
    def test_no_reference_is_ever_baked_into_an_image(self, mode):
        # A first-boot script has no host to ask: the step keeps its
        # post-install script and loses the first-boot one.
        plan = _plan(_wireguard_cfg(), mode=mode)
        step = _use_case_step(plan)
        assert step.firstboot_script == ""
        assert REF_WG in step.configure_script
        assert step.include_in_asu == bool(step.opkg_packages)
        assert KMS_REFERENCE_PREFIX not in plan.asu_defaults_script()

    def test_a_first_boot_script_with_a_reference_cannot_be_rendered_into_defaults(self):
        # Fail closed: a step put together elsewhere, not by the builder.
        plan = ProfilePlan(mode="asu_build", steps=[ProfileStep(
            kind=StepKind.MGMT_WIFI, label="Management WiFi AP", firstboot_script=f"uci set wireless.mgmt.key='{REF_WIFI}'")])
        with pytest.raises(ValueError, match="a first-boot script cannot carry a key service reference"):
            plan.asu_defaults_script()

    def test_a_reference_only_a_first_boot_script_carries_is_refused_not_dropped(self):
        # Dropped from the image, a reference that nothing applies after
        # install would leave the unit without its key, and the run reading
        # as configured. No use case delivers by first boot only today; one
        # that does is refused where the plan is built, by the step's name.
        from profile.builder import _record_kms_references

        def first_boot_only() -> ProfileStep:
            return ProfileStep(
                kind=StepKind.USE_CASE, label="use case: first-boot only", use_case_name="example",
                firstboot_script=f"printf '%s' '{REF_WG}' > /etc/example/key\n",
                configure_script="", include_in_post_install=False,
            )

        with pytest.raises(KmsReferenceError, match=r"use case: first-boot only.*no key would reach the unit"):
            _record_kms_references(first_boot_only())

        # Named the step and the rule — not the reference.
        try:
            _record_kms_references(first_boot_only())
        except KmsReferenceError as raised:
            assert REF_WG not in str(raised)
        else:
            raise AssertionError("not refused")

        # The same step WITH a configure script delivered after install
        # keeps the reference there, and loses the first-boot script.
        both = ProfileStep(**{**vars(first_boot_only()),
                             "configure_script": f"printf '%s' '{REF_WG}' > /etc/example/key\n",
                             "include_in_post_install": True})
        kept = _record_kms_references(both)
        assert kept.firstboot_script == "" and kept.kms_references == (REF_WG,)
        assert REF_WG in kept.configure_script

    def test_a_use_case_that_configures_at_first_boot_only_cannot_take_one(self):
        # Through the builder, in every mode: such a use case has nothing
        # applied after install, so the reference is refused where the plan
        # is built — by the use case's name, never silently carried.
        import use_cases as use_cases_pkg
        from use_cases import ParamDef, UseCase

        name = "first-boot-only-example"
        use_cases_pkg.register(UseCase(
            name=name, description="a stand-in: configures at first boot only",
            params={"key": ParamDef(required=True)}, configure_via="firstboot",
            build_configure=lambda p: f"printf '%s' '{p['key']}' > /etc/example/key\n",
        ))
        try:
            for mode in ("asu_build", "preview", "post_install"):
                cfg = ConwrtConfig(use_cases=[UseCaseConfig(name=name, params={"key": REF_WG})])
                with pytest.raises(KmsReferenceError, match="use case 'first-boot-only-example'.*could never reach the unit"):
                    build_plan(cfg, model_id=MODEL, mode=mode)
            # A value that is no reference builds as before.
            cfg = ConwrtConfig(use_cases=[UseCaseConfig(name=name, params={"key": "example-value"})])
            step = [s for s in build_plan(cfg, model_id=MODEL, mode="asu_build").steps if s.use_case_name == name]
            assert step and step[0].kms_references == () and step[0].firstboot_script
        finally:
            use_cases_pkg._registry.pop(name, None)

    def test_a_wifi_key_that_is_a_reference(self):
        cfg = ConwrtConfig(wifi_aps=[WifiAPConfig(ssid="example", key=REF_WIFI)],
                           wifi_sta=WifiSTAConfig(ssid="upstream-example", key=REF_WIFI))
        plan = _plan(cfg)
        for step in plan.steps:
            if step.kind in (StepKind.WIFI_AP, StepKind.WIFI_STA):
                assert step.kms_references == (REF_WIFI,)
                assert step.firstboot_script == "" and step.include_in_asu is False
                assert step.wifi_params["key"] == REF_WIFI
        assert len(kms_reference_steps(plan)) == 2

    @pytest.mark.parametrize("bad", ["secret://kms/bad", f"prefix-{REF_WIFI}", f"{REF_WIFI}.x"])
    def test_a_malformed_reference_in_a_wifi_key_is_refused_by_the_plan(self, bad):
        with pytest.raises(KmsReferenceError, match=r"\[\[network\.ap\]\] key"):
            build_plan(ConwrtConfig(wifi_aps=[WifiAPConfig(ssid="example", key=bad)]), model_id=MODEL)

    def test_a_malformed_reference_in_any_use_case_parameter_is_refused_centurally(self):
        # Before the use case's own builder sees it — whatever that builder
        # would make of the string.
        with pytest.raises(KmsReferenceError, match="use case 'wireguard-client' param 'private_key'"):
            apply_defaults("wireguard-client", {"private_key": "secret://kms/mac:020000000001/wg/"})

    def test_the_root_password_cannot_be_a_reference_yet(self):
        # Fleet identity v3 is where the root password comes from the key
        # service; until then a reference there would be baked or set as
        # the literal password.
        with pytest.raises(KmsReferenceError, match="fleet identity v3"):
            build_plan(_wireguard_cfg(), model_id=MODEL, password=REF_WG)

    def test_a_plan_without_references_is_untouched(self):
        plan = _plan(_wireguard_cfg(private_key="generate"))
        assert kms_reference_steps(plan) == []
        assert all(step.kms_references == () for step in plan.steps)

    def test_no_use_case_is_broken_by_the_check(self):
        # Every preset still builds its plan with its generic placeholders:
        # the reference check refuses a value only when it spells a
        # `secret://` reference — and no preset's defaults do.
        from model_loader import list_models
        from use_cases import registry
        ids = [m["id"] for m in list_models()]
        assert ids
        built = 0
        for name in sorted(registry()):
            try:
                plan = build_plan(ConwrtConfig(use_cases=[UseCaseConfig(name=name)]), model_id=MODEL)
            except (TypeError, ValueError):
                # A preset that requires parameters refuses the empty ones
                # the way it always did.
                continue
            assert kms_reference_steps(plan) == [], name
            built += 1
        assert built >= 20


# ---------------------------------------------------------------------------
# A value of another `secret://` scheme is refused where the plan is built
# ---------------------------------------------------------------------------


class TestAValueOfAnotherSecretSchemeIsRefused:
    """``secret://env/…`` and ``secret://file/…`` are references of the Rust
    apply paths (ADR-0006). Nothing on this path resolves them: written to
    a unit as given, they would BE the "key", and the run would read as
    configured. So they are refused where the plan is built, exactly as a
    malformed reference is, on every field that may carry a key."""

    OTHER = ["secret://env/EXAMPLE_PSK", "secret://file/etc/example.psk", "secret://", "secret://other/x"]

    @pytest.mark.parametrize("value", OTHER)
    def test_in_a_use_case_parameter(self, value):
        with pytest.raises(KmsReferenceError) as raised:
            apply_defaults("wireguard-client", {"private_key": value})
        assert str(raised.value).startswith(
            "use case 'wireguard-client' param 'private_key': a value that contains \"secret://\"")
        # Of the value, nothing beyond the scheme the rule itself names.
        rest = value.removeprefix(SECRET_SCHEME_PREFIX)
        assert rest == "" or rest not in str(raised.value)
        # And so by the plan, in every mode.
        for mode in ("asu_build", "preview", "post_install"):
            with pytest.raises(KmsReferenceError, match="use case 'wireguard-client' param 'private_key'"):
                _plan(_wireguard_cfg(private_key=value), mode=mode)

    @pytest.mark.parametrize("value", OTHER)
    def test_in_a_wifi_key(self, value):
        with pytest.raises(KmsReferenceError, match=r"\[\[network\.ap\]\] key"):
            build_plan(ConwrtConfig(wifi_aps=[WifiAPConfig(ssid="example", key=value)]), model_id=MODEL)
        with pytest.raises(KmsReferenceError, match=r"\[network\.sta\] key"):
            build_plan(ConwrtConfig(wifi_sta=WifiSTAConfig(ssid="example", key=value)), model_id=MODEL)

    def test_inside_a_list_parameter_the_way_net_roles_takes_its_uplinks(self):
        # A list parameter is a list of tables with a key in each
        # (`uplinks[i].key`): the check reaches it and names the element.
        for bad in ["secret://kms/bad", "secret://file/etc/example.psk", f"prefix-{REF_WIFI}"]:
            with pytest.raises(KmsReferenceError) as raised:
                apply_defaults("net-roles", {"uplinks": [
                    {"type": "ethernet", "vlan": 10},
                    {"type": "wifi", "ssid": "example-upstream", "key": bad},
                ]})
            message = str(raised.value)
            assert message.startswith("use case 'net-roles' param 'uplinks[1]': a value that contains \"secret://\"")
            assert bad.replace("secret://", "") not in message

    def test_a_reference_inside_a_list_parameter_is_carried_as_one(self):
        plan = _plan(ConwrtConfig(use_cases=[UseCaseConfig(name="net-roles", params={
            "uplinks": [{"type": "wifi", "ssid": "example-upstream", "key": REF_WIFI}]})]))
        step = next(s for s in plan.steps if s.use_case_name == "net-roles")
        assert step.kms_references == (REF_WIFI,)
        assert REF_WIFI in render_shell(step.ops) or REF_WIFI in step.configure_script
        assert step.firstboot_script == "" and step.include_in_asu is False

    def test_a_table_key_that_spells_one_is_refused_without_being_repeated(self):
        # The keys of a table are checked like its values; a key is never
        # repeated in the message, so the message stays free of the value.
        import use_cases as use_cases_pkg
        from use_cases import ParamDef, UseCase

        name = "tables-example"
        use_cases_pkg.register(UseCase(
            name=name, description="a stand-in: takes a list of tables",
            params={"tables": ParamDef(type=list, default=[])},
            build_configure=lambda p: "".join(f"printf '%s' '{v}' >> /etc/example/keys\n"
                                              for t in p["tables"] for v in t.values()),
        ))
        try:
            for table in ({"key": "secret://kms/bad"}, {"secret://kms/bad": "example"}):
                with pytest.raises(KmsReferenceError) as raised:
                    apply_defaults(name, {"tables": [{"note": "plain"}, table]})
                message = str(raised.value)
                assert message.startswith(f"use case '{name}' param 'tables[1]': a value that contains \"secret://\"")
                assert "secret://kms/bad" not in message
            # A well-formed reference in a table is carried as one.
            step = next(s for s in _plan(ConwrtConfig(use_cases=[UseCaseConfig(
                name=name, params={"tables": [{"key": REF_WG}]})])).steps if s.use_case_name == name)
            assert step.kms_references == (REF_WG,) and REF_WG in step.configure_script
            assert step.firstboot_script == ""
        finally:
            use_cases_pkg._registry.pop(name, None)

    def test_a_step_that_comes_to_carry_one_by_another_route_is_refused_by_its_name(self):
        # Fail closed whatever route it took. A parameter is refused where
        # it is read; a step whose script carries a `secret://` that is not
        # one whole reference — a builder having glued text to one, or having
        # written a value of another scheme — is refused where the plan is
        # built, by the step's name.
        import use_cases as use_cases_pkg
        from profile.builder import _record_kms_references
        from use_cases import ParamDef, UseCase

        def step(script: str, firstboot: str = "") -> ProfileStep:
            return ProfileStep(kind=StepKind.USE_CASE, label="use case: glued", use_case_name="glued",
                               configure_script=script, firstboot_script=firstboot)

        for script in (f"key='{REF_WG}-suffix'\n", "key='secret://file/etc/example.psk'\n",
                       f"key='{REF_WG}' && key2='secret://kms'\n"):
            with pytest.raises(KmsReferenceError) as raised:
                _record_kms_references(step(script))
            message = str(raised.value)
            assert message.startswith(
                "step 'use case: glued': what it would send carries a \"secret://\" value that is not "
                "one key service reference")
            assert script.strip() not in message and "example.psk" not in message
        # In a first-boot script too: nothing there could resolve it either.
        with pytest.raises(KmsReferenceError, match="what it would send carries"):
            _record_kms_references(step("", firstboot="key='secret://env/EXAMPLE_PSK'\n"))
        # A reference whole — in either script — and a plain script pass.
        kept = _record_kms_references(step(f"key='{REF_WG}' && echo done\n", firstboot=f"key='{REF_WG}'\n"))
        assert kept.kms_references == (REF_WG,) and kept.firstboot_script == ""
        assert _record_kms_references(step("uci commit network\n")).kms_references == ()

        # And through the builder: a use case that glues text to a reference
        # its parameter honestly passed.
        name = "glued-example"
        use_cases_pkg.register(UseCase(
            name=name, description="a stand-in: glues text to its key",
            params={"key": ParamDef(required=True)},
            build_configure=lambda p: f"key='{p['key']}-suffix'\n", configure_via="ssh",
        ))
        try:
            with pytest.raises(KmsReferenceError, match="step 'use case: glued-example': what it would send carries"):
                _plan(ConwrtConfig(use_cases=[UseCaseConfig(name=name, params={"key": REF_WG})]))
            plain = _plan(ConwrtConfig(use_cases=[UseCaseConfig(name=name, params={"key": "example-value"})]))
            assert next(s for s in plain.steps if s.use_case_name == name).kms_references == ()
        finally:
            use_cases_pkg._registry.pop(name, None)


# ---------------------------------------------------------------------------
# Every display shows the reference, never a value
# ---------------------------------------------------------------------------


class TestEveryDisplayShowsTheReference:
    def test_a_reference_is_not_redacted_a_literal_beside_it_still_is(self):
        script = (f"uci set network.wg0.private_key='{REF_WG}'\n"
                  "uci set network.wg0_peer.preshared_key='example-literal-psk'\n")
        shown = without_secrets(script)
        assert f"private_key='{REF_WG}'" in shown
        assert "preshared_key='<redacted>'" in shown
        assert "example-literal-psk" not in shown

    def test_a_reference_glued_to_other_text_is_hidden_with_it(self):
        assert without_named_secrets(f"uci set x.key='{REF_WG}-suffix'") == "uci set x.key='<redacted>'"

    def test_a_script_of_references_is_no_secret_to_hash(self):
        assert names_a_secret(f"uci set network.wg0.private_key='{REF_WG}'") is False
        assert names_a_secret("uci set network.wg0.private_key='example-literal'") is True

    def test_print_plan_shows_the_reference_and_says_when_it_is_resolved(self, capsys):
        print_plan(_plan())
        out = capsys.readouterr().out
        assert f"kms: {REF_WG} (resolved at apply time)" in out

    def test_ssh_steps_preview_shows_the_reference(self):
        lines = ssh_steps_preview(_plan())
        assert f"uci set network.wg0.private_key='{REF_WG}'" in lines
        assert f"#   {REF_WG}" in lines

    def test_conwrt_configure_dry_run_prints_the_unresolved_script_and_builds_no_transport(self, monkeypatch, capsys):
        from conwrt import commands_configure, kms
        from types import SimpleNamespace

        def forbidden(*args, **kwargs):
            raise AssertionError("a transport was built in a dry run")

        monkeypatch.setattr(kms, "SshKmsTransport", forbidden)
        monkeypatch.delenv(kms.ENV_SSH_TARGET, raising=False)
        monkeypatch.delenv(kms.ENV_IDENTITY, raising=False)
        monkeypatch.setattr(commands_configure, "_load_config", lambda: _wireguard_cfg())
        monkeypatch.setattr(commands_configure, "auto_detect_interface", lambda: "")
        monkeypatch.setattr(commands_configure, "_ensure_root_password", lambda *a, **k: True)
        assert commands_configure.cmd_configure(_configure_args(dry_run=True)) == 0
        out = capsys.readouterr().out
        assert f"uci set network.wg0.private_key='{REF_WG}'" in out, "the unresolved script"
        assert f"kms: {REF_WG} (resolved at apply time)" in out
        assert STUB_WG not in out

    def test_a_malformed_reference_in_the_profile_is_one_line_from_configure(self, monkeypatch, capsys):
        from conwrt import commands_configure

        monkeypatch.setattr(commands_configure, "_load_config", lambda: _wireguard_cfg("secret://kms/bad"))
        monkeypatch.setattr(commands_configure, "auto_detect_interface", lambda: "")
        monkeypatch.setattr(commands_configure, "_ensure_root_password", lambda *a, **k: True)
        assert commands_configure.cmd_configure(_configure_args(dry_run=True)) == 2
        out = capsys.readouterr().out
        assert "must be exactly one key service reference" in out
        assert "secret://kms/bad" not in out, "the value is not echoed"
        assert "Traceback" not in out


def _configure_args(**overrides):
    """argparse.Namespace shaped like `conwrt configure`."""
    from types import SimpleNamespace
    defaults = dict(ip="192.0.2.1", port=None, model_id=MODEL, interface=None, ssh_key=None,
                    password=None, no_password=False, wan_ssh=False, hostname=None, wifi_disable=False,
                    sta_ssid=None, sta_key=None, sta_band=None, sta_encryption=None, verify=False,
                    lan_ip_mode="keep", hostname_pattern=None, serial=None, dry_run=False,
                    transport="ssh", ubus_user="root", ubus_password="")
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


# ---------------------------------------------------------------------------
# The applier: the one consumer path
# ---------------------------------------------------------------------------

IP = "192.0.2.1"
KEY_STEP = ProfileStep(
    kind=StepKind.MGMT_WIFI, label="Guest key",
    configure_script=f"uci set wireless.guest.key='{REF_WIFI}' && uci commit wireless",
    kms_references=(REF_WIFI,),
)
PLAIN_STEP = ProfileStep(
    kind=StepKind.WAN_SSH, label="Plain step",
    configure_script="uci set system.@system[0].hostname='example' && uci commit system",
)
OTHER_PLAIN_STEP = ProfileStep(
    kind=StepKind.HOSTNAME, label="Another plain step",
    configure_script="uci set system.@system[0].timezone='UTC' && uci commit system",
)
LATE_KEY_STEP = ProfileStep(
    kind=StepKind.MGMT_WIFI, label="Later key",
    configure_script=f"uci set network.wg0.private_key='{REF_WG}' && uci commit network",
    kms_references=(REF_WG,),
)
FAILED = "carries a key service key and did not take on the unit"


def _small_plan(*steps: ProfileStep) -> ProfilePlan:
    return ProfilePlan(mode="post_install", steps=list(steps))


def _resolving(**values):
    """A resolver over a stub asked in order; ``events`` notes ``"kms"``
    on every request, to be read against the unit's ``"unit"``."""
    from conwrt.kms import ReferenceResolver
    stub = StubTransport(values)
    events: list[str] = []
    ask = stub.request

    def request(request: dict) -> dict:
        events.append("kms")
        return ask(request)

    stub.request = request  # type: ignore[method-assign]
    return ReferenceResolver(transport_factory=lambda: stub), stub, events


class TestTheApplierResolvesInOnePlace:
    def test_a_dry_run_shows_the_reference_and_asks_nothing(self, capsys):
        def forbidden(text):
            raise AssertionError("the resolver was called in a dry run")

        assert apply_plan(_plan(), IP, dry_run=True, resolve_secret=forbidden) == IP
        out = capsys.readouterr().out
        assert f"uci set network.wg0.private_key='{REF_WG}'" in out
        assert f"kms: {REF_WG} (resolved at apply time)" in out

    def test_the_value_is_sent_on_stdin_once_per_reference_and_is_in_no_log_line(self, monkeypatch):
        cfg = ConwrtConfig(wifi_aps=[WifiAPConfig(ssid="example", key=REF_WIFI)],
                           lan_ip_mode="keep", use_cases=_wireguard_cfg().use_cases)
        plan = _plan(cfg)
        for step in plan.steps:  # no package phase: this is about the scripts
            step.opkg_packages = []
        resolver, stub = _resolver(wg=STUB_WG, **{"wifi:guest": STUB_WIFI})
        ssh = FakeSsh({"uci -q get": ("radio0\n", 0, "")})
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        log = Log()

        assert apply_plan(plan, IP, log=log, resolve_secret=resolver) == IP

        # Each distinct reference was asked for once, as its identifier and
        # purpose — the same reference in two steps is one request.
        assert [(r["id"], r["purposes"], r["public_only"]) for r in stub.requests] == [
            (ID, ["wifi:guest"], False), (ID, ["wg"], False)]
        sent = "\n".join(stdin or "" for _, stdin in ssh.calls)
        assert f"uci set wireless.default_radio0.key='{STUB_WIFI}'" in sent
        assert f"uci set network.wg0.private_key='{STUB_WG}'" in sent
        assert KMS_REFERENCE_PREFIX not in sent, "no reference reaches the unit"
        # In no command line, and in no log line.
        for argv, _ in ssh.calls:
            assert STUB_WG not in " ".join(argv) and STUB_WIFI not in " ".join(argv)
        assert not any(STUB_WG in line or STUB_WIFI in line for line in log), log
        # A script that carries a value went to `sh -s` on stdin.
        carrying = [argv for argv, stdin in ssh.calls if stdin and (STUB_WG in stdin or STUB_WIFI in stdin)]
        assert len(carrying) == 2 and all(argv[-2:] == [f"root@{IP}", "sh -s"] for argv in carrying)
        # And nothing the run fetched outlived it.
        assert resolver._values == {}

    def test_a_plain_command_chain_with_a_value_goes_on_stdin_too(self, monkeypatch):
        # The chain that would have been the ssh ARGUMENT is the same words
        # on stdin: nothing sits in a process table.
        resolver, stub = _resolver(**{"wifi:guest": STUB_WIFI})
        ssh = FakeSsh()
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        assert apply_plan(_small_plan(KEY_STEP, PLAIN_STEP), IP, log=Log(), resolve_secret=resolver) == IP
        [(key_argv, key_stdin), (plain_argv, plain_stdin)] = ssh.calls
        assert key_argv[-2:] == [f"root@{IP}", "sh -s"]
        assert key_stdin == f"uci set wireless.guest.key='{STUB_WIFI}' && uci commit wireless\n"
        assert plain_argv[-2:] == [f"root@{IP}", "uci set system.@system[0].hostname='example' && uci commit system"]
        assert plain_stdin is None
        [request] = stub.requests
        assert request == {"scheme": "conwrt-bip85-v1", "id": ID, "purposes": ["wifi:guest"], "public_only": False}

    def test_a_units_error_that_names_the_value_is_logged_without_it(self, monkeypatch):
        resolver, _ = _resolver(**{"wifi:guest": STUB_WIFI})
        ssh = FakeSsh(default=("", 1, f"uci: set wireless.guest.key='{STUB_WIFI}': Invalid argument\n"))
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        log = Log()
        assert apply_plan(_small_plan(KEY_STEP), IP, log=log, resolve_secret=resolver) == ""
        stderr_lines = [line for line in log if line.strip().startswith("stderr:")]
        assert stderr_lines == ["    stderr: uci: set wireless.guest.key='<redacted>': Invalid argument"]
        assert not any(STUB_WIFI in line for line in log)

    @pytest.mark.parametrize("failure", [
        "the key service refused the request: no such purpose wifi:guest",
        "ssh could not reach the key service (exit 255)",
    ])
    def test_a_reference_that_is_not_resolved_sends_nothing_at_all(self, monkeypatch, failure):
        # A refusing or an unreachable service: the refusal comes before
        # the first write, with one line — not after an earlier step was
        # committed, with later ones still going.
        from conwrt.kms import KmsRefused
        resolver, stub = _resolver()
        stub.fail = KmsRefused(failure)
        ssh = FakeSsh()
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        log = Log()

        assert apply_plan(_small_plan(PLAIN_STEP, KEY_STEP, OTHER_PLAIN_STEP), IP, log=log, resolve_secret=resolver) == ""

        assert ssh.calls == []
        assert f"✗ apply refused: Guest key: {failure} — nothing was sent" in "\n".join(log)
        assert sum("✗" in line for line in log) == 1, log
        assert resolver._values == {}

    def test_an_endpoint_that_is_not_configured_refuses_before_anything_is_sent(self, monkeypatch):
        # The likeliest misconfiguration, found from configuration alone:
        # the transport is made (the endpoint read) and asked nothing.
        from conwrt import kms
        monkeypatch.delenv(kms.ENV_SSH_TARGET, raising=False)
        monkeypatch.delenv(kms.ENV_IDENTITY, raising=False)
        ssh = FakeSsh()
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        log = Log()
        resolver = kms.ReferenceResolver.for_config(None, environ={})

        assert apply_plan(_small_plan(PLAIN_STEP, KEY_STEP), IP, log=log, resolve_secret=resolver) == ""

        assert ssh.calls == []
        assert "✗ apply refused: the key service's endpoint is not configured: " in "\n".join(log)
        assert "nothing was sent" in "\n".join(log) and sum("✗" in line for line in log) == 1, log

    @pytest.mark.parametrize("target,identity,needle", [
        ("kms@192.0.2.10", "", "not configured"),
        ("kms@192.0.2.10 -o ProxyCommand=stub", str(ROOT / "example-not-a-key"), "must be user@host"),
        ("kms@192.0.2.10", str(ROOT / "example-not-a-key"), "no such file"),
    ])
    def test_a_malformed_endpoint_refuses_before_anything_is_sent(self, monkeypatch, target, identity, needle):
        from conwrt import kms
        monkeypatch.delenv(kms.ENV_SSH_TARGET, raising=False)
        monkeypatch.delenv(kms.ENV_IDENTITY, raising=False)
        ssh = FakeSsh()
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        log = Log()
        resolver = kms.ReferenceResolver.for_config(None, environ={
            kms.ENV_SSH_TARGET: target, kms.ENV_IDENTITY: identity})

        assert apply_plan(_small_plan(KEY_STEP), IP, log=log, resolve_secret=resolver) == ""
        assert ssh.calls == []
        assert any(line.startswith("  ✗ apply refused: ") and needle in line and line.endswith("— nothing was sent")
                   for line in log), log

    def test_a_later_reference_that_does_not_resolve_means_no_earlier_step_is_applied(self, monkeypatch):
        from conwrt.kms import KmsRefused
        resolver, stub = _resolver(**{"wifi:guest": STUB_WIFI})
        ask = stub.request

        def refusing(request):
            if "wg" in request["purposes"]:
                raise KmsRefused("the key service refused the request: no such purpose wg")
            return ask(request)

        stub.request = refusing  # type: ignore[method-assign]
        ssh = FakeSsh()
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        log = Log()

        assert apply_plan(_small_plan(KEY_STEP, PLAIN_STEP, LATE_KEY_STEP, OTHER_PLAIN_STEP), IP,
                          log=log, resolve_secret=resolver) == ""

        # The first reference WAS asked for and answered; the value fetched
        # for it was dropped with the run, and nothing reached the unit.
        assert [request["purposes"] for request in stub.requests] == [["wifi:guest"]]
        assert ssh.calls == []
        assert ("✗ apply refused: Later key: the key service refused the request: no such purpose wg "
                "— nothing was sent") in "\n".join(log)
        assert resolver._values == {}

    def test_a_reference_the_step_does_not_send_is_refused(self, monkeypatch):
        # The plan records a reference on the step; the text the applier
        # sends does not carry it: the key would never be placed while the
        # step read as configured.
        resolver, stub = _resolver(**{"wifi:guest": STUB_WIFI})
        ssh = FakeSsh()
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        log = Log()
        stray = ProfileStep(kind=StepKind.MGMT_WIFI, label="Stray", configure_script="uci commit wireless",
                            kms_references=(REF_WIFI,))

        assert apply_plan(_small_plan(stray), IP, log=log, resolve_secret=resolver) == ""

        assert ssh.calls == [] and stub.requests == []
        assert (f"✗ apply refused: Stray carries {REF_WIFI} outside the text this run would send it in "
                "— nothing was sent") in "\n".join(log)

    def test_a_prefix_that_is_no_reference_is_refused_before_anything_is_sent(self, monkeypatch):
        # A plan put together elsewhere than by the builder: the prefix in
        # the text, no well-formed reference. The resolver's own fail-closed
        # answer, had before the first write.
        resolver, stub = _resolver(**{"wifi:guest": STUB_WIFI})
        ssh = FakeSsh()
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        log = Log()
        bad = ProfileStep(kind=StepKind.MGMT_WIFI, label="Bad",
                          configure_script=f"uci set x.key='secret://kms/{ID}/wgx' && uci commit wireless")

        assert apply_plan(_small_plan(PLAIN_STEP, bad), IP, log=log, resolve_secret=resolver) == ""

        assert ssh.calls == [] and stub.requests == []
        assert any("is not a reference" in line and "— nothing was sent" in line for line in log), log

    def test_without_a_resolver_no_prefix_text_reaches_the_unit_either(self, monkeypatch):
        ssh = FakeSsh()
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        log = Log()
        bad = ProfileStep(kind=StepKind.MGMT_WIFI, label="Bad", configure_script=f"uci set x.key='{REF_WIFI}x'")
        assert apply_plan(_small_plan(bad), IP, log=log, resolve_secret=None) == ""
        assert ssh.calls == []
        assert "apply refused: the plan carries a key service reference" in "\n".join(log)

    def test_without_a_resolver_nothing_at_all_is_sent(self, monkeypatch):
        # A router ipk: the client is not installed there.
        ssh = FakeSsh()
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        log = Log()
        assert apply_plan(_small_plan(KEY_STEP, PLAIN_STEP), IP, log=log, resolve_secret=None) == ""
        assert ssh.calls == []
        assert "apply refused: the plan carries a key service reference" in "\n".join(log)
        assert "nothing was sent" in "\n".join(log)

    def test_a_plan_without_references_asks_the_key_service_for_nothing(self, monkeypatch):
        resolver, stub = _resolver()
        ssh = FakeSsh()
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        assert apply_plan(_small_plan(PLAIN_STEP), IP, log=Log(), resolve_secret=resolver) == IP
        assert stub.requests == []

    def test_a_wifi_key_is_resolved_before_the_unit_is_touched(self, monkeypatch):
        plan = _plan(ConwrtConfig(wifi_aps=[WifiAPConfig(ssid="example", key=REF_WIFI)], lan_ip_mode="keep"))
        resolver, stub, events = _resolving(**{"wifi:guest": STUB_WIFI})
        ssh = FakeSsh({"uci -q get": ("radio1\n", 0, "")}, events=events)
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        assert apply_plan(plan, IP, log=Log(), resolve_secret=resolver) == IP
        # Asked once, and before the first call to the unit — not after the
        # radio was found.
        assert events[0] == "kms" and events.count("kms") == 1 and "unit" in events
        [request] = stub.requests
        assert request["purposes"] == ["wifi:guest"]
        argv, stdin = ssh.calls[-1]
        assert stdin == ("uci set wireless.radio1.disabled='0' && uci set wireless.radio1.country='DE' && "
                         "uci del wireless.default_radio1.disabled 2>/dev/null || true && "
                         "uci set wireless.default_radio1=wifi-iface && "
                         "uci set wireless.default_radio1.device='radio1' && "
                         "uci set wireless.default_radio1.mode='ap' && "
                         "uci set wireless.default_radio1.ssid='example' && "
                         "uci set wireless.default_radio1.encryption='psk2' && "
                         f"uci set wireless.default_radio1.key='{STUB_WIFI}' && "
                         "uci set wireless.default_radio1.network='lan' && uci commit wireless && wifi reload\n")
        assert argv[-2:] == [f"root@{IP}", "sh -s"]

    def test_a_wifi_key_that_is_not_resolved_touches_nothing_not_even_a_radio_lookup(self, monkeypatch):
        from conwrt.kms import KmsRefused
        plan = _plan(ConwrtConfig(wifi_aps=[WifiAPConfig(ssid="example", key=REF_WIFI)], lan_ip_mode="keep"))
        resolver, stub = _resolver()
        stub.fail = KmsRefused("the key service refused the request: no such purpose wifi:guest")
        ssh = FakeSsh({"uci -q get": ("radio0\n", 0, "")})
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        log = Log()
        assert apply_plan(plan, IP, log=log, resolve_secret=resolver) == ""
        # Not even the radio was looked for on a unit that gets no key.
        assert ssh.calls == []
        assert any("no such purpose wifi:guest" in line and "nothing was sent" in line for line in log), log

    def test_the_resolver_is_asked_once_for_what_is_sent_and_before_anything_is(self, monkeypatch):
        seen, events = [], []

        def resolve(text):
            seen.append(text)
            events.append("kms")
            return SecretResolution(text.replace(REF_WIFI, STUB_WIFI), (STUB_WIFI,))

        ssh = FakeSsh(events=events)
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        assert apply_plan(_small_plan(PLAIN_STEP, KEY_STEP), IP, log=Log(), resolve_secret=resolve) == IP
        # Asked for the script the step sends — as the applier sends it,
        # reference in place — once, and before anything went to the unit.
        # (A plain function has no `check`: nothing is asked of it then.)
        assert seen == [f"uci set wireless.guest.key='{REF_WIFI}' && uci commit wireless"]
        assert events == ["kms", "unit", "unit"]
        assert ssh.calls[0][1] is None
        assert ssh.calls[1][1] == f"uci set wireless.guest.key='{STUB_WIFI}' && uci commit wireless\n"

    # --- a step that carried a key and failed on the unit fails the run ---

    def test_a_key_step_that_fails_on_the_unit_fails_the_run_and_stops_it(self, monkeypatch):
        resolver, _ = _resolver(**{"wifi:guest": STUB_WIFI})
        ssh = FakeSsh(default=("", 1, ""))
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        log = Log()
        assert apply_plan(_small_plan(KEY_STEP, PLAIN_STEP, OTHER_PLAIN_STEP), IP, log=log, resolve_secret=resolver) == ""
        # One line, naming the step; and nothing after the step was applied.
        assert f"✗ apply failed: Guest key {FAILED}" in "\n".join(log)
        assert len(ssh.calls) == 1

    @pytest.mark.parametrize("radio,chain_status", [("radio1\n", 1), ("", 0)],
                             ids=["the chain fails on the unit", "no radio for the band"])
    def test_a_wifi_ap_that_carries_a_key_and_fails_fails_the_run(self, monkeypatch, radio, chain_status):
        plan = _plan(ConwrtConfig(wifi_aps=[WifiAPConfig(ssid="example", key=REF_WIFI)], lan_ip_mode="keep"))
        for step in plan.steps:  # no package phase: this is about the step
            step.opkg_packages = []
        label = next(step.label for step in plan.steps if step.kind == StepKind.WIFI_AP)
        resolver, _ = _resolver(**{"wifi:guest": STUB_WIFI})
        ssh = FakeSsh({"uci -q get": (radio, 0, "")}, default=("", chain_status, ""))
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        log = Log()
        assert apply_plan(plan, IP, log=log, resolve_secret=resolver) == ""
        assert f"✗ apply failed: {label} {FAILED}" in "\n".join(log)

    def test_a_use_case_that_carries_a_key_and_fails_fails_the_run_by_its_name(self, monkeypatch):
        plan = _plan()
        for step in plan.steps:
            step.opkg_packages = []
        resolver, _ = _resolver(wg=STUB_WG)
        ssh = FakeSsh(default=("", 1, ""))
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        log = Log()
        assert apply_plan(plan, IP, log=log, resolve_secret=resolver) == ""
        assert f"✗ apply failed: use case 'wireguard-client' {FAILED}" in "\n".join(log)

    def test_a_plain_step_that_fails_on_the_unit_does_not_fail_the_run(self, monkeypatch):
        # As before this change: an infrastructure step or a Wi-Fi AP step
        # that carries no key service key and fails is logged (or its
        # stderr is) and the run goes on.
        ssh = FakeSsh(default=("", 1, ""))
        monkeypatch.setattr(profile_apply.subprocess, "run", ssh)
        log = Log()
        assert apply_plan(_small_plan(PLAIN_STEP, OTHER_PLAIN_STEP), IP, log=log) == IP
        plan = _plan(ConwrtConfig(wifi_aps=[WifiAPConfig(ssid="example", key="example-literal-psk")], lan_ip_mode="keep"))
        for step in plan.steps:
            step.opkg_packages = []
        log = Log()
        assert apply_plan(plan, IP, log=log) == IP
        assert not any("✗" in line for line in log), log

    def test_a_resolution_shows_no_value_in_its_repr(self):
        resolution = SecretResolution(f"uci set x.key='{STUB_WIFI}'", (STUB_WIFI,), "")
        assert STUB_WIFI not in repr(resolution) and STUB_WIFI not in str(resolution)
        assert "<script with 1 key service value(s)>" in repr(resolution)
        # With no value in it — refused, or nothing to resolve — the text
        # is the script as it was given, reference included.
        assert repr(SecretResolution(f"uci set x.key='{REF_WIFI}'", (), "refused")) == (
            f"SecretResolution(text=\"uci set x.key='{REF_WIFI}'\", secrets=(), error='refused')")


class TestTheUbusTransportSendsNoReference:
    def test_it_refuses_the_step_by_name_and_fails_the_run(self, monkeypatch):
        import ubus_utils
        from profile.ops import UciCommit, UciSet

        class FakeUbus:
            made = []

            def __init__(self, host, port=80, timeout=10):
                self.calls = []
                FakeUbus.made.append(self)

            def login(self, username="root", password=""):
                return "stub-session"

            def uci_set(self, config, section, values):
                self.calls.append(("uci_set", config, section, values))

            def call(self, object_name, method, params=None):
                self.calls.append(("call", object_name, method, params))

        monkeypatch.setattr(ubus_utils, "UbusClient", FakeUbus)
        plan = _small_plan(
            ProfileStep(kind=StepKind.MGMT_WIFI, label="Guest key",
                        ops=[UciSet(config="wireless", section="guest", values={"key": REF_WIFI}),
                             UciCommit(config="wireless")],
                        kms_references=(REF_WIFI,)),
            ProfileStep(kind=StepKind.MGMT_WIFI, label="Plain step",
                        ops=[UciSet(config="system", section="@system[0]", values={"hostname": "example"})]),
        )
        log = Log()
        assert apply_ubus(plan, IP, log=log) == ""
        [client] = FakeUbus.made
        # The step with the reference sent nothing; the other one did.
        assert len(client.calls) == 1 and client.calls[0][0] == "call"
        assert KMS_REFERENCE_PREFIX not in repr(client.calls)
        assert f"carries {REF_WIFI}: a key service reference is resolved by the ssh transport only" in "\n".join(log)
        assert "not resolved for: Guest key" in "\n".join(log)

    def test_its_dry_run_says_how_many_calls_and_shows_nothing_resolved(self, monkeypatch):
        from profile.ops import UciSet
        plan = _small_plan(ProfileStep(
            kind=StepKind.MGMT_WIFI, label="Guest key",
            ops=[UciSet(config="wireless", section="guest", values={"key": REF_WIFI})],
            kms_references=(REF_WIFI,)))
        log = Log()
        assert apply_ubus(plan, IP, dry_run=True, log=log) == IP
        assert log == ["DRY RUN (ubus) — no changes will be made to the router", "  Guest key: 1 ubus call(s)"]


class TestTheWiring:
    def test_the_applier_is_given_the_resolver_of_the_configured_endpoint(self, monkeypatch):
        from conwrt import kms, postflash
        seen = {}
        monkeypatch.setattr(postflash, "apply_plan", lambda plan, ip, **kwargs: seen.setdefault("kwargs", kwargs))
        cfg = _wireguard_cfg()
        postflash._apply_profile_post_flash(IP, cfg=cfg, model_id=MODEL, transport="ssh", dry_run=True)
        resolver = seen["kwargs"]["resolve_secret"]
        assert isinstance(resolver, kms.ReferenceResolver)
        # Nothing was read or reached to make it: a plan without a reference
        # never needs the endpoint, and this one was only printed.
        assert resolver._transport is None and resolver.requests == []

    def test_the_ubus_transport_is_given_no_resolver(self, monkeypatch):
        from conwrt import postflash
        seen = {}
        monkeypatch.setattr(postflash, "apply_ubus", lambda plan, ip, **kwargs: seen.setdefault("kwargs", kwargs))
        postflash._apply_profile_post_flash(IP, cfg=_wireguard_cfg(), model_id=MODEL, transport="ubus", dry_run=True)
        assert "resolve_secret" not in seen["kwargs"]

    def test_where_the_client_is_not_installed_there_is_no_resolver(self, monkeypatch):
        from conwrt import postflash
        assert postflash._kms_resolver(None) is not None
        monkeypatch.setitem(sys.modules, "conwrt.kms", None)
        assert postflash._kms_resolver(None) is None

    def test_the_shipped_applier_names_no_client_module(self):
        # The router ipk ships profile/apply.py and strips conwrt/kms.py
        # (tests/test_build_ipk.py holds its import closure): the resolver
        # is injected, never imported there.
        import ast
        tree = ast.parse((ROOT / "scripts" / "profile" / "apply.py").read_text())
        imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        imported |= {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        assert not any(name.startswith(("conwrt", "kms")) for name in imported)


class TestTheRootPasswordIsNotAReferenceYet:
    """Fleet identity v3 is where the root password comes from the key
    service. Until then a reference in the password's place is refused on
    every path that could set or bake one — never read as the password."""

    def test_the_audit_refuses_before_any_dial_and_records_nothing(self, tmp_path, monkeypatch):
        from conwrt import device_credentials

        def forbidden(*args, **kwargs):
            raise AssertionError("the audit dialled the unit")

        said = Log()
        audit = device_credentials.ensure_root_password(
            IP, None, provided=f"secret://kms/{ID}/root_pw", log_fn=said, runner=forbidden)
        assert audit.ok is False and audit.changed is False
        assert "cannot be the root password yet (fleet identity v3)" in audit.reason
        assert said == [f"  ⚠ {audit.reason}"]
        records = tmp_path / "credentials.jsonl"
        monkeypatch.setenv("CONWRT_CREDENTIALS_FILE", str(records))
        audit = device_credentials.ensure_root_password(
            IP, None, provided=f"secret://kms/{ID}/root_pw", log_fn=Log(), runner=forbidden)
        assert not audit.ok and not records.exists()

    def test_a_profile_password_mode_is_refused_when_the_profile_is_read(self, tmp_path, monkeypatch):
        from config import load_config
        config = tmp_path / "config.toml"
        config.write_text(f'[password]\nmode = "secret://kms/{ID}/root_pw"\n')
        monkeypatch.setenv("CONWRT_CONFIG", str(config))
        with pytest.raises(KmsReferenceError) as raised:
            load_config()
        assert str(raised.value).startswith("[password] mode: the root password cannot be a key service reference yet")
        assert f"secret://kms/{ID}/root_pw" not in str(raised.value)

    @pytest.mark.parametrize("mode", ["random", "key-only", "example-password"])
    def test_every_other_password_mode_reads_as_before(self, tmp_path, monkeypatch, mode):
        from config import load_config
        config = tmp_path / "config.toml"
        config.write_text(f'[password]\nmode = "{mode}"\n')
        monkeypatch.setenv("CONWRT_CONFIG", str(config))
        assert load_config().password_mode == mode

    def test_configure_says_it_in_one_line(self, tmp_path, monkeypatch, capsys):
        from conwrt import commands_configure
        config = tmp_path / "config.toml"
        config.write_text(f'[password]\nmode = "secret://kms/{ID}/root_pw"\n')
        monkeypatch.setenv("CONWRT_CONFIG", str(config))
        assert commands_configure.cmd_configure(_configure_args()) == 2
        out, err = capsys.readouterr()
        assert "cannot be a key service reference yet" in out and "Traceback" not in out + err
        assert f"secret://kms/{ID}/root_pw" not in out

    @pytest.mark.parametrize("value", [
        "secret://env/ROOT_PW", "secret://file/etc/example.pw", "secret://",
    ])
    def test_a_value_of_another_secret_scheme_is_refused_by_every_guard_too(self, value, tmp_path, monkeypatch):
        # Set as given, the unit's root password would be that literal —
        # a spelling anyone who knows the convention can type.
        from config import load_config
        from conwrt import device_credentials

        def forbidden(*args, **kwargs):
            raise AssertionError("the audit dialled the unit")

        with pytest.raises(KmsReferenceError, match="nor a value of any other secret:// scheme"):
            build_plan(_wireguard_cfg(), model_id=MODEL, password=value)
        audit = device_credentials.ensure_root_password(IP, None, provided=value, log_fn=Log(), runner=forbidden)
        assert audit.ok is False and audit.changed is False
        assert "nor can a value of any other secret:// scheme" in audit.reason
        config = tmp_path / "config.toml"
        config.write_text(f'[password]\nmode = "{value}"\n')
        monkeypatch.setenv("CONWRT_CONFIG", str(config))
        with pytest.raises(KmsReferenceError, match="nor a value of any other secret:// scheme"):
            load_config()

    def test_configure_with_a_reference_as_the_password_flag_fails_by_name(self, monkeypatch, capsys):
        from conwrt import commands_configure
        monkeypatch.setattr(commands_configure, "_load_config", lambda: ConwrtConfig())
        monkeypatch.setattr(commands_configure, "auto_detect_interface", lambda: "")
        monkeypatch.setattr(commands_configure, "_apply_profile_post_flash", lambda ip, **kwargs: ip)
        args = _configure_args(password=f"secret://kms/{ID}/root_pw")
        assert commands_configure.cmd_configure(args) == 1
        out, err = capsys.readouterr()
        assert "cannot be the root password yet (fleet identity v3)" in out
        assert "password hardening incomplete" in out

    def test_the_two_spellings_of_the_scheme_prefix_agree(self):
        # `conwrt.device_credentials` takes no import from the plan layer;
        # its own literal is held equal to the plan's.
        from conwrt import device_credentials
        assert device_credentials._SECRET_SCHEME_PREFIX == SECRET_SCHEME_PREFIX


