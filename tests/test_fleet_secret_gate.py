"""Fleet-wide secret material never travels to a public image builder.

The ``fleet_identity`` preset derives every unit's root password and
management key from one fleet salt and the unit's MAC, and its script — salt
in place — used to be POSTed as the ASU ``defaults`` to whatever
``CONWRT_ASU_BASE`` names (the public instance by default) and written, in
clear, into the cached build's ``build.metadata.json``.

The plan layer is where such a step is recognised, and that is what this
first section pins — nothing here touches a wire or a device:

* the predicate — ``profile.plan.carries_fleet_secret`` names exactly the
  steps whose ASU first-boot script carries such a value.

Placeholders only, never a real salt, password or key.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from config import ConwrtConfig, UseCaseConfig  # noqa: E402
from profile import build_plan  # noqa: E402
from profile.plan import (  # noqa: E402
    FLEET_DOMAIN_VERSION,
    ProfileStep,
    StepKind,
    carries_fleet_secret,
    fleet_secret_steps,
)
from profile.render import names_a_secret  # noqa: E402
from use_cases import registry  # noqa: E402

SALT = "salthatismorethan8"
PASSWORD = "example-password"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _fleet_cfg(salt: str = SALT) -> ConwrtConfig:
    return ConwrtConfig(use_cases=[UseCaseConfig(name="fleet_identity", params={"salt": salt})])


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
        plan = build_plan(_fleet_cfg(salt), mode="asu_build")
        (caught,) = fleet_secret_steps(plan)
        assert caught.use_case_name == "fleet_identity"
        assert carries_fleet_secret(
            ProfileStep(kind=StepKind.USE_CASE, label="by shape", firstboot_script=caught.firstboot_script)
        ), "no plan declared it: the shape alone is enough"

    def test_a_step_delivered_over_ssh_only_is_no_image_concern(self):
        """Post-install mode puts the salt in the configure script — one unit,
        over a channel the operator holds. That is the alternative the
        refusal names, so it must not be refused."""
        plan = build_plan(_fleet_cfg(), mode="post_install")
        assert fleet_secret_steps(plan) == []
        (step,) = [s for s in plan.steps if s.use_case_name == "fleet_identity"]
        assert step.firstboot_script == "" and not step.include_in_asu
        assert SALT in step.configure_script

    def test_a_plan_with_no_fleet_secret_has_no_such_step(self):
        """A root password is per image, not per fleet: one leak of it is one
        unit's door. Whether it should travel to the builder at all is a
        separate decision; the predicate does not make it."""
        import base64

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
            firstboot_script="_pw=$(printf '%s' \"conwrt-fleet-v1:root:undeclared-salt-value:$_m\" | sha256sum)",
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
