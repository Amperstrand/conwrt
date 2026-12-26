"""Profile plan data structures."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal

from profile.ops import Op


ProfileMode = Literal["asu_build", "post_install", "preview"]

# --- Fleet-wide secret material --------------------------------------------
#
# One secret that more than one unit depends on. Today that is the fleet salt
# of the `fleet_identity` preset: every unit's root password and management
# key derive from it and the unit's MAC. Wherever such a value travels, one
# leak is every unit's credentials. So an image request that would carry it
# to a public image builder is refused before anything is sent
# (`firmware-manager.check_fleet_secrets`, which asks
# :func:`fleet_secret_steps`), and nothing displayed shows it
# (`profile.render.without_fleet_secrets`).
#
# A step is recognised to carry it by either of two things, and one is enough:
#
# * by declaration — the use case marked the parameter `fleet_wide`
#   (`use_cases.ParamDef`) and the plan builder recorded the resolved value
#   on the step (`ProfileStep.fleet_secrets`). This is how a new fleet-wide
#   secret is declared.
# * by shape — the v1 on-device derivation with the salt in place, as
#   `scripts/use_cases/fleet_identity.py` writes it. A net for a salt no plan
#   declared; it knows v1 only.

# == fleet_secrets.DOMAIN_VERSION. Not imported from there: that module is
# deprecated and the plan layer is not a new caller of it. A test keeps the
# two equal.
FLEET_DOMAIN_VERSION = "conwrt-fleet-v1"

# `<version>:root:<salt>:$_m` and `<version>:wifi:<network>:<salt>:$_m`. The
# salt is what `fleet_secrets.SALT_RE` admits: 8-128 of [A-Za-z0-9_-] (a test
# keeps the two aligned), written where the unit's MAC is still `$_m`.
FLEET_SALT_IN_SCRIPT = re.compile(
    rf"(?P<head>{re.escape(FLEET_DOMAIN_VERSION)}:(?:root|wifi:[a-z0-9-]{{1,16}}):)"
    r"(?P<salt>[A-Za-z0-9_-]{8,128})(?=:\$_m)"
)


class StepKind(Enum):
    DHCP_DISABLE = "dhcp_disable"
    HOSTNAME = "hostname"
    SSH_KEY = "ssh_key"
    PASSWORD = "password"
    WAN_SSH = "wan_ssh"
    MGMT_WIFI = "mgmt_wifi"
    WWAN_SETUP = "wwan_setup"
    WIFI_STA = "wifi_sta"
    WIFI_AP = "wifi_ap"
    WIFI_DISABLE = "wifi_disable"
    USE_CASE = "use_case"
    OPKG_BATCH = "opkg_batch"
    LAN_IP_MAC_HASH = "lan_ip_mac_hash"
    LAN_IP = "lan_ip"
    CELLULAR = "cellular"
    TOFB = "tofb"


@dataclass
class ProfileStep:
    kind: StepKind
    label: str
    # ASU first-boot shell fragment (uci-defaults)
    firstboot_script: str = ""
    # Post-install: opkg package names (installed after WAN up, before use case scripts)
    opkg_packages: list[str] = field(default_factory=list)
    opkg_remove: list[str] = field(default_factory=list)
    # Post-install SSH: shell to run (may be multi-line)
    configure_script: str = ""
    # Post-install: detect radio then apply (wifi_sta / wifi_ap)
    wifi_detect_band: str = ""
    wifi_role: str = ""  # "sta" | "ap"
    wifi_params: dict[str, Any] = field(default_factory=dict)
    # Metadata
    use_case_name: str = ""
    skipped_reason: str = ""
    include_in_asu: bool = True
    include_in_post_install: bool = True
    # Structured operations (transport-agnostic representation)
    ops: list[Op] = field(default_factory=list)
    # Fleet-wide secret values embedded in this step's scripts, as the plan
    # builder resolved them from the use case's `fleet_wide` parameters.
    fleet_secrets: tuple[str, ...] = ()


def carries_fleet_secret(step: ProfileStep) -> bool:
    """Whether *step* would put fleet-wide secret material into the ASU
    ``defaults`` — the first-boot script a public image builder receives.

    Only what goes into the image counts, under the same two conditions that
    let a step join ``ProfilePlan.asu_defaults_script``. A step that carries
    the secret in its post-install (SSH) script alone delivers it to one unit
    over a channel the operator holds, which is the alternative the refusal
    names. The note by ``FLEET_SALT_IN_SCRIPT`` says how a step is recognised.
    """
    if not step.include_in_asu or not step.firstboot_script:
        return False
    script = step.firstboot_script
    declared = any(secret in script for secret in step.fleet_secrets)
    return declared or FLEET_SALT_IN_SCRIPT.search(script) is not None


@dataclass
class ProfilePlan:
    mode: ProfileMode
    steps: list[ProfileStep] = field(default_factory=list)
    ssh_key_cleaned: str = ""
    ssh_key_source: str = ""
    model_capabilities: list[str] = field(default_factory=list)

    def all_packages(self) -> list[str]:
        """Unique package names for ASU build or opkg install."""
        pkgs: list[str] = []
        for step in self.steps:
            for p in step.opkg_packages:
                if p not in pkgs:
                    pkgs.append(p)
        return pkgs

    def all_packages_remove(self) -> list[str]:
        remove: list[str] = []
        for step in self.steps:
            for p in step.opkg_remove:
                if p not in remove:
                    remove.append(p)
        return remove

    def asu_defaults_script(self) -> str:
        blocks: list[str] = []
        for step in self.steps:
            if not step.include_in_asu or not step.firstboot_script:
                continue
            # Subshell isolation: ASU bakes all steps into ONE uci-defaults
            # file, and some step scripts use early `exit 0` (wifi band
            # match, optional-feature skip). Without the ( ) each exit
            # would skip every later step in the chain.
            # `|| exit 1` (#229): a failed step must fail the whole file —
            # uci_apply_defaults deletes only scripts that exit 0, so this
            # keeps the file for retry instead of consuming a half-applied
            # boot (e.g. key write failed but a later block succeeded).
            blocks.append(f"(\n{step.firstboot_script.strip()}\n) || exit 1")
        return "\n\n".join(blocks).strip()


def fleet_secret_steps(plan: ProfilePlan) -> list[ProfileStep]:
    """The steps of *plan* that carry fleet-wide secret material into the
    ASU ``defaults`` (:func:`carries_fleet_secret`), in plan order. A plan
    with none may go to any image builder; one with any may not go to a
    public one."""
    return [step for step in plan.steps if carries_fleet_secret(step)]
