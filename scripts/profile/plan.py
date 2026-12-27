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
# salt is what `fleet_secrets.SALT_RE` admits: 8-128 of [A-Za-z0-9_-], written
# where the unit's MAC is still `$_m`. A test holds the salt class of this
# pattern equal to SALT_RE's over every ASCII character, at both length ends.
FLEET_SALT_IN_SCRIPT = re.compile(
    rf"(?P<head>{re.escape(FLEET_DOMAIN_VERSION)}:(?:root|wifi:[a-z0-9-]{{1,16}}):)"
    r"(?P<salt>[A-Za-z0-9_-]{8,128})(?=:\$_m)"
)

# The first line of a generated defaults script that carries fleet-wide
# secret material (`ProfilePlan.asu_defaults_script`). It is what tells a
# reader that has no plan — `conwrt image --defaults <file>` in Rust, whose
# `conwrt_image::fleet_gate::FLEET_SECRET_MARKER` a test holds equal to this
# without compiling — that the file is refused for a public image builder.
# A comment to the shell that runs the script; the reader takes it on any
# line of its own, since a file may be concatenated.
FLEET_SECRET_MARKER = "# conwrt-fleet-secret: yes"


# --- Per-device keys from the fleet key service --------------------------------
#
# `secret://kms/<id>/<purpose>` names ONE key of ONE device. The fleet key
# service (Amperstrand/BIP85KMS, scheme `conwrt-bip85-v1`) derives it from its
# master mnemonic, the identifier and the purpose, so conwrt holds no
# fleet-wide secret for it at all. A plan carries the reference and never the
# value:
#
# * every dry run, plan print and preview shows the reference
#   (`profile.render.without_named_secrets` leaves it where it is);
# * it is resolved at apply time only, by the Python applier behind
#   `conwrt configure` (`profile.apply.apply_plan`, given the resolver of
#   `conwrt.kms`) — every reference of the plan BEFORE anything is sent to
#   the unit, once per distinct reference, so a run that cannot resolve one
#   touches nothing;
# * it is never baked into an image — a first-boot script has no host to ask —
#   so the plan builder keeps such a step out of the ASU defaults
#   (`profile.builder.build_plan`).
#
# The identifier and the purpose are no secret — the service's index is
# unkeyed, and its audit line names both — so a reference may be shown,
# hashed and written into a plan. The value it names may not be shown
# anywhere.
#
# The grammar is the service's own (BIP85KMS `src/fleet/scheme.ts`): an
# identifier is `mac:<12 lowercase hex>` with the optional collision suffix
# `#n` (n >= 1, no leading zero); a purpose is one of its fixed purposes or
# `wifi:<net>`. The Rust planner holds the same two patterns as literals
# (`conwrt_profiles::secrets::KMS_ID_PATTERN` and `KMS_PURPOSE_PATTERN`); a
# test reads them as text and holds them equal to these — nothing is compiled.
#
# A value spelled with any other `secret://` scheme (`secret://env/…`,
# `secret://file/…` — ADR-0006, resolved on the Rust apply paths) is refused
# where the plan is built, as a malformed reference is
# (`check_kms_reference`): nothing on this path resolves it, and sent as
# written it would reach the unit as if it were the key.

#: How a reference of every `secret://` scheme begins.
SECRET_SCHEME_PREFIX = "secret://"
KMS_REFERENCE_PREFIX = "secret://kms/"
KMS_ID_PATTERN = r"mac:[0-9a-f]{12}(?:#[1-9][0-9]*)?"
KMS_PURPOSE_PATTERN = (
    r"(?:root_pw|ssh_hostkey|wg|wg_psk|nostr|provision_key|age|wifi:[a-z0-9_-]{1,16})"
)
#: A whole value that is one reference.
KMS_REFERENCE_RE = re.compile(
    rf"{re.escape(KMS_REFERENCE_PREFIX)}(?P<id>{KMS_ID_PATTERN})/(?P<purpose>{KMS_PURPOSE_PATTERN})"
)
#: A reference inside a longer text (a script). It ends where the first
#: character that cannot belong to it begins.
KMS_REFERENCE_IN_TEXT_RE = re.compile(
    rf"{re.escape(KMS_REFERENCE_PREFIX)}(?P<id>{KMS_ID_PATTERN})/(?P<purpose>{KMS_PURPOSE_PATTERN})"
    r"(?![A-Za-z0-9_:#/-])"
)


class KmsReferenceError(ValueError):
    """A value that spells a ``secret://`` reference and is not one
    well-formed key service reference. Raised where the plan is built, so
    a typo — or a reference of a scheme nothing resolves here — is caught
    by the dry run, not written to a unit as if it were the key.
    The message names the field and the rule, never the value."""


def kms_references(text: str) -> list[str]:
    """Every distinct `secret://kms/<id>/<purpose>` reference in *text*, in
    order of first appearance."""
    found: list[str] = []
    for match in KMS_REFERENCE_IN_TEXT_RE.finditer(text or ""):
        if match.group(0) not in found:
            found.append(match.group(0))
    return found


def carries_kms_reference(text: str) -> bool:
    """Whether *text* holds at least one reference."""
    return KMS_REFERENCE_IN_TEXT_RE.search(text or "") is not None


def is_secret_reference(value: str) -> bool:
    """Whether *value* spells a reference of a ``secret://`` scheme — the
    key service's or another's. Every field that may carry a key asks this
    first (`check_kms_reference`, the root password's guards), so a value
    that is no key service reference is refused everywhere alike."""
    return SECRET_SCHEME_PREFIX in value


def check_kms_reference(value: str, where: str) -> str:
    """*value* as a field that may name a key of the key service.

    A value that spells no ``secret://`` reference is returned as it is.
    One that does must be exactly one key service reference: anything
    else — a value of another ``secret://`` scheme (``secret://env/…``,
    ``secret://file/…``), a bad identifier or purpose, a reference glued
    to other text — is refused, because it would otherwise travel into a
    script unresolved and reach the unit written as if it were the key.

    The other schemes belong to the Rust apply paths (ADR-0006): their
    planner accepts them and their store resolves them. Nothing on this
    path does — the only resolver here is the key service's.
    """
    if not is_secret_reference(value):
        return value
    if KMS_REFERENCE_RE.fullmatch(value) is None:
        raise KmsReferenceError(
            f"{where}: a value that contains \"secret://\" must be exactly one key service "
            f"reference, {KMS_REFERENCE_PREFIX}<id>/<purpose>, with <id> = mac:<12 lowercase hex> "
            "optionally followed by #n, and <purpose> one of root_pw, ssh_hostkey, wg, wg_psk, "
            "nostr, provision_key, age, wifi:<net> — no other secret:// scheme is resolved where "
            "this plan is applied"
        )
    return value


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
    # The `secret://kms/<id>/<purpose>` references this step's post-install
    # scripts carry — the references, never a value. They are resolved at
    # apply time by `profile.apply.apply_plan`; none is ever in
    # ``firstboot_script`` ("Per-device keys from the fleet key service").
    kms_references: tuple[str, ...] = ()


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


def has_marker_line(script: str) -> bool:
    """Whether *script* carries :data:`FLEET_SECRET_MARKER` on a line of its
    own — the line ``asu_defaults_script`` writes first into a script that
    has a fleet-wide step, wherever it is found. A byte-order mark in front
    of it (an editor's, on the first line) is no other line."""
    return any(line.strip().lstrip("\ufeff").strip() == FLEET_SECRET_MARKER for line in script.splitlines())


def undeclared_fleet_secret(script: str) -> str:
    """What says a finished *defaults* text carries fleet-wide secret material
    when no step of a plan declared it: the label the refusal names it by,
    ``""`` when nothing does.

    Read from the text itself, so nothing reaches a builder on the strength
    of a plan that did not declare it: the marker line, or a v1 derivation
    line with the salt in place (a net for a salt no plan declared). The Rust
    gate reads the same two things of a ``--defaults`` file
    (``conwrt_image::fleet_gate::defaults_carry_fleet_secret``);
    ``crates/conwrt-image/tests/fixtures/fleet_gate.json`` holds the cases
    both are held to.
    """
    script = script or ""
    if FLEET_SALT_IN_SCRIPT.search(script) is not None:
        return "the defaults script (a v1 fleet derivation line no step of the plan declared)"
    if has_marker_line(script):
        return f"the defaults script (it carries the marker line {FLEET_SECRET_MARKER}; no step of the plan declared it)"
    return ""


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
            if carries_kms_reference(step.firstboot_script):
                # Fail closed. The builder leaves a step that carries a key
                # service reference out of the image (nothing on the unit can
                # resolve it); one here was put together elsewhere. Baked, the
                # unit would be given the reference written in place of the key.
                raise ValueError(
                    f"step {step.label!r}: a first-boot script cannot carry a key service reference "
                    f"({KMS_REFERENCE_PREFIX}<id>/<purpose>) — it is resolved on the host at apply "
                    "time, by `conwrt configure`"
                )
            # Subshell isolation: ASU bakes all steps into ONE uci-defaults
            # file, and some step scripts use early `exit 0` (wifi band
            # match, optional-feature skip). Without the ( ) each exit
            # would skip every later step in the chain.
            # `|| exit 1` (#229): a failed step must fail the whole file —
            # uci_apply_defaults deletes only scripts that exit 0, so this
            # keeps the file for retry instead of consuming a half-applied
            # boot (e.g. key write failed but a later block succeeded).
            blocks.append(f"(\n{step.firstboot_script.strip()}\n) || exit 1")
        script = "\n\n".join(blocks).strip()
        if fleet_secret_steps(self):
            # It says what it carries, where every reader finds it: a file
            # saved from this text is refused for a public image builder by
            # the Rust CLI too (`conwrt image --defaults`), which has no plan.
            script = f"{FLEET_SECRET_MARKER}\n{script}"
        return script


def fleet_secret_steps(plan: ProfilePlan) -> list[ProfileStep]:
    """The steps of *plan* that carry fleet-wide secret material into the
    ASU ``defaults`` (:func:`carries_fleet_secret`), in plan order. A plan
    with none may go to any image builder; one with any may not go to a
    public one."""
    return [step for step in plan.steps if carries_fleet_secret(step)]


def kms_reference_steps(plan: ProfilePlan) -> list[ProfileStep]:
    """The steps of *plan* whose post-install scripts carry a key service
    reference, in plan order — the ones the applier resolves
    (:func:`profile.apply.apply_plan`)."""
    return [step for step in plan.steps if step.kms_references and step.include_in_post_install]
