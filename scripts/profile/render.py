"""Render ProfilePlan for display, ASU, or SSH."""
from __future__ import annotations

import re

from profile.plan import FLEET_SALT_IN_SCRIPT, KMS_REFERENCE_RE, ProfilePlan, StepKind

_ROOT_PASSWORD_LINE = re.compile(r"^[^\n]*\|\s*passwd root\s*$", re.M)
_WITHHELD = "printf '(root password withheld)' | passwd root"
_REDACTED = "<redacted>"
FLEET_SALT_REDACTED = "<redacted: fleet salt>"

# A uci value, and a line that assigns a literal to a name: ini, yaml, env.
_UCI_SET = re.compile(
    r"(?P<head>\buci\s+(?:set|add_list|add)\s+[\w.\[\]@-]*\.(?P<name>[A-Za-z0-9_-]+)\s*=)"
    r"(?P<value>'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|[^\s&|;)]*)",
    re.IGNORECASE,
)
_NAMED_LITERAL = re.compile(
    r"^(?P<head>\s*(?:export\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_.-]*)\s*[=:]\s*)"
    r"(?P<value>'[^']*'|\"[^\"]*\"|[^\s#]+)")


def _names_a_secret(name: str) -> bool:
    """A name that ends in key, password, pass, secret, psk or token — unless
    it says the value is public: a peer's public key is no secret."""
    low = name.lower()
    if "public" in low or low.endswith("pubkey"):
        return False
    return low.endswith(("key", "password", "passwd", "pass", "secret", "psk", "token"))


# A value that names a mode, not a secret: WireGuard's `private_key='generate'`
# has the unit draw the key on first boot.
_NOT_A_SECRET = frozenset({"generate"})


def _is_a_literal(value: str) -> bool:
    """Not a variable, a command substitution or a mode: nothing to hide, and
    something to understand in the dry run."""
    bare = value.strip("\"'")
    if bare.lower() in _NOT_A_SECRET:
        return False
    return not (bare.startswith("$") or "$(" in bare or "`" in bare)


def _is_kms_reference(value: str) -> bool:
    """A value that is exactly one key service reference. It names a key and
    holds none — the identifier and the purpose are no secret — so it stays
    visible in every dry run; the value is resolved at apply time and is
    never in a script that is shown (`profile.plan`, "Per-device keys from
    the fleet key service")."""
    return KMS_REFERENCE_RE.fullmatch(value.strip("\"'")) is not None


def without_root_password(script: str) -> str:
    """``script`` the way it may be shown: the line that sets the root
    password keeps its shape and loses the password. Base64 is not a
    disguise — until 2026-12-11 the dry run printed it three times over."""
    return _ROOT_PASSWORD_LINE.sub(_WITHHELD, script)


def without_fleet_secrets(script: str) -> str:
    """``script`` with the fleet salt of a v1 derivation line replaced by a
    marker.

    The salt is written inside a command substitution assigned to ``_pw`` —
    a name that says nothing — so :func:`without_named_secrets` walks past
    it, and every dry run printed it (until 2026-12-25): the one secret in a
    plan that every unit depends on. Read by shape
    (:data:`profile.plan.FLEET_SALT_IN_SCRIPT`), so it holds wherever the
    line is shown. What runs on the unit is not touched by this.
    """
    return FLEET_SALT_IN_SCRIPT.sub(lambda m: m.group("head") + FLEET_SALT_REDACTED, script)


def without_named_secrets(script: str) -> str:
    """``script`` without the secrets written under a name that says so — a
    best effort, for display only.

    Redacted: a uci option whose name ends in key, password, secret, psk or
    token (`network.wg0.private_key`, `wireless.guest.key`); a literal
    assigned to such a name, as an ini line, a yaml line or an env line; and
    the fleet salt of a v1 derivation line (:func:`without_fleet_secrets`).
    Not recognised: a secret passed as a bare argument (`echo`, `curl -u`), or
    written under a name that says nothing. Until 2026-12-11
    `configure --dry-run` printed a WireGuard private key. What runs on the
    unit is never touched by this. The root password has its own line and
    its own rule (:func:`without_secrets`).
    """
    def hide(match: re.Match) -> str:
        value = match.group("value")
        if (
            not _names_a_secret(match.group("name"))
            or not _is_a_literal(value)
            or _is_kms_reference(value)
        ):
            return match.group(0)
        quote = value[0] if value[:1] in ("'", '"') else ""
        return match.group("head") + quote + _REDACTED + quote

    by_name = "\n".join(_NAMED_LITERAL.sub(hide, _UCI_SET.sub(hide, line)) for line in script.split("\n"))
    return without_fleet_secrets(by_name)


def without_secrets(script: str) -> str:
    """``script`` the way it may be shown: no root password, and nothing
    :func:`without_named_secrets` hides."""
    return without_named_secrets(without_root_password(script))


def names_a_secret(script: str) -> bool:
    """Whether ``script`` carries a secret an operator chose, written under a
    name that says so — or the fleet salt in a v1 derivation line. A hash over
    such a script — the ASU cache key is one — can be checked against
    guesses, so it is not shown for a script like this. The root password is
    not counted: a literal one is dealt with where the password is known, and
    one drawn at random is no guess of anyone's."""
    return without_named_secrets(script) != script


def _apk_swap_branch(packages: list[str], remove: list[str]) -> str:
    """apk branch of a package swap (install `packages`, drop `remove`).

    `apk add` runs FIRST so an offline device keeps its working package.
    The removal is attempted only when the real `apk add` failure names a
    package we were told to remove AND is a conflict: ``conflicts`` /
    ``breaks`` between packages, or ``trying to overwrite`` (an apk v3
    file conflict, which `--simulate` does not report). Verified on a
    25.12.6 ws-ap3915i: wpad-basic -> wpad-mbedtls is the first kind,
    kmod-ath10k-ct -> kmod-ath10k the second. Every other failure
    (offline, unknown package) is re-printed and fails the script.
    """
    pkgs = " ".join(packages)
    rm = " ".join(remove)
    show = "printf '%s\\n' \"$_cw_out\""
    hit = f'for _cw_r in {rm}; do case "$_cw_out" in *"$_cw_r"*) _cw_hit=1;; esac; done'
    swap = f'[ -n "$_cw_hit" ] && apk del {rm} && apk add {pkgs}'
    return (
        f"{{ _cw_out=$(apk add {pkgs} 2>&1) && {show}"
        f" || {{ _cw_out=$(apk update 2>&1 && apk add {pkgs} 2>&1) && {show}; }}"
        f" || {{ _cw_hit=; {hit};"
        " case \"$_cw_out\" in *conflicts*|*breaks*|*\"trying to overwrite\"*)"
        f" {swap};;"
        " *) printf '%s\\n' \"$_cw_out\" >&2; false;; esac; }; }"
    )


def opkg_install_script(packages: list[str], remove: list[str] | None = None) -> str:
    """Shell script to install packages — apk on OpenWrt >= 25.x, opkg older.

    Mirrors the 2.x executor's EnsurePackage semantics (#421 lineage,
    a11bfd6): the apk branch self-heals a missing index (a fresh 25.x
    boot may lack the adb index until `apk update`) and the opkg branch
    short-circuits when every package is already installed so an
    offline device stays usable (AGENTS.md package rules).

    A swap (install + remove) on apk cannot add first and succeed: apk
    refuses to select packages that conflict with installed ones
    (wpad-basic-mbedtls -> wpad-mbedtls on 25.12.6). See
    `_apk_swap_branch` for how the removal is gated."""
    if remove:
        remove_sfx = (
            f"if command -v apk >/dev/null; then apk del {' '.join(remove)} 2>/dev/null || true; "
            f"else opkg remove {' '.join(remove)} 2>/dev/null || true; fi"
        )
    else:
        remove_sfx = ""
    if packages:
        pkgs = " ".join(packages)
        installed_checks = " && ".join(
            f'[ -n "$(opkg list-installed {p} 2>/dev/null)" ]' for p in packages
        )
        if remove:
            install = (
                f"if command -v apk >/dev/null 2>&1; then {_apk_swap_branch(packages, remove)}; "
                f"else {installed_checks} || {{ opkg update && opkg install {pkgs}; }}; fi"
            )
        else:
            install = (
                f"if command -v apk >/dev/null 2>&1; then apk add {pkgs} || {{ apk update && apk add {pkgs}; }}; "
                f"else {installed_checks} || {{ opkg update && opkg install {pkgs}; }}; fi"
            )
    else:
        install = ""
    parts = [p for p in (install, remove_sfx) if p]
    return " && ".join(parts) if parts else "true"


def print_plan(plan: ProfilePlan) -> None:
    """Human-readable plan summary."""
    print(f"Profile plan (mode={plan.mode})")
    print(f"  ASU packages ({len(plan.all_packages())}): {', '.join(plan.all_packages()) or '(none)'}")
    remove = plan.all_packages_remove()
    if remove:
        print(f"  opkg remove: {', '.join(remove)}")
    script = plan.asu_defaults_script()
    print(f"  ASU defaults script: {len(script.splitlines()) if script else 0} lines")
    print()
    for i, step in enumerate(plan.steps, 1):
        line = f"  {i}. [{step.kind.value}] {step.label}"
        if step.skipped_reason:
            line += f" — SKIPPED ({step.skipped_reason})"
        print(line)
        if step.opkg_packages and step.kind != StepKind.OPKG_BATCH:
            print(f"       opkg: {', '.join(step.opkg_packages)}")
        if step.firstboot_script and step.include_in_asu:
            n = len(step.firstboot_script.splitlines())
            print(f"       firstboot: {n} lines")
        if step.configure_script and step.include_in_post_install:
            preview = without_secrets(step.configure_script).replace("\n", " ")[:120]
            print(f"       ssh: {preview}{'...' if len(step.configure_script) > 120 else ''}")
        if step.wifi_detect_band:
            print(f"       wifi: detect {step.wifi_detect_band} → {step.wifi_role}")
        if step.kms_references and step.include_in_post_install:
            # The references, as written: what they name is fetched by
            # `conwrt configure` when it applies this step, and shown nowhere.
            print(f"       kms: {', '.join(step.kms_references)} (resolved at apply time)")


def ssh_steps_preview(plan: ProfilePlan) -> list[str]:
    """Ordered SSH command previews for dry-run."""
    lines: list[str] = []
    for step in plan.steps:
        if step.skipped_reason:
            lines.append(f"# SKIP {step.label}: {step.skipped_reason}")
            continue
        if not step.include_in_post_install:
            continue
        if step.kind == StepKind.OPKG_BATCH and step.opkg_packages:
            lines.append(opkg_install_script(step.opkg_packages, step.opkg_remove))
        elif step.opkg_packages and step.kind == StepKind.USE_CASE:
            lines.append(f"# {step.label}: opkg install " + " ".join(step.opkg_packages))
        if step.configure_script:
            lines.append(f"# {step.label}")
            for ln in step.configure_script.strip().splitlines():
                if ln.strip() and not ln.strip().startswith("#"):
                    lines.append(without_secrets(ln.strip()))
        if step.wifi_detect_band:
            lines.append(f"# {step.label}: detect radio for {step.wifi_detect_band}")
        if step.kms_references and step.include_in_post_install:
            lines.append(f"# {step.label}: key service reference(s), resolved at apply time:")
            lines.extend(f"#   {reference}" for reference in step.kms_references)
    return lines
