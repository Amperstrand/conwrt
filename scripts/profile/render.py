"""Render ProfilePlan for display, ASU, or SSH."""
from __future__ import annotations

import re

from profile.plan import ProfilePlan, StepKind

_ROOT_PASSWORD_LINE = re.compile(r"^[^\n]*\|\s*passwd root\s*$", re.M)
_WITHHELD = "printf '(root password withheld)' | passwd root"


def without_root_password(script: str) -> str:
    """``script`` the way it may be shown: the line that sets the root
    password keeps its shape and loses the password. Base64 is not a
    disguise — until 2026-12-11 the dry run printed it three times over."""
    return _ROOT_PASSWORD_LINE.sub(_WITHHELD, script)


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
            preview = without_root_password(step.configure_script).replace("\n", " ")[:120]
            print(f"       ssh: {preview}{'...' if len(step.configure_script) > 120 else ''}")
        if step.wifi_detect_band:
            print(f"       wifi: detect {step.wifi_detect_band} → {step.wifi_role}")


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
                    lines.append(without_root_password(ln.strip()))
        if step.wifi_detect_band:
            lines.append(f"# {step.label}: detect radio for {step.wifi_detect_band}")
    return lines
