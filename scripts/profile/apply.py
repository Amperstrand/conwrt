"""Apply a ProfilePlan to a running router via SSH.

DEPRECATED transport for flows the Rust successor covers (parity-matrix
§6, retirement queue #4, 2026-10-22): `conwrt apply --execute`
(russh-based: TOFU trust store, fingerprint-confirmed identity,
board/model gate) is the operator default for sqm (proven in the QEMU
oracle suite, tests/integration/test_rust_apply_sqm.py) and now also
exposes ssh-hardening, adguard, rescue-watchdog, and wireguard-client
(per-profile parity evidence in matrix §4; ring-2 QEMU apply for
wireguard/tether). This SSH transport remains for the flows
`conwrt apply` does not cover yet (ubus transport, the remaining
use-case profiles); it retires per the matrix as each flow's Rust
proof lands. No paramiko is involved — this is the subprocess-ssh path.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.request
import urllib.error
from typing import Callable, NamedTuple, Optional

from profile.plan import KMS_REFERENCE_PREFIX, ProfilePlan, ProfileStep, StepKind, kms_references
from profile.ops import render_shell, render_ubus
from profile.render import opkg_install_script
from profile.wifi import band_to_uci, wifi_ap_uci_lines, wifi_detect_radio_shell, wifi_sta_uci_lines
from ssh_utils import ssh_cmd, scp_cmd


LogFn = Callable[[str], None]


class SecretResolution(NamedTuple):
    """What a secret resolver answers about a script that is about to be sent
    (`apply_plan(resolve_secret=...)`).

    ``text`` is the script with every key service reference replaced by its
    value, and ``secrets`` the values written into it — so nothing logged of
    the run may still carry one. ``error`` is one line, with no value in it,
    when the script must not be sent at all: then ``text`` is the script as
    it was given and ``secrets`` is empty. The resolver is the only place a
    value exists (``conwrt.kms.ReferenceResolver``); the applier never raises
    across this boundary and keeps no value after the run ends.
    """

    text: str
    secrets: tuple[str, ...] = ()
    error: str = ""

    def __repr__(self) -> str:
        """Without a value: ``text`` holds them whenever ``secrets`` does,
        so both are withheld together. Nothing logs a resolution today;
        this is so that nothing that starts to can print one."""
        if self.secrets:
            return (
                f"SecretResolution(text='<script with {len(self.secrets)} key service value(s)>', "
                f"secrets=<{len(self.secrets)} value(s)>, error={self.error!r})"
            )
        return f"SecretResolution(text={self.text!r}, secrets=(), error={self.error!r})"


SecretResolver = Callable[[str], SecretResolution]


# Which package manager the unit has: apk on OpenWrt 25.12, opkg before it.
# Each is detected only by its own successful `command -v`, and the trailing
# `true` keeps a lookup miss out of the exit status (#1028).
_PKG_MANAGER_PROBE = (
    "command -v apk >/dev/null 2>&1 && echo apk; "
    "command -v opkg >/dev/null 2>&1 && echo opkg; true"
)


def _detect_package_manager(ip: str, ssh_key: str) -> str:
    """`apk`, `opkg`, or '' when neither is on the PATH or the unit did not answer."""
    try:
        r = subprocess.run(
            ssh_cmd(ip, _PKG_MANAGER_PROBE, key=ssh_key or None, connect_timeout=10),
            capture_output=True, text=True, timeout=15, check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return ""
    if r.returncode != 0:
        return ""
    found = r.stdout.split()
    if "apk" in found:  # first, like opkg_install_script
        return "apk"
    if "opkg" in found:
        return "opkg"
    return ""


def _check_missing_packages(
    ip: str, ssh_key: str, log: LogFn, packages: list[str],
    remove: list[str] | None = None, manager: str = "",
) -> tuple[list[str], list[str]] | None:
    """What the package phase still has to do: (missing, installed to remove).

    Returns None when that cannot be told — no known package manager on the
    unit, no answer, or an apk probe that exited with other than 0/1. None
    is not "missing": on a 25.12 (apk) unit `opkg list-installed` exits 127,
    every baked package was reported missing, and an offline run then waited
    60 s and warned "Package install failed" (#1028).

    opkg keeps its historical answer: a completed `opkg list-installed`
    that still fails means everything is missing — the install script
    re-checks each package and self-heals that case.
    """
    remove = remove or []
    if not packages and not remove:
        return [], []
    named = packages + [p for p in remove if p not in packages]
    if manager == "apk":
        # `apk info -e <pkg>` exits 0 for an installed package and 1 for one
        # that is not; any other status is apk failing, not an answer.
        command = f'for p in {" ".join(named)}; do apk info -e "$p" >/dev/null 2>&1; echo "$p=$?"; done'
        timeout = 30
    elif manager == "opkg":
        command = "opkg list-installed 2>/dev/null"
        timeout = 15
    else:
        log("  ⚠ no package manager on the unit (neither apk nor opkg) — cannot check installed packages")
        return None
    try:
        r = subprocess.run(
            ssh_cmd(ip, command, key=ssh_key or None, connect_timeout=10),
            capture_output=True, text=True, timeout=timeout, check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        r = None
    # 255 is ssh's own failure status: no session, so no answer from anyone.
    if r is None or r.returncode == 255:
        log("  ⚠ no answer from the unit — cannot check installed packages")
        return None
    if manager == "opkg":
        if r.returncode != 0:
            return list(packages), list(remove)
        installed = set(line.split()[0] for line in r.stdout.splitlines() if line.strip())
        return [p for p in packages if p not in installed], [p for p in remove if p in installed]
    status: dict[str, int] = {}
    if r.returncode == 0:
        for line in r.stdout.splitlines():
            name, _, code = line.strip().rpartition("=")
            if code.isdigit():
                status[name] = int(code)
    for name in named:
        if status.get(name) not in (0, 1):
            log(f"  ⚠ apk did not answer for {name} — cannot check installed packages")
            return None
    return [p for p in packages if status[p] == 1], [p for p in remove if status[p] == 0]


def _wait_for_internet(ip: str, ssh_key: str, log: LogFn, timeout: int = 60) -> bool:
    start = time.time()
    log("  waiting for internet connectivity...")
    # BusyBox wget over TCP: ICMP is not forwarded by QEMU slirp (user-mode
    # NAT), so a ping probe would be a permanent false negative on VM targets.
    probe = "wget -q -T 5 -O /dev/null http://downloads.openwrt.org/"
    while time.time() - start < timeout:
        try:
            r = subprocess.run(
                ssh_cmd(ip, probe, key=ssh_key or None, connect_timeout=5),
                capture_output=True, text=True, timeout=10, check=False,
            )
        except (subprocess.TimeoutExpired, OSError):
            pass
        else:
            if r.returncode == 0:
                elapsed = int(time.time() - start)
                log(f"  ✓ internet reachable ({elapsed}s)")
                return True
        time.sleep(5)
    return False


def _run_ssh(
    ip: str,
    command: str,
    ssh_key: str,
    log: LogFn,
    timeout: int = 60,
    secrets: tuple[str, ...] = (),
) -> bool:
    if secrets:
        # The script carries a resolved key service value: it goes on stdin.
        # On the ssh command line it would sit in this host's process table
        # (and on the unit's) for as long as the session lasts. `sh -s` reads
        # the same words the shell would have parsed from the argument.
        r = subprocess.run(
            ssh_cmd(ip, "sh -s", key=ssh_key or None, connect_timeout=10),
            input=command + "\n", capture_output=True, text=True,
            timeout=timeout, check=False,
        )
    else:
        r = subprocess.run(
            ssh_cmd(ip, command, key=ssh_key or None, connect_timeout=10),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    if r.returncode != 0:
        if r.stderr:
            log(f"    stderr: {_without_secrets(r.stderr.strip(), secrets)[:200]}")
        return False
    return True


def _without_secrets(text: str, secrets: tuple[str, ...]) -> str:
    """*text* without any of *secrets*: what is logged of a unit's answer to
    a script that carried one. A tool on the unit may name its input in an
    error message, and that message reaches the log."""
    for secret in secrets:
        if secret:
            text = text.replace(secret, "<redacted>")
    return text


# Scripts containing heredocs, control structures, or line continuations
# cannot be joined with " && " — the result is an ash syntax error on the router.
_HEREDOC_RE = re.compile(r"<<")
# Line-contained control flow (for/if/... on a single line, `;`-separated
# fallbacks) must NOT run under `set -e` — a failing command substitution in
# an assignment aborts the script even when a trailing `; if...fi` fallback
# was designed to absorb it. Such scripts are joined with " && " over stdin,
# which reproduces the member-level fail-fast of the original chain exactly.
_CONTROL_FLOW_RE = re.compile(
    r"^\s*(case|for|while|until|if|function)\b|\\$", re.MULTILINE
)
# Multi-line control-flow BLOCKS (a line opening one — ending in
# `then`/`do`/`in` — or a structural continuation line — `else`/`fi`/
# `done`/`esac`) can never survive that join: it splices `then &&`
# between their lines into an ash syntax error. These scripts are
# authored for verbatim `sh` execution (uci-defaults / first-boot
# semantics), so they are transported verbatim like heredoc payloads,
# under `set -e` for failure propagation (their failing-test AND-list
# fallback idioms are POSIX-exempt from set -e; see the branch body).
# Found by the all-preset transport sweep
# (tests/test_use_case_transport_sweep.py): tether-android,
# tether-ios, and maas-portable-lab shipped this way.
_MULTI_LINE_BLOCK_RE = re.compile(
    r"(\bthen|\bdo|\bin)\s*$|^\s*(else|fi|done|esac)\b",
    re.MULTILINE,
)


def _shell_lines_without_comments(script: str) -> list[str]:
    """Non-blank, non-comment lines — only safe for &&-chained one-liners."""
    return [ln for ln in script.strip().splitlines()
            if ln.strip() and not ln.strip().startswith("#")]


def _run_step_script(
    ip: str,
    script: str,
    ssh_key: str,
    log: LogFn,
    timeout: int = 300,
    secrets: tuple[str, ...] = (),
) -> bool:
    if _HEREDOC_RE.search(script):
        # Heredoc payloads carry file content (keys, certs) where '#' lines
        # and blank lines are DATA — must be transported verbatim. VPN steps
        # run several settle loops through one exec: allow generous time.
        payload = "set -e\n" + script.strip() + "\n"
        timeout = max(timeout, 600)
    elif _CONTROL_FLOW_RE.search(script):
        if _MULTI_LINE_BLOCK_RE.search(script):
            # heredoc parity: `set -e` + verbatim. These payloads are
            # set -e-safe — the failing-test-AND-list idioms they use
            # (`[ -e ... ] && x && break`) are exempt from set -e by
            # POSIX (a failure before the last command of an AND-OR
            # list never triggers exit; verified in dash), and the
            # tether payload is proven under set -e by the ring-2 VM
            # test, whose Rust render has always prefixed it. maas
            # ships its own `set -e`. Closes #495.
            payload = "set -e\n" + script.strip() + "\n"
        else:
            lines = _shell_lines_without_comments(script)
            payload = " && ".join(lines) + "\n"
    else:
        chain = " && ".join(_shell_lines_without_comments(script))
        return _run_ssh(ip, chain, ssh_key, log, timeout=timeout, secrets=secrets)
    r = subprocess.run(
        ssh_cmd(ip, "sh -s", key=ssh_key or None, connect_timeout=10),
        input=payload, capture_output=True, text=True,
        timeout=timeout, check=False,
    )
    if r.returncode != 0:
        if r.stderr:
            log(f"    stderr: {_without_secrets(r.stderr.strip(), secrets)[:200]}")
        return False
    return True


def _scp_fallback(
    ip: str, packages: list[str], ssh_key: str, log: LogFn, manager: str, why: str,
) -> bool:
    """The SCP fallback once the online install did not happen (`why`).

    It downloads .ipk files and runs `opkg install`, so it cannot work on an
    apk unit (25.12 serves a packages.adb index): skipped there in one line
    instead of a round of downloads that end in "opkg: not found" (#1028).
    """
    if manager == "apk":
        log(f"  ⚠ apk: {why} — the SCP fallback is opkg-only and is not tried")
        return False
    log(f"  ⚠ opkg: {why} — trying SCP fallback...")
    return _scp_install_packages(ip, packages, ssh_key, log)


def _scp_install_packages(
    ip: str,
    packages: list[str],
    ssh_key: str,
    log: LogFn,
) -> bool:
    r = subprocess.run(
        ssh_cmd(ip, "cat /etc/openwrt_release", key=ssh_key or None, connect_timeout=10),
        capture_output=True, text=True, timeout=15, check=False,
    )
    if r.returncode != 0:
        log("  ⚠ scp fallback: cannot read /etc/openwrt_release from device")
        return False

    release_info: dict[str, str] = {}
    for line in r.stdout.strip().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            release_info[k.strip()] = v.strip().strip("'\"")

    release = release_info.get("DISTRIB_RELEASE", "")
    arch = release_info.get("DISTRIB_ARCH", "")
    if not release or not arch:
        log("  ⚠ scp fallback: missing DISTRIB_RELEASE or DISTRIB_ARCH")
        return False

    log(f"  scp fallback: OpenWrt {release}, arch={arch}")

    pkgs_base = f"https://downloads.openwrt.org/releases/{release}/packages/{arch}/packages"
    tmpdir = tempfile.mkdtemp(prefix="conwrt-scp-")
    try:
        log("  scp fallback: downloading package index...")
        index_data = _download_package_index(pkgs_base, log)
        if index_data is None:
            return False

        pkg_to_filename = _parse_package_filenames(index_data)

        local_paths: list[str] = []
        for pkg in packages:
            filename = pkg_to_filename.get(pkg)
            if not filename:
                log(f"  ⚠ scp fallback: {pkg} not found in package index")
                continue
            local_path = os.path.join(tmpdir, os.path.basename(filename))
            url = f"{pkgs_base}/{filename}"
            log(f"  scp fallback: downloading {pkg}...")
            try:
                urllib.request.urlretrieve(url, local_path)
                local_paths.append(local_path)
            except (urllib.error.URLError, OSError) as e:
                log(f"  ⚠ scp fallback: download failed for {pkg}: {e}")

        if not local_paths:
            log("  ⚠ scp fallback: no packages could be downloaded")
            return False

        log(f"  scp fallback: transferring {len(local_paths)} package(s) to device...")
        for path in local_paths:
            # ssh_utils.scp_cmd resolves CONWRT_SSH_PORT (set by
            # `configure --port`): the raw scp here always tried port 22
            # while the SSH probes used the forwarded port — package
            # transfer failed on every nonstandard-port target
            # (Codex P2 on #186).
            scp_args = scp_cmd(ip, path, "/tmp/", key=ssh_key or None)
            sr = subprocess.run(scp_args, capture_output=True, text=True, timeout=30, check=False)
            if sr.returncode != 0:
                log(f"  ⚠ scp fallback: transfer failed: {sr.stderr.strip()[:200]}")
                return False

        basenames = [os.path.basename(p) for p in local_paths]
        install_targets = " ".join(f"/tmp/{n}" for n in basenames)
        log(f"  scp fallback: installing {len(local_paths)} package(s) on device...")
        return _run_ssh(ip, f"opkg install {install_targets}", ssh_key, log, timeout=300)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _download_package_index(base_url: str, log: LogFn) -> str | None:
    for suffix in ("Packages.gz", "Packages"):
        url = f"{base_url}/{suffix}"
        try:
            req = urllib.request.urlopen(url, timeout=30)
            raw = req.read()
            if suffix.endswith(".gz"):
                import gzip
                raw = gzip.decompress(raw)
            return raw.decode("utf-8", errors="replace")
        except (urllib.error.URLError, OSError):
            continue
    log("  ⚠ scp fallback: cannot download package index (tried Packages.gz and Packages)")
    return None


def _parse_package_filenames(index_data: str) -> dict[str, str]:
    result: dict[str, str] = {}
    current_pkg = ""
    for line in index_data.splitlines():
        if line.startswith("Package: "):
            current_pkg = line.split(":", 1)[1].strip()
        elif line.startswith("Filename: ") and current_pkg:
            result[current_pkg] = line.split(":", 1)[1].strip()
            current_pkg = ""
    return result


# Steps this applier sends nothing of: a later phase of the caller applies
# them (`conwrt/postflash.py`: the LAN address, the ssh key), or they name
# packages. A key service reference in one would not be resolved here.
_NOT_SENT_HERE = (StepKind.LAN_IP, StepKind.LAN_IP_MAC_HASH, StepKind.SSH_KEY,
                  StepKind.OPKG_BATCH)

# How the run ends when a step that carried a key service key did not take
# on the unit: a unit meant to carry it must not read as configured.
_KEY_STEP_FAILED = ("carries a key service key and did not take on the unit — a unit meant "
                    "to carry it must not read as configured")


def _is_applied(step: ProfileStep) -> bool:
    """Whether this run sends something of *step*."""
    return not step.skipped_reason and step.include_in_post_install


def _key_text(step: ProfileStep) -> str:
    """The text of *step* that may carry a key service reference and that
    this applier resolves: what it sends the unit — the key of a Wi-Fi
    step, or its script. ``""`` for a step it sends nothing of."""
    if step.kind in (StepKind.WIFI_STA, StepKind.WIFI_AP):
        key = step.wifi_params.get("key")
        return key if isinstance(key, str) else ""
    if step.kind in _NOT_SENT_HERE:
        return ""
    return render_shell(step.ops) if step.ops else step.configure_script


def _carries_reference(plan: ProfilePlan) -> bool:
    """Whether a step this run sends something of names a key of the key
    service — by the plan's record, or by the text itself."""
    return any(
        step.kms_references or KMS_REFERENCE_PREFIX in _key_text(step)
        for step in plan.steps if _is_applied(step)
    )


def _resolve_references(
    plan: ProfilePlan,
    resolve_secret: SecretResolver,
    log: LogFn,
) -> Optional[list[Optional[SecretResolution]]]:
    """Every key service reference of *plan* resolved, before anything is
    sent: one entry per step of the plan — the resolution of what the step
    sends, ``None`` where it carries none — or ``None`` when one was not
    resolved, said in one line.

    Each step is handed to the resolver exactly as it will later be sent,
    so what goes to the unit is what was resolved here and nothing is
    asked for twice (the resolver answers once per distinct reference).
    The unit is touched only when every reference resolved: a service
    that is down, refuses or is not configured leaves it as it was, not
    half-configured. A reference the plan records on a step but that is
    not in the text this run sends is refused too — the step would read
    as configured with its key never placed.
    """
    resolved: list[Optional[SecretResolution]] = []
    for step in plan.steps:
        if not _is_applied(step):
            resolved.append(None)
            continue
        text = _key_text(step)
        found = kms_references(text)
        stray = [reference for reference in step.kms_references if reference not in found]
        if stray:
            log(f"  ✗ apply refused: {step.label} carries {', '.join(stray)} outside the text "
                "this run would send it in — nothing was sent")
            return None
        if not found and KMS_REFERENCE_PREFIX not in text:
            resolved.append(None)
            continue
        resolution = resolve_secret(text)
        if resolution.error:
            log(f"  ✗ apply refused: {step.label}: {resolution.error} — nothing was sent")
            return None
        resolved.append(resolution)
    return resolved


def _with_values(
    script: str, resolution: Optional[SecretResolution],
) -> tuple[str, tuple[str, ...]]:
    """What is sent for *script*: itself, or — where its key service
    references were resolved before anything was sent — the resolved text
    and the values written into it."""
    if resolution is None:
        return script, ()
    return resolution.text, resolution.secrets


def _carries_key(step: ProfileStep, resolution: Optional[SecretResolution]) -> bool:
    """Whether what was sent for *step* carried a key service value."""
    return bool(step.kms_references) or (resolution is not None and bool(resolution.secrets))


def _apply_wifi_step(
    ip: str,
    step: ProfileStep,
    ssh_key: str,
    log: LogFn,
    reload_wifi: bool,
    key_resolution: Optional[SecretResolution] = None,
) -> bool:
    detect = wifi_detect_radio_shell(step.wifi_detect_band)
    r = subprocess.run(
        ssh_cmd(ip, detect, key=ssh_key or None, connect_timeout=10),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    radio = r.stdout.strip()
    if not radio:
        log(f"  ⚠ {step.label}: no radio for band '{step.wifi_detect_band}'")
        return False

    p = step.wifi_params
    # The key as resolved before anything was sent (`_resolve_references`)
    # where it named the key service; as written otherwise.
    key, secrets = _with_values(p.get("key", ""), key_resolution)
    if step.wifi_role == "sta":
        cmds = wifi_sta_uci_lines(
            radio, p["ssid"], p["encryption"], key, p.get("network", "wwan"),
            country_code=p.get("country_code", "DE"),
        )
    else:
        cmds = wifi_ap_uci_lines(
            radio, p["ssid"], p["encryption"], key,
            p.get("channel", "auto"), p.get("network", "lan"),
            country_code=p.get("country_code", "DE"),
        )
    if reload_wifi:
        cmds += ["uci commit wireless", "wifi reload"]
    else:
        cmds += ["uci commit wireless"]
    chain = " && ".join(cmds)
    ok = _run_ssh(ip, chain, ssh_key, log, secrets=secrets)
    if ok:
        log(f"  ✓ {step.label}: configured on {radio}")
    else:
        log(f"  ⚠ {step.label}: failed")
    return ok


def apply_plan(
    plan: ProfilePlan,
    ip: str,
    ssh_key: str = "",
    dry_run: bool = False,
    log: Optional[LogFn] = None,
    resolve_secret: Optional[SecretResolver] = None,
) -> str:
    """Apply plan steps over SSH. Returns final IP (may change after LAN step).

    A step that carries a key service reference (`secret://kms/<id>/<purpose>`)
    gets its value from ``resolve_secret`` (``conwrt.kms.ReferenceResolver``)
    — all of them BEFORE anything is sent: the endpoint is read (not
    dialled), then every reference of the plan is resolved, once per
    distinct reference; the values are held in memory for the run and
    dropped at its end. A run that cannot resolve one sends nothing and
    answers ``""`` — the unit is left as it was, not half-configured. A
    step that carried a key and then failed on the unit fails the run too,
    by its name. A step without one that fails there is reported as
    before: logged, and the run goes on (a use case step fails the run).
    A dry run prints the plan with the references in place and asks
    nothing.
    """
    from profile.render import print_plan, ssh_steps_preview

    _log = log or (lambda _m: None)

    if dry_run:
        _log("DRY RUN — no changes will be made to the router")
        print_plan(plan)
        print()
        print("SSH commands that would run:")
        for line in ssh_steps_preview(plan):
            print(f"  {line}")
        return ip

    try:
        resolved: list[Optional[SecretResolution]] = [None] * len(plan.steps)
        if _carries_reference(plan):
            # Before anything is sent: this run can apply every step it
            # holds, or it touches nothing. First that a client is
            # installed at all; then, from configuration alone, that its
            # endpoint is there; then that the service answers for every
            # reference. Inside the try: a value fetched for a reference
            # that resolved before one that did not is dropped too.
            if resolve_secret is None:
                _log("  ✗ apply refused: the plan carries a key service reference "
                     f"({KMS_REFERENCE_PREFIX}<id>/<purpose>) and no key service client is installed "
                     "here — `conwrt configure` on the host resolves it; nothing was sent")
                return ""
            check = getattr(resolve_secret, "check", None)
            problem = check() if check is not None else ""
            if problem:
                _log(f"  ✗ apply refused: {problem} — nothing was sent")
                return ""
            step_resolutions = _resolve_references(plan, resolve_secret, _log)
            if step_resolutions is None:
                return ""
            resolved = step_resolutions
        return _apply_over_ssh(plan, ip, ssh_key, _log, resolved)
    finally:
        # However the run ended, no value this run fetched outlives it.
        forget = getattr(resolve_secret, "forget", None)
        if forget is not None:
            forget()


def _apply_over_ssh(
    plan: ProfilePlan,
    ip: str,
    ssh_key: str,
    _log: LogFn,
    resolved: list[Optional[SecretResolution]],
) -> str:
    """The phases of a real run (`apply_plan`). *resolved*, one entry per
    step of the plan, is what each step's key service references became
    before anything was sent (`_resolve_references`): what a step sends is
    read from it, and nothing is resolved here."""
    # Collect opkg packages from use cases (installed after WAN is up)
    opkg_pkgs: list[str] = []
    opkg_remove: list[str] = []
    for step in plan.steps:
        if step.kind == StepKind.USE_CASE and step.opkg_packages:
            for p in step.opkg_packages:
                if p not in opkg_pkgs:
                    opkg_pkgs.append(p)
            for r in step.opkg_remove:
                if r not in opkg_remove:
                    opkg_remove.append(r)

    # Steps deferred to later phases
    _deferred = (StepKind.USE_CASE, StepKind.OPKG_BATCH,
                 StepKind.LAN_IP, StepKind.LAN_IP_MAC_HASH, StepKind.SSH_KEY)

    # Phase 1: Infrastructure — hostname, password, WAN SSH, WWAN, WiFi
    wifi_steps = [s for s in plan.steps if s.kind in (StepKind.WIFI_STA, StepKind.WIFI_AP)]
    last_wifi_idx = len(wifi_steps) - 1
    wifi_i = 0

    for index, step in enumerate(plan.steps):
        if step.skipped_reason or not step.include_in_post_install:
            continue
        if step.kind in _deferred:
            continue

        if step.kind in (StepKind.WIFI_STA, StepKind.WIFI_AP):
            reload = wifi_i >= last_wifi_idx
            wifi_i += 1
            ok = _apply_wifi_step(ip, step, ssh_key, _log, reload_wifi=reload,
                                  key_resolution=resolved[index])
            if not ok and _carries_key(step, resolved[index]):
                # It was meant to put a key on the unit and did not: the
                # run is a failure, here, and nothing after it is applied.
                _log(f"  ✗ apply failed: {step.label} {_KEY_STEP_FAILED}")
                return ""
            if not ok and step.kind == StepKind.WIFI_STA:
                _log("  ⚠ WiFi STA failed — device has no WAN uplink. Aborting apply.")
                return ip
            continue

        script = render_shell(step.ops) if step.ops else step.configure_script
        if script:
            _log(f"  {step.label}...")
            to_send = _with_values(script, resolved[index])
            if _run_step_script(ip, to_send[0], ssh_key, _log, secrets=to_send[1]):
                _log(f"  ✓ {step.label}")
            elif _carries_key(step, resolved[index]):
                _log(f"  ✗ apply failed: {step.label} {_KEY_STEP_FAILED}")
                return ""

    # Phase 2: Install packages (after WWAN_SETUP + WIFI_STA brought WAN up)
    packages_ok = True
    if opkg_pkgs or opkg_remove:
        manager = _detect_package_manager(ip, ssh_key)
        pending = _check_missing_packages(ip, ssh_key, _log, opkg_pkgs, opkg_remove, manager)
        if pending is not None:
            missing, to_remove = pending
            if not missing and not to_remove:
                done: list[str] = []
                if opkg_pkgs:
                    done.append(f"all {len(opkg_pkgs)} package(s) already installed")
                if opkg_remove:
                    done.append("nothing to remove")
                _log(f"  ✓ {', '.join(done)}")
            elif _wait_for_internet(ip, ssh_key, _log, timeout=60):
                _log(f"  {manager}: installing {len(missing)} package(s)...")
                script = opkg_install_script(missing, to_remove)
                if not _run_ssh(ip, script, ssh_key, _log, timeout=300):
                    packages_ok = _scp_fallback(ip, missing, ssh_key, _log, manager, "install failed")
            else:
                packages_ok = _scp_fallback(ip, missing, ssh_key, _log, manager, "no internet after 60s")

    if not packages_ok and opkg_pkgs:
        affected = [s.use_case_name for s in plan.steps
                    if s.kind == StepKind.USE_CASE and s.opkg_packages and s.include_in_post_install]
        if affected:
            _log(f"  ⚠ Package install failed — use cases may be broken: {', '.join(affected)}")

    # Phase 3: Use case configure scripts (packages now installed)
    failed_use_cases: list[str] = []
    for index, step in enumerate(plan.steps):
        if step.skipped_reason or not step.include_in_post_install:
            continue
        if step.kind != StepKind.USE_CASE:
            continue

        script = render_shell(step.ops) if step.ops else step.configure_script
        if script:
            _log(f"  use case '{step.use_case_name}': applying...")
            to_send = _with_values(script, resolved[index])
            if _run_step_script(ip, to_send[0], ssh_key, _log, secrets=to_send[1]):
                _log(f"  ✓ use case '{step.use_case_name}': applied")
            else:
                _log(f"  ⚠ use case '{step.use_case_name}': failed")
                failed_use_cases.append(step.use_case_name)
                if _carries_key(step, resolved[index]):
                    # As in phase 1: a key was meant for the unit and is
                    # not there — the run ends here, nothing after it.
                    _log(f"  ✗ apply failed: use case '{step.use_case_name}' {_KEY_STEP_FAILED}")
                    return ""

    if failed_use_cases:
        _log(f"  ✗ apply aborted: use case(s) failed: {', '.join(failed_use_cases)}")
        return ""

    return ip


def _apply_wifi_ubus(
    client: object,
    step: ProfileStep,
    log: LogFn,
) -> bool:
    """Configure WiFi via ubus: discover radio, then apply STA/AP settings.

    Two-phase flow:
    1. ``ubus call network.wireless status`` → find radio matching band
    2. ``uci.set`` / ``uci.delete`` / ``uci.commit`` via ubus RPC
    """
    from ubus_utils import UbusClient

    assert isinstance(client, UbusClient)
    uci_band = band_to_uci(step.wifi_detect_band)
    radio = client.find_radio_for_band(uci_band)
    if not radio:
        log(f"  ⚠ {step.label}: no radio for band '{step.wifi_detect_band}'")
        return False

    section = f"default_{radio}"
    p = step.wifi_params

    try:
        client.uci_set("wireless", radio, {"disabled": "0"})

        if step.wifi_role == "ap":
            channel = p.get("channel", "auto")
            if channel and channel != "auto":
                client.uci_set("wireless", radio, {"channel": channel})

        try:
            client.uci_delete("wireless", section, "disabled")
        except ValueError:
            pass

        values: dict[str, str] = {
            "device": radio,
            "mode": step.wifi_role,
            "ssid": p["ssid"],
            "encryption": p["encryption"],
        }
        if p.get("key"):
            values["key"] = p["key"]
        values["network"] = p.get("network", "lan" if step.wifi_role == "ap" else "wwan")

        client.uci_set("wireless", section, values)
        client.uci_commit("wireless")

        log(f"  ✓ {step.label}: configured on {radio}")
        return True
    except (OSError, ValueError) as e:
        log(f"  ⚠ {step.label}: {e}")
        return False


def apply_ubus(
    plan: ProfilePlan,
    ip: str,
    username: str = "root",
    password: str = "",
    dry_run: bool = False,
    log: Optional[LogFn] = None,
    skip_fallback: bool = True,
) -> str:
    """Apply plan steps via ubus HTTP instead of SSH.

    Sends typed ops as ubus RPC calls. ShellCommand ops (fallback=True)
    are skipped unless ``skip_fallback=False`` — the router must have
    the rpcd exec plugin for shell fallback to work.

    WiFi steps use two-phase ubus: discover radio via
    ``network.wireless status``, then apply UCI settings.
    """
    from ubus_utils import UbusClient

    _log = log or (lambda _m: None)

    if dry_run:
        _log("DRY RUN (ubus) — no changes will be made to the router")
        for step in plan.steps:
            if not step.ops or step.skipped_reason:
                continue
            calls = render_ubus(step.ops)
            if skip_fallback:
                calls = [c for c in calls if not c.params.get("fallback")]
            if calls:
                _log(f"  {step.label}: {len(calls)} ubus call(s)")
        return ip

    client = UbusClient(ip)
    client.login(username, password)
    _log("  ubus: authenticated")

    unresolved: list[str] = []
    for step in plan.steps:
        if step.skipped_reason:
            continue
        if not step.include_in_post_install:
            continue
        if step.kms_references:
            # One consumer path resolves a key service reference — the ssh
            # transport's (`_resolve_for_unit`). Here it would be written to
            # the unit as if it were the key, so the step is not sent.
            _log(f"  ✗ {step.label}: carries {', '.join(step.kms_references)}: a key service "
                 "reference is resolved by the ssh transport only (`conwrt configure "
                 "--transport ssh`) — not sent")
            unresolved.append(step.label)
            continue
        if not step.ops:
            continue

        if step.kind in (StepKind.WIFI_STA, StepKind.WIFI_AP):
            _apply_wifi_ubus(client, step, _log)
            continue

        if step.kind == StepKind.SSH_KEY:
            continue

        if step.opkg_packages:
            _log(f"  ⚠ {step.label}: package install skipped (requires SSH)")
            continue

        calls = render_ubus(step.ops)
        if skip_fallback:
            fallback_count = sum(1 for c in calls if c.params.get("fallback"))
            calls = [c for c in calls if not c.params.get("fallback")]
            if fallback_count:
                _log(f"  {step.label}: {fallback_count} shell command(s) skipped")

        if not calls:
            continue

        try:
            _log(f"  {step.label}: sending {len(calls)} ubus call(s)...")
            for call in calls:
                client.call(call.object_name, call.method, call.params)
            _log(f"  ✓ {step.label}")
        except (OSError, ValueError) as e:
            _log(f"  ⚠ {step.label}: {e}")

    if unresolved:
        _log(f"  ✗ apply failed: a key service reference was not resolved for: {', '.join(unresolved)}")
        return ""
    return ip


def verify_persistence(
    ip: str,
    ssh_key: str = "",
    expected_hostname: str = "",
    timeout: int = 180,
    log: Optional[LogFn] = None,
) -> bool:
    """Flush UBIFS cache, reboot, wait for SSH, and verify key settings survived.

    UBIFS overlay persistence: file writes sit in write-back cache and are lost
    on unclean power loss. ``uci commit`` persists because it does explicit
    fsync.  Regular file writes (authorized_keys, /etc/shadow) need ``sync;
    sync; reboot`` to flush.  NEVER use ``network restart`` to apply changes.

    Returns True if all checks pass, False otherwise.
    """
    _log = log or (lambda _m: None)
    _log("  Persistence: flushing UBIFS cache and rebooting...")

    _run_ssh(ip, "sync; sync; reboot", ssh_key, _log, timeout=15)

    _log("  Persistence: waiting for device to reboot...")
    start = time.time()
    back = False
    while time.time() - start < timeout:
        if time.time() - start < 15:
            time.sleep(5)
            continue
        try:
            r = subprocess.run(
                ssh_cmd(ip, "echo SSH_OK", key=ssh_key or None, connect_timeout=5),
                capture_output=True, text=True, timeout=10, check=False,
            )
            if "SSH_OK" in r.stdout:
                back = True
                break
        except (OSError, ConnectionError):
            pass
        time.sleep(5)

    if not back:
        _log(f"  ⚠ Persistence: device did not come back within {timeout}s")
        return False

    _log("  Persistence: device is back, verifying...")

    checks_cmd = (
        "echo hostname=$(uci get system.@system[0].hostname 2>/dev/null || echo ''); "
        "echo sshkey_lines=$(wc -l < /etc/dropbear/authorized_keys 2>/dev/null || echo 0)"
    )
    r = subprocess.run(
        ssh_cmd(ip, checks_cmd, key=ssh_key or None, connect_timeout=10),
        capture_output=True, text=True, timeout=15, check=False,
    )

    if r.returncode != 0:
        _log(f"  ⚠ Persistence: verification SSH failed (rc={r.returncode})")
        return False

    result: dict[str, str] = {}
    for line in r.stdout.strip().split("\n"):
        if "=" in line:
            k, v = line.split("=", 1)
            result[k] = v

    ok = True

    if expected_hostname:
        actual_hostname = result.get("hostname", "")
        if actual_hostname == expected_hostname:
            _log(f"  ✓ Persistence: hostname={actual_hostname}")
        else:
            _log(f"  ⚠ Persistence: hostname mismatch: expected={expected_hostname}, got={actual_hostname}")
            ok = False

    sshkey_lines = int(result.get("sshkey_lines", "0"))
    if sshkey_lines > 0:
        _log(f"  ✓ Persistence: SSH keys present ({sshkey_lines} line(s))")
    else:
        _log("  ⚠ Persistence: SSH keys missing after reboot")
        ok = False

    if ok:
        _log("  ✓ Persistence: all checks passed")
    return ok
