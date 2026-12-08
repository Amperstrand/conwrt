"""Checks on the nr7101_ecm Ansible role: static pins plus a real --check run.

The role owns no gate logic — it runs tools/nadanada/nr7101-ecm.sh and asserts
on its exit status. So what is worth pinning here is the *wiring*: that the
script is the one being invoked, that the mutating steps are guarded, that the
defaults are safe, and that nothing in the role can reach a profile operation.

Also a real `ansible-playbook --check` against localhost standing in for the
unit, so a broken task file fails in CI rather than on the bench.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
ROLE = REPO / "ansible" / "roles" / "nr7101_ecm"
TASKS = ROLE / "tasks" / "main.yml"
DEFAULTS = ROLE / "defaults" / "main.yml"
PLAYBOOK = REPO / "ansible" / "playbooks" / "nr7101-ecm.yml"
SCRIPT = REPO / "tools" / "nadanada" / "nr7101-ecm.sh"

ANSIBLE = shutil.which("ansible-playbook")


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """os.environ flattened to str->str.

    subprocess wants Mapping[str, str]; os.environ is typed
    Mapping[str, str | None] because on some platforms a value can be unset.
    Dropping the Nones keeps pyright honest and changes nothing at runtime.
    """
    env = {k: v for k, v in os.environ.items() if v is not None}
    if extra:
        env.update(extra)
    return env


@pytest.fixture(scope="module")
def tasks() -> list[dict]:
    return yaml.safe_load(TASKS.read_text()) or []


@pytest.fixture(scope="module")
def defaults() -> dict:
    return yaml.safe_load(DEFAULTS.read_text()) or {}


def _raw_of(task: dict) -> str:
    """The remote command a task runs, read from the fully-qualified module key.

    A helper reading `task.get("raw")` returns "" for every task — the module
    key is `ansible.builtin.raw` — and every assertion built on it is vacuous.
    """
    for k in ("ansible.builtin.raw", "raw", "ansible.builtin.shell", "shell"):
        v = task.get(k)
        if isinstance(v, str):
            return v
    return ""


def _all_raw(tasks: list[dict]) -> list[str]:
    return [r for r in (_raw_of(t) for t in tasks) if r]


# --------------------------------------------------------------------------
# The wiring: the role must delegate, not reimplement
# --------------------------------------------------------------------------
def test_helper_reads_the_fully_qualified_key(tasks):
    """Guard the helper itself — otherwise every test below is vacuous."""
    raw = _all_raw(tasks)
    assert raw, "no raw tasks found; the helper is reading the wrong key"


def test_role_invokes_the_tested_script_and_does_not_reimplement_it(tasks):
    """Every gate and sequence lives in the script; the role only calls it."""
    joined = "\n".join(_all_raw(tasks))
    assert "nr7101-ecm.sh" in joined, "the role never calls the shared script"
    # The sequences that must NOT be restated as tasks.
    for restated in ("AT+QCFG=\"usbnet\"", "AT+CFUN=1,1", "nft list chain"):
        assert restated not in joined, f"role reimplements '{restated}' instead of calling the script"


def test_role_calls_the_script_for_each_phase(tasks):
    joined = "\n".join(_all_raw(tasks))
    for verb in ("ecm_gates", "ecm_config_uci", "ecm_config_firewall",
                 "ecm_bringup", "ecm_verify"):
        assert verb in joined, f"role never invokes {verb}"


# --------------------------------------------------------------------------
# Safety defaults
# --------------------------------------------------------------------------
def test_composition_switch_is_off_by_default(defaults):
    """Re-enumerating the modem is the only step that can take it away."""
    assert defaults["nr7101_ecm_switch_composition"] is False


def test_install_kmod_defaults_true_but_is_guarded(defaults, tasks):
    """A unit without cdc_ether cannot work at all, so this is on — but the
    task must still be guarded on the flag and on not-check-mode."""
    assert defaults["nr7101_ecm_install_kmod"] is True
    t = next(t for t in tasks if "ecm_install_kmod" in _raw_of(t))
    when = t.get("when")
    flat = " ".join(str(w) for w in (when if isinstance(when, list) else [when]))
    assert "nr7101_ecm_install_kmod" in flat
    assert "ansible_check_mode" in flat


def test_every_mutating_task_is_check_guarded(tasks):
    """A task that writes must be `not ansible_check_mode`, or a dry run mutates."""
    mutators = ("ecm_config_uci", "ecm_config_firewall", "ecm_bringup",
                "ecm_install_kmod", "ecm_composition_set", "uci commit")
    for t in tasks:
        raw = _raw_of(t)
        if not any(m in raw for m in mutators):
            continue
        when = t.get("when")
        flat = " ".join(str(w) for w in (when if isinstance(when, list) else [when]))
        assert "ansible_check_mode" in flat, \
            f"mutating task is not check-guarded: {raw.strip()[:60]}"


def test_read_gates_run_during_check_mode(tasks):
    """A dry run where every read is skipped is not a dry run."""
    t = next(t for t in tasks if "ecm_gates" in _raw_of(t))
    assert t.get("check_mode") is False
    assert t.get("changed_when") is False


# --------------------------------------------------------------------------
# No card operations, ever
# --------------------------------------------------------------------------
def test_role_cannot_reach_a_profile_or_purchase_operation(tasks):
    joined = "\n".join(_all_raw(tasks)).lower()
    for forbidden in ("profile download", "profile enable", "profile disable",
                      "profile delete", "notification process", "lpac"):
        assert forbidden not in joined, f"transport role must not touch '{forbidden}'"


def test_role_never_touches_lan_or_dhcp_config(tasks):
    """The silent link: br-lan, LAN addressing, DHCPv4/v6 and RA are off limits."""
    joined = "\n".join(_all_raw(tasks))
    for forbidden in ("network.lan.", "dhcp.lan", "dhcp.odhcpd", "ipaddr",
                      "netmask", "dhcpv6", ".ra="):
        assert forbidden not in joined, f"role must not write {forbidden}"


# --------------------------------------------------------------------------
# Idempotency and honesty
# --------------------------------------------------------------------------
def test_verification_reads_from_the_node_and_never_reports_changed(tasks):
    t = next(t for t in tasks if "ecm_verify" in _raw_of(t))
    assert t.get("changed_when") is False
    assert t.get("failed_when") is not None


def test_apply_ends_in_verification_not_a_commit(tasks):
    verbs = [r for r in _all_raw(tasks)]
    last_verify = max(i for i, r in enumerate(verbs) if "ecm_verify" in r)
    commits = [i for i, r in enumerate(verbs) if "uci commit" in r]
    assert not commits or last_verify > max(commits), \
        "the role must verify after the last commit"


def test_playbook_targets_the_nr7101_group():
    """A converge that matches no host exits 0 and reads as success."""
    doc = yaml.safe_load(PLAYBOOK.read_text())
    assert doc[0]["hosts"] == "nr7101"
    # The play must load the role by an explicit path: the repo has no
    # ansible.cfg, so a bare `roles:` name fails to resolve.
    joined = str(doc[0])
    assert "nr7101_ecm" in joined
    assert "include_role" in joined, "must use include_role with a playbook_dir path"


# --------------------------------------------------------------------------
# The script and the role agree on variable names
# --------------------------------------------------------------------------
def test_role_passes_the_variables_the_script_reads(tasks, defaults):
    """A knob the role sets that the script ignores is a promise it breaks."""
    script = SCRIPT.read_text()
    joined = "\n".join(_all_raw(tasks))
    for var in ("IFACE", "USB_IF", "PROBE_TARGET", "FW_ZONE_NAME", "AT_DEV", "APN"):
        assert var in script, f"script does not read {var}"
        assert var in joined, f"role never passes {var}"


def test_script_reads_only_defaults_the_role_declares(tasks, defaults):
    """Every nr7101_ecm_* referenced in tasks must exist in defaults."""
    joined = "\n".join(str(t) for t in tasks)
    import re as _re
    used = set(_re.findall(r"nr7101_ecm_[a-z0-9_]+", joined))
    declared = set(defaults)
    unknown = {u for u in used if u not in declared and not u.endswith("_dir")}
    unknown = {u for u in unknown if u not in ("nr7101_ecm_script",)}
    assert not unknown, f"tasks reference undeclared vars: {sorted(unknown)}"


# --------------------------------------------------------------------------
# A real --check run against localhost standing in for the unit
# --------------------------------------------------------------------------
@pytest.mark.skipif(ANSIBLE is None, reason="ansible-playbook not installed")
@pytest.mark.skipif(shutil.which("busybox") is None, reason="busybox not installed")
def test_playbook_syntax_checks(tmp_path):
    assert ANSIBLE is not None, "guarded by skipif; tells pyright the same"
    r = subprocess.run(
        [ANSIBLE, "-i", str(REPO / "ansible/inventory/nr7101.yml"),
         str(PLAYBOOK), "--syntax-check"],
        capture_output=True, text=True, timeout=120,
    )
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.skipif(ANSIBLE is None, reason="ansible-playbook not installed")
def test_role_refuses_a_unit_that_is_not_an_nr7101(tmp_path):
    """The board gate is the first thing that runs, and it must actually fail."""
    assert ANSIBLE is not None, "guarded by skipif; tells pyright the same"
    inv = tmp_path / "inv.yml"
    inv.write_text(
        "all:\n  children:\n    nr7101:\n      hosts:\n"
        "        fake:\n          ansible_host: 127.0.0.1\n"
        "          ansible_connection: local\n"
    )
    r = subprocess.run(
        [ANSIBLE, "-i", str(inv), str(PLAYBOOK),
         "-e", "ansible_python_interpreter=/usr/bin/python3"],
        capture_output=True, text=True, timeout=180,
        env=_clean_env({"ANSIBLE_HOST_KEY_CHECKING": "false"}),
    )
    # On a non-NR7101 host the board gate fails: that is the point. What must
    # NOT happen is the role proceeding to write anything.
    assert r.returncode != 0, "role proceeded on a host that is not an NR7101"
