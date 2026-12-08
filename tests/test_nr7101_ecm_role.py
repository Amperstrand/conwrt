"""Regressions for the ECM cellular WAN role.

The role runs against real hardware, so these tests cover the parts that can be
checked without a unit: that the playbook and role are structurally sound, that
the destructive composition switch is guarded, and that the role cannot report
success without the node-side evidence it promises.

Each test encodes a mistake that either cost a run or would have.
"""
import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).parents[1]
ROLE = REPO / "ansible/roles/nr7101_ecm"
TASKS = ROLE / "tasks/main.yml"
DEFAULTS = ROLE / "defaults/main.yml"
PLAYBOOK = REPO / "ansible/playbooks/nr7101-ecm.yml"
ROLLBACK = ROLE / "tasks/rollback.yml"
MAKEFILE = REPO / "Makefile"


def read(path: pathlib.Path) -> str:
    assert path.is_file(), f"missing {path}"
    return path.read_text()


# --- structure ------------------------------------------------------------


def test_role_and_playbook_exist():
    for path in (TASKS, DEFAULTS, PLAYBOOK, ROLLBACK):
        read(path)


def test_playbook_uses_the_relative_role_path():
    """`role: nr7101_ecm` does not resolve; ansible-playbook only finds it as
    ../roles/nr7101_ecm from the playbooks dir. This failed on the first run."""
    body = read(PLAYBOOK)
    assert "../roles/nr7101_ecm" in body
    assert not re.search(r"name:\s*nr7101_ecm\s*$", body, re.M)


# --- identity gate --------------------------------------------------------


def test_role_refuses_other_hardware():
    """It must not run anywhere except an NR7101."""
    body = read(TASKS)
    assert "zyxel,nr7101" in body
    assert "failed_when" in body
    # The gate must be the FIRST task, before anything mutates state.
    first_task = body.split("- name:")[1]
    assert "board_name" in first_task or "nr7101" in first_task


# --- the destructive step -------------------------------------------------


def test_role_does_not_write_a_usbnet_knob():
    """There is NO usbnet sysfs knob on OpenWrt 25.12 / kernel 6.12.

    An earlier version of the role wrote `echo 1 > .../usbnet` to "switch to
    ECM". That file does not exist on this kernel, so the step could never
    work — and it failed on a unit whose ECM path was already up and passing
    traffic. Measured live, then removed.
    """
    body = read(TASKS)
    # The word may appear in the explanatory comment; a WRITE must not.
    assert not re.search(r">\s*\S*usbnet", body), (
        "the role still writes a usbnet sysfs knob that does not exist on 6.12"
    )
    assert not re.search(r"^\s*echo .*usbnet", body, re.M)


def test_rollback_refuses_without_a_recorded_value():
    """Guessing a composition to restore is worse than refusing."""
    body = read(ROLLBACK)
    assert "none" in body
    assert "assert" in body
    assert "do not guess" in body.lower() or "Nothing to restore" in body


# --- the evidence rule ----------------------------------------------------


def test_role_asserts_on_node_state_not_play_report():
    """The play's own 'changed' is not evidence. The address and route on the
    node are."""
    body = read(TASKS)
    assert "ansible.builtin.assert" in body
    assert "inet " in body
    assert "default via" in body


def test_role_proves_traffic_not_just_an_address():
    """An address with no traffic is the exact failure the QMI path produced."""
    body = read(TASKS)
    assert "ping" in body
    assert "-I {{ nr7101_ecm_netdev }}" in body


def test_role_reads_the_driver_from_the_netdev():
    """`driver/module` is a symlink on kernel 6.12, not a file, so probing it
    returned empty and reported "not presenting ECM" on a working unit. The
    authoritative source is /sys/class/net/<dev>/device/driver."""
    body = read(TASKS)
    assert "device/driver" in body
    assert "idVendor" not in body, (
        "driver/module probing was replaced; do not reintroduce it"
    )


# --- defaults -------------------------------------------------------------


def test_apn_default_is_the_profile_apn():
    body = read(DEFAULTS)
    assert 'nr7101_ecm_apn: "data.esim"' in body


def test_netdev_default_is_ecm_not_qmi():
    """ECM exposes usb0. wwan0 would be the QMI path that loses the bearer."""
    body = read(DEFAULTS)
    assert 'nr7101_ecm_netdev: "usb0"' in body
    assert "wwan0" not in body


# --- make targets ---------------------------------------------------------


@pytest.mark.parametrize("target", ["ecm-check", "ecm-wan", "ecm-status", "ecm-rollback"])
def test_make_target_exists(target):
    body = read(MAKEFILE)
    assert re.search(rf"^{target}:", body, re.M), f"{target} not defined"


def test_package_manager_handles_apk_and_opkg():
    """OpenWrt 25.12 has apk, not opkg. Assuming opkg died rc=127 on a unit
    where the package was already installed."""
    body = read(TASKS)
    assert "apk" in body
    assert "opkg" in body


def test_role_asserts_the_ecm_driver_is_bound():
    """The composition is a property of the binding, so it must be asserted."""
    body = read(TASKS)
    assert "cdc_ether" in body


def test_uci_task_compares_before_writing():
    """`uci set` always looks like a change. Without a value comparison, a
    converged unit reports changed on every run and real drift hides."""
    body = read(TASKS)
    assert "changed=0" in body
    assert "changed=1" in body


def test_mutating_targets_require_host_explicitly():
    """A default HOST is a default unit. On a bench of identical boxes that is
    how you reconfigure the wrong one."""
    body = read(MAKEFILE)
    for target in ("ecm-wan", "ecm-status", "ecm-rollback"):
        block = re.search(
            rf"^{target}:.*?(?=\n[a-z-]+: |\Z)", body, re.M | re.S
        )
        assert block, f"{target} block not found"
        assert "ECM_REQUIRE_HOST" in block.group(0), (
            f"{target} does not require HOST explicitly"
        )


def test_ecm_targets_never_touch_the_card():
    """The data path must not be able to spend an activation code."""
    body = read(MAKEFILE)
    block = re.search(r"^ecm-wan:.*?(?=\n[a-z-]+: |\Z)", body, re.M | re.S)
    assert block
    text = block.group(0)
    for forbidden in ("profile download", "profile enable", "activation"):
        assert forbidden not in text
