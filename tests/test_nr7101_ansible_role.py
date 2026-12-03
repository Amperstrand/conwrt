"""Static checks on the nr7101_esim Ansible role.

We cannot run a real playbook against hardware in CI, but every mistake this
role has actually made is visible statically, and each one is pinned here:

  * a mutating step that is not opt-in / not --check-safe
  * binary data pushed through a text channel (raw stdin, or the copy module
    against dropbear, which has no sftp-server)
  * a gate sequence duplicated here instead of delegated to the tested script
  * a hardcoded unit identifier in a repo the AGENTS.md says must not carry them
  * the logical/physical slot namespace confusion

These run in a second; the hardware run takes twenty minutes.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
ROLE = REPO / "ansible" / "roles" / "nr7101_esim"
TASKS = ROLE / "tasks" / "main.yml"
DEFAULTS = ROLE / "defaults" / "main.yml"
PLAYBOOK = REPO / "ansible" / "playbooks" / "nr7101-esim.yml"
INVENTORY = REPO / "ansible" / "inventory" / "nr7101.yml"


@pytest.fixture(scope="module")
def tasks_text() -> str:
    return TASKS.read_text()


@pytest.fixture(scope="module")
def defaults() -> dict:
    return yaml.safe_load(DEFAULTS.read_text()) or {}


@pytest.fixture(scope="module")
def task_list() -> list:
    return _task_list()


def _raw_of(task: dict) -> str:
    """The module key is `ansible.builtin.raw`, not `raw`; a helper that reads
    the wrong key silently returns '' and makes the assertions vacuous."""
    return str(task.get("ansible.builtin.raw", ""))


def _task_list() -> list[dict]:
    """Tasks file is a bare list; tolerate a `tasks:` wrapper if one is added."""
    doc = yaml.safe_load(TASKS.read_text())
    if isinstance(doc, dict):
        tasks = doc.get("tasks", [])
        return tasks if isinstance(tasks, list) else []
    return doc if isinstance(doc, list) else []


# ------------------------------------------------------------------ structure ---
def test_role_files_exist() -> None:
    for p in (TASKS, DEFAULTS, PLAYBOOK, INVENTORY, ROLE / "README.md"):
        assert p.is_file(), f"missing {p}"


def test_all_yaml_parses() -> None:
    for p in (TASKS, DEFAULTS, PLAYBOOK, INVENTORY):
        yaml.safe_load(p.read_text())


# ---------------------------------------------------- binary transfer channels ---
def test_no_raw_stdin_binary_transfer(tasks_text: str) -> None:
    """raw + stdin hung indefinitely on a real bundle.

    A line-oriented channel has no framing for arbitrary bytes; the transfer
    must go over scp. This was measured, not theorised — the extract task sat
    for 6+ minutes with no progress.
    """
    assert "args:\n    stdin:" not in tasks_text, (
        "a task streams stdin into raw — binary transfers hang here; use scp"
    )


def test_no_copy_module_for_the_bundle(tasks_text: str) -> None:
    """ansible.builtin.copy defaults to sftp; dropbear ships no sftp-server."""
    assert "ansible.builtin.copy:" not in tasks_text, (
        "copy/ sftp fails against dropbear; use a host-side scp -O"
    )


def test_bundle_is_transferred_with_scp(tasks_text: str) -> None:
    assert "- -O" in tasks_text, "scp must use -O (legacy protocol) for dropbear"


def test_transfer_is_verified_where_it_landed(tasks_text: str) -> None:
    """The host's own hash says nothing about what arrived on the router."""
    assert "nr7101_esim_remote_hash" in tasks_text
    assert "sha256sum /tmp/" in tasks_text


def test_cli_assert_arguments_use_fail_msg(tasks_text: str) -> None:
    """`fail_message` is silently not a valid assert arg — it is `fail_msg`."""
    assert "fail_message" not in tasks_text


# ------------------------------------------------------------ mutating steps ---
def test_repower_is_off_by_default(defaults: dict) -> None:
    assert defaults["nr7101_esim_run_repower"] is False, (
        "the only mutating step must be opt-in"
    )


def test_repower_is_guarded_by_its_flag_and_check_mode(task_list: list) -> None:
    repower = [t for t in task_list if "cold re-power" in str(t.get("name", "")).lower()]
    assert len(repower) == 1, "expected exactly one cold re-power task"
    t = repower[0]
    when = " ".join(t.get("when", []))
    assert "nr7101_esim_run_repower" in when
    assert "ansible_check_mode" in when, "a --check run must not power-cycle a card"


def test_read_gates_are_check_mode_safe(task_list: list) -> None:
    """Read-only gates must run during --check so a dry run is meaningful."""
    for t in task_list:
        name = str(t.get("name", ""))
        if "Gate —" in name and "re-power" not in name:
            assert t.get("check_mode") is False, f"{name} would be skipped in --check"
            assert t.get("changed_when") is False, f"{name} must not report changed"


def test_paid_step_is_off_by_default(defaults: dict) -> None:
    assert defaults["nr7101_esim_run_gate0_download"] is False


# ------------------------------------------------------- identity before action ---
def test_board_gate_precedes_any_write(task_list: list, tasks_text: str) -> None:
    """Nothing may be written to a unit that has not said what it is."""
    board_idx = next(
        i for i, t in enumerate(task_list) if "board name" in str(t.get("name", "")).lower()
    )
    def is_write(t: dict) -> bool:
        raw = _raw_of(t)
        if not raw:
            return False
        # the identity reads themselves are not writes
        if "board_name" in raw or "openwrt_release" in raw or raw.strip().startswith("sha256sum"):
            return False
        return True

    first_write = min(i for i, t in enumerate(task_list) if is_write(t))
    assert board_idx < first_write, "the board gate must run before any write"


def test_board_gate_uses_expected_model_variable() -> None:
    text = TASKS.read_text()
    assert "nr7101_esim_expected_board" in text


# ------------------------------------------------------------ slot namespaces ---
def test_logical_slot_is_default(defaults: dict) -> None:
    """AT numbers the physical slot; QMI the logical one. Resetting via the AT
    number toggles the OTHER card."""
    assert defaults["nr7101_esim_logical_slot"] == 1


def test_slot_gate_is_read_only(task_list: list) -> None:
    slot = [t for t in task_list if "logical slot is the eUICC" in str(t.get("name", ""))]
    assert len(slot) == 1
    assert slot[0].get("changed_when") is False


# ------------------------------------------------------------ single source of truth ---
def test_gates_are_delegated_not_reimplemented(tasks_text: str, task_list: list) -> None:
    """Two copies of a gate is how they drift. The role must invoke the tested
    script rather than carrying its own copy of the sequences."""
    invocations = [t for t in task_list if "nr7101-esim-gates.sh" in _raw_of(t)
                   and "gate_" in _raw_of(t)]
    assert len(invocations) >= 5, "the role should invoke the gate script for each gate"
    # and it must not carry its own APDU sequences
    assert "AT+CSIM" not in tasks_text
    assert "AT+CGLA" not in tasks_text
    assert "AT+QUIMSLOT" not in tasks_text


def test_gates_script_is_the_tested_one() -> None:
    script = REPO / "tools" / "nadanada" / "nr7101-esim-gates.sh"
    tests = REPO / "tests" / "test_nr7101_esim_gates.py"
    assert script.is_file() and tests.is_file(), (
        "the role delegates to this script, so it must exist and have tests"
    )


def test_gates_script_owns_the_settle(tasks_text: str) -> None:
    """Back-to-back lpac calls fail with euicc_init. Ansible runs tasks with no
    operator pause, so if the script does not own the settle the role turns a
    working sequence into a failure."""
    script = (REPO / "tools" / "nadanada" / "nr7101-esim-gates.sh").read_text()
    assert "lpac_settle" in script
    assert "euicc_init" in script


# ------------------------------------------------------------ no unit identifiers ---
def test_no_full_mac_or_serial_committed() -> None:
    """conwrt AGENTS.md: no full MACs, serials or bench IPs upstream."""
    mac = re.compile(r"\b[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}\b")
    for p in (TASKS, DEFAULTS, PLAYBOOK, INVENTORY, ROLE / "README.md"):
        text = p.read_text()
        for m in mac.finditer(text):
            assert m.group(0).lower() in ("ff:ff:ff:ff:ff:ff",), f"MAC in {p.name}: {m.group(0)}"


def test_inventory_uses_documentation_range() -> None:
    """192.0.2.0/24 is TEST-NET-1; a real bench address must not be baked in."""
    text = INVENTORY.read_text()
    assert "192.0.2." in text
    assert "nr7101-placeholder" in text


# ------------------------------------------------------------ artifact handling ---
def test_artifact_is_pinned_by_hash(defaults: dict) -> None:
    h = defaults["nr7101_esim_lpac_sha256"]
    assert re.fullmatch(r"[0-9a-f]{64}", h), "the binary must be pinned by a full sha256"


def test_role_does_not_build_or_download(defaults: dict, tasks_text: str) -> None:
    """Staging is a deliberate operator step so a play run cannot install a
    binary nobody chose."""
    assert "get_url" not in tasks_text
    assert "git:" not in tasks_text
    assert "cmake" not in tasks_text


def test_driver_home_is_derived_not_configured(defaults: dict) -> None:
    """LPAC_DRIVER_HOME must be the dir CONTAINING driver/. Pointed at the root,
    lpac answers 'No APDU driver found' with a perfectly good bundle."""
    dh = defaults["nr7101_esim_driver_home"]
    assert dh.endswith("/lib/lpac"), "driver home must be <root>/lib/lpac"
    assert dh != defaults["nr7101_esim_install_dir"]


def test_apdu_backend_is_at_csim(defaults: dict) -> None:
    """`at` is upstream's demo backend, slated for removal in 3.0."""
    assert defaults["nr7101_esim_apdu"] == "at_csim"
