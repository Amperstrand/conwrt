"""Checks on the nr7101_esim Ansible role: static pins, and real runs.

We cannot put a unit in CI, but three things can be proven without one:

  * the install snippet, executed under BusyBox against a bundle with the
    release layout, produces the tree the gates script looks for — checked by
    running the real `gate_artifact` on the result;
  * the documented play resolves the role, transfers with the connection
    variables the operator set, and refuses or writes nothing where it should
    — checked by running `ansible-playbook` against localhost standing in for
    the unit (skipped where ansible-playbook or busybox is not installed);
  * the mistakes this role has actually made, each pinned statically so it
    cannot come back unnoticed.

The hardware run takes twenty minutes; this file runs in seconds.
"""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import shutil
import stat
import subprocess
import tarfile
import tempfile
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
ROLE = REPO / "ansible" / "roles" / "nr7101_esim"
TASKS = ROLE / "tasks" / "main.yml"
DEFAULTS = ROLE / "defaults" / "main.yml"
PLAYBOOK = REPO / "ansible" / "playbooks" / "nr7101-esim.yml"
INVENTORY = REPO / "ansible" / "inventory" / "nr7101.yml"
README = ROLE / "README.md"
GATES = REPO / "tools" / "nadanada" / "nr7101-esim-gates.sh"

ANSIBLE = shutil.which("ansible-playbook")
BUSYBOX = shutil.which("busybox")
PLAYBOOK_DOC = REPO / "docs" / "NR7101-ESIM-PLAYBOOK.md"

VAR = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")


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


def _cmd_of(task: dict) -> str:
    """`command:` is a dict with `cmd:` in this role, a plain string elsewhere."""
    module = task.get("ansible.builtin.command")
    if isinstance(module, dict):
        return str(module.get("cmd", ""))
    return str(module or "")


def _when_of(task: dict) -> str:
    """`when:` may be one condition or a list of them."""
    when = task.get("when", [])
    return when if isinstance(when, str) else " and ".join(str(w) for w in when)


def _task_list() -> list[dict]:
    """Tasks file is a bare list; tolerate a `tasks:` wrapper if one is added."""
    doc = yaml.safe_load(TASKS.read_text())
    if isinstance(doc, dict):
        tasks = doc.get("tasks", [])
        return tasks if isinstance(tasks, list) else []
    return doc if isinstance(doc, list) else []


def _task(task_list: list, words: str) -> dict:
    """The one task whose name contains `words` (case-insensitive)."""
    found = [t for t in task_list if words.lower() in str(t.get("name", "")).lower()]
    assert len(found) == 1, f"expected exactly one task named like {words!r}, found {len(found)}"
    return found[0]


def _render(text: str, values: dict) -> str:
    """Replace `{{ name }}` with a value; anything left is a test bug."""
    out = VAR.sub(lambda m: str(values[m.group(1)]), text)
    assert "{{" not in out, f"unrendered variable in: {out}"
    return out


# ------------------------------------------------------------------ structure ---
def test_role_files_exist() -> None:
    for p in (TASKS, DEFAULTS, PLAYBOOK, INVENTORY, README):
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


def _scp_tasks(task_list: list) -> list:
    scp = [t for t in task_list if _cmd_of(t).strip().startswith("scp")]
    assert len(scp) == 2, "expected the bundle and the gates script to go over scp"
    return scp


def test_bundle_is_transferred_with_scp(task_list: list) -> None:
    """scp must use -O (the legacy protocol) for dropbear."""
    for t in _scp_tasks(task_list):
        assert _cmd_of(t).split(None, 2)[:2] == ["scp", "-O"]


def test_transfer_is_verified_where_it_landed(task_list: list) -> None:
    """The host's own hash says nothing about what arrived on the router, so
    the router's hash is compared with the hash of what was sent — not with
    the pin, which would mislabel a deliberately unpinned bundle as corrupt."""
    remote = _task(task_list, "Verify the transferred bundle hash on the router")
    assert "sha256sum" in _raw_of(remote)
    intact = _task(task_list, "Assert the transfer is intact")
    both = " ".join(intact["ansible.builtin.assert"]["that"])
    assert "nr7101_esim_remote_hash.stdout" in both
    assert "nr7101_esim_asset_hash.stdout" in both
    assert "nr7101_esim_asset_sha256" not in both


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
    when = _when_of(t)
    assert "nr7101_esim_run_repower" in when
    assert "ansible_check_mode" in when, "a --check run must not power-cycle a card"


def test_read_gates_are_check_mode_safe(task_list: list) -> None:
    """Read-only gates must run during --check so a dry run is meaningful."""
    for t in task_list:
        name = str(t.get("name", ""))
        if "Gate —" in name and "re-power" not in name:
            assert t.get("check_mode") is False, f"{name} would be skipped in --check"
            assert t.get("changed_when") is False, f"{name} must not report changed"


WRITES_TO_THE_UNIT = (
    "Stage the bundle on the router",
    "Extract the pinned lpac bundle",
    "Create the directory for the gates script",
    "Install the gates script on the router",
    "Make the gates script executable",
    "Gate — cold re-power",
)


def test_every_write_to_the_unit_is_skipped_in_check_mode(task_list: list) -> None:
    """`--check` writes nothing. A `check_mode: false` on a task that changes
    the unit (chmod, an extract, a transfer) would execute for real."""
    for words in WRITES_TO_THE_UNIT:
        when = _when_of(_task(task_list, words))
        assert "ansible_check_mode" in when, f"{words!r} is not guarded by ansible_check_mode"
    chmod = [t for t in task_list if "chmod" in _raw_of(t)]
    assert chmod, "the gates script must be made executable somewhere"
    for t in chmod:
        assert "ansible_check_mode" in _when_of(t), "chmod runs in --check"


def test_no_variable_promises_a_paid_step(defaults: dict) -> None:
    """A variable named like a download switch implies the role can run a
    paid step. It cannot, and it must not look like it can."""
    assert not [k for k in defaults if "download" in k]


# ------------------------------------------------------- identity before action ---
def test_board_gate_precedes_any_write(task_list: list) -> None:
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
        if raw.strip().startswith("if [ -x") or raw.strip().startswith("ip route"):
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
    invocations = [t for t in task_list if "gate_" in _raw_of(t)]
    assert len(invocations) >= 6, "the role should invoke the gate script for each gate"
    # and it must not carry its own APDU sequences
    assert "AT+CSIM" not in tasks_text
    assert "AT+CGLA" not in tasks_text
    assert "AT+QUIMSLOT" not in tasks_text


def test_gates_script_is_the_tested_one() -> None:
    tests = REPO / "tests" / "test_nr7101_esim_gates.py"
    assert GATES.is_file() and tests.is_file(), (
        "the role delegates to this script, so it must exist and have tests"
    )


def test_gates_script_owns_the_settle() -> None:
    """Back-to-back lpac calls fail with euicc_init. Ansible runs tasks with no
    operator pause, so if the script does not own the settle the role turns a
    working sequence into a failure."""
    script = GATES.read_text()
    assert "lpac_settle" in script
    assert "euicc_init" in script


def test_at_device_reaches_the_gate_as_apdu_dev(task_list: list) -> None:
    """The gates script reads the port from APDU_DEV and derives its own
    LPAC_APDU_AT_DEVICE from it, so LPAC_APDU_AT_DEVICE=... passed from the
    role is silently overridden. It only worked because both defaults were
    /dev/ttyUSB2."""
    users = [t for t in task_list if "LPAC_APDU=" in _raw_of(t)]
    assert len(users) == 3, "transport, card and notification gates select an APDU backend"
    for t in users:
        assert "APDU_DEV={{ nr7101_esim_at_device }}" in _raw_of(t)
        assert "LPAC_APDU_AT_DEVICE" not in _raw_of(t)


def test_driver_home_is_left_to_the_gates_script(task_list: list, tasks_text: str) -> None:
    """LPAC_DRIVER_HOME must be <root>/lib/lpac, not the install root. The
    gates script derives it and checks for driver/ (pinned over there), so the
    role must neither set it nor offer a knob for it."""
    assert "LPAC_DRIVER_HOME" not in tasks_text
    assert "lpac_home_dir" in GATES.read_text()


# ------------------------------------------------------------ no unit identifiers ---
def test_no_full_mac_or_serial_committed() -> None:
    """conwrt AGENTS.md: no full MACs, serials or bench IPs upstream."""
    mac = re.compile(r"\b[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}\b")
    for p in (TASKS, DEFAULTS, PLAYBOOK, INVENTORY, README):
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


def test_defaults_pin_the_self_contained_bundle(defaults: dict) -> None:
    """Every bundle before converge r3 lacked libatomic.so.1, which its own
    libssl/libcrypto need: the curl driver could not load on a clean unit."""
    assert defaults["nr7101_esim_lpac_release"].endswith("-r3")
    assert defaults["nr7101_esim_lpac_asset"].endswith("-r3.tar.gz")
    assert re.fullmatch(r"[0-9a-f]{64}", defaults["nr7101_esim_asset_sha256"])
    # the same tarball pin as the playbook the role implements
    assert defaults["nr7101_esim_asset_sha256"] in PLAYBOOK_DOC.read_text()


def test_an_unpinned_bundle_is_refused_by_default(defaults: dict, task_list: list) -> None:
    """The pin covers the whole tarball, not only the lpac binary: a driver
    swapped inside a re-packed tarball is never hashed anywhere else."""
    assert defaults["nr7101_esim_allow_unpinned_bundle"] is False
    refuse = _task(task_list, "Refuse a staged bundle")
    when = _when_of(refuse)
    assert "nr7101_esim_allow_unpinned_bundle" in when
    assert refuse["ansible.builtin.assert"]["that"] == ["nr7101_esim_asset_ok | bool"]


def test_role_does_not_build_or_download(tasks_text: str) -> None:
    """Staging is a deliberate operator step so a play run cannot install a
    binary nobody chose."""
    assert "get_url" not in tasks_text
    assert "git:" not in tasks_text
    assert "cmake" not in tasks_text


def test_apdu_backend_is_at_csim(defaults: dict) -> None:
    """`at` is upstream's demo backend, slated for removal in 3.0."""
    assert defaults["nr7101_esim_apdu"] == "at_csim"


def test_every_default_is_read(defaults: dict) -> None:
    """A variable nothing reads is a promise the role does not keep (a paid
    switch that does not exist, a settle nothing applies)."""
    others = TASKS.read_text() + PLAYBOOK.read_text() + INVENTORY.read_text()
    for name in defaults:
        elsewhere = "\n".join(line for line in DEFAULTS.read_text().splitlines()
                              if not line.startswith(name + ":"))
        assert name in others or name in elsewhere, f"{name} is defined but never read"


def test_playbook_resolves_the_role_relative_to_itself() -> None:
    """The repo has no ansible.cfg. A bare role name resolves only through
    ANSIBLE_ROLES_PATH, so the documented command failed with "the role
    'nr7101_esim' was not found"."""
    play = yaml.safe_load(PLAYBOOK.read_text())
    if isinstance(play, list):
        play = play[0]
    include = play["tasks"][0]["ansible.builtin.include_role"]
    assert "playbook_dir" in include["name"]
    resolved = (PLAYBOOK.parent / include["name"].replace("{{ playbook_dir }}", str(PLAYBOOK.parent))).resolve()
    assert (resolved / "tasks" / "main.yml").is_file()


def test_scp_targets_bracket_a_bare_ipv6_literal(task_list: list) -> None:
    """scp takes the first colon after the host as the path separator, so a bare
    IPv6 address is read as host `fe80` and the rest as the path (#969). The
    host part is built once, and both transfers use it."""
    fact = _task(task_list, "scp target")
    expr = fact["ansible.builtin.set_fact"]["nr7101_esim_scp_host"]
    assert "'[' ~ ansible_host ~ ']'" in expr and "':' in ansible_host" in expr, expr
    assert "startswith('[')" in expr, "an address that is already bracketed must not be bracketed twice"
    for t in _scp_tasks(task_list):
        assert "{{ ansible_user }}@{{ nr7101_esim_scp_host }}:" in _cmd_of(t), _cmd_of(t)
        assert "@{{ ansible_host }}:" not in _cmd_of(t), _cmd_of(t)
    stage = _task(task_list, "Stage the bundle")
    assert task_list.index(fact) < task_list.index(stage), "the fact must exist before the first transfer"


def test_scp_tasks_forward_the_connection_variables(task_list: list) -> None:
    """The scp runs on the controller: it inherits none of the variables
    Ansible uses for its own ssh sessions (port, identity, common args)."""
    for t in _scp_tasks(task_list):
        cmd = _cmd_of(t)
        for knob in ("ansible_port", "ansible_ssh_private_key_file", "ansible_ssh_common_args"):
            assert knob in cmd, f"scp ignores {knob}"


def test_summary_needs_every_gate_and_the_repower_result(task_list: list) -> None:
    """`ready_for_paid_download` once read true with the re-power skipped and
    omitted the notification and slot gates."""
    summary = _task(task_list, "Gate summary")["ansible.builtin.debug"]["msg"]
    ready = summary["ready_for_paid_download"]
    for gate in ("artifact", "closure", "transport", "card", "notif", "slot"):
        assert f"nr7101_esim_g_{gate}.rc == 0" in ready, f"ready flag ignores the {gate} gate"
    assert "nr7101_esim_g_repower.rc | default(-1)) == 0" in ready
    assert "nr7101_esim_run_repower" not in ready, "asking for the re-power is not proof it passed"


def test_undo_section_names_every_write(defaults: dict) -> None:
    readme = README.read_text()
    undo = readme.split("## Undo", 1)[1].split("\n## ", 1)[0]
    for path in (defaults["nr7101_esim_install_dir"], defaults["nr7101_esim_gates_path"],
                 f"{defaults['nr7101_esim_remote_dir']}/{defaults['nr7101_esim_lpac_asset']}"):
        assert path in undo, f"undo does not remove {path}"


# ------------------------------------------------------------------ the install ---
def _make_bundle(path: Path) -> str:
    """A tarball with the release layout (root-relative usr/...): a fake lpac
    binary, a driver, a library and a soname symlink."""
    # Built outside the caller's directories: the tests inspect those.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "tree"
        (root / "usr/bin").mkdir(parents=True)
        (root / "usr/lib/lpac/driver").mkdir(parents=True)
        (root / "usr/lib/lpac/lib").mkdir(parents=True)
        lpac = root / "usr/bin/lpac"
        lpac_bytes = b"#!/bin/sh\necho fake-lpac\n"
        lpac.write_bytes(lpac_bytes)
        lpac.chmod(0o755)
        (root / "usr/lib/lpac/driver/driver_http_curl.so").write_bytes(b"driver")
        (root / "usr/lib/lpac/lib/libatomic.so.1").write_bytes(b"libatomic")
        (root / "usr/lib/lpac/lib/liblpac.so.1").write_bytes(b"liblpac")
        os.symlink("liblpac.so.1", root / "usr/lib/lpac/lib/liblpac.so")
        with tarfile.open(path, "w:gz") as tar:
            for member in sorted(root.rglob("*")):
                tar.add(member, arcname="./" + member.relative_to(root).as_posix())
    return hashlib.sha256(lpac_bytes).hexdigest()


def _busybox_path(tmp: Path) -> Path | None:
    """A PATH with only BusyBox applets — the router's userland."""
    if BUSYBOX is None:
        return None
    applets = tmp / "bb"
    applets.mkdir(exist_ok=True)
    for name in ("sh", "tar", "cp", "mv", "rm", "mkdir", "mktemp", "sha256sum", "env", "cat",
                 "dirname", "cut", "grep", "sed", "readlink", "chmod", "sleep", "tr", "wc"):
        link = applets / name
        if not link.exists():
            link.symlink_to(BUSYBOX)
    return applets


@pytest.fixture(scope="module")
def bb_path(tmp_path_factory: pytest.TempPathFactory) -> Path | None:
    return _busybox_path(tmp_path_factory.mktemp("busybox"))


@pytest.mark.skipif(BUSYBOX is None, reason="busybox is not installed")
def test_install_builds_the_tree_the_gates_expect(tmp_path: Path, bb_path: Path) -> None:
    """The release layout is root-relative. Extracting into the install root
    lands the files under <root>/usr/... and the artifact gate fails with
    "lpac not executable". The role maps /usr onto the install root."""
    asset = tmp_path / "lpac-test.tar.gz"
    lpac_sha = _make_bundle(asset)
    remote = tmp_path / "remote"
    remote.mkdir()
    shutil.copy(asset, remote / asset.name)
    root = tmp_path / "opt" / "converge"
    proc = _run_busybox(bb_path, _install_script(lpac_sha),
                        {"@REMOTE@": remote, "@ASSET@": asset.name, "@ROOT@": root})
    assert proc.returncode == 0, proc.stderr
    assert "extracted" in proc.stdout

    assert (root / "bin/lpac").is_file() and os.access(root / "bin/lpac", os.X_OK)
    assert (root / "lib/lpac/driver/driver_http_curl.so").is_file()
    assert (root / "lib/lpac/lib/libatomic.so.1").is_file()
    assert (root / "lib/lpac/lib/liblpac.so").is_symlink(), "cp -a must keep soname symlinks"
    assert not (root / "usr").exists(), "the bundle was extracted as usr/... — the gates cannot find it"
    assert [p.name for p in remote.iterdir()] == [asset.name], "the staging directory was not removed"

    # and the real gate accepts the result
    gate = subprocess.run(
        [str(bb_path / "sh"), str(GATES), "gate_artifact"],
        env={"PATH": str(bb_path), "LPAC_HOME": str(root), "LPAC_BIN": str(root / "bin/lpac"),
             "LPAC_SHA256_EXPECTED": lpac_sha},
        capture_output=True, text=True)
    assert gate.returncode == 0, gate.stdout + gate.stderr


def _install_script(lpac_sha: str) -> str:
    return _render(
        _raw_of(_task(_task_list(), "Extract the pinned lpac bundle")),
        {"nr7101_esim_remote_dir": "@REMOTE@", "nr7101_esim_lpac_asset": "@ASSET@",
         "nr7101_esim_install_dir": "@ROOT@", "nr7101_esim_lpac_sha256": lpac_sha})


def _run_busybox(bb_path: Path, script: str, values: dict,
                 stand_ins: Path | None = None) -> subprocess.CompletedProcess[str]:
    """*stand_ins*: a directory to put first on the script's PATH — a text stand-in
    for an applet the script names against a system path (tests/host_guard.py)."""
    for key, value in values.items():
        script = script.replace(key, shlex.quote(str(value)))
    path = f"{stand_ins}{os.pathsep}{bb_path}" if stand_ins else str(bb_path)
    return subprocess.run([str(bb_path / "sh"), "-c", script], env={"PATH": path},
                          capture_output=True, text=True)


@pytest.mark.skipif(BUSYBOX is None, reason="busybox is not installed")
def test_a_successful_install_replaces_the_tree(tmp_path: Path, bb_path: Path) -> None:
    """Copying over the old tree kept every file of an older bundle (the
    libatomic workaround of a previous install, a renamed driver). A
    successful install swaps the tree: what is on the unit afterwards is what
    the pinned bundle contains."""
    remote = tmp_path / "remote"
    remote.mkdir()
    asset = remote / "lpac-test.tar.gz"
    lpac_sha = _make_bundle(asset)
    root = tmp_path / "opt" / "converge"
    script = _install_script(lpac_sha)
    values = {"@REMOTE@": remote, "@ASSET@": asset.name, "@ROOT@": root}
    _run_busybox(bb_path, script, values)
    stale = root / "lib/lpac/lib/stale-from-an-older-bundle.so"
    stale.write_text("old")
    proc = _run_busybox(bb_path, script, values)
    assert proc.returncode == 0 and "extracted" in proc.stdout, proc.stderr
    assert not stale.exists(), "a file of an older install survived"
    assert not Path(str(root) + ".new").exists()
    assert [p.name for p in remote.iterdir()] == [asset.name], "the staging directory was not removed"


@pytest.mark.skipif(BUSYBOX is None, reason="busybox is not installed")
def test_a_tree_that_fails_verification_never_reaches_the_install_root(
        tmp_path: Path, bb_path: Path) -> None:
    """The binary is hashed where it will live, before the swap. A tree that
    does not carry the pinned binary leaves the previous install untouched."""
    remote = tmp_path / "remote"
    remote.mkdir()
    asset = remote / "lpac-test.tar.gz"
    _make_bundle(asset)
    root = tmp_path / "opt" / "converge"
    (root / "bin").mkdir(parents=True)
    (root / "bin/lpac").write_text("previous install")
    script = _install_script("0" * 64)
    proc = _run_busybox(bb_path, script,
                        {"@REMOTE@": remote, "@ASSET@": asset.name, "@ROOT@": root})
    assert proc.returncode != 0
    assert "does not carry the pinned binary" in proc.stderr
    assert (root / "bin/lpac").read_text() == "previous install"
    assert not Path(str(root) + ".new").exists()
    assert [p.name for p in remote.iterdir()] == [asset.name], "the staging directory was not removed"


@pytest.mark.skipif(BUSYBOX is None, reason="busybox is not installed")
def test_a_short_install_dir_is_refused(tmp_path: Path, bb_path: Path) -> None:
    """The install replaces its tree with rm -rf. A root of `/` or `opt`
    must stop before anything is removed."""
    remote = tmp_path / "remote"
    remote.mkdir()
    asset = remote / "lpac-test.tar.gz"
    lpac_sha = _make_bundle(asset)
    # With @ROOT@ = /opt the script's `rm -rf <root>/…`, `mkdir -p <root>/…`
    # and the rest name a system path, which the unit tier's host guard refuses
    # unless the applets they name are the test's own stand-ins — not BusyBox's
    # real ones, symlinks to the binary (tests/host_guard.py). The script refuses
    # before any applet runs; the stand-ins are there so none could.
    stand_ins = tmp_path / "stand-ins"
    stand_ins.mkdir()
    ran = stand_ins / "ran.log"      # every stand-in writes its name and arguments here: it must stay empty
    for applet in ("tar", "cp", "mv", "rm", "mkdir", "mktemp", "sha256sum", "cat", "dirname", "cut", "grep", "sed",
                   "readlink", "chmod", "sleep", "tr", "wc"):
        (stand_ins / applet).write_text(f'#!/bin/sh\necho "$0 $*" >> "{ran}"\nexit 99\n')   # must never run
        (stand_ins / applet).chmod(0o755)
    for bad in ("/", "/opt", "opt/converge", ""):
        proc = _run_busybox(bb_path, _install_script(lpac_sha),
                            {"@REMOTE@": remote, "@ASSET@": asset.name, "@ROOT@": bad}, stand_ins=stand_ins)
        assert proc.returncode != 0, f"{bad!r} was accepted"
        assert "refusing" in proc.stderr
        assert not ran.exists(), f"{bad!r}: an applet ran behind the refusal: {ran.read_text()!r}"
    assert [p.name for p in remote.iterdir()] == [asset.name], "a refused install staged files"


@pytest.mark.skipif(BUSYBOX is None, reason="busybox is not installed")
def test_extracting_into_the_install_root_is_the_defect(tmp_path: Path, bb_path: Path) -> None:
    """The pin behind the test above: the previous snippet (extract straight
    into the install root) makes the real artifact gate fail."""
    asset = tmp_path / "lpac-test.tar.gz"
    lpac_sha = _make_bundle(asset)
    root = tmp_path / "opt" / "converge"
    old = f"set -e\nmkdir -p {shlex.quote(str(root))}\ncd {shlex.quote(str(root))}\ntar -xzf {shlex.quote(str(asset))}\n"
    subprocess.run([str(bb_path / "sh"), "-c", old], env={"PATH": str(bb_path)}, capture_output=True, text=True, check=True)
    assert (root / "usr/bin/lpac").is_file() and not (root / "bin/lpac").exists()
    gate = subprocess.run(
        [str(bb_path / "sh"), str(GATES), "gate_artifact"],
        env={"PATH": str(bb_path), "LPAC_HOME": str(root), "LPAC_BIN": str(root / "bin/lpac"),
             "LPAC_SHA256_EXPECTED": lpac_sha},
        capture_output=True, text=True)
    assert gate.returncode != 0
    assert "not executable" in gate.stdout + gate.stderr


# ------------------------------------------------------- the play, run for real ---
needs_play = pytest.mark.skipif(ANSIBLE is None or BUSYBOX is None,
                                reason="needs ansible-playbook and busybox on the host")

SCP_SHIM = """#!/bin/sh
# Records the argv it was given, then "transfers": src -> the path after the
# last ':' of the destination.
echo C >> "$SCP_LOG"
printf 'A %s\\n' "$@" >> "$SCP_LOG"
src=""; dst=""
while [ $# -gt 1 ]; do
  case "$1" in
    -P|-i|-o) shift 2 ;;
    -*) shift ;;
    *) if [ -z "$src" ]; then src="$1"; else dst="$1"; fi; shift ;;
  esac
done
[ -z "$dst" ] && dst="$1"
exec /bin/cp "$src" "${dst##*:}"
"""

CAT_SHIM = """#!/bin/sh
# The host is not an NR7101; answer the one identity read like one.
[ "${1:-}" = /tmp/sysinfo/board_name ] && { echo zyxel,nr7101; exit 0; }
exec /bin/cat "$@"
"""

SH_SHIM = """#!/bin/sh
# raw scripts execute under the router's shell (BusyBox ash), not dash.
exec busybox sh "$@"
"""

HOST_READ_SHIM = """#!/bin/sh
# ansible-playbook reads the host's interfaces on its own (`ip link`,
# `ifconfig -a`) before it plays anything: answered with nothing, so the
# host's are not the test's to read (tests/host_guard.py).
exit 1
"""

INVENTORY_TEXT = """all:
  children:
    nr7101:
      hosts:
        dut:
          ansible_connection: local
          ansible_host: 127.0.0.1
          ansible_user: root
"""


class Lab:
    """A localhost stand-in for the unit."""

    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        self.bin = tmp / "bin"
        self.bin.mkdir()
        for name, text in (("scp", SCP_SHIM), ("cat", CAT_SHIM), ("sh", SH_SHIM),
                           ("ip", HOST_READ_SHIM), ("ifconfig", HOST_READ_SHIM)):
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(0o755)
        self.inventory = tmp / "inv.yml"
        self.inventory.write_text(INVENTORY_TEXT)
        self.root = tmp / "unit/opt/converge-r3"
        self.remote = tmp / "unit/tmp"
        self.libexec = tmp / "unit/usr/libexec/nr7101-esim-gates.sh"
        asset = tmp / "host/lpac-test-r3.tar.gz"
        asset.parent.mkdir(parents=True, exist_ok=True)
        self.lpac_sha = _make_bundle(asset)
        self.asset = asset
        self.asset_sha = hashlib.sha256(asset.read_bytes()).hexdigest()
        self.scp_log = tmp / "scp.log"
        self.n = 0

    def reset(self) -> None:
        shutil.rmtree(self.tmp / "unit", ignore_errors=True)
        self.remote.mkdir(parents=True)
        self.scp_log.write_text("")

    def run(self, *, check: bool = False, extra: dict | None = None) -> tuple[int, str]:
        self.n += 1
        vars_file = self.tmp / f"extra{self.n}.yml"
        values: dict = {
            "ansible_shell_executable": str(self.bin / "sh"),
            "nr7101_esim_expected_board": "zyxel,nr7101",
            "nr7101_esim_artifact_path": str(self.asset),
            "nr7101_esim_install_dir": str(self.root),
            "nr7101_esim_remote_dir": str(self.remote),
            "nr7101_esim_gates_path": str(self.libexec),
            # the test bundle stands in for the pinned release
            "nr7101_esim_lpac_sha256": self.lpac_sha,
            "nr7101_esim_asset_sha256": self.asset_sha,
        }
        values.update(extra or {})
        vars_file.write_text(yaml.safe_dump(values))
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env["PATH"] = f"{self.bin}{os.pathsep}{env.get('PATH', os.environ.get('PATH', '/usr/bin:/bin'))}"
        env["SCP_LOG"] = str(self.scp_log)
        env["ANSIBLE_NOCOLOR"] = "1"
        assert ANSIBLE is not None
        args = [ANSIBLE, "-i", str(self.inventory), str(PLAYBOOK), "-e", f"@{vars_file}"]
        if check:
            args.append("--check")
        proc = subprocess.run(args, cwd=REPO, env=env, capture_output=True, text=True, timeout=300)
        return proc.returncode, proc.stdout + proc.stderr

    def scp_calls(self) -> list[list[str]]:
        """Each transfer's arguments (argv[0] excluded — it is the shim)."""
        calls: list[list[str]] = []
        for line in self.scp_log.read_text().splitlines():
            if line == "C":
                calls.append([])
            elif line.startswith("A "):
                calls[-1].append(line[2:])
        return calls


@pytest.fixture(scope="module")
def lab(tmp_path_factory: pytest.TempPathFactory) -> Lab:
    return Lab(tmp_path_factory.mktemp("lab"))


def _task_ok(output: str, words: str) -> bool:
    """True when exactly one task block is named like `words` and it carries
    no fatal line (a skipped task counts as not failed)."""
    blocks = re.split(r"(?m)^TASK \[", output)[1:]
    mine = [b for b in blocks if words.lower() in b.split("]", 1)[0].lower()]
    assert len(mine) == 1, f"expected exactly one task block named like {words!r}, found {len(mine)}"
    return "fatal:" not in mine[0]


@needs_play
def test_the_documented_play_resolves_installs_and_reaches_the_gates(lab: Lab) -> None:
    """Runs the real playbook: the role resolves from the documented command,
    the bundle is installed in the layout the gates read, the gates script
    lands executable, and the artifact gate passes on the result. The play
    stops at the closure gate: the driver is for another architecture than
    the host, and that gate fails closed."""
    lab.reset()
    rc, out = lab.run()
    assert "was not found" not in out, "the role did not resolve"
    assert "Apply the eSIM role" in out
    for words in ("Stage the bundle on the router", "Verify the transferred bundle hash on the router",
                  "Assert the transfer is intact", "Extract the pinned lpac bundle",
                  "Install the gates script on the router",
                  "Make the gates script executable"):
        assert _task_ok(out, words), f"task failed: {words}\n{out[-3000:]}"
    assert _task_ok(out, "Gate — artifact identity"), out[-3000:]
    assert "Gate — shared-object closure" in out and not _task_ok(out, "Gate — shared-object closure"), (
        "the closure gate should refuse a foreign-architecture driver on this host"
    )
    assert rc != 0
    assert (lab.root / "bin/lpac").stat().st_mode & stat.S_IXUSR
    assert (lab.root / "lib/lpac/driver/driver_http_curl.so").is_file()
    assert lab.libexec.is_file() and lab.libexec.stat().st_mode & stat.S_IXUSR
    assert lab.libexec.read_bytes() == GATES.read_bytes(), "the gates script changed on the way"


@needs_play
def test_scp_gets_the_port_key_and_common_args(lab: Lab) -> None:
    """With a port, an identity file and common args set the way every other
    Ansible ssh variable is set, both transfers must carry them."""
    lab.reset()
    key = lab.tmp / "id_test"
    key.write_text("not-a-key")
    common = f"-o UserKnownHostsFile={lab.tmp}/kh -o ConnectTimeout=10"
    lab.run(extra={"ansible_port": 2222, "ansible_ssh_private_key_file": str(key),
                   "ansible_ssh_common_args": common})
    calls = lab.scp_calls()
    assert len(calls) == 2, f"expected the bundle and the gates script to be transferred: {calls}"
    for argv in calls:
        assert argv[:2] == ["-O", "-q"], argv
        assert "-P" in argv and argv[argv.index("-P") + 1] == "2222", argv
        assert "-i" in argv and argv[argv.index("-i") + 1] == str(key), argv
        assert "-o" in argv and f"UserKnownHostsFile={lab.tmp}/kh" in argv[argv.index("-o") + 1], argv
        assert "ConnectTimeout=10" in argv, argv


@needs_play
def test_scp_without_connection_variables_has_no_empty_arguments(lab: Lab) -> None:
    """With nothing set, scp gets the default port and no -i / -o at all. An
    empty argument in their place is a scp error."""
    lab.reset()
    lab.run(extra={"ansible_port": None, "ansible_ssh_private_key_file": None,
                   "ansible_ssh_common_args": None})
    calls = lab.scp_calls()
    assert len(calls) == 2, calls
    for argv in calls:
        assert "-P" in argv and argv[argv.index("-P") + 1] == "22", argv
        assert "-i" not in argv and "-o" not in argv, argv
        assert all(arg.strip() for arg in argv), f"empty argument in {argv}"


@needs_play
def test_scp_brackets_a_bare_ipv6_literal_and_nothing_else(lab: Lab) -> None:
    """The play, run for real: with the unit given as a bare IPv6 address both
    transfers target `[fe80::1%lo]:<path>`; with an IPv4 address the host part is
    the address itself."""
    lab.reset()
    rc, out = lab.run(extra={"ansible_host": "fe80::1%lo"})
    assert _task_ok(out, "Stage the bundle on the router"), out[-3000:]
    calls = lab.scp_calls()
    assert len(calls) == 2, f"expected the bundle and the gates script to be transferred: {calls}"
    for argv in calls:
        assert argv[-1].startswith("root@[fe80::1%lo]:"), argv

    lab.reset()
    lab.run(extra={"ansible_host": "192.0.2.10"})
    calls = lab.scp_calls()
    assert len(calls) == 2, calls
    for argv in calls:
        assert argv[-1].startswith("root@192.0.2.10:"), argv


@needs_play
def test_an_unpinned_bundle_is_refused_before_anything_is_written(lab: Lab) -> None:
    other = lab.tmp / "host/other.tar.gz"
    other.write_text("not the pinned asset")
    lab.reset()
    rc, out = lab.run(extra={"nr7101_esim_artifact_path": str(other)})
    assert rc != 0
    assert "not the pinned" in out and lab.asset_sha in out
    assert lab.scp_calls() == [], "a refused bundle must not be transferred"
    assert not lab.root.exists() and not lab.libexec.exists()


@needs_play
def test_check_mode_writes_nothing_and_says_why(lab: Lab) -> None:
    """`--check` against a unit with nothing installed: no transfer, no
    install, and a message that names what is missing."""
    lab.reset()
    rc, out = lab.run(check=True)
    assert rc != 0
    assert "Nothing is installed on this unit yet" in out, out[-3000:]
    assert lab.scp_calls() == []
    assert not lab.root.exists() and not lab.libexec.exists()
    assert list(lab.remote.iterdir()) == [], "a dry run staged a bundle on the unit"
    assert "changed=0" in out
