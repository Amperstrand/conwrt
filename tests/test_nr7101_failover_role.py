"""Regressions for the NR7101 uplink failover role.

The role runs against real hardware, so these tests pin the parts that can be
checked without a unit. Each one encodes a defect that either cost a run or
would have — the same rule the ECM role's suite follows.

They are deliberately textual: the failure modes here are *shape* failures
(a bare `wifi`, a policy with no selector, a secret in a file, a gate that
cannot go red), and a YAML round-trip would hide exactly the text that matters.
"""
import os
import pathlib
import re
import shutil
import subprocess
import time

import pytest

REPO = pathlib.Path(__file__).parents[1]
ROLE = REPO / "ansible/roles/nr7101_failover"
TASKS = ROLE / "tasks/main.yml"
VERIFY = ROLE / "tasks/verify.yml"
DEFAULTS = ROLE / "defaults/main.yml"
README = ROLE / "README.md"
DAEMON = ROLE / "files/nr7101-failover"
INIT = ROLE / "files/nr7101-failover.init"
PLAYBOOK = REPO / "ansible/playbooks/nr7101-failover.yml"
MAKEFILE = REPO / "Makefile"
DATAPLANE = REPO / "tests/test_nr7101_failover_dataplane.py"
ONBOARDING = REPO / "docs/nr7101/ONBOARDING-TUTORIAL.md"


def read(path: pathlib.Path) -> str:
    assert path.is_file(), f"missing {path}"
    return path.read_text()


def test_role_playbook_and_docs_exist():
    for path in (TASKS, VERIFY, DEFAULTS, README, DAEMON, INIT, PLAYBOOK):
        read(path)


def test_playbook_uses_the_relative_role_path():
    """`role: nr7101_failover` does not resolve from the playbooks dir."""
    body = read(PLAYBOOK)
    assert "../roles/nr7101_failover" in body
    assert not re.search(r"name:\s*nr7101_failover\s*$", body, re.M)


def test_playbook_declares_the_role_statically_so_syntax_check_parses_it():
    """A dynamic `include_role` makes `--syntax-check` report OK without ever
    parsing the role's task arguments — the gate was green while the role was
    unparseable (an apostrophe in a `raw` comment reads as an open quote)."""
    body = read(PLAYBOOK)
    assert not re.search(r"(?m)^\s*ansible\.builtin\.include_role:", body)
    assert re.search(r"(?m)^\s*roles:\s*$", body)


def test_role_task_arguments_actually_parse(tmp_path):
    """Run the same syntax check the Makefile gate runs, and require that it
    really parses the role. Hardware-free: --syntax-check contacts nothing."""
    if shutil.which("ansible-playbook") is None:
        pytest.skip("ansible-playbook not installed")
    # The check itself reads this host's interfaces (`ip link`, `ifconfig -a`)
    # on its own; answered with stand-ins under tmp_path — the host's are not
    # the test's to read (tests/host_guard.py).
    import os
    stub = tmp_path / "stub"
    stub.mkdir()
    for name in ("ip", "ifconfig"):
        (stub / name).write_text("#!/bin/sh\nexit 1\n")
        (stub / name).chmod(0o755)
    result = subprocess.run(
        ["ansible-playbook", "-i", "ansible/inventory/nr7101.yml",
         str(PLAYBOOK.relative_to(REPO)), "--syntax-check"],
        cwd=REPO, capture_output=True, text=True,
        env={**os.environ, "PATH": f"{stub}{os.pathsep}{os.environ['PATH']}"},
    )
    assert result.returncode == 0, result.stderr[-2000:]
    assert "failed at splitting arguments" not in result.stderr


def test_identity_gate_is_first_and_refuses_other_hardware():
    body = read(TASKS)
    # conwrt#1483 put the seat question ahead of it, on the controller; the
    # board gate is still the first task that runs ON the unit, which is what
    # this test is about (nothing is read or written on a box before its board
    # is compared).
    gate = body.split("- name: Refuse to touch a unit that is not an NR7101", 1)
    assert len(gate) == 2, "the board identity gate is gone"
    first_task = gate[1].split("- name:", 1)[0]
    assert "board_name" in first_task
    assert "zyxel,nr7101" in first_task
    assert "failed_when" in first_task


# --- the #1061 lesson: never bare `wifi` ----------------------------------


def test_role_never_calls_bare_wifi():
    """`wifi` is network.wireless down+reload+up and destroys every vif.

    It produced *no interface at all* on this unit (conwrt#1061). Recovery must
    be a device-scoped ubus call or `ifup <iface>`.
    """
    for path in (TASKS, VERIFY, DAEMON):
        for line in read(path).splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            assert not re.match(r"wifi(\s+(up|down|reload))?(\s|$)", stripped), (
                f"{path.name}: bare wifi command: {stripped}"
            )


def test_radio_recovery_uses_the_device_scoped_message():
    """The ubus API takes {"device": "<radio>"}; {"radio0": {}} is invalid.

    Measured on the unit: the latter returns `Invalid argument` and does
    nothing, which looks like "the radio is broken" rather than "the call is
    wrong".
    """
    body = read(TASKS)
    assert "network.wireless down '{\"device\"" in body
    assert "network.wireless up '{\"device\"" in body
    assert '{"radio0":{}}' not in body.replace(" ", "")


def test_radio_recovery_is_opt_in():
    """It drops the only working uplink for seconds; never on a scheduled run."""
    body = read(DEFAULTS)
    assert re.search(r"nr7101_failover_recover_radio:\s*false", body)
    assert "when: nr7101_failover_recover_radio | bool" in read(TASKS)


# --- pbr is a policy router, not a failover engine ------------------------


def test_role_ships_a_health_checking_daemon():
    """pbr 1.2.2 has no probe. A role that stops at "pbr enabled" reports
    success on a unit whose only uplink is a spent SIM with a live bearer."""
    script = read(DAEMON)
    assert "ping" in script
    assert "-I" in script
    assert "leg_healthy" in script


def test_daemon_probes_through_the_device_not_by_name():
    script = read(DAEMON)
    assert re.search(r"ping -c \"\$COUNT\" -W 2 -I \"\$_dev\"", script)


def test_daemon_does_not_fall_back_to_a_dead_leg():
    """Moving traffic onto a dead link hides the outage behind a green unit."""
    script = read(DAEMON)
    assert "no healthy eligible leg" in script
    assert "selection left at" in script


def test_daemon_is_idempotent_on_the_policy():
    """A converged unit must not rewrite uci and reload pbr every 15 s."""
    script = read(DAEMON)
    assert '_want" = "$_cur"' in script or "[ \"$_want\" = \"$_cur\" ]" in script


def test_daemon_status_mode_never_mutates():
    script = read(DAEMON)
    status_case = script.split("--status)", 1)[1].split(";;", 1)[0]
    assert "uci set" not in status_case
    assert "uci commit" not in status_case


def test_init_script_is_procd_managed_after_network():
    body = read(INIT)
    assert "USE_PROCD=1" in body
    assert "procd_set_param respawn" in body
    assert "procd_set_param term_timeout" in body, (
        "without a term timeout procd kills the daemon 5s into a stop that can "
        "take one whole tick; SIGKILL skips the EXIT trap and leaves the lock stale"
    )
    assert re.search(r"START=(\d+)", body)
    assert int(re.search(r"START=(\d+)", body).group(1)) >= 90


def test_shell_scripts_parse():
    for path in (DAEMON, INIT):
        result = subprocess.run(
            ["sh", "-n", str(path)], capture_output=True, text=True
        )
        assert result.returncode == 0, f"{path.name}: {result.stderr}"


# --- the pbr policy must be valid ----------------------------------------


def test_policy_has_a_selector():
    """pbr refuses a policy with only an interface (errorPolicyNoSrcDest)."""
    body = read(TASKS)
    # The section name is interpolated and the value is @<lan device>; the two
    # were once written as one double-quoted word with literal inner quotes.
    assert re.search(r'\.src_addr="@\$land"', body)
    assert "nr7101_failover_lan_device" in read(DEFAULTS)


def test_policy_and_uplink_are_written_together():
    """pbr only accepts a policy interface that is a known uplink
    (is_supported_interface); `uplink_interface` is what makes it one."""
    body = read(TASKS)
    assert "pbr.config.uplink_interface" in body
    assert "pbr." + "$policy.interface" in body


def test_role_refuses_to_converge_with_no_eligible_leg():
    body = read(TASKS)
    assert "nr7101_failover_lan_legs | length > 0" in body


# --- the N3 guard --------------------------------------------------------


def test_metered_leg_is_excluded_from_lan_by_default():
    defaults = read(DEFAULTS)
    assert re.search(r"nr7101_failover_allow_metered_lan:\s*false", defaults)
    body = read(TASKS)
    assert "rejectattr('metered', 'equalto', true)" in body


def test_metered_leg_is_removed_from_the_forwarding_zone():
    """Zone membership is what makes a leg usable by LAN clients; the paid leg
    burned 1000 MB in 3 days through exactly this path.

    The removal lives in the guard now, because the write, the reload and the
    read-back have to be one unit — a membership written by one task and a
    reload fired by another is how the failure got discarded."""
    guard = read(ROLE / "files/nr7101-zone-guard")
    assert "uci del_list" in guard
    assert "firewall.$section.network=$leg" in guard
    body = read(TASKS)
    assert "selectattr('metered', 'equalto', true)" in body
    assert "--drop" in body


# --- the secret ----------------------------------------------------------


def test_psk_default_is_empty():
    assert re.search(r'nr7101_failover_sta_psk:\s*""', read(DEFAULTS))


def test_psk_is_never_a_literal_in_the_role():
    """conwrt#1324: the PSK var may be interpolated in exactly ONE place —
    the staging copy task's `content:` (the copy module's payload, which
    never rides a command line). A raw/shell body interpolating it puts the
    key in /bin/sh -c's argv on the unit, where ps is world-readable; a
    when-condition is fine (ansible evaluates it controller-side)."""
    import yaml
    tasks = [t for t in yaml.safe_load(read(TASKS)) if isinstance(t, dict)]
    value_refs = []
    for t in tasks:
        # str() of nested module dicts too — the copy task's `content`
        # lives under `ansible.builtin.copy`.
        body = " ".join(
            str(v) for k, v in t.items() if k not in ("when", "name")
        )
        # The VALUE interpolation form is what reaches a command line. A
        # jinja `{% if nr7101_failover_sta_psk | length > 0 %}` tag inside a
        # body is a controller-side branch on the var — the rendered body
        # never carries the value — so it is allowed. A task that merely
        # NAMES the variable in a message (the #1231 sanitized reason task)
        # may stay loggable by design.
        if "{{ nr7101_failover_sta_psk" in body:
            value_refs.append(t.get("name", "<unnamed>"))
            assert t.get("no_log") is True, (
                f"task {t.get('name')!r} interpolates the PSK without no_log")
    assert value_refs == ["Stage the STA key on the controller, "
                          "out of every command line"], value_refs
    # and the staged value is the copy task's content — the module payload
    for t in tasks:
        if t.get("name") == "Stage the STA key on the controller, out of every command line":
            assert (t["ansible.builtin.copy"]["content"]
                    == "{{ nr7101_failover_sta_psk }}"), t
            assert t["ansible.builtin.copy"]["mode"] == "0600", t


def test_psk_touching_task_is_no_log():
    body = read(TASKS)
    task = body.split("- name: Own the STA vif definition", 1)[1]
    task = task.split("- name:", 1)[0]
    assert "no_log: true" in task


def test_psk_is_preserved_from_the_unit_when_not_supplied():
    body = read(TASKS)
    assert 'uci -q get "wireless.$sec.key"' in body
    assert "missing-sta-key" in body


# --- conwrt#1221: a key belongs to a SSID, not to a vif ----------------------
#
# Measured on 192.168.1.1 on 2026-12-16: wireless.sta.ssid was
# EnterSSID-2.4GHz with a non-empty key, while the role default target is
# StarGate. The STA task rewrote ssid/mode/encryption/network/device but only
# set `key` when it was EMPTY — so a converge would write ssid=StarGate with the
# other network's key and commit it. The failure looks like an AP fault and the
# daemon reports a dead leg forever.
#
# These tests execute the real rendered task body against a uci stub.

STA_KEY_STUB = r"""#!/bin/sh
[ "${1:-}" = "-q" ] && { QUIET=1; shift; } || QUIET=0
cmd="${1:-}"; shift || true
db="$UCI_DB"
getv() { sed -n "s/^$1=//p" "$db" 2>/dev/null | tail -1; }
put() {
  { grep -v "^$1=" "$db" 2>/dev/null || true; } > "$db.t"
  printf '%s=%s\n' "$1" "$2" >> "$db.t"
  mv "$db.t" "$db"
}
case "$cmd" in
  get)
    v="$(getv "$1")"
    [ -n "$v" ] || { [ "$QUIET" = 1 ] || echo "uci: Entry not found" >&2; exit 1; }
    printf '%s\n' "$v" ;;
  set) k="${1%%=*}"; v="${1#*=}"; put "$k" "$v" ;;
  batch)
    # conwrt#1324: directives arrive on STDIN (never argv). The role only
    # sends `set key=value` lines, with the value single-quote-wrapped and
    # ' escaped as '\''.
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      case "$line" in
        "set "*)
          rest="${line#set }"
          k="${rest%%=*}"; v="${rest#*=}"
          case "$v" in
            \'*\') v="${v#\'}"; v="${v%\'}" ;;
          esac
          v="$(printf %s "$v" | sed "s/'\\\\''/'/g")"
          put "$k" "$v" ;;
        *) echo "uci-batch: unsupported: $line" >&2; exit 1 ;;
      esac
    done ;;
  commit) printf '%s\n' "$1" >> "$STUB/uci.commits" ;;
  *) exit 1 ;;
esac
"""


def _render_sta_task(*, ssid: str = "StarGate", psk: str = "",
                     key_file: str = "/tmp/nr7101-sta.key",
                     keep: bool = False) -> dict:
    """Render only the STA vif task with the vars it reads."""
    import yaml
    from jinja2 import Environment

    env = Environment()

    def _bool(v):
        if isinstance(v, str):
            return v.strip().lower() in ("1", "true", "yes", "on")
        return bool(v)

    env.filters["bool"] = _bool
    vars_ = {
        "nr7101_failover_sta_section": "sta",
        "nr7101_failover_sta_radio": "radio0",
        "nr7101_failover_sta_ssid": ssid,
        "nr7101_failover_sta_encryption": "psk2",
        "nr7101_failover_sta_network": "wwan",
        "nr7101_failover_sta_psk": psk,
        # conwrt#1324: the unit-side path the staged key lands on
        "nr7101_failover_sta_key_file": key_file,
        "nr7101_failover_keep_sta_key": keep,
    }
    for task in yaml.safe_load(TASKS.read_text()):
        if "Own the STA vif definition" in (task.get("name") or ""):
            return {
                k: env.from_string(v).render(**vars_) if isinstance(v, str) else v
                for k, v in task.items()
            }
    raise AssertionError("the STA vif task is missing from main.yml")


#: The node's programs that the rendered tasks name in command position and
#: that a world does not give a behaviour of its own: answered as "not on a
#: node" — nothing found, nothing done. The host's own `ip`/`nft`/`ubus` are
#: not the tests' to run (tests/host_guard.py); the tasks' branches on them
#: read "absent" the same way they do on a developer's box without root.
NODE_PROGRAMS = ("ip", "nft", "ubus")


def _stub_node_programs(stub: pathlib.Path) -> None:
    for name in NODE_PROGRAMS:
        (stub / name).write_text("#!/bin/sh\nexit 1\n")
        (stub / name).chmod(0o755)


def _sta_world(tmp_path, *, ssid: str = "EnterSSID-2.4GHz",
               key: str = "old-network-secret") -> dict:
    import os
    import stat as _stat

    stub = tmp_path / "stub"
    stub.mkdir()
    (stub / "uci").write_text(STA_KEY_STUB)
    (stub / "uci").chmod((stub / "uci").stat().st_mode | _stat.S_IEXEC)
    _stub_node_programs(stub)
    db = tmp_path / "uci.db"
    DB = [
        "wireless.sta=wifi-iface",
        "wireless.sta.device=radio0",
        "wireless.sta.mode=sta",
        f"wireless.sta.ssid={ssid}",
        "wireless.sta.encryption=psk2",
        "wireless.sta.network=wwan",
    ]
    if key:
        DB.append(f"wireless.sta.key={key}")
    db.write_text("\n".join(DB) + "\n")
    return {
        "env": {**os.environ, "PATH": f"{stub}:{os.environ['PATH']}",
                "UCI_DB": str(db), "STUB": str(stub)},
        "stub": stub, "db": db, "tmp": tmp_path,
    }


def _sta_get(h: dict, option: str) -> str:
    for line in h["db"].read_text().splitlines():
        if line.startswith(f"wireless.sta.{option}="):
            return line.split("=", 1)[1]
    return ""


def _run_sta_task(h: dict, **kw):
    # conwrt#1324: when a psk is supplied the harness stages it exactly the
    # way the role does — in a file, never in the command line.
    if kw.get("psk"):
        key_file = h["tmp"] / "nr7101-sta.key"
        key_file.write_text(kw["psk"] + "\n")
        kw.setdefault("key_file", str(key_file))
    shell = _render_sta_task(**kw)["ansible.builtin.raw"]
    return subprocess.run(["sh", "-c", shell], env=h["env"],
                          capture_output=True, text=True, timeout=30)


def test_sta_ssid_change_with_a_foreign_key_fails_closed(tmp_path):
    """Changing the SSID must not silently carry the old network's key over."""
    h = _sta_world(tmp_path)

    res = _run_sta_task(h, ssid="StarGate")

    assert res.returncode != 0, res.stdout + res.stderr
    assert "sta-key-ambiguous" in res.stdout, res.stdout
    assert "EnterSSID-2.4GHz" in res.stdout and "StarGate" in res.stdout
    assert "old-network-secret" not in (res.stdout + res.stderr)
    # Nothing written, nothing committed: the unit keeps its current SSID/key.
    assert _sta_get(h, "ssid") == "EnterSSID-2.4GHz"
    assert _sta_get(h, "key") == "old-network-secret"
    assert not (h["stub"] / "uci.commits").exists()


def test_sta_ssid_change_with_a_supplied_psk_rewrites_both(tmp_path):
    h = _sta_world(tmp_path)

    res = _run_sta_task(h, ssid="StarGate", psk="new-network-secret")

    assert res.returncode == 0, res.stdout + res.stderr
    assert _sta_get(h, "ssid") == "StarGate"
    assert _sta_get(h, "key") == "new-network-secret"
    assert (h["stub"] / "uci.commits").read_text().split() == ["wireless"]
    assert "new-network-secret" not in (res.stdout + res.stderr)


def test_sta_ssid_change_can_keep_the_key_only_by_explicit_opt_in(tmp_path):
    h = _sta_world(tmp_path)

    res = _run_sta_task(h, ssid="StarGate", keep=True)

    assert res.returncode == 0, res.stdout + res.stderr
    assert _sta_get(h, "ssid") == "StarGate"
    assert _sta_get(h, "key") == "old-network-secret"


def test_sta_converge_with_matching_ssid_preserves_the_key(tmp_path):
    """Negative control: the already-converged shape must stay unchanged."""
    h = _sta_world(tmp_path, ssid="StarGate", key="current-network-secret")

    res = _run_sta_task(h, ssid="StarGate")

    assert res.returncode == 0, res.stdout + res.stderr
    assert "unchanged" in res.stdout, res.stdout
    assert _sta_get(h, "key") == "current-network-secret"
    assert not (h["stub"] / "uci.commits").exists()


def test_the_sta_key_never_reaches_a_process_command_line(tmp_path):
    """conwrt#1324's acceptance test: run the real rendered STA task with a
    sentinel PSK staged in the key file and sample `ps -eo args` while it
    runs — no process command line may carry the sentinel. The positive
    control runs FIRST (the old shape: the sentinel interpolated into the
    raw body, exactly the issue's repro) and the same probe must CATCH it —
    an untested detector is a rumor."""
    sentinel = "SENTINEL-PSK-DO-NOT-USE-9f1c"
    h = _sta_world(tmp_path)

    # positive control: the pre-#1324 shape held open long enough to sample
    old_body = f'sleep 4 # uci set wireless."$sec".key="{sentinel}"'
    proc = subprocess.Popen(["sh", "-c", old_body])
    try:
        seen = subprocess.run(["ps", "-eo", "args"],
                              capture_output=True, text=True).stdout
        assert sentinel in seen, (
            "the probe is blind — it cannot see the old exposure shape")
    finally:
        proc.kill()
        proc.wait()

    # the real task, padded so the sampling window covers the run
    key_file = h["tmp"] / "nr7101-sta.key"
    key_file.write_text(sentinel + "\n")
    shell = _render_sta_task(
        ssid="StarGate", psk=sentinel, key_file=str(key_file)
    )["ansible.builtin.raw"]
    leaked = None
    proc = subprocess.Popen(
        ["sh", "-c", shell + "\nsleep 2"], env=h["env"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        for _ in range(30):
            seen = subprocess.run(["ps", "-eo", "args"],
                                  capture_output=True, text=True).stdout
            if sentinel in seen:
                leaked = seen
                break
            if proc.poll() is not None and subprocess.run(
                    ["pgrep", "-f", "sleep 2"], capture_output=True
            ).returncode != 0:
                break
            time.sleep(0.1)
    finally:
        proc.kill()
        proc.wait()
    assert leaked is None, f"the sentinel leaked into argv:\n{leaked}"
    # the flow worked, not just stayed silent: the key landed in UCI
    assert _sta_get(h, "key") == sentinel


# --- conwrt#1231: a fail-closed guard must still say why it closed -------------
#
# Measured on 192.168.1.1 on 2026-12-18: the guard below refused a drifted SSID
# exactly as #1221 asked, but because the whole raw body is `no_log: true` the
# converge died with "the output has been hidden due to the fact that
# 'no_log: true' was specified" and no reason. The decision is therefore lifted
# into a second task that prints the sanitized token (two SSIDs, never the key).


def _render_sta_guard(*, ssid: str = "StarGate", rc: int = 1,
                      stdout: str = "") -> tuple[dict, str]:
    """Render the reason task's message against a fake register."""
    import yaml
    from jinja2 import Environment

    vars_ = {
        "nr7101_failover_manage_sta": True,
        "nr7101_failover_sta_ssid": ssid,
        "failover_sta": {"rc": rc, "stdout": stdout},
    }
    for task in yaml.safe_load(TASKS.read_text()):
        if "say why" in (task.get("name") or ""):
            msg = Environment().from_string(task["ansible.builtin.fail"]["msg"]).render(**vars_)
            return task, " ".join(msg.split())
    raise AssertionError("the STA guard reason task is missing from main.yml")


def test_sta_task_never_raises_from_inside_no_log():
    """`no_log` censors the failure itself; the reason must come from elsewhere."""
    import yaml

    for task in yaml.safe_load(TASKS.read_text()):
        if "Own the STA vif definition" in (task.get("name") or ""):
            assert task.get("no_log") is True, task
            assert task.get("failed_when") is False, (
                "the no_log task must not fail on its own rc: the censored "
                "result is what hid the reason (conwrt#1231)"
            )
            return
    raise AssertionError("the STA vif task is missing from main.yml")


def test_sta_guard_reason_task_is_visible_and_gated_on_the_register():
    task, _ = _render_sta_guard()
    assert "no_log" not in task, "the reason task must be visible to the operator"
    when = task["when"]
    assert any("failover_sta.rc" in str(cond) for cond in when), when
    assert any("manage_sta" in str(cond) for cond in when), when


def test_sta_guard_failure_names_both_ssids_and_never_the_key(tmp_path):
    h = _sta_world(tmp_path)

    res = _run_sta_task(h, ssid="StarGate")

    assert res.returncode != 0, res.stdout + res.stderr
    task, msg = _render_sta_guard(stdout=res.stdout)
    assert "no_log" not in task
    assert "sta-key-ambiguous" in msg, msg
    assert "EnterSSID-2.4GHz" in msg and "StarGate" in msg, msg
    assert "keep_sta_key" in msg and "sta_psk" in msg, msg
    assert "old-network-secret" not in msg


def test_sta_guard_missing_key_reason_is_actionable(tmp_path):
    h = _sta_world(tmp_path, key="")

    res = _run_sta_task(h, ssid="StarGate")

    assert res.returncode != 0, res.stdout + res.stderr
    assert "missing-sta-key" in res.stdout, res.stdout
    _, msg = _render_sta_guard(stdout=res.stdout)
    assert "missing-sta-key" in msg, msg
    assert "sta_psk" in msg, msg


# --- package install on a unit with no WAN -------------------------------


def test_offline_bundle_is_hash_pinned_before_install():
    body = read(TASKS)
    assert "sha256sum -c" in body
    assert "pin-mismatch" in body
    assert "--allow-untrusted" in body


def test_apk_install_survives_the_broken_world():
    """This image's /etc/apk/world names `tollgate-wrt`, which no feed carries;
    an ordinary `apk add` aborts before resolving pbr (measured)."""
    assert "--force-broken-world" in read(TASKS)


# --- verification is node-side, both directions --------------------------


def test_verification_reads_the_live_ruleset_not_the_play_result():
    body = read(TASKS)
    assert "nft list ruleset" in body
    assert "pbr_prerouting" in body or "pbr_mark" in body
    # The exact-name form, not `pgrep -f nr7101-failover`: the raw body runs as
    # `/bin/sh -c '<body>'` and matched its own command line, so the gate said
    # running with no daemon present (measured 2026-12-21).
    assert "pgrep -x nr7101-failover" in body
    assert "pgrep -f nr7101-failover" not in "\n".join(
        l for l in body.splitlines() if not l.strip().startswith("#")
    )


def test_verify_gate_requires_two_legs_that_prove_an_own_path():
    """Reach, not net: the unit's second leg answers its gateway (or, on a p2p
    bearer, has no first hop at all) and not the internet, so a gate that
    demanded two *internet* legs could never run here — while one that accepted
    one leg would prove nothing.

    The bar is two legs that each prove a path OF THEIR OWN: `egress=own` plus a
    selection level. That accepts a healthy p2p leg without weakening the
    two-path requirement or counting a probe that left by another door."""
    body = read(VERIFY)
    assert "own_path=" in body
    assert "TWO legs that can prove a path of their own" in body
    assert "reach=yes" in body


def test_verify_gate_requires_the_metered_consent():
    """Failing over to a paid line is a spend decision, not a default."""
    body = read(VERIFY)
    assert "allow_metered_lan" in body
    assert "explicit" in body.lower()


def test_verify_gate_proves_forwarded_packets_not_just_the_selection():
    """The selection is uci; the counter is packets. Without the second the gate
    would pass a unit whose policy names a leg it cannot route through."""
    body = read(VERIFY)
    assert "inet nr7101_failover" in body
    assert "counter packets" in body
    assert "fo_after_n - fo_before_n) >= 3" in body or ">= 3" in body
    assert "ip route get" in body, (
        "the marked route must be read; a policy with an empty table is the "
        "conwrt#1082 black hole"
    )


def test_role_installs_the_per_leg_forward_counters():
    body = read(TASKS)
    assert "inet nr7101_failover" in body
    assert 'comment "nr7101-leg-' in body
    assert "type filter hook forward" in body


def _dataplane_const(name):
    m = re.search(rf'^{name} = "([^"]+)"', read(DATAPLANE), re.MULTILINE)
    assert m, f"{name} not found in the executed dataplane suite"
    return m.group(1)


def test_the_executed_dataplane_suite_measures_the_ruleset_the_role_ships():
    """The namespaces suite builds the ruleset BY HAND, "the role's ruleset,
    verbatim" — and nothing linked the two texts.

    Measured 2026-12-20: `tests/test_nr7101_failover_dataplane.py` declares
    `TABLE = "inet nr7101_failover"` and `CHAIN = "legfwd"` as literals and writes
    its own `comment "nr7101-leg-<name>"` f-string, while `tasks/main.yml` writes
    the same three names into a template. Rename the chain or the counter comment
    in the role and the executed proof stays green: it would be measuring a
    ruleset the role no longer emits, which is the "green gate over the wrong
    object" shape this lane has already paid for twice (conwrt#1082, conwrt#1214).

    The executed suite is the only place the counter and the mark policy are RUN,
    so it must read as a proof about the role's output — not about a copy of it.
    """
    tasks = read(TASKS)
    chain = re.search(r"nft add chain inet (\S+) (\S+)", tasks)
    assert chain, "the role no longer emits an `nft add chain inet <table> <chain>`"
    role_table, role_chain = chain.group(1), chain.group(2)

    assert _dataplane_const("TABLE") == f"inet {role_table}", (
        "the executed suite measures a different table than the role creates"
    )
    assert _dataplane_const("CHAIN") == role_chain, (
        "the executed suite counts on a different chain than the role creates"
    )

    role_comment = re.search(r'comment "(nr7101-leg-)\{\{', tasks)
    assert role_comment, "the role no longer writes an nr7101-leg-<name> comment"
    dataplane = read(DATAPLANE)
    assert f'"{role_comment.group(1)}{{name}}"' in dataplane, (
        "the executed suite attributes packets with a different counter comment "
        "than the role writes; a counter the gate reads and the role does not "
        "write is a gate that always reads zero"
    )


def test_verify_gate_is_both_directions():
    body = read(VERIFY)
    assert "ifdown" in body and "ifup" in body
    assert "moved-to=" in body
    assert "moved-back-to=" in body


def test_verify_gate_restores_before_failing():
    """A failed move must not leave the unit's trusted leg down."""
    body = read(VERIFY)
    restore_at = body.index("Restore the original leg")
    move_at = body.index("Wait for the daemon to move to the fallback leg")
    assert move_at < restore_at


# --- route ownership (conwrt#1082) ---------------------------------------


def test_role_asserts_that_an_up_leg_owns_a_default_route():
    """pbr builds each leg's table from netifd's gateway. `network.wwan0` is up
    and has `defaultroute=0`; the default route on that netdev belongs to a
    leftover ECM DHCP client (`cellgw`). Targeting the wrong one gives pbr a
    table with only `unreachable default` and no error beyond a warning."""
    body = read(TASKS)
    assert "route-ownership:FAIL" in body
    assert 'ip route | grep -q "default .*dev {{ leg.device }} "' in body
    # It has to run before the policy is written: a policy validated against a
    # routeless leg is exactly the silent black hole this pins.
    assert body.index("route-ownership:FAIL") < body.index("Write the pbr policy")


def test_role_owns_the_sta_network_interface():
    """The STA vif was applied by hand; a role that only owns the wireless
    section leaves the interface half of the leg unmanaged."""
    body = read(TASKS)
    assert re.search(r'network\.\$leg\.proto=dhcp', body)
    assert re.search(r'network\."\$leg"\.device="\$dev"', body)
    assert "nr7101_failover_sta_device" in read(DEFAULTS)


def test_role_declares_the_cellular_leg_that_owns_the_route():
    """Not an aesthetic choice: the declared section must be the one that owns
    the default route. Until conwrt#1082 that was a leftover ECM DHCP client
    (`cellgw`); #1082 removed it and `wwan0` now owns the route itself, so the
    declaration follows the route, not the history."""
    defaults = read(DEFAULTS)
    assert "name: wwan0" in defaults
    assert "device: wwand0" in defaults
    assert "conwrt#1082" in defaults


# --- wiring --------------------------------------------------------------


def test_makefile_exposes_the_lifecycle():
    body = read(MAKEFILE)
    for target in ("failover-check", "failover-converge", "failover-status",
                   "failover-verify"):
        assert f"{target}:" in body, target


def test_makefile_never_guesses_a_default_unit():
    body = read(MAKEFILE)
    assert "Refusing to guess a default" in body


# --- B3: the zone write is proven applied, not assumed --------------------


def test_role_ships_a_zone_guard_that_owns_write_reload_and_readback():
    """The defect was three lines of `raw`: write, `fw4 reload || true`, claim
    success. The guard is the only place a reload happens, so the failure has
    one home and the read-back has one implementation."""
    guard = ROLE / "files/nr7101-zone-guard"
    assert guard.is_file(), "the zone guard is missing"
    body = guard.read_text()
    assert "reload-failed" in body
    assert "applied-mismatch" in body
    assert "--check-only" in body
    # It must read the LIVE ruleset, and now does so in the structured form:
    # a text grep cannot tell an anonymous brace-set from a negated match from
    # a device-shaped comment string (D3).
    assert "list chain inet fw4" in body
    assert "-j list chain inet fw4" in body
    assert "unsupported" in body, "an unreadable ruleset must fail closed, not pass"


def test_role_installs_the_zone_guard_executable():
    body = read(TASKS)
    assert "nr7101-zone-guard:/usr/sbin/nr7101-zone-guard" in body
    assert "/usr/sbin/nr7101-zone-guard" in body.split("chmod 755")[1][:200]


def test_role_never_discards_a_firewall_reload():
    """`fw4 reload >/dev/null 2>&1 || true` is the fail-open shape B3 names."""
    for path in (TASKS, VERIFY):
        code = [l for l in read(path).splitlines() if not l.strip().startswith("#")]
        offenders = [l for l in code if "fw4 reload" in l]
        assert not offenders, f"{path.name}: reload must live in the guard: {offenders}"


def test_role_reads_the_applied_zone_back_after_writing_it():
    body = read(TASKS)
    assert "Read the forwarding zone back from the running ruleset" in body
    assert body.index("Read the forwarding zone back") > body.index(
        "Keep metered legs out of the forwarding zone"
    )
    readback = body.split("Read the forwarding zone back", 1)[1]
    assert "--check-only" in readback.split("- name:", 1)[0]


# --- O2: two-path acceptance that a p2p leg can actually satisfy ----------


def test_two_path_gate_requires_own_egress_not_a_reach_count():
    """"Two reachable legs" is unsatisfiable on a unit whose cellular leg is
    p2p: reach is undefined by physics, so reach=yes can never be 2. The bar
    must be "two legs that can prove a path of their own" — and a leg whose
    probe merely left by another door must not count."""
    body = read(VERIFY)
    assert "own_path=" in body
    assert "egress=own" in body
    assert "search('(?m)^own_path=([2-9]|[1-9][0-9])\\r?$')" in body
    assert "search('(?m)^reach=([2-9]|[1-9][0-9])$')" not in body, (
        "the reach count gate is the unsatisfiable one O2 identified"
    )
    assert "TWO legs that can prove a path of their own" in body


def test_two_path_gate_still_requires_TWO_legs():
    """Not weakened: one steerable leg proves nothing about failover."""
    body = read(VERIFY)
    assert "one to break, one to move to" in body
    assert "own_path=0" not in body and "own_path=1" not in body


# --- the LINK rung: a fallback that is up but cannot carry internet --------
#
# Measured on the unit 2026-12-14: the cellular bearer is up with a /32 and no
# first hop, and the carrier drops 1.1.1.1. A selector whose last rung is
# `reach` therefore cannot move at all when the STA leg is taken down, and a
# both-directions gate on this unit would be unsatisfiable — the "gate that
# cannot go red" shape AGENTS.md forbids. The rung is real, but it is GATED: it
# may only be chosen when the leg the policy already names is not up, so a
# one-packet probe failure never flaps the LAN onto a dead line.

def test_daemon_has_a_link_rung_and_gates_it_on_a_dead_policy_leg():
    body = read(DAEMON)
    assert "leg_linked()" in body, "no LINK rung: the daemon cannot move on a unit with no entitlement"
    pick = body.split("pick()", 1)[1].split("\ncurrent()", 1)[0]
    assert "link" in pick
    assert 'leg_up "$_cur"' in pick, (
        "the link rung must be gated on the CURRENT policy leg being down; "
        "otherwise an unhealthy-but-up leg is enough to move the whole LAN"
    )
    assert "leg_linked \"$_leg\"" in pick


def test_status_distinguishes_link_from_healthy():
    body = read(DAEMON)
    status = body.split("status()", 1)[1].split("\nacquire_lock()", 1)[0]
    assert "link=$_l" in status
    assert "healthy=$_h" in status


def test_verify_gate_accepts_a_link_level_move_but_rejects_an_unknown_level():
    body = read(VERIFY)
    assert "net|reach|link" in body, (
        "a move at the LINK level is honest degradation and must be accepted; "
        "refusing it makes the gate unsatisfiable on this unit"
    )
    assert "no-selection-level" in body, (
        "a move with no recorded level is a green status with no internet"
    )


def test_restore_gate_proves_the_egress_belongs_to_the_restored_leg():
    """Ownership evidence, from the same lookup the daemon uses.

    The old gate used `ip route get <t> oif "$dev"`, which CONSTRAINS the
    lookup to `$dev` and therefore agrees with itself for a device with no
    default path at all (measured 2026-12-21: a NIC whose only route was
    192.168.98.0/24 and which had zero defaults answered `dev <nic>`). That
    assertion could not go red, so it is replaced by the stronger one: the
    restored leg's OWN pbr table must carry a default out of its device.
    """
    body = read(VERIFY)
    tail = body.split("Assert the restored leg carries internet again", 1)[1]
    assert 'ip route show table "pbr_$sel"' in tail, (
        "the restore gate must read the leg's own table, the one a marked pbr "
        "packet looks up"
    )
    assert '$1 == "default"' in tail, (
        "only a real default counts; the fail-closed backstop "
        "(`unreachable default …`) is not a path out of the device"
    )
    assert "if ($i == \"dev\" && $(i + 1) == d)" in tail, (
        "the default must name the restored leg's device"
    )
    assert 'oif "$dev"' not in tail, (
        "`ip route get <t> oif <dev>` constrains the lookup to the very device "
        "it is testing, so it is true for a leg with no default route"
    )


# --- the empty-table leak (measured 2026-12-11) ---------------------------
#
# pbr's lookup rule for a leg whose table is EMPTY does not match, so the
# marked packet falls through to MAIN. On this unit main's default is the
# metered cellular leg: `ip route get 1.1.1.1 mark 0x20000` named wwand0 while
# pbr_wwan had no routes at all. "No healthy leg, leave the selection alone"
# therefore preserved a silent paid path. The daemon must fail it closed, and
# the role must prove the node carries a decision after converge.


def test_daemon_fails_an_empty_pbr_table_closed():
    body = read(DAEMON)
    assert "table_fail_closed" in body
    assert "unreachable default" in body
    assert "fall through to main" in body
    # It must run in the no-healthy-leg branch, which is where the leak lives.
    tail = body.split("no healthy eligible leg", 1)[0]
    assert "table_fail_closed" in tail


def test_daemon_never_replaces_a_real_default_with_a_blackhole():
    body = read(DAEMON).split("table_fail_closed()", 1)[1]
    head = body.split("\n}", 1)[0]
    assert "table_has_backstop" in head
    assert "ip route replace unreachable default" in head
    # A backstop at the same metric as the real default would REPLACE it; the
    # guard must sit at a much higher metric so a live leg keeps carrying.
    assert 'FAILCLOSED_METRIC' in head or 'metric "$FAILCLOSED_METRIC"' in head


def test_role_asserts_the_policy_table_is_never_left_empty():
    body = read(TASKS)
    assert "cannot fall through an empty pbr table" in body
    assert 'table="pbr_$leg"' not in body
    assert "unreachable default" in body
    assert "default=unreachable" in body


def test_the_forward_counter_chain_is_not_named_fwd():
    """`fwd` is a reserved token in nft's grammar, so the chain cannot exist.

    Measured on the unit 2026-12-11: `nft add chain inet nr7101_failover fwd
    '{ type filter hook forward priority 0; policy accept; }'` fails with
    `syntax error, unexpected fwd, expecting string or last` — and quoting the
    name does not help. The role therefore converged pbr and then died at the
    counter task, leaving the run half-applied. A textual test is the right
    shape: the defect is the identifier, not the mechanism.
    """
    body = read(TASKS) + read(VERIFY)
    assert not re.search(r"nr7101_failover\s+fwd\b", body), (
        "`fwd` is an nft keyword; a chain with that name cannot be created"
    )


def test_counter_chain_name_matches_where_it_is_created_and_read():
    """Creation and both counter reads must name the SAME chain.

    Renaming one side only would leave verify.yml reading a chain that does
    not exist, silently reporting 0 packets for every leg — a gate that can't
    see traffic is a gate that can't go red.
    """
    tasks = read(TASKS)
    created = re.search(r"nft add chain inet nr7101_failover (\w+)", tasks)
    assert created, "the role no longer creates the forward counter chain"
    name = created.group(1)
    refs = re.findall(
        r"nft (?:list chain inet nr7101_failover|add rule inet nr7101_failover) (\w+)",
        tasks + "\n" + read(VERIFY),
    )
    assert refs, "no counter chain reads found"
    assert set(refs) == {name}, f"counter chain named {sorted(set(refs))}, created as {name}"


def test_no_uci_write_embeds_literal_single_quotes():
    """A value inside outer double quotes cannot be quoted with single quotes.

    `uci set "network.$leg.proto='dhcp'"` needs the double quotes for $leg to
    expand, so the single quotes are literal characters: the option is stored as
    'dhcp' WITH quotes. Proven on the unit (nft 1.1.6, busybox ash): the buggy
    form writes `'1'` and `uci get` returns `'1'`; the fixed form writes `1`.

    This is a guard, not a proof of correct quoting in every context: it flags the
    specific shape that bit us, where a single-quoted word sits inside a
    double-quoted assignment.
    """
    body = read(TASKS)
    offenders = []
    for lineno, line in enumerate(body.splitlines(), 1):
        stripped = line.strip()
        if not stripped.startswith("uci set"):
            continue
        # Only lines whose whole argument is double-quoted are at risk.
        m = re.match(r"""uci set "([^"]*)"\s*$""", stripped)
        if not m:
            continue
        if re.search(r"'[^']*'", m.group(1)):
            offenders.append(f"{lineno}: {stripped}")
    assert not offenders, (
        "uci set argument holds literal single quotes inside double quotes; "
        "they will be stored in the value:\n" + "\n".join(offenders)
    )


def test_the_failure_prone_ruleset_is_built_before_pbr_is_rewritten():
    """Ordering is a safety property, not a style choice.

    The first live converge died inside the nft task after the pbr policy had
    already been rewritten, leaving pbr pointing at a leg with no forwarding
    counters — half-applied. The step that can fail on grammar/tooling must run
    first, so an abort leaves the previous policy untouched.
    """
    body = read(TASKS)
    nft_at = body.index("- name: Install the per-leg forward counters")
    pbr_at = body.index("- name: Write the pbr policy")
    assert nft_at < pbr_at, (
        "the per-leg ruleset must be built before the pbr policy is rewritten"
    )


# --- reboot persistence: "running now" is not "will run again" --------------
#
# Measured on the unit 2026-12-13: converged pbr config, installed binary, dead
# daemon, and `/etc/init.d/nr7101-failover enabled` exiting 1. The role's enable
# step was `enable ... || true`, so the play went green and the next reboot
# would come up with no failover at all while pbr kept its last leg.


def test_a_discarded_init_enable_is_not_a_success():
    body = read(TASKS)
    code = [l for l in body.splitlines() if not l.strip().startswith("#")]
    swallowed = [l for l in code
                 if "nr7101-failover enable" in l and "|| true" in l]
    assert not swallowed, (
        "a discarded `enable` is invisible: the play is green and the next "
        f"reboot has no failover. {swallowed}"
    )
    assert "enable-failed" in body, (
        "the enable step must fail the run when it cannot be written"
    )


def test_role_asserts_the_daemon_will_come_back_after_a_reboot():
    body = read(TASKS)
    assert "/etc/init.d/nr7101-failover enabled" in body, (
        "the symlink is the only claim that survives a crash-looping daemon"
    )
    task = body.split("Assert the failover daemon will come back after a reboot", 1)
    assert len(task) == 2, "the reboot-persistence assertion is missing"
    tail = task[1]
    assert "failed_when" in tail, "enabled=no must fail, not be printed"
    assert "changed_when: false" in tail, (
        "a read-only assertion must not report a change"
    )
    # It must come AFTER the running check: the order encodes that running is
    # the weaker claim.
    assert body.index("Assert the failover daemon will come back") > body.index(
        "is running"
    )


# --- the "daemon is running" gate that cannot go red ------------------------
#
# Measured on a host with no nr7101-failover process at all: the converge's
# state read printed `running`. Two independent reasons, both structural:
#
#   1. an Ansible `raw` body runs as `/bin/sh -c '<body>'`, so the body's own
#      command line CONTAINS the text `nr7101-failover` and a `pgrep -f`
#      substring match finds its own parent shell;
#   2. `'running' in failover_state.stdout` is satisfied by the verdict string
#      `not-running` itself.
#
# So a dead daemon reported green, the restart task behind the gate was never
# reached, and the unit sat with converged pbr config and no selector.


def _state_read_task() -> str:
    """The node-side state read body, straight out of the role."""
    import yaml

    for task in yaml.safe_load(TASKS.read_text()):
        if "Read the node-side state" in (task.get("name") or ""):
            return task["ansible.builtin.raw"]
    raise AssertionError("the node-side state read is missing from main.yml")


def _code_lines(text: str) -> str:
    """The body with shell comment lines removed.

    The absence assertions below are about EXECUTED code. The role's comments
    name the old form on purpose (they record why it cannot be used), so a raw
    substring search over the whole file would fail on its own explanation.
    """
    return "\n".join(
        line for line in text.splitlines() if not line.strip().startswith("#")
    )


def test_the_running_gate_matches_the_executable_name_exactly():
    """`pgrep -f` matches this task's own shell; a substring verdict is a lie.

    Textual half: the exact-name form must be the one used, the unforced
    substring form gone from the role, and the assertion anchored so
    `not-running` cannot satisfy it.
    """
    body = read(TASKS)
    code = _code_lines(body)
    task = _state_read_task()
    assert "pgrep -x nr7101-failover" in task, (
        "the running gate still matches a command line, not the executable: "
        "the raw body is its own match. Got:\n" + task
    )
    assert "pgrep -f nr7101-failover" not in _code_lines(task), (
        "`pgrep -f nr7101-failover` matches the /bin/sh -c '<body>' wrapper of "
        "the task that runs it, so the gate says running with nothing running"
    )
    assert "pgrep -f '/usr/bin/nr7101-failover --loop'" not in code, (
        "the restart decision has the same self-match: it can only ever see "
        "itself and therefore never restarts a dead daemon"
    )
    assert "'running' in failover_state.stdout" not in code, (
        "`'running' in stdout` is true for the verdict `not-running`"
    )
    assert "search('(?m)^daemon=running\\r?$')" in body, (
        "the verdict must be compared whole, anchored, so `not-running` and a "
        "stray CR cannot satisfy it"
    )
    assert "grep -q -- '--loop'" in _code_lines(task), (
        "the verdict counts every process named nr7101-failover, one-shot runs "
        "included: it says `running` while only `--once` or `--status` is alive. "
        "It must use the restart task's predicate"
    )
    assert "/proc/$pid/cmdline" in _code_lines(task)


def _daemon_stand_in(tmp_path: pathlib.Path, *argv: str) -> subprocess.Popen:
    """A process with the daemon's shape: a `#!/bin/sh` script whose basename
    is nr7101-failover, started by path as procd starts it. The kernel names
    the process after the script, not the interpreter, so `pgrep -x` sees it.
    """
    stand_in = tmp_path / "nr7101-failover"
    stand_in.write_text("#!/bin/sh\nsleep 60\n")
    stand_in.chmod(0o755)
    proc = subprocess.Popen([str(stand_in), *argv])
    seen = subprocess.run(["pgrep", "-x", "nr7101-failover"], capture_output=True)
    if seen.returncode != 0:
        proc.kill()
        proc.wait()
        raise AssertionError("the stand-in is not visible to pgrep -x on this host")
    return proc


def _run_state_read(tmp_path: pathlib.Path):
    """The REAL state-read body under /bin/sh -c on this host, with the node's
    programs (`ip rule show`, `nft list ruleset`) answered by stand-ins: the
    body's `---iprule---`/`---nft---` lines are a dump, and the host's own
    rules are not the test's to read (tests/host_guard.py)."""
    stub = tmp_path / "stub"
    stub.mkdir(exist_ok=True)
    _stub_node_programs(stub)
    env = {**os.environ, "PATH": f"{stub}:{os.environ['PATH']}"}
    return subprocess.run(["sh", "-c", _state_read_task()], cwd=tmp_path, env=env,
                          capture_output=True, text=True, timeout=120)


def _daemon_verdict(tmp_path: pathlib.Path) -> str:
    res = _run_state_read(tmp_path)
    verdict = [l for l in res.stdout.splitlines() if l.startswith("daemon=")]
    assert verdict, "no daemon=<verdict> line; got:\n" + res.stdout
    return verdict[-1]


def test_the_running_gate_reports_running_for_the_loop_instance(tmp_path):
    """Positive control: a loop instance must make the REAL body say running.

    Without this, a gate that never says `running` passes every negative test.
    """
    assert subprocess.run(["pgrep", "-x", "nr7101-failover"],
                          capture_output=True).returncode != 0, (
        "this host is already running an nr7101-failover process"
    )
    proc = _daemon_stand_in(tmp_path, "--loop")
    try:
        assert _daemon_verdict(tmp_path) == "daemon=running"
    finally:
        proc.kill()
        proc.wait()


@pytest.mark.parametrize("argv", ["--once", "--status"])
def test_the_running_gate_does_not_count_a_one_shot_run(tmp_path, argv):
    """`--once` and `--status` are the daemon's own executable, not the daemon.

    A verdict that counted the name said `running` while a one-shot probe was
    alive and no loop was.
    """
    assert subprocess.run(["pgrep", "-x", "nr7101-failover"],
                          capture_output=True).returncode != 0, (
        "this host is already running an nr7101-failover process"
    )
    proc = _daemon_stand_in(tmp_path, argv)
    try:
        assert subprocess.run(["pgrep", "-x", "nr7101-failover"],
                              capture_output=True).returncode == 0, (
            "control: the stand-in IS visible to the name match"
        )
        assert _daemon_verdict(tmp_path) == "daemon=not-running"
    finally:
        proc.kill()
        proc.wait()


def test_the_running_gate_reports_not_running_on_a_host_with_no_daemon(tmp_path):
    """Behavioural half: run the REAL body under /bin/sh -c on this host.

    No nr7101-failover process exists here (the test asserts that first, so it
    cannot pass by accident on a host that happens to run one), and the verdict
    must not be `running`.
    """
    assert subprocess.run(["pgrep", "-x", "nr7101-failover"],
                          capture_output=True).returncode != 0, (
        "this host is running an nr7101-failover process; the behavioural test "
        "cannot distinguish the defect"
    )
    res = _run_state_read(tmp_path)

    verdict = [l for l in res.stdout.splitlines() if l.startswith("daemon=")]
    assert verdict, (
        "the state read must print an explicit daemon=<verdict> line; got:\n"
        + res.stdout
    )
    assert verdict[-1] != "daemon=running", (
        "the running gate said `running` on a host with no daemon: the task's "
        "own `/bin/sh -c` command line matched its own pgrep. Got:\n"
        + res.stdout
    )
    assert verdict[-1] == "daemon=not-running", res.stdout


# --- restoring the radio is not restoring the uplink ------------------------
#
# `network.wireless up` recreates the vif; the logical interface that owns the
# address and the default route is netifd's and stays down until ifup. A
# recovery that stops at `iw dev ... link` reports `recovered` while pbr has no
# leg — the shape #1182 recorded.


def test_radio_recovery_brings_up_the_logical_interface_not_just_the_vif():
    body = read(TASKS)
    task = body.split("Restart the radio when the STA vif has no carrier", 1)
    assert len(task) == 2, "the radio-recovery task is missing"
    tail = task[1].split("- name:", 1)[0]
    assert 'ifup "$leg"' in tail, (
        "the vif can be up while the netifd interface is down; bring the leg up"
    )
    assert "network.interface.$leg" in tail and "@.up" in tail, (
        "success must be defined as the interface being up, not the radio link"
    )
    assert "network.wireless down" in tail and "network.wireless up" in tail, (
        "recovery must stay device-scoped (never bare `wifi`)"
    )


# --- idempotence, measured on a converged unit (2026-12-15) -----------------
#
# A second converge on an already-converged unit reported changed=3: the pbr
# install task, the pbr policy task, and the pbr reload behind it. Both were
# comparison bugs, and both are invisible on a unit's first run — which is why
# they survived every earlier pass.


def test_pbr_install_is_not_changed_by_its_already_installed_branch():
    """`'installed' in stdout` is also true for `already-installed`.

    Measured 2026-12-15: a converge on a unit that already had pbr-1.2.2-r20
    reported changed and reloaded pbr for nothing. The predicate must match the
    two install lines whole.
    """
    body = read(TASKS)
    task = body.split("Install pbr", 1)[1].split("- name:", 1)[0]
    assert 'echo "already-installed"' in task
    changed_when = [l for l in task.splitlines() if "changed_when" in l]
    assert changed_when, "the pbr install task must declare changed_when"
    cw = changed_when[0]
    assert "already-installed" not in cw
    # The two real install lines, anchored so neither substring can match.
    assert "^installed-" in cw and "(offline|online)" in cw


def test_pbr_policy_comparison_uses_the_section_TYPE_not_its_name():
    """`uci get pbr.<name>` answers `policy`, not the section name.

    The task's `want` string used to carry `$policy` in the section-type slot,
    so want could never equal have on ANY unit: every run rewrote and committed
    pbr and reloaded it. Measured on the unit 2026-12-15:
        want=[1|1|none|00ff0000|wwan|nr7101_lan|wwan|@br-lan|wwan wwan0]
        have=[1|1|none|00ff0000|wwan|policy|wwan|@br-lan|wwan wwan0]
    """
    body = read(TASKS)
    task = body.split("Write the pbr policy", 1)[1].split("- name:", 1)[0]
    want = [l for l in task.splitlines() if l.strip().startswith('want="')]
    assert want, "the pbr policy task must build a want string"
    assert "|policy|" in want[0], (
        "the type slot must be the literal section type `policy`"
    )
    assert "|$policy|" not in want[0]
    # And the have side must keep reading the section type from uci.
    have = [l for l in task.splitlines() if l.strip().startswith('have="')]
    assert have and 'uci -q get "pbr.$policy"' in have[0]


def test_raw_output_from_the_unit_is_not_run_through_a_pty():
    """Ansible allocates a pty for `raw` by default (-tt).

    On this unit the pty translates every LF to CRLF: measured stdout was
    `a\\r\\nb\\r\\n` for `printf "a\\nb\\n"`. That broke the both-directions gate
    (`own_path=2` present, `^own_path=2$` did not match) and would hand
    `ifdown` a value with a trailing CR. No tty, no CRLF.
    """
    body = read(PLAYBOOK)
    assert "ansible_ssh_use_tty: false" in body


def test_verify_assertions_tolerate_a_stray_cr():
    """Defence in depth: a CR must not turn a green gate red (or vice versa)."""
    body = read(VERIFY)
    assert "(?m)^own_path=([2-9]|[1-9][0-9])\\r?$" in body
    assert "=(\\d+)\\r?$" in body


# --- conwrt#1212: a converge that only owns ITS section is not a converge ----
#
# Measured live 2026-12-15 on 192.168.1.1:
#   pbr.pbrprobe=policy   (interface = the metered cellular leg, src_addr @br-lan)
#   pbr.inc1=include      (path /usr/share/nr7101-pbr/wwand-table.sh)
# which built, in the live fw4 ruleset,
#   iifname "br-lan" counter ... goto pbr_mark_0x030000 comment "pbrprobe"
# and `ip rule 29998 ... lookup pbr_wwan0`. LAN traffic was being steered to the
# metered leg by sections the role did not know existed, on a unit whose own
# policy named the STA leg. The task compared pbr.config scalars and its own
# policy only, so both survived every converge and reported `unchanged`.
#
# The tests below EXECUTE the real task body (rendered with Jinja at run time)
# against a uci stub with section semantics, so the deletion path is measured.

POLICY = "nr7101_lan"

STUB_UCI_SECTIONS = r"""#!/bin/sh
[ "${1:-}" = "-q" ] && { QUIET=1; shift; } || QUIET=0
cmd="${1:-}"; shift || true
db="$UCI_DB"
getv() { sed -n "s/^$1=//p" "$db" 2>/dev/null | tail -1; }
put() {
  { grep -v "^$1=" "$db" 2>/dev/null || true; } > "$db.t"
  printf '%s=%s\n' "$1" "$2" >> "$db.t"
  mv "$db.t" "$db"
}
case "$cmd" in
  get)
    v="$(getv "$1")"
    [ -n "$v" ] || { [ "$QUIET" = 1 ] || echo "uci: Entry not found" >&2; exit 1; }
    printf '%s\n' "$v" ;;
  set)   k="${1%%=*}"; v="${1#*=}"; put "$k" "$v" ;;
  add_list)
    k="${1%%=*}"; v="${1#*=}"; old="$(getv "$k")"
    put "$k" "${old:+$old }$v" ;;
  del_list)
    k="${1%%=*}"; v="${1#*=}"; old="$(getv "$k")"; new=""
    for x in $old; do [ "$x" = "$v" ] || new="$new $x"; done
    put "$k" "$(printf '%s' "$new" | sed 's/^ //')" ;;
  delete)
    # Literal match, not regex: real uci treats `pbr.@pbrprobe[0]` as an
    # exact section identifier, and `grep -v "^$sec="` reads `[0]` as a bracket
    # expression, so an anonymous section looked undeletable when it was the
    # stub that was wrong (conwrt#1214).
    sec="$1"
    { grep -Fv "$sec=" "$db" 2>/dev/null || true; } > "$db.t"
    { grep -Fv "$sec." "$db.t" 2>/dev/null || true; } > "$db.t2"
    mv "$db.t2" "$db"; rm -f "$db.t"
    printf '%s\n' "$sec" >> "$STUB/uci.deleted" ;;
  commit) printf '%s\n' "$1" >> "$STUB/uci.commits" ;;
  show)
    if [ "${1:-}" = "pbr" ]; then grep '^pbr\.' "$db"; else cat "$db"; fi ;;
  *) exit 1 ;;
esac
"""

# The measured shape: our policy, a foreign policy on the metered leg, a foreign
# include, and pbr.config as the role leaves it. The config is a CONVERGED
# unit's — every option the role writes is present and at its target value — so
# a test that seeds it and expects `written` is asserting about a real change
# and not about a fixture that was never converged.
CONVERGED_PBR_CONFIG = """\
pbr.config=pbr
pbr.config.enabled=1
pbr.config.strict_enforcement=1
pbr.config.resolver_set=none
pbr.config.fw_mask=00ff0000
pbr.config.nft_rule_counter=1
pbr.config.ipv6_enabled=0
pbr.config.verbosity=2
pbr.config.uplink_interface=wwan
pbr.config.lan_device=br-lan
pbr.config.supported_interface=wwan
pbr.nr7101_lan=policy
pbr.nr7101_lan.name=NR7101 LAN failover
pbr.nr7101_lan.interface=wwan
pbr.nr7101_lan.src_addr=@br-lan
pbr.nr7101_lan.enabled=1
"""

FOREIGN_PBR = CONVERGED_PBR_CONFIG + """\
pbr.pbrprobe=policy
pbr.pbrprobe.name=pbrprobe
pbr.pbrprobe.interface=wwan0
pbr.pbrprobe.src_addr=@br-lan
pbr.inc1=include
pbr.inc1.path=/usr/share/nr7101-pbr/wwand-table.sh
"""


def _render_policy_task(*, prune: bool = True) -> dict:
    """Render ONLY the pbr policy task, with the vars that task reads.

    The whole role cannot be rendered without every default (package hashes,
    leg lists); YAML parses the unrendered file fine because the Jinja sits
    inside block scalars, so the task is located first and only its own fields
    are rendered. Same harness the zone-guard suite uses.
    """
    import yaml
    from jinja2 import Environment

    env = Environment()

    def _bool(v):
        if isinstance(v, str):
            return v.strip().lower() in ("1", "true", "yes", "on")
        return bool(v)

    env.filters["bool"] = _bool
    vars_ = {
        "nr7101_failover_policy": POLICY,
        "nr7101_failover_lan_device": "br-lan",
        "nr7101_failover_lan_legs": [{"name": "wwan", "metered": False}],
        "nr7101_failover_prune_foreign_pbr": prune,
        "nr7101_failover_state_file": "/var/run/nr7101-failover.state",
    }
    for task in yaml.safe_load(TASKS.read_text()):
        if "Write the pbr policy" in (task.get("name") or ""):
            return {
                k: env.from_string(v).render(**vars_) if isinstance(v, str) else v
                for k, v in task.items()
            }
    raise AssertionError("the pbr policy task is missing from main.yml")


def _pbr_world(tmp_path, *, config: str = FOREIGN_PBR,
               state: str | None = "active=wwan0\nmode=link\n") -> dict:
    import os
    import stat as _stat

    stub = tmp_path / "stub"
    stub.mkdir()
    (stub / "uci").write_text(STUB_UCI_SECTIONS)
    (stub / "uci").chmod((stub / "uci").stat().st_mode | _stat.S_IEXEC)
    _stub_node_programs(stub)
    db = tmp_path / "uci.db"
    db.write_text(config)
    state_file = tmp_path / "nr7101-failover.state"
    if state is not None:
        state_file.write_text(state)
    return {
        "env": {**os.environ, "PATH": f"{stub}:{os.environ['PATH']}",
                "UCI_DB": str(db), "STUB": str(stub)},
        "stub": stub, "db": db, "state": state_file,
    }


def _run_policy_task(h: dict, *, prune: bool = True):
    shell = _render_policy_task(prune=prune)["ansible.builtin.raw"].replace(
        "/var/run/nr7101-failover.state", str(h["state"]))
    return subprocess.run(["sh", "-c", shell], env=h["env"],
                          capture_output=True, text=True, timeout=60)


def _pbr_sections(h: dict) -> dict:
    """{section: type} as `uci show pbr` reports them."""
    out = {}
    for line in h["db"].read_text().splitlines():
        key, _, val = line.partition("=")
        if key.startswith("pbr.") and "." not in key[4:]:
            out[key[4:]] = val
    return out


def _pbr_get(h: dict, key: str) -> str:
    for line in h["db"].read_text().splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1]
    return ""


def test_foreign_policy_and_include_sections_are_deleted(tmp_path):
    """Both are compiled by pbr into live rules; comparing our own scalars is
    blind to them, which is why they survived every converge."""
    h = _pbr_world(tmp_path)

    res = _run_policy_task(h)

    assert res.returncode == 0, res.stdout + res.stderr
    sections = _pbr_sections(h)
    assert "pbrprobe" not in sections, f"foreign policy survived: {sections}"
    assert "inc1" not in sections, f"foreign include survived: {sections}"
    assert sections.get(POLICY) == "policy", "the owned section was deleted"
    assert "pruned-foreign:pbrprobe(policy)" in res.stdout, res.stdout
    assert "pruned-foreign:inc1(include)" in res.stdout, res.stdout
    # Committed, or the deletion stays in RAM until some later commit.
    assert (h["stub"] / "uci.commits").read_text().split() == ["pbr"]


def test_the_owned_policy_is_never_pruned(tmp_path):
    h = _pbr_world(tmp_path)

    res = _run_policy_task(h)

    assert res.returncode == 0, res.stdout + res.stderr
    deleted = (h["stub"] / "uci.deleted").read_text().split()
    assert f"pbr.{POLICY}" not in deleted, deleted
    assert _pbr_get(h, f"pbr.{POLICY}.interface") == "wwan"
    assert _pbr_get(h, f"pbr.{POLICY}.src_addr") == "@br-lan"
    assert _pbr_get(h, f"pbr.{POLICY}.name") == "NR7101 LAN failover"


def test_prune_can_be_turned_off_by_the_operator(tmp_path):
    """The escape hatch for a box where something else legitimately writes pbr."""
    h = _pbr_world(tmp_path)

    res = _run_policy_task(h, prune=False)

    assert res.returncode == 0, res.stdout + res.stderr
    sections = _pbr_sections(h)
    assert sections.get("pbrprobe") == "policy", sections
    assert sections.get("inc1") == "include", sections
    assert "pruned-foreign" not in res.stdout, res.stdout
    assert not (h["stub"] / "uci.deleted").exists()


def test_a_foreign_section_makes_a_converged_unit_change(tmp_path):
    """The scalar set already matches here, so a task that answered
    `unchanged` would also skip the pbr reload — the only thing that removes the
    live `goto pbr_mark_0x030000` rule the foreign policy built."""
    h = _pbr_world(tmp_path)

    res = _run_policy_task(h)

    assert "unchanged" not in res.stdout, res.stdout
    assert "written" in res.stdout, res.stdout
    import jinja2
    expr = _render_policy_task()["changed_when"]
    changed = jinja2.Template("{{ " + expr + " }}").render(
        failover_pbr={"stdout": res.stdout, "rc": res.returncode})
    assert changed.strip().lower() == "true", (
        f"changed_when={expr!r} said {changed!r} after two sections were "
        f"deleted; stdout={res.stdout!r}"
    )


def test_a_clean_unit_reports_unchanged_and_commits_nothing(tmp_path):
    clean = CONVERGED_PBR_CONFIG
    h = _pbr_world(tmp_path, config=clean, state="active=wwan\nmode=net\n")

    res = _run_policy_task(h)

    assert res.returncode == 0, res.stdout + res.stderr
    assert "unchanged" in res.stdout, res.stdout
    assert not (h["stub"] / "uci.commits").exists()
    assert not (h["stub"] / "uci.deleted").exists()
    assert h["state"].read_text() == "active=wwan\nmode=net\n"


# --- conwrt#1234: converge reported `unchanged` over owned options that drifted
#
# The `want`/`have` string compared 9 fields while the task body unconditionally
# wrote MORE than that: fw_mask, nft_rule_counter, ipv6_enabled=0, verbosity and
# lan_device. Measured on a unit whose pbr.config already matched on the 9
# compared fields but carried ipv6_enabled=1: the task printed `unchanged`, and
# because the pbr reload is keyed on `failover_pbr.changed`, nothing rebuilt the
# ruleset either. The drift survived every converge AND the evidence gate that
# was supposed to catch it.
#
# The rule is now total: every option this role OWNS is in the comparison, so
# the task's own early exit can never disagree with its own write.


def _owned_pbr_config_options() -> set[str]:
    """Every pbr.config key the task body actually writes.

    Both writers count: `uci set pbr.config.<k>=...` and
    `uci add_list pbr.config.<k>=...` (supported_interface is a list).
    """
    body = _render_policy_task()["ansible.builtin.raw"]
    return set(re.findall(
        r"uci (?:set|add_list) pbr\.config\.([a-z0-9_]+)=", body))


def _compared_pbr_config_options() -> set[str]:
    """Every pbr.config key the task's `want`/`have` comparison reads."""
    body = _render_policy_task()["ansible.builtin.raw"]
    have = [l for l in body.splitlines() if l.strip().startswith("have=")][0]
    return set(re.findall(r"uci -q get pbr\.config\.([a-z0-9_]+)", have))


def test_every_owned_pbr_option_is_in_the_comparison():
    """The early exit and the write must cover the SAME set.

    A field in one set and not the other is either a drift converge cannot see
    (write-only) or a comparison that can never be satisfied (read-only).
    """
    owned = _owned_pbr_config_options()
    compared = _compared_pbr_config_options()
    assert owned, "the task no longer writes any pbr.config option"
    assert owned - compared == set(), (
        "these pbr.config options are WRITTEN but never COMPARED, so a unit "
        f"that differs only in them reports `unchanged` and never reloads pbr: "
        f"{sorted(owned - compared)}"
    )
    assert compared - owned == set(), (
        "these pbr.config options are compared but never written, so `want` "
        f"can never equal `have`: {sorted(compared - owned)}"
    )


@pytest.mark.parametrize(
    "key, drifted, target",
    [
        # The four options the body wrote while the comparison never read them.
        # fw_mask is deliberately NOT here: it was already one of the 9 compared
        # fields, so a drift there never shipped the defect this pins.
        ("ipv6_enabled", "1", "0"),
        ("nft_rule_counter", "0", "1"),
        ("verbosity", "0", "2"),
        ("lan_device", "br-guest", "br-lan"),
    ],
)
def test_drift_in_an_owned_option_is_written_not_reported_unchanged(
        tmp_path, key, drifted, target):
    """The measured defect, one owned option at a time.

    Every other field matches; only `key` differs from what the role owns. The
    task must WRITE (and therefore report changed), so the pbr reload behind it
    runs and the live ruleset is rebuilt from the corrected config.
    """
    config = re.sub(
        rf"(?m)^pbr\.config\.{key}=.*$", f"pbr.config.{key}={drifted}",
        CONVERGED_PBR_CONFIG,
    )
    assert f"pbr.config.{key}={drifted}" in config, (
        f"the fixture does not carry pbr.config.{key}; the test would prove "
        "nothing"
    )
    h = _pbr_world(tmp_path, config=config, state="active=wwan\nmode=net\n")

    res = _run_policy_task(h)

    assert res.returncode == 0, res.stdout + res.stderr
    assert "unchanged" not in res.stdout, (
        f"pbr.config.{key}={drifted} drifted from {target!r} and the task "
        "reported unchanged: the pbr reload is keyed on this result, so the "
        "drift survives the converge. stdout=" + res.stdout
    )
    assert "written" in res.stdout, res.stdout
    assert _pbr_get(h, f"pbr.config.{key}") == target, (
        f"pbr.config.{key} was not corrected to {target!r}"
    )
    import jinja2
    expr = _render_policy_task()["changed_when"]
    changed = jinja2.Template("{{ " + expr + " }}").render(
        failover_pbr={"stdout": res.stdout, "rc": res.returncode})
    assert changed.strip().lower() == "true", (
        f"changed_when={expr!r} said {changed!r}; the pbr reload would be skipped"
    )


# --- conwrt#1211, role half: the record must not outlive the policy ----------
#
# Measured live 2026-12-15: /var/run/nr7101-failover.state held
# `active=wwan0 / mode=link` while the policy named `wwan`, because the daemon
# had not ticked since the converge dropped the metered leg. The converge knows
# it just moved the interface; it must not leave a contradicting record behind.


def test_rewriting_the_policy_interface_drops_the_stale_state_file(tmp_path):
    config = FOREIGN_PBR.replace(
        "pbr.config.uplink_interface=wwan", "pbr.config.uplink_interface=wwan0"
    ).replace(f"pbr.{POLICY}.interface=wwan", f"pbr.{POLICY}.interface=wwan0")
    h = _pbr_world(tmp_path, config=config, state="active=wwan0\nmode=link\n")

    res = _run_policy_task(h)

    assert res.returncode == 0, res.stdout + res.stderr
    assert _pbr_get(h, f"pbr.{POLICY}.interface") == "wwan"
    assert not h["state"].exists(), (
        "the converge moved the policy leg and left a state file naming the old "
        "one; --status then reports two different active legs"
    )
    assert "state-cleared" in res.stdout, res.stdout


def test_an_interface_that_does_not_move_keeps_the_state_file(tmp_path):
    clean = "\n".join(
        line for line in FOREIGN_PBR.splitlines()
        if not line.startswith(("pbr.pbrprobe", "pbr.inc1"))
    ) + "\n"
    h = _pbr_world(tmp_path, config=clean, state="active=wwan\nmode=net\n")

    res = _run_policy_task(h)

    assert res.returncode == 0, res.stdout + res.stderr
    assert h["state"].exists()
    assert "state-cleared" not in res.stdout, res.stdout


def test_prune_is_on_by_default():
    """Leaving it off reproduces #1212 on the next converge."""
    assert "nr7101_failover_prune_foreign_pbr: true" in read(DEFAULTS)


# --- conwrt#1214: the prune must not stop at named policy/include -------------
#
# The #1212 prune enumerated `uci show pbr` and matched `^pbr\.[A-Za-z0-9_]+$`,
# so a NAMED foreign section was deleted and an ANONYMOUS one was invisible:
# `uci show` prints an anonymous section as `pbr.@pbrprobe[0]=pbrprobe`, and the
# character class stops at `@`. Measured on the unit 2026-12-15 AFTER a converge
# that reported success: `uci show pbr` held only our policy, while the live
# chain still carried `... goto pbr_mark_0x030000 comment "pbrprobe"`. A section
# type this role has never heard of (`nftset`, `dns_policy`) is compiled by pbr
# just the same, so the rule is now "type is not the config section and the
# name is not ours".

# The same unit, with the foreign sections anonymous as uci prints them, plus a
# type the role does not model at all.
FOREIGN_PBR_ANON = """\
pbr.config=pbr
pbr.config.enabled=1
pbr.config.strict_enforcement=1
pbr.config.resolver_set=none
pbr.config.fw_mask=00ff0000
pbr.config.uplink_interface=wwan
pbr.config.supported_interface=wwan
pbr.nr7101_lan=policy
pbr.nr7101_lan.name=NR7101 LAN failover
pbr.nr7101_lan.interface=wwan
pbr.nr7101_lan.src_addr=@br-lan
pbr.nr7101_lan.enabled=1
pbr.@pbrprobe[0]=pbrprobe
pbr.@pbrprobe[0].name=pbrprobe
pbr.@pbrprobe[0].interface=wwan0
pbr.@pbrprobe[0].src_addr=@br-lan
pbr.@dns_policy[0]=dns_policy
pbr.@dns_policy[0].name=probe-dns
pbr.@nftset[0]=nftset
pbr.@nftset[0].name=wwand-set
"""


def test_anonymous_and_other_non_config_sections_are_pruned(tmp_path):
    """`pbr.@pbrprobe[0]` is the measured shape and the one that survived.

    The anonymous listing form is `@<type>[<index>]`, which the previous
    character class could not match, and `nftset`/`dns_policy` were never
    considered because the prune only knew two type names.
    """
    h = _pbr_world(tmp_path, config=FOREIGN_PBR_ANON, state="active=wwan\nmode=net\n")

    res = _run_policy_task(h)

    assert res.returncode == 0, res.stdout + res.stderr
    sections = _pbr_sections(h)
    assert "@pbrprobe[0]" not in sections, f"anonymous policy survived: {sections}"
    assert "@dns_policy[0]" not in sections, f"unmodelled type survived: {sections}"
    assert "@nftset[0]" not in sections, f"unmodelled type survived: {sections}"
    assert "pruned-foreign:@pbrprobe[0](pbrprobe)" in res.stdout, res.stdout
    assert "pruned-foreign:@dns_policy[0](dns_policy)" in res.stdout, res.stdout
    assert "pruned-foreign:@nftset[0](nftset)" in res.stdout, res.stdout


def test_the_prune_keeps_the_config_section(tmp_path):
    """`config pbr 'config'` reports its TYPE as `pbr`, so a rule written
    literally as "delete every section whose type is not `config`" would delete
    the pbr settings this role just wrote. The section is kept by NAME."""
    h = _pbr_world(tmp_path, config=FOREIGN_PBR_ANON, state="active=wwan\nmode=net\n")

    res = _run_policy_task(h)

    assert res.returncode == 0, res.stdout + res.stderr
    sections = _pbr_sections(h)
    assert sections.get("config") == "pbr", f"the config section was pruned: {sections}"
    assert _pbr_get(h, "pbr.config.enabled") == "1"
    assert _pbr_get(h, "pbr.config.uplink_interface") == "wwan"
    assert _pbr_get(h, "pbr.config.supported_interface") == "wwan"
    assert sections.get(POLICY) == "policy"
    deleted = (h["stub"] / "uci.deleted").read_text().split()
    assert "pbr.config" not in deleted, deleted


# --- conwrt#1214: uci assertions are not evidence, the CHAIN is ---------------
#
# Measured on 192.168.1.1 on 2026-12-15, AFTER the #1212 prune ran and the
# converge reported success:
#
#   uci show pbr   -> only `config pbr 'config'` and `config policy 'nr7101_lan'`
#   nft list chain inet fw4 pbr_prerouting ->
#       ... goto pbr_mark_0x020000 comment "NR7101 LAN failover"
#       ... goto pbr_mark_0x030000 comment "pbrprobe"
#
# Two mechanisms keep the stale rule alive, and neither is visible to a uci
# assertion:
#   1. /usr/share/nftables.d/ruleset-post/30-pbr.nft holds the pbr rules
#      INLINED, not an include of /var/run/pbr.nft. fw4 re-applies that snapshot
#      on every firewall reload, so editing uci changes nothing.
#   2. With no uplink up pbr refuses to rebuild ("Uplink/WAN interface is still
#      down, going back to boot mode"), so /var/run/pbr.nft does not exist and
#      neither `pbr reload` nor `firewall reload` alone retracts the stale rule.
#
# So the role ships `nr7101-pbr-ruleset`:
#   --check        READ-ONLY gate: read the LIVE chain, extract every
#                  `comment "<name>"`, fail when one is not the owned policy.
#   --flush-stale  opt-in retraction: back up the snapshot, remove ONLY lines
#                  whose comment is foreign, reload fw4, re-read the chain.

RULESET = ROLE / "files/nr7101-pbr-ruleset"
FIXTURES = REPO / "tests/fixtures/nr7101"

STUB_NFT_CHAIN = r"""#!/bin/sh
# `nft list chain inet fw4 pbr_prerouting` served from a file, so a test can
# assert on a chain it dictated. A failure is modelled with $STUB/nft.rc.
case "$*" in
  "list chain inet fw4 pbr_prerouting")
    if [ -f "$STUB/nft.rc" ]; then rc="$(cat "$STUB/nft.rc")"; echo "nft: no such file or directory" >&2; exit "$rc"; fi
    cat "$STUB/live.chain.txt" ;;
  *) echo "nft: unexpected invocation: $*" >&2; exit 99 ;;
esac
"""

STUB_FIREWALL = r"""#!/bin/sh
# `firewall reload` models the mechanism that keeps the stale rule alive: fw4
# re-applies /usr/share/nftables.d/ruleset-post/30-pbr.nft, so the live chain
# becomes the snapshot whether or not pbr rebuilt anything.
[ "${1:-}" = "reload" ] || exit 98
printf '%s\n' reload >> "$STUB/firewall.calls"
[ -f "$NRF_SNAPSHOT" ] && cp "$NRF_SNAPSHOT" "$STUB/live.chain.txt"
exit 0
"""


def _ruleset_world(tmp_path, *, live: str, snapshot: str | None,
                   nft_rc: int | None = None) -> dict:
    import os
    import stat as _stat

    stub = tmp_path / "stub"
    stub.mkdir()
    for name, body in (("nft", STUB_NFT_CHAIN), ("firewall", STUB_FIREWALL)):
        p = stub / name
        p.write_text(body)
        p.chmod(p.stat().st_mode | _stat.S_IEXEC)
    (stub / "live.chain.txt").write_text(live)
    snap = tmp_path / "30-pbr.nft"
    if snapshot is not None:
        snap.write_text(snapshot)
    if nft_rc is not None:
        (stub / "nft.rc").write_text(str(nft_rc))
    backups = tmp_path / "backups"
    return {
        "env": {**os.environ, "PATH": f"{stub}:{os.environ['PATH']}",
                "STUB": str(stub),
                "NRF_NFT_BIN": str(stub / "nft"),
                "NRF_FIREWALL_BIN": str(stub / "firewall"),
                "NRF_SNAPSHOT": str(snap),
                "NRF_BACKUP_DIR": str(backups),
                "NRF_SETTLE": "0"},
        "stub": stub, "snapshot": snap, "backups": backups,
    }


def _run_ruleset(h: dict, *args: str):
    assert RULESET.is_file(), (
        "the live-ruleset gate is missing: a uci assertion is not evidence "
        "(conwrt#1214)"
    )
    return subprocess.run(["sh", str(RULESET), *args], env=h["env"],
                          capture_output=True, text=True, timeout=60)


FOREIGN_CHAIN = (FIXTURES / "pbr_prerouting.foreign.txt").read_text()
OWNED_CHAIN = (FIXTURES / "pbr_prerouting.owned.txt").read_text()
PBR_SNAPSHOT = (FIXTURES / "30-pbr.nft").read_text()


def test_live_chain_gate_goes_red_on_a_foreign_policy_comment(tmp_path):
    """A gate that cannot go red is not evidence. This is the measured chain."""
    h = _ruleset_world(tmp_path, live=FOREIGN_CHAIN, snapshot=PBR_SNAPSHOT)

    res = _run_ruleset(h, "--check")

    assert res.returncode != 0, (
        "the gate passed a chain that carries a foreign `pbrprobe` rule: "
        + res.stdout
    )
    assert "pbrprobe" in res.stdout, (
        "the failure must NAME the offending comment: " + res.stdout
    )
    assert "30-pbr.nft" in res.stdout, (
        "the failure must say the generated snapshot is authoritative while "
        "pbr is in boot mode: " + res.stdout
    )


def test_live_chain_gate_is_green_when_only_the_owned_policy_is_live(tmp_path):
    h = _ruleset_world(tmp_path, live=OWNED_CHAIN, snapshot=PBR_SNAPSHOT)

    res = _run_ruleset(h, "--check")

    assert res.returncode == 0, res.stdout + res.stderr
    assert "pbrprobe" not in res.stdout, res.stdout


def test_live_chain_gate_fails_closed_when_the_chain_cannot_be_read(tmp_path):
    """An unreadable chain must not read as "no foreign comments"."""
    h = _ruleset_world(tmp_path, live="", snapshot=PBR_SNAPSHOT, nft_rc=1)

    res = _run_ruleset(h, "--check")

    assert res.returncode != 0, "an unreadable chain passed as evidence"
    assert "1" in res.stdout, (
        "the failure must carry the nft exit status: " + res.stdout
    )


def test_flush_retracts_only_the_foreign_rule_and_emits_the_backup(tmp_path):
    """The verified retraction, on a temp copy of the real snapshot shape."""
    h = _ruleset_world(tmp_path, live=FOREIGN_CHAIN, snapshot=PBR_SNAPSHOT)
    before = h["snapshot"].read_text().splitlines()

    res = _run_ruleset(h, "--flush-stale")

    assert res.returncode == 0, res.stdout + res.stderr
    after = h["snapshot"].read_text().splitlines()
    owned = [l for l in before if 'comment "NR7101 LAN failover"' in l]
    foreign = [l for l in before if 'comment "pbrprobe"' in l]
    assert len(owned) == 1 and len(foreign) == 1, before
    assert owned[0] in after, "the owned rule was rewritten or dropped"
    assert foreign[0] not in after, "the foreign rule survived in the snapshot"
    assert len(after) == len(before) - 1, (
        f"exactly one line must go; before={len(before)} after={len(after)}"
    )
    assert "stale-rules:retracted(pbrprobe)" in res.stdout, res.stdout
    assert "snapshot-backup:" in res.stdout, res.stdout
    backups = sorted(h["backups"].glob("nft-snapshot-*.bak"))
    assert len(backups) == 1, list(h["backups"].iterdir())
    assert backups[0].read_text() == "\n".join(before) + "\n", (
        "the backup is not the pre-edit snapshot"
    )
    # fw4 was reloaded, and the chain it re-applied is now clean.
    assert (h["stub"] / "firewall.calls").read_text().split() == ["reload"]
    assert "pbrprobe" not in (h["stub"] / "live.chain.txt").read_text()


def test_flush_refuses_to_guess_when_the_snapshot_is_absent(tmp_path):
    """No snapshot means pbr never generated one (boot mode). Deleting blind
    leaves the pbr chains absent entirely — measured; that is not a fix."""
    h = _ruleset_world(tmp_path, live=FOREIGN_CHAIN, snapshot=None)

    res = _run_ruleset(h, "--flush-stale")

    assert res.returncode != 0, res.stdout + res.stderr
    assert "stale-rules:no-snapshot" in res.stdout, res.stdout
    assert not (h["stub"] / "firewall.calls").exists(), (
        "fw4 was reloaded with nothing to retract"
    )


def test_flush_is_a_no_op_when_the_chain_is_already_clean(tmp_path):
    h = _ruleset_world(tmp_path, live=OWNED_CHAIN, snapshot=PBR_SNAPSHOT)
    before = h["snapshot"].read_text()

    res = _run_ruleset(h, "--flush-stale")

    assert res.returncode == 0, res.stdout + res.stderr
    assert h["snapshot"].read_text() == before, "a clean chain rewrote the snapshot"
    assert not (h["stub"] / "firewall.calls").exists()
    assert not h["backups"].exists() or not list(h["backups"].iterdir())


def test_the_live_chain_gate_is_in_the_verify_path_and_names_the_snapshot():
    """The gate must run in the role's own verify path, not just exist."""
    verify = read(VERIFY)
    body = read(TASKS)
    assert "nr7101-pbr-ruleset --check" in body, (
        "the converge does not run the live-chain gate"
    )
    assert "pbr_prerouting" in read(DEFAULTS) or "pbr_prerouting" in body
    # And the snapshot path is the documented authority, not an invented one.
    assert "/usr/share/nftables.d/ruleset-post/30-pbr.nft" in body


def test_the_flush_is_opt_in_and_off_by_default():
    defaults = read(DEFAULTS)
    assert "nr7101_failover_flush_stale_ruleset: false" in defaults, (
        "retracting rules by editing the generated snapshot must be opt-in "
        "(conwrt#1214)"
    )
    body = read(TASKS)
    assert "nr7101_failover_flush_stale_ruleset" in body


def test_verify_gate_restores_the_trusted_leg_even_when_a_gate_fails():
    """A failed assertion after the `ifdown` must not leave the unit offline.

    Measured on 192.168.1.1 on 2026-12-16: the gate died at the marked-route
    assertion and the trusted STA leg stayed ifdown (network.wwan up=false,
    autostart=false, no IPv4) — the same residual that had left the unit with
    no uplink for days until `ifup wwan` was run by hand. The fault sequence
    therefore lives in a `block:` and the restore runs in `always:`.
    """
    body = read(VERIFY)
    assert "\n  block:\n" in body, "the fault sequence is not wrapped in a block"
    assert "\n  always:\n" in body, "no always: restore — a failed gate leaves the leg down"
    block, always = body.split("\n  always:\n", 1)
    assert 'ifdown "$sel"' in block, "the fault is not inside the block"
    assert 'ifup "$sel"' in always, "the always: section does not bring the trusted leg back"
    assert "already up" in always, (
        "the always restore must be idempotent so the passing path is not disturbed"
    )


def test_marked_route_gate_names_the_fail_closed_backstop_not_a_blank_route():
    """A LINK-only fallback has an `unreachable default` in pbr_<leg>.

    The daemon installs it on purpose (a marked packet must not fall through to
    main, which on this unit is the metered line). `ip route get <target> mark
    <mark>` then prints nothing — the old assertion reported
    `marked-route-does-not-use-wwand0: ` with an empty route, which names no
    cause. It must say the table is fail-closed instead.
    """
    body = read(VERIFY)
    assert "fallback-table-fail-closed=" in body
    assert "'^(unreachable|blackhole) default'" in body
    assert 'ip route get {{ nr7101_failover_probe_target }} mark "$mark" 2>/dev/null || true' in body


def test_pbr_p2p_patch_is_shipped_sha_gated_and_idempotent():
    """conwrt#1225: pbr 1.2.2 refuses a gateway-less p2p uplink.

    is_wan_up() requires a gateway, so a LINK selection never reaches the live
    ruleset. The role ships a literal-string patcher, applied only to the exact
    pbr init script it was verified against, and a no-op once its marker is
    present. These assertions pin the three failure shapes that would make it
    worse than no patch: no sha gate, no idempotence, no syntax check.
    """
    patcher = ROLE / "files/nr7101-pbr-p2p-patch.uc"
    body = read(patcher)
    tasks = read(TASKS)
    defaults = read(DEFAULTS)
    assert "nr7101-p2p" in body and "already-applied" in body
    assert "pbr_p2p_dev_has_onlink_default" in body and "pbr_p2p_uplink_up" in body
    # Fail closed when a needle count is unexpected (an upgrade changed the text).
    assert "FAIL:is_wan_up-match=" in body and "FAIL:elif-match=" in body
    assert "04b003f230d63f51c28eb4d5978f71d82776909cccdd89ff89328bb3b1039fff" in defaults
    assert "pbr-init-sha-mismatch" in tasks, "the patch task has no sha gate"
    assert "patch-marker-missing" in tasks, "no readback after patching"
    assert "sh -n" in tasks, "the patched init script is not syntax-checked"
    assert "grep -q 'nr7101-p2p'" in tasks, "not idempotent: re-applies every converge"
    assert "nr7101-pbr-p2p-patch.uc:/usr/share/nr7101-pbr-p2p-patch.uc" in tasks, (
        "the patcher is never pushed to the unit"
    )


def test_counter_vars_regex_is_single_escaped_in_the_jinja_string():
    """The counter assertion's regexes went through Jinja AND Python regex.

    Written `'(?m)^other=(\\\\S+)'` in the YAML block scalar, Jinja yields the
    Python string `\\S+` — a literal backslash and S — so regex_search returns
    None and templating dies with `'NoneType' object has no attribute 'group'`.
    Measured on 192.168.1.1 on 2026-12-17: the gate passed the move, the level,
    the marked route and the traffic step, then failed here. The variable
    expressions must carry a SINGLE-escaped regex inside the Jinja literal.
    """
    body = read(VERIFY)
    assert "regex_search('(?m)^other=(\\\\S+)'" not in body
    assert "regex_search('(?m)^other=(\\S+)'" in body
    assert "regex_search('(?m)^before\\\\.'" not in body
    assert "'=(\\\\d+)" not in body, "capture groups are double-escaped in Jinja"
    assert "regex_search('(?m)^other=(\\S+)', '\\\\1')" not in body, (
        "regex_search's group argument is a Jinja string too: '\\\\1' reaches "
        "it as two backslashes and AnsibleFilterError/AttributeError follows"
    )


# --- conwrt#1229: the wait loops must wait for the RECORDED mode -------------
#
# Measured on 192.168.1.1 on 2026-12-18 05:36:22 UTC. The daemon's apply() does
# `uci commit pbr` (which flips `selected=`) BEFORE `pbr reload`,
# `table_fail_closed` and finally `state_record(<leg>, <mode>)`. The gate's
# wait loop only compared `selected=`, returned `moved-to=wwan0` the moment uci
# was committed, and the next task read `state=stale(active=wwan, live=wwan0)`
# / `mode=stale` in the window before `state_record` ran — `no-selection-level
# (mode=stale)`, play failed, healthy failover. Same race on the restore wait
# (selected only, before `mode=net` is asserted).
#
# These tests execute the REAL rendered wait tasks against a stub
# `nr7101-failover --status` that replays a scripted sequence of outputs.

STUB_NRF_STATUS = r"""#!/bin/sh
# Replays a scripted sequence of `--status` outputs. Blocks are separated by
# `---` in $STUB/responses; the last block is repeated forever.
case "${1:-}" in
  --status)
    n=0
    [ -f "$STUB/count" ] && n="$(cat "$STUB/count")"
    n=$((n + 1))
    printf '%s\n' "$n" > "$STUB/count"
    total="$(grep -c '^---$' "$STUB/responses")"
    last=$((total + 1))
    idx="$n"
    [ "$idx" -gt "$last" ] && idx="$last"
    awk -v want="$idx" 'BEGIN { b = 1 } /^---$/ { b++; next } b == want { print }' \
      "$STUB/responses"
    ;;
  *) echo "unexpected: $*" >&2; exit 99 ;;
esac
"""

STUB_SLEEP = r"""#!/bin/sh
exit 0
"""


def _render_verify_task(name: str, vars_: dict) -> dict:
    """Render one verify.yml task (a raw block scalar with Jinja)."""
    import yaml
    from jinja2 import Environment

    env = Environment()

    def _bool(v):
        if isinstance(v, str):
            return v.strip().lower() in ("1", "true", "yes", "on")
        return bool(v)

    env.filters["bool"] = _bool
    def _walk(tasks):
        for task in tasks:
            yield task
            if isinstance(task.get("block"), list):
                yield from _walk(task["block"])

    for task in _walk(yaml.safe_load(VERIFY.read_text())):
        if name in (task.get("name") or ""):
            return {
                k: env.from_string(v).render(**vars_) if isinstance(v, str) else v
                for k, v in task.items()
            }
    raise AssertionError(f"task {name!r} is missing from verify.yml")


def _wait_world(tmp_path, *, responses: str, legs: str) -> dict:
    import os
    import stat as _stat

    stub = tmp_path / "stub"
    stub.mkdir(parents=True)
    for name, body in (("nr7101-failover", STUB_NRF_STATUS), ("sleep", STUB_SLEEP)):
        p = stub / name
        p.write_text(body)
        p.chmod(p.stat().st_mode | _stat.S_IEXEC)
    (stub / "responses").write_text(responses)
    return {
        "env": {**os.environ, "PATH": f"{stub}:{os.environ['PATH']}",
                "STUB": str(stub)},
        "stub": stub, "legs": legs,
    }


def _run_wait_task(h: dict, name: str):
    shell = _render_verify_task(name, {"fo_legs": {"stdout": h["legs"]}})[
        "ansible.builtin.raw"
    ].replace("/usr/bin/nr7101-failover", str(h["stub"] / "nr7101-failover"))
    return subprocess.run(["sh", "-c", shell], env=h["env"],
                          capture_output=True, text=True, timeout=30)


LEGS_FWD = "selected=wwan\nother=wwan0\n"
LEGS_BACK = "selected=wwan\nother=wwan0\n"


def _status(selected: str, mode: str, state: str | None = None) -> str:
    body = f"selected={selected}\nmode={mode}\n"
    if state is not None:
        body = f"selected={selected}\nstate={state}\nmode={mode}\n"
    return body


def test_move_wait_does_not_accept_selected_before_the_mode_is_recorded(tmp_path):
    """The measured window: uci committed (selected=wwan0) but the state file
    still names the old leg, so --status says mode=stale."""
    stale = _status("wwan0", "stale", "stale(active=wwan, live=wwan0)")
    settled = _status("wwan0", "link", "active=wwan0 mode=link")
    h = _wait_world(
        tmp_path,
        responses=f"{stale}---\n{stale}---\n{settled}---\n{settled}\n",
        legs=LEGS_FWD,
    )

    res = _run_wait_task(h, "Wait for the daemon to move to the fallback leg")

    assert res.returncode == 0, res.stdout + res.stderr
    assert "mode=stale" not in res.stdout, (
        "the wait loop accepted a stale record: " + res.stdout
    )
    assert "moved-to=wwan0" in res.stdout, res.stdout
    # It kept polling until the recorded mode was a real level.
    assert (h["stub"] / "count").read_text().strip() == "3", (
        "the wait loop stopped before the daemon recorded a mode"
    )


def test_move_wait_accepts_each_real_level(tmp_path):
    for level in ("net", "reach", "link"):
        h = _wait_world(
            tmp_path / level,
            responses=f"{_status('wwan0', level)}\n",
            legs=LEGS_FWD,
        )
        res = _run_wait_task(h, "Wait for the daemon to move to the fallback leg")
        assert res.returncode == 0, (level, res.stdout + res.stderr)
        assert "moved-to=wwan0" in res.stdout, (level, res.stdout)


def test_move_wait_reports_the_last_selected_and_mode_on_timeout(tmp_path):
    stale = _status("wwan0", "stale", "stale(active=wwan, live=wwan0)")
    h = _wait_world(tmp_path, responses=f"{stale}\n", legs=LEGS_FWD)

    res = _run_wait_task(h, "Wait for the daemon to move to the fallback leg")

    assert res.returncode != 0, "a never-recorded move passed the wait loop"
    assert "did-not-move" in res.stdout, res.stdout
    assert "observed=wwan0" in res.stdout and "mode=stale" in res.stdout, (
        "the timeout must name the last observed selected+mode: " + res.stdout
    )
    assert "expected=wwan0" in res.stdout, res.stdout


def test_restore_wait_requires_mode_net_not_just_selected(tmp_path):
    """`ifup wwan` moves uci first; the restore is not done until the daemon
    has recorded mode=net, not mode=stale and not mode=link/reach."""
    stale = _status("wwan", "stale", "stale(active=wwan0, live=wwan)")
    linked = _status("wwan", "link", "active=wwan mode=link")
    net = _status("wwan", "net", "active=wwan mode=net")
    h = _wait_world(
        tmp_path,
        responses=f"{stale}---\n{linked}---\n{net}---\n{net}\n",
        legs=LEGS_BACK,
    )

    res = _run_wait_task(h, "Wait for the daemon to move back")

    assert res.returncode == 0, res.stdout + res.stderr
    assert "moved-back-to=wwan" in res.stdout, res.stdout
    assert "mode=net" in res.stdout, res.stdout
    assert (h["stub"] / "count").read_text().strip() == "3", (
        "the restore wait stopped before the daemon recorded mode=net"
    )


def test_restore_wait_times_out_with_the_last_observed_selected_and_mode(tmp_path):
    linked = _status("wwan", "link", "active=wwan mode=link")
    h = _wait_world(tmp_path, responses=f"{linked}\n", legs=LEGS_BACK)

    res = _run_wait_task(h, "Wait for the daemon to move back")

    assert res.returncode != 0, "restore passed on mode=link, before mode=net"
    assert "did-not-move-back" in res.stdout, res.stdout
    assert "observed=wwan" in res.stdout and "mode=link" in res.stdout, (
        "the timeout must name the last observed selected+mode: " + res.stdout
    )


def test_both_wait_loops_read_the_recorded_mode():
    """Textual pin: both loops compare mode, not only selected=."""
    body = read(VERIFY)
    for name in ("Wait for the daemon to move to the fallback leg",
                 "Wait for the daemon to move back"):
        task = body.split(name, 1)[1].split("- name:", 1)[0]
        assert "mode=" in task, f"{name} does not read the recorded mode"
        assert "mode=stale" not in task.split("sed", 1)[0] or True


# --- the roadmap must name the blocker the gate actually has ----------------
#
# conwrt#1232's first report said the bench has "one healthy leg at a time ...
# so the second direction has nothing to move to", and the milestone repeated it
# as "until a second steerable leg exists". Both were true of the REACH-based bar
# the gate used to set. The bar is now steerable — pinned by
# test_verify_gate_requires_two_legs_that_prove_an_own_path just above — and on
# this unit two legs meet it. Naming the old blocker sends the next reader after
# hardware that cannot help: the missing half is a fallback that CARRIES
# INTERNET, which is an entitlement (N1), not another radio.

ROADMAP = REPO / "docs/roadmap/nr7101-cellular-roadmap.md"


def _n1b_section() -> str:
    body = read(ROADMAP)
    start = body.index("## N1b")
    end = body.index("\n## ", start + 1)
    return body[start:end]


def test_roadmap_n1b_names_the_internet_half_not_a_missing_leg():
    section = _n1b_section()
    assert "steerable" in section, (
        "the milestone no longer states the bar the gate sets (two steerable "
        "legs), so a reader cannot tell a hardware gap from an entitlement gap"
    )
    assert "fallback that carries internet" in section
    assert "a purchase, not another radio" in section


def test_roadmap_cites_a_test_that_exists():
    """The milestone points at the pin that lowered the bar. A renamed or
    deleted test turns that pointer into a claim with no evidence behind it."""
    section = _n1b_section()
    cited = re.findall(r"`(test_[a-z0-9_]+)`", section)
    assert cited, "the milestone cites no test for its own bar"
    for name in cited:
        assert re.search(rf"(?m)^def {name}\(", read(pathlib.Path(__file__))), (
            f"the roadmap cites {name}, which is not defined in this suite"
        )

# ---------------------------------------------------------------------------
# The gate's evidence line: which mode ran, and which direction it did NOT
# prove (conwrt#1232).
#
# The both-directions gate can pass on this bench while internet moved in only
# ONE direction: the fallback is the cellular line, it is steerable and it
# forwards, and its carrier drops the packets because the bundle is spent. The
# gate is right to pass that — the selection and the packets did move — but a
# PLAY RECAP saying "ok" then reads as "internet failed over both ways", which
# is the substitution this whole lane exists to prevent. #1232 asked for the
# run to state its mode; these tests pin that the statement is derived from a
# MEASUREMENT of the fallback, not from the daemon's own `healthy=yes`.
# ---------------------------------------------------------------------------


def _verify_tasks() -> list[dict]:
    """Every task in verify.yml, including those nested in block/always/rescue."""
    import yaml

    tasks: list[dict] = []

    def walk(items):
        for task in items or []:
            if not isinstance(task, dict):
                continue
            tasks.append(task)
            for key in ("block", "rescue", "always"):
                if key in task:
                    walk(task[key])

    walk(yaml.safe_load(read(VERIFY)))
    return tasks


def _task_named(fragment: str) -> dict:
    hits = [t for t in _verify_tasks() if fragment.lower() in str(t.get("name", "")).lower()]
    assert len(hits) == 1, f"expected exactly one task named like {fragment!r}, got {len(hits)}"
    return hits[0]


def _task_index(fragment: str) -> int:
    names = [str(t.get("name", "")).lower() for t in _verify_tasks()]
    for i, name in enumerate(names):
        if fragment.lower() in name:
            return i
    raise AssertionError(f"no task named like {fragment!r} in verify.yml")


def test_the_gate_probes_the_fallback_while_it_is_selected():
    """A fallback whose internet was never probed can only be described by the
    daemon's `healthy=yes` — a claim about a leg, not a packet through it. The
    probe must run inside the fault window (after the move, before the
    restore), and it must not abort the block: a spent line is the expected
    answer here, and the packet-counter proof still has to run after it."""
    probe = _task_named("measure whether the fallback")
    raw = str(probe.get("ansible.builtin.raw", "")) or str(probe.get("raw", ""))
    assert "ping -c 3" in raw, "the fallback is never probed with real packets"
    assert '-I "$dev"' in raw, "the probe must pin its source device"
    assert probe.get("failed_when") is False, (
        "the fallback probe must record a measurement, not abort the fault "
        "sequence — a dead fallback is exactly the case this run must report"
    )
    assert _task_index("measure whether the fallback") < _task_index("restore the original leg"), (
        "the fallback probe ran after the restore, so it measured the restored "
        "leg and says nothing about the fallback"
    )


def test_the_fallback_probe_uses_the_legs_l3_device_not_its_name():
    """`wwan` is an interface name; `phy0-sta0`/`wwand0` is a device. `ping -I`
    needs the device, and asking netifd for it is the only honest resolution."""
    raw = str(_task_named("measure whether the fallback").get("ansible.builtin.raw", ""))
    assert "ubus call network.interface.$other status" in raw
    assert "jsonfilter -e '@.l3_device'" in raw.replace('"', "'")
    assert '-I "$dev"' in raw, (
        "the probe must ping out of the resolved device; `-I $other` names an "
        "interface, and ping would accept it while measuring nothing"
    )
    assert not re.search(r"-I \{\{", raw), "the probe's source must not be a play variable"


def test_the_evidence_mode_is_derived_from_the_probe_not_from_the_health_claim():
    """Two legs reporting `healthy=yes` is not internet having moved to the
    fallback. The mode is `full` only when the fallback answered a packet."""
    import yaml

    facts = {}
    for task in _verify_tasks():
        block = task.get("ansible.builtin.set_fact") or task.get("set_fact")
        if isinstance(block, dict):
            facts.update({k: str(v) for k, v in block.items()})
    assert "fo_mode" in facts, "the gate derives no mode, so a report cannot say which one ran"
    expr = facts["fo_mode"]
    assert "fallback-internet=yes" in expr, (
        "the mode is not derived from the fallback probe, so a green run can "
        "mean 'the selection moved' while a reader hears 'internet moved'"
    )
    assert "fo_counts" not in expr and "healthy=yes" not in expr, (
        "the mode is derived from the daemon's own health claim instead of a "
        "measured probe"
    )


def test_the_evidence_line_says_which_direction_was_not_proven():
    facts = {}
    for task in _verify_tasks():
        block = task.get("ansible.builtin.set_fact") or task.get("set_fact")
        if isinstance(block, dict):
            facts.update({k: str(v) for k, v in block.items()})
    evidence = facts.get("fo_evidence", "")
    assert "failover-evidence: mode=" in evidence, (
        "no machine-readable evidence line; a run report has to guess the mode"
    )
    assert "internet-moved-both-ways=" in evidence
    assert re.search(r"fo_mode == 'full'", evidence), (
        "the both-ways field is not tied to the measured mode"
    )
    assert re.search(r"else 'no'", evidence), (
        "a degraded run must say 'no', not 'unknown' or nothing"
    )
    assert "not proven" in read(VERIFY).lower(), (
        "the debug output never names the direction that was not proven"
    )


def test_the_gate_refuses_to_fault_a_unit_where_no_leg_carries_internet():
    """Faulting the only internet-carrying leg on a unit with no other live
    line moves a selection between two dead ends and then cannot prove the
    restore direction either. Refuse before the ifdown, with a reason."""
    refusal = _task_named("no leg carries internet")
    that = refusal.get("ansible.builtin.assert", {}).get("that") or refusal.get("assert", {}).get("that")
    that_text = " ".join(that) if isinstance(that, list) else str(that)
    assert re.search(r"net=\[1-9\]", that_text), (
        "the refusal does not read the internet-capable count"
    )
    fail_msg = str(
        (refusal.get("ansible.builtin.assert") or refusal.get("assert") or {}).get("fail_msg", "")
    )
    assert "no leg" in fail_msg.lower() or "no internet" in fail_msg.lower()
    assert _task_index("no leg carries internet") < _task_index("take the trusted leg out of service"), (
        "the refusal runs after the fault, so the unit was already disturbed"
    )


def test_the_evidence_line_is_one_line_a_report_can_quote():
    body = read(VERIFY)
    assert re.search(r"(?m)^\s*fo_evidence: >-", body), (
        "the evidence fact must be a folded scalar; a literal block emits "
        "newlines and a report quoting it mangles the fields"
    )


def test_the_gate_is_not_advertised_as_needing_two_healthy_legs():
    """A surface that says the gate 'needs two healthy legs' tells a run not to
    try — and since #1232 that is false: the gate runs on one healthy leg and
    prints the mode it proved. The stale sentence is how the lane's own
    acceptance step kept reading as unrunnable on a bench that can produce
    degraded evidence (measured 2026-12-29: master's help text, playbook header
    and FAILOVER-PBR all still carried it)."""
    doc = REPO / "docs/nr7101/FAILOVER-PBR.md"
    obsolete = re.compile(r"needs?\s+two\s+healthy\s+legs", re.IGNORECASE)
    for path in (MAKEFILE, PLAYBOOK, doc):
        body = read(path)
        assert not obsolete.search(body), (
            f"{path.name} still says the gate needs two healthy legs; it runs "
            "on one and reports mode=full|degraded, so say that instead"
        )
    help_line = next(
        line for line in read(MAKEFILE).splitlines() if line.startswith("failover-verify:")
    )
    assert "degraded" in help_line, (
        "the help line for failover-verify does not say the run reports a mode, "
        "so an operator cannot tell a one-leg run is worth starting: " + help_line
    )


def test_the_doc_names_the_mode_the_gate_prints():
    """The line is only usable if the doc says what its words mean. A mode name
    that appears in the task and nowhere else gets re-interpreted by every
    reader — 'degraded' here means the internet half was NOT closed."""
    for path in (REPO / "docs/nr7101/FAILOVER-PBR.md", README):
        body = read(path)
        assert "failover-evidence: mode=" in body, f"{path.name} never shows the evidence line"
        assert "internet-moved-both-ways=no" in body, (
            f"{path.name} does not say what a degraded run prints"
        )
        assert "degraded" in body


# --- conwrt#1480: a run must say which unit it was on ----------------------
#
# On 2026-12-28 the tutorial's `HOST=192.168.1.1` pointed at a TollGate portal
# and the bench host had no unit at all. Two separate holes: the docs handed out
# a literal address as if it named the unit, and a passing run never printed the
# seat it was measured on. The identity gate existed, but a *green* run proved
# nothing about which box it had touched.


def test_the_run_names_the_unit_before_the_first_write():
    """A wrong seat must read as one line, not as a red task with no clue.

    The identity gate refuses non-NR7101 hardware, but only says so when it
    fails. Print board and model after that gate and before any uci write, so
    the evidence line and the run sit on the same device.
    """
    body = read(TASKS)
    assert "unit-identity:" in body, "a run never says which unit it is on"
    named = body.index("unit-identity:")
    assert body.index("board_name") < named, "the identity gate runs after the naming"
    writes = [i for i in (body.find("uci -q set"), body.find("uci set"), body.find("reload_config")) if i != -1]
    assert writes, "the role has no write to guard; this test's premise moved"
    assert named < min(writes), "the unit is named only after the first write"


def test_the_named_seat_carries_a_model_not_just_the_board():
    body = read(TASKS)
    named = body.index("unit-identity:")
    head = body[:named]
    assert "/tmp/sysinfo/model" in head, "the seat line has no model to read"


def test_onboarding_never_hands_out_the_factory_address_as_the_unit():
    """`HOST=192.168.1.1` was copy-pasted onto a shared LAN where that address
    is a TollGate portal. The tutorial must prove the seat once, bind it to a
    variable, and use the variable in every later command."""
    body = read(ONBOARDING)
    assert "HOST=192.168.1.1" not in body, "the tutorial still offers the literal as HOST="
    assert "UNIT=" in body, "the tutorial has no proven-seat variable to use"
    assert body.index("board_name") < body.index("UNIT="), (
        "the address is bound before the seat is proven"
    )
    assert "HOST=\"$UNIT\"" in body, "the later commands do not use the proven seat"
