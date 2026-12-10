"""Regressions for the NR7101 uplink failover role.

The role runs against real hardware, so these tests pin the parts that can be
checked without a unit. Each one encodes a defect that either cost a run or
would have — the same rule the ECM role's suite follows.

They are deliberately textual: the failure modes here are *shape* failures
(a bare `wifi`, a policy with no selector, a secret in a file, a gate that
cannot go red), and a YAML round-trip would hide exactly the text that matters.
"""
import pathlib
import re
import shutil
import subprocess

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


def test_role_task_arguments_actually_parse():
    """Run the same syntax check the Makefile gate runs, and require that it
    really parses the role. Hardware-free: --syntax-check contacts nothing."""
    if shutil.which("ansible-playbook") is None:
        pytest.skip("ansible-playbook not installed")
    result = subprocess.run(
        ["ansible-playbook", "-i", "ansible/inventory/nr7101.yml",
         str(PLAYBOOK.relative_to(REPO)), "--syntax-check"],
        cwd=REPO, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr[-2000:]
    assert "failed at splitting arguments" not in result.stderr


def test_identity_gate_is_first_and_refuses_other_hardware():
    body = read(TASKS)
    first_task = body.split("- name:")[1]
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
    assert 'src_addr=@$land' in body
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
    burned 1000 MB in 3 days through exactly this path."""
    body = read(TASKS)
    assert "uci del_list" in body
    assert "selectattr('metered', 'equalto', true)" in body


# --- the secret ----------------------------------------------------------


def test_psk_default_is_empty():
    assert re.search(r'nr7101_failover_sta_psk:\s*""', read(DEFAULTS))


def test_psk_is_never_a_literal_in_the_role():
    """The only assignment to the STA key must interpolate the runtime var."""
    body = read(TASKS)
    assignments = re.findall(r"\.key='([^']*)'", body)
    assert assignments, "the STA key is never written — the role cannot own it"
    for value in assignments:
        assert value == "{{ nr7101_failover_sta_psk }}", value


def test_psk_touching_task_is_no_log():
    body = read(TASKS)
    task = body.split("- name: Own the STA vif definition", 1)[1]
    task = task.split("- name:", 1)[0]
    assert "no_log: true" in task


def test_psk_is_preserved_from_the_unit_when_not_supplied():
    body = read(TASKS)
    assert 'uci -q get "wireless.$sec.key"' in body
    assert "missing-sta-key" in body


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
    assert "pgrep -f nr7101-failover" in body


def test_verify_gate_requires_two_reachable_legs():
    """Reach, not net: the unit's only second leg answers its gateway and not
    the internet, and a gate that demanded two *internet* legs could never run
    here — while one that accepted one leg would prove nothing."""
    body = read(VERIFY)
    assert "reach=yes" in body
    assert "TWO reachable legs" in body
    assert "healthy=yes" not in body.split("Count the reachable")[0]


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
    assert "network.$leg.proto='dhcp'" in body
    assert "network.$leg.device='$dev'" in body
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
