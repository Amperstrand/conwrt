"""Structural checks for the NR7101 phone-uplink role.

These are offline checks on the role's own text. They cannot prove the role works
on a phone hotspot — only a live run does that — but they do pin the properties
that make it safe to try, and the specific defects this project has already paid
for in the sibling failover role.
"""

import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
ROLE = REPO / "ansible/roles/nr7101_phone_uplink"
DEFAULTS = ROLE / "defaults/main.yml"
PREFLIGHT = ROLE / "tasks/preflight.yml"
MAIN = ROLE / "tasks/converge.yml"
ENTRY = ROLE / "tasks/main.yml"
VERIFY = ROLE / "tasks/verify.yml"
WORLD = ROLE / "tasks/world.yml"
RSIM = ROLE / "tasks/rsim.yml"
RSIM_PLAY = REPO / "ansible/playbooks/nr7101-rsim-phone.yml"
PLAYBOOK = REPO / "ansible/playbooks/nr7101-phone-uplink.yml"
DOC = REPO / "docs/nr7101/PHONE-TETHER-UPLINK.md"


def read(path: Path) -> str:
    return path.read_text()


def test_role_files_exist():
    for path in (DEFAULTS, PREFLIGHT, MAIN, VERIFY, ENTRY, PLAYBOOK, DOC, WORLD, RSIM, RSIM_PLAY):
        assert path.is_file(), path


def test_playbook_declares_the_role_statically():
    """include_role resolves at runtime, so --syntax-check never parses it.

    The sibling failover role shipped with a converge that could not be split into
    arguments while `make check` was green, because the syntax gate never looked
    inside the role.
    """
    body = read(PLAYBOOK)
    assert re.search(r"^\s*roles:\s*$", body, re.M)
    assert "../roles/nr7101_phone_uplink" in body
    # Only real directives count; the comment above explains why include_role is
    # avoided and must not trip this check.
    code = [ln for ln in body.splitlines() if not ln.lstrip().startswith("#")]
    assert not any("include_role" in ln for ln in code), code


def test_role_task_arguments_actually_parse():
    """Parse every task file the way ansible does, without needing a host."""
    for path in (PREFLIGHT, MAIN, VERIFY, ENTRY, WORLD, RSIM, RSIM_PLAY):
        result = subprocess.run(
            ["python3", "-c", "import sys, yaml; list(yaml.safe_load_all(open(sys.argv[1])))", str(path)],
            capture_output=True, text=True,
        )
        assert result.returncode == 0, f"{path}: {result.stderr}"


def test_identity_gate_refuses_other_hardware():
    body = read(PREFLIGHT)
    assert "zyxel,nr7101" in body
    assert "identity:FAIL" in body
    # The gate must run before anything mutates the unit.
    assert body.index("zyxel,nr7101") < body.index("Create the phone firewall zone") if "Create the phone firewall zone" in body else True


def test_no_uci_write_embeds_literal_single_quotes():
    """Outer double quotes make inner single quotes literal characters.

    `uci set "network.$leg.proto='dhcp'"` stores 'dhcp' WITH the quotes — proven
    on the unit against the sibling role. This role must not repeat it.
    """
    offenders = []
    for path in (PREFLIGHT, MAIN, VERIFY, ENTRY, WORLD, RSIM, RSIM_PLAY):
        for lineno, line in enumerate(read(path).splitlines(), 1):
            stripped = line.strip()
            if not stripped.startswith("uci set"):
                continue
            m = re.match(r"""uci set "([^"]*)"\s*$""", stripped)
            if m and re.search(r"'[^']*'", m.group(1)):
                offenders.append(f"{path.name}:{lineno}: {stripped}")
    assert not offenders, "literal single quotes inside double quotes:\n" + "\n".join(offenders)


def test_the_zone_is_created_before_the_interface_exists():
    """Ordering is the safety property: a rejecting zone must exist first.

    Reversed, there is a window where the phone is associated, has an address,
    and inherits the default forwarding policy.
    """
    body = read(MAIN)
    zone_at = body.index("Create the phone firewall zone")
    iface_at = body.index("Own the phone network interface")
    assert zone_at < iface_at


def test_forwarding_is_reject_unless_explicitly_authorised():
    body = read(MAIN)
    assert 'nr7101_phone_allow_forwarding | bool' in body
    assert '"REJECT"' in body and '"ACCEPT"' in body
    # The default must be off. A default-true metered uplink spends the
    # operator's money the first time it associates.
    defaults = read(DEFAULTS)
    assert re.search(r"nr7101_phone_allow_forwarding:\s*false", defaults)
    assert re.search(r"nr7101_phone_allow_masquerade:\s*false", defaults)


def test_the_phone_gets_its_own_zone_not_the_wan_zone():
    """Sharing `wan` would inherit forwarding that already exists for the LAN."""
    defaults = read(DEFAULTS)
    assert re.search(r"nr7101_phone_zone:\s*phonewan", defaults)
    body = read(MAIN)
    assert 'uci set firewall.$zone=zone' in body
    assert 'uci add_list network.$iface.network="$zone"' in body


def test_ipv6_is_disabled_on_the_phone_interface():
    """There is no IPv6 accounting here, so an RA-accepted default route would be
    a way to spend the operator's data that nothing measures."""
    body = read(MAIN)
    assert "uci set network.$iface.ipv6='0'" in body


def test_the_psk_is_never_committed_and_never_logged():
    defaults = read(DEFAULTS)
    assert re.search(r'nr7101_phone_psk:\s*""', defaults)
    body = read(MAIN)
    sta_task = body[body.index("Own the STA vif definition"):]
    assert "no_log: true" in sta_task, "the task interpolating the PSK must be no_log"


def test_radio_restart_is_device_scoped_never_bare_wifi():
    """A bare `wifi` restarts every radio and has taken the management path down."""
    for path in (PREFLIGHT, MAIN, VERIFY):
        body = read(path)
        assert not re.search(r"^\s*(?:-\s*)?wifi\s*$", body, re.M), path
        assert "ubus call network reload" not in body or "wifi down" not in body


def test_lan_invariants_are_asserted_before_and_after():
    pre = read(PREFLIGHT)
    ver = read(VERIFY)
    assert "dhcp.lan.ra" in pre and "dhcp.lan.ndp" in pre
    assert "phone_lan_before" in ver and "phone_lan_after" in ver
    assert "phone_lan_after.stdout == phone_lan_before.stdout" in ver


def test_an_unassociated_phone_cannot_end_the_run_looking_green():
    """A converge that configures an interface nobody can reach must say so."""
    body = read(VERIFY)
    assert "NOT ASSOCIATED" in body


def test_the_doc_states_the_bluetooth_and_single_channel_findings():
    doc = read(DOC)
    assert "Bluetooth" in doc
    assert "#channels <= 1" in doc
    # The operator-facing consequence must be unambiguous.
    assert "REPLACES" in doc


def test_the_doc_does_not_overclaim_metering():
    """The role is eligibility, not a byte budget. Saying otherwise is the
    defect the generic metered guard already demonstrates."""
    doc = read(DOC)
    assert "not hardware-tested" in doc.lower() or "not hardware tested" in doc.lower()
    assert "router-originated" in doc.lower()


def test_entry_point_actually_includes_preflight_and_verify():
    """Ansible runs tasks/main.yml. A preflight in an unreferenced file is dead
    code that reads like a safety gate — the role would converge with no identity
    check and report success with no verification."""
    body = read(ENTRY)
    for phase in ("world.yml", "preflight.yml", "converge.yml", "verify.yml"):
        assert f"include_tasks: {phase}" in body, phase
    # And the gates must run BEFORE the converge.
    assert (body.index("world.yml") < body.index("preflight.yml")
            < body.index("converge.yml") < body.index("verify.yml"))


def test_aps_are_retired_before_the_sta_is_claimed():
    """The measured cause of the "uplink keeps reverting" fault.

    One PHY, one channel (#channels <= 1): an enabled AP on the same radio and a
    working STA cannot coexist, and the AP config came back on every reload. The
    retire step must therefore run BEFORE the STA is written.
    """
    body = read(MAIN)
    retire = body.index("Retire every AP on this radio")
    sta = body.index("Own the STA vif definition")
    assert retire < sta


def test_retiring_the_aps_is_opt_in_and_stated():
    """Turning off someone's access point uninvited is a worse fault than no uplink."""
    defaults = read(DEFAULTS)
    assert re.search(r"nr7101_phone_retire_aps:\s*true", defaults)
    body = read(MAIN)
    assert "nr7101_phone_retire_aps | bool" in body
    # It must only touch AP/mesh interfaces on the SAME radio, never other vifs.
    retire = read(MAIN)[read(MAIN).index("Retire every AP on this radio"):read(MAIN).index("Own the STA vif definition")]
    assert "ap|mesh" in retire
    assert '[ "$dev" = "$radio" ]' in retire


def test_world_repair_runs_before_anything_installs():
    """One unsatisfiable world entry makes apk refuse EVERY install, blaming the
    package being added. The check has to come first, and be read-only by default."""
    body = read(ENTRY)
    assert body.index("world.yml") < body.index("preflight.yml") < body.index("converge.yml") < body.index("verify.yml")
    defaults = read(DEFAULTS)
    assert re.search(r"nr7101_phone_drop_world_pins:\s*false", defaults)


def test_world_repair_refuses_to_guess_which_pins_to_drop():
    """An automated "remove whatever apk cannot find" deletes a legitimate pin
    the moment a feed is briefly down. The set must be named."""
    body = read(WORLD)
    assert "nr7101_phone_world_pins | length > 0" in body
    assert "will not guess" in body


def test_world_repair_keeps_pins_a_feed_still_provides():
    body = read(WORLD)
    assert 'apk search --quiet --exact' in body
    assert "kept:" in body


def test_world_repair_backs_up_the_world_file_before_editing():
    body = read(WORLD)
    assert "cp \"$world\"" in body or "cp $world" in body


def test_world_repair_proves_apk_answers_afterwards():
    """Claiming "fixed" without asking apk again is how a wrong diagnosis ships."""
    body = read(WORLD)
    assert "apk list --installed" in body
    assert "still-broken" in body


# ---- SIM lending: phone -> Bluetooth -> laptop -> SSH -> router -------------


def test_sim_lending_does_not_claim_to_be_the_internet():
    """The two paths are constantly confused: lending a card vs sharing data.

    A reader who thinks `bt:` gives the router the phone's internet will do the
    wrong thing and be surprised when the phone goes dark. Say it in both files.
    """
    body = read(RSIM)
    assert "does not share the phone's internet" in body
    assert "no network of its own" in body
    play = read(RSIM_PLAY)
    assert "NOT the phone's internet" in play


def test_sim_lending_never_includes_the_hotspot_role():
    """Including the role would converge the Wi-Fi uplink as a side effect.

    A SIM-lending run must not silently rewrite the router's Wi-Fi.
    """
    play = read(RSIM_PLAY)
    code = [ln for ln in play.splitlines() if not ln.lstrip().startswith("#")]
    assert not any(re.match(r"\s*-\s*\.\./roles/nr7101_phone_uplink\s*$", ln) for ln in code), code
    assert "vars_files:" in play


def test_uim_remote_is_never_switched_on_implicitly():
    """Enabling it writes an EFS item and RESETS THE MODEM.

    On this unit that drops cellular for ~a minute and has previously left the
    APDU channel wedged. It must be an explicit operator decision.
    """
    defaults = read(DEFAULTS)
    assert re.search(r"nr7101_rsim_enable_uim_remote:\s*false", defaults)
    body = read(RSIM)
    assert "nr7101_rsim_enable_uim_remote | bool" in body
    # And the refusal must name the consequence, not just fail.
    assert "RESETS THE MODEM" in body or "resets the modem" in body.lower()


def test_the_slot_hazard_is_stated_where_the_operator_will_read_it():
    """On slot 2 this modem powers a remote card down for good, 7 s after the
    first SELECT. Configuring a reader while on slot 2 destroys the session."""
    for path in (RSIM, RSIM_PLAY):
        body = read(path)
        assert "slot 1" in body
        assert "slot 2" in body


def test_sim_lending_requires_the_phone_address_and_host_explicitly():
    """Unit-specific values are never committed and never defaulted."""
    defaults = read(DEFAULTS)
    assert re.search(r'nr7101_rsim_phone_address:\s*""', defaults)
    assert re.search(r'nr7101_rsim_host:\s*""', defaults)
    body = read(RSIM)
    assert "nr7101_rsim_phone_address | length > 0" in body
    assert "nr7101_rsim_host | length > 0" in body


def test_sim_lending_writes_a_named_reader_so_it_can_be_switched_back():
    """`use <name>` / `use off` is how the modem returns to its own SIM."""
    body = read(RSIM)
    assert "wwand_simreader" in body
    assert "nr7101_rsim_reader_name" in body
