"""Tests for the tollgate flow (distinct from net4sats) and the password step."""
from __future__ import annotations

import json
import os
import stat

import pytest

from flows import Flow, Step, get as get_flow, registry as flow_registry
from flows.render import render_flow_shell
from model_loader import load_model


def test_tollgate_and_net4sats_both_registered():
    flows = flow_registry()
    assert "tollgate" in flows
    assert "net4sats" in flows


def test_tollgate_is_net4sats_minus_portal_with_generic_branding():
    tollgate = get_flow("tollgate")
    net4sats = get_flow("net4sats")
    assert [s.title for s in tollgate.steps][:3] == [s.title for s in net4sats.steps][:3]
    assert not any(s.package == "configurationwizzard" for s in tollgate.steps)
    assert any(s.package == "configurationwizzard" for s in net4sats.steps)
    tg_brand = next(s for s in tollgate.steps if s.kind == "apply_use_case")
    ns_brand = next(s for s in net4sats.steps if s.kind == "apply_use_case")
    assert tg_brand.use_case_params["gateway_name"] == "TollGate"
    assert ns_brand.use_case_params["gateway_name"] == "net4sats"


def test_set_lan_ip_step_moves_lan_to_model_subnet_gateway():
    flow = Flow(name="lan", description="", steps=[Step(kind="set_lan_ip", title="Move the LAN off 192.168.1.1")])
    script = render_flow_shell(flow, load_model("dlink-covr-x1860-a1"), {}, version="24.10.7")
    assert "uci set network.lan.ipaddr='10.89.4.1'" in script
    assert "uci set network.lan.netmask='255.255.255.0'" in script
    assert "10.89.4.0/24" in script
    assert "network restart" in script


def test_set_lan_ip_step_skipped_when_model_has_no_subnet():
    from model_loader import load_model
    model = load_model("dlink-covr-x1860-a1")
    model["lan_subnet"] = ""
    flow = Flow(name="lan", description="", steps=[Step(kind="set_lan_ip", title="Move LAN")])
    script = render_flow_shell(flow, model, {}, version="24.10.7")
    assert "skip LAN move" in script


def _password_step_script():
    flow = Flow(name="pw", description="", steps=[Step(kind="password", title="Set a random root password")])
    return render_flow_shell(flow, load_model("dlink-covr-x1860-a1"), {}, version="24.10.7")


def test_password_step_renders_busybox_passwd():
    script = _password_step_script()
    # BusyBox on OpenWrt has no chpasswd — the render must pipe into passwd
    assert "chpasswd" not in script
    assert "passwd root" in script
    assert "root password: $PW" in script


def test_password_step_runs_on_the_host_not_inside_the_router_heredoc():
    """It generates and records the password on the host, then pipes it in."""
    script = _password_step_script()
    assert "ssh root@$IP sh <<'CONWRT_EOF'" not in script
    assert 'printf \'%s\\n%s\\n\' "$PW" "$PW" | ssh root@"$IP" passwd root' in script


def test_password_step_records_before_it_sets():
    """A record that cannot be written must abort the run before anything is
    set (the script runs under set -e) — and an empty value is refused."""
    script = _password_step_script()
    record = script.index('>> "$CONWRT_CREDS"')
    setpw = script.index("| ssh root@")
    assert script.index("set -e") < record < setpw
    assert "refusing to set an empty one" in script


def test_flow_credentials_file_default_matches_the_python_audit(monkeypatch):
    """The renderer must not import the conwrt package, so the default path is
    a literal here. Pin it to the module that owns it."""
    monkeypatch.delenv("CONWRT_CREDENTIALS_FILE", raising=False)
    from conwrt import device_credentials as dc
    from flows import render

    assert render._DEFAULT_CREDENTIALS_FILE == str(dc.credentials_path())


def test_password_step_actually_records_what_it_sets(tmp_path):
    """Run the step's host lines with a stub ssh: the appended line is one
    conwrt.device_credentials.record could have written, and its password is
    exactly what went to the router."""
    import json
    import os
    import stat
    import subprocess

    script = _password_step_script()
    start = script.index("PW=$(")
    end = script.index("\n", script.index('echo "root password:'))
    snippet = script[start:end]
    creds = tmp_path / "creds" / "device-credentials.jsonl"
    stub = tmp_path / "bin"
    stub.mkdir()
    seen = tmp_path / "router-stdin.txt"
    (stub / "ssh").write_text(f'#!/bin/sh\ncat > "{seen}"\necho "$@" > "{seen}.args"\n')
    (stub / "ssh").chmod(0o755)
    env = {"PATH": f"{stub}:{os.environ['PATH']}", "IP": "192.0.2.7",
           "CONWRT_CREDENTIALS_FILE": str(creds)}
    proc = subprocess.run(["sh", "-c", "set -e\n" + snippet], env=env,
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    entry = json.loads(creds.read_text().splitlines()[-1])
    password = entry["root_password"]
    assert len(password) == 16 and password.isalnum()
    assert (entry["ip"], entry["source"], entry["mac"]) == ("192.0.2.7", "flow", "")
    assert entry["evidence"] == "issued", "the record says on what basis it claims the password"
    assert entry["model"] == "dlink-covr-x1860-a1"
    assert stat.S_IMODE(creds.stat().st_mode) == 0o600
    assert seen.read_text() == f"{password}\n{password}\n"
    assert "root@192.0.2.7 passwd root" in (tmp_path / "router-stdin.txt.args").read_text()


def test_password_step_refuses_to_set_an_empty_password(tmp_path):
    """If the generator yields nothing the run stops BEFORE recording or
    setting anything: an empty password is a blank one."""
    import os
    import subprocess

    script = _password_step_script()
    start = script.index('[ -n "$PW" ]')
    end = script.index("\n", script.index('echo "root password:'))
    guard_onwards = script[start:end]
    creds = tmp_path / "creds.jsonl"
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "ssh").write_text("#!/bin/sh\necho SSH-WAS-CALLED\n")
    (stub / "ssh").chmod(0o755)
    proc = subprocess.run(["sh", "-c", "set -e\nPW=''\n" + guard_onwards],
                          env={"PATH": f"{stub}:{os.environ['PATH']}", "IP": "192.0.2.7",
                               "CONWRT_CREDENTIALS_FILE": str(creds)},
                          capture_output=True, text=True)
    assert proc.returncode == 1
    assert "refusing to set an empty one" in proc.stderr
    assert "SSH-WAS-CALLED" not in proc.stdout
    assert not creds.exists()


def test_tollgate_flow_renders_without_portal():
    tollgate = get_flow("tollgate")
    script = render_flow_shell(tollgate, load_model("glinet-mt3000"),
                               {"upstream_ssid": "A", "upstream_key": "B"}, version="24.10.7")
    assert "gatewayname='TollGate'" in script
    assert "configurationwizzard" not in script


def test_set_password_step_renders_passwd_with_value():
    flow = Flow(name="sp", description="",
                steps=[Step(kind="set_password", title="Set root password", password="s3cr3t")])
    script = render_flow_shell(flow, load_model("dlink-covr-x1860-a1"), {}, version="24.10.7")
    assert "printf '%s\\n%s\\n' 's3cr3t' 's3cr3t' | passwd root" in script
    assert "chpasswd" not in script


def test_hostname_step_renders_uci_and_proc():
    flow = Flow(name="hn", description="",
                steps=[Step(kind="hostname", title="Set hostname", hostname="net4sats")])
    script = render_flow_shell(flow, load_model("dlink-covr-x1860-a1"), {}, version="24.10.7")
    assert "uci set system.@system[0].hostname='net4sats'" in script
    assert "echo 'net4sats' > /proc/sys/kernel/hostname" in script


def test_wan_ssh_step_opens_firewall_port_22():
    flow = Flow(name="ws", description="", steps=[Step(kind="wan_ssh", title="WAN SSH")])
    script = render_flow_shell(flow, load_model("dlink-covr-x1860-a1"), {}, version="24.10.7")
    assert "firewall.wan_ssh" in script
    assert "firewall.wan_ssh.dest_port='22'" in script
    assert "/etc/init.d/firewall restart" in script


class TestInstallStepFailureSemantics:
    """#466 — install failures must fail the recipe; the host-side sha256
    verify must run on stock macOS (no GNU sha256sum)."""

    def test_repo_install_propagates_failure(self):
        flow = Flow(name="x", description="", steps=[
            Step(kind="install_repo_package", title="portal", package="nodogsplash"),
        ])
        script = render_flow_shell(flow, load_model("dlink-covr-x1860-a1"), {}, version="24.10.7")
        assert "opkg install nodogsplash || {" in script or "apk add nodogsplash || {" in script
        # the old shape erased everything with a trailing `|| true`
        assert "start || true" not in script
        # no init script (library package) must NOT fail the recipe…
        assert "[ ! -f /etc/init.d/nodogsplash ] ||" in script
        # …but a present init that fails to start must
        assert "/etc/init.d/nodogsplash start || {" in script

    def test_artifact_verify_is_host_portable(self):
        digest = "a" * 64
        flow = Flow(name="x", description="", steps=[
            Step(kind="install_package", title="pkg",
                 package="foo", artifact_url=f"https://b.example/{digest}.ipk"),
        ])
        script = render_flow_shell(flow, load_model("dlink-covr-x1860-a1"), {}, version="24.10.7")
        assert "command -v sha256sum" in script
        assert "shasum -a 256 -c" in script
        # no unconditional GNU-only invocation remains
        import re

        assert not re.search(r"sha256sum -c - \|\|", script)
        assert "refusing to flash" in script


# --- the flow DEFAULT: set a root password only where there is none --------

STUB_SSH = r"""#!/bin/sh
# Answers the default password step's dials from files in $STUB_STATE, the way
# a real unit would: `len` holds root's shadow-field length (no file: shadow
# unreadable), `authorized_keys` what the unit holds.
echo "$*" >> "$STUB_STATE/calls"
case " $* " in
  *" -G "*) printf '%s\n' "$STUB_SSH_G"; exit 0 ;;
esac
case "$*" in
  *"/sys/class/net/"*)
    if [ -f "$STUB_STATE/addresses" ]; then cat "$STUB_STATE/addresses"; exit 0; fi
    exit 1 ;;
  *"cat /etc/dropbear/authorized_keys"*)
    if [ -f "$STUB_STATE/authorized_keys" ]; then cat "$STUB_STATE/authorized_keys"; exit 0; fi
    exit 1 ;;
  *"passwd root")
    cat > "$STUB_STATE/passwd-stdin"
    [ -f "$STUB_STATE/passwd-fails" ] && exit 1
    [ -f "$STUB_STATE/passwd-no-effect" ] || echo 63 > "$STUB_STATE/len"
    exit 0 ;;
  *" sh")
    cat > "$STUB_STATE/probe-stdin"
    if [ -f "$STUB_STATE/probe-fails" ]; then exit 255; fi
    if [ -f "$STUB_STATE/len" ]; then cat "$STUB_STATE/len"; fi
    exit 0 ;;
esac
echo "stub ssh: unexpected call: $*" >&2
exit 97
"""

# As OpenSSH does it: the keys and exit 0 — or, for an empty agent, a
# SENTENCE on stdout and exit 1 ("The agent has no identities.").
STUB_SSH_ADD = """#!/bin/sh
echo "ssh-add $*" >> "$STUB_STATE/calls"
if [ -n "${STUB_AGENT_KEYS:-}" ]; then printf '%s\\n' "$STUB_AGENT_KEYS"; exit 0; fi
echo "The agent has no identities."
exit 1
"""

_UNSET = object()


def _throwaway_key(tmp_path):
    import subprocess
    home = tmp_path / "home" / ".ssh"
    home.mkdir(parents=True)
    key = home / "id_ed25519"
    done = subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "host@bench",
                           "-f", str(key)], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    key.chmod(0o600)
    return key


def _ensure_step_script():
    flow = Flow(name="pw", description="",
                steps=[Step(kind="ensure_password", title="Set a root password if the unit has none")])
    return render_flow_shell(flow, load_model("dlink-covr-x1860-a1"), {}, version="24.10.7")


def _run_step_script(tmp_path, script, *, shell="sh", unit_keys=_UNSET, shadow_len="0",
                     key_mode=0o600, private_key=True, agent_keys=None, passwd_takes=True,
                     probe_fails=False, creds=None, ssh_g=None, passwd_fails=False,
                     expect_mac=None, addresses=_UNSET):
    """Run a script holding a password step against a stub unit.

    `ssh_g` replaces the client configuration the step reads with `ssh -G`;
    `expect_mac` sets CONWRT_EXPECT_MAC and `addresses` what the unit answers
    to the hardware-address read (None: the read fails)."""
    import subprocess
    state = tmp_path / "unit"
    state.mkdir(exist_ok=True)
    if shadow_len is not None:
        (state / "len").write_text(shadow_len + "\n")
    if unit_keys is not _UNSET and unit_keys is not None:
        (state / "authorized_keys").write_text(unit_keys)
    if addresses is not _UNSET and addresses is not None:
        (state / "addresses").write_text(addresses)
    if not passwd_takes:
        (state / "passwd-no-effect").write_text("")
    if passwd_fails:
        (state / "passwd-fails").write_text("")
    if probe_fails:
        (state / "probe-fails").write_text("")
    key = tmp_path / "home" / ".ssh" / "id_ed25519"
    if private_key:
        key.chmod(key_mode)
    else:
        key.unlink()                        # only the agent (if any) holds this key
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    for name, text in (("ssh", STUB_SSH), ("ssh-add", STUB_SSH_ADD)):
        (bin_ / name).write_text(text)
        (bin_ / name).chmod(0o755)
    step = tmp_path / "step.sh"
    step.write_text(script)
    creds = creds or tmp_path / "creds" / "device-credentials.jsonl"
    env = {
        "PATH": f"{bin_}:{os.environ['PATH']}",
        "HOME": str(tmp_path / "home"),
        "IP": "192.0.2.7",
        "STUB_STATE": str(state),
        "STUB_SSH_G": ssh_g or "identityfile ~/.ssh/id_ed25519\n"
                           "identityagent /run/user/1000/agent\n",
        "CONWRT_CREDENTIALS_FILE": str(creds),
    }
    if expect_mac is not None:
        env["CONWRT_EXPECT_MAC"] = expect_mac
    if agent_keys is not None:
        env["SSH_AUTH_SOCK"] = "/run/user/1000/agent"
        env["STUB_AGENT_KEYS"] = agent_keys
    return subprocess.run([shell, str(step)], env=env, capture_output=True, text=True, check=False)


def _run_ensure_step(tmp_path, **why):
    """The DEFAULT password step alone, against a stub unit."""
    return _run_step_script(tmp_path, _ensure_step_script(), **why)


def _calls(tmp_path) -> list[str]:
    return (tmp_path / "unit" / "calls").read_text().splitlines()


def _our_pub(key) -> str:
    return key.with_suffix(".pub").read_text()


def _records(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_default_step_sets_a_blank_password_when_our_key_is_on_the_unit(tmp_path):
    ours = _our_pub(_throwaway_key(tmp_path))
    creds = tmp_path / "creds.jsonl"
    proc = _run_ensure_step(tmp_path, unit_keys="ssh-ed25519 AAAAOTHER someone@else\n" + ours,
                            creds=creds)
    assert proc.returncode == 0, proc.stderr
    (entry,) = _records(creds)
    password = entry["root_password"]
    assert len(password) == 16 and password.isalnum()
    assert (entry["ip"], entry["source"], entry["model"]) == ("192.0.2.7", "flow", "dlink-covr-x1860-a1")
    assert entry["evidence"] == "issued"
    assert stat.S_IMODE(creds.stat().st_mode) == 0o600
    assert (tmp_path / "unit" / "passwd-stdin").read_text() == f"{password}\n{password}\n"
    assert f"root password: {password} (was BLANK" in proc.stdout
    assert (tmp_path / "unit" / "len").read_text().strip() == "63", "set, and read back"


def test_default_step_is_idempotent_and_never_replaces_a_password(tmp_path):
    _throwaway_key(tmp_path)
    creds = tmp_path / "creds.jsonl"
    proc = _run_ensure_step(tmp_path, shadow_len="63", creds=creds)
    assert proc.returncode == 0
    assert "root password already set on 192.0.2.7 — left as it is" in proc.stdout
    assert not (tmp_path / "unit" / "passwd-stdin").exists()
    assert not creds.exists()


def test_default_step_leaves_the_only_door_open_when_no_key_of_ours_is_on_the_unit(tmp_path):
    """A stock unit: blank, and nobody's key on it. The blank password is
    the way in for the rest of the flow — so it stays, loudly."""
    _throwaway_key(tmp_path)
    creds = tmp_path / "creds.jsonl"
    proc = _run_ensure_step(tmp_path, unit_keys="ssh-ed25519 AAAASOMEONEELSE board@lab\n", creds=creds)
    assert proc.returncode == 0, "the flow goes on through the blank door"
    assert "is BLANK, and no key this host can use is on it" in proc.stderr
    assert "left as it is" in proc.stderr and "ssh-copy-id root@192.0.2.7" in proc.stderr
    assert not (tmp_path / "unit" / "passwd-stdin").exists()
    assert not creds.exists()


def test_default_step_leaves_a_unit_without_any_authorized_keys_alone(tmp_path):
    _throwaway_key(tmp_path)
    proc = _run_ensure_step(tmp_path, unit_keys=None)
    assert proc.returncode == 0
    assert "is BLANK, and no key this host can use is on it" in proc.stderr
    assert not (tmp_path / "unit" / "passwd-stdin").exists()


def test_default_step_does_not_count_a_key_it_cannot_use(tmp_path):
    """Our public key is on the unit, but the private key cannot be used
    without a prompt (here: open file permissions — ssh refuses it too)."""
    ours = _our_pub(_throwaway_key(tmp_path))
    proc = _run_ensure_step(tmp_path, unit_keys=ours, key_mode=0o644)
    assert proc.returncode == 0
    assert "no key this host can use is on it" in proc.stderr
    assert not (tmp_path / "unit" / "passwd-stdin").exists()


def test_default_step_accepts_an_agent_key(tmp_path):
    ours = _our_pub(_throwaway_key(tmp_path))
    # the identity file is gone: only the agent holds this key
    proc = _run_ensure_step(tmp_path, unit_keys=ours, private_key=False,
                            agent_keys="ssh-ed25519 AAAANOTHER someone\n" + ours)
    assert proc.returncode == 0, proc.stderr
    assert "root password: " in proc.stdout and "(was BLANK" in proc.stdout
    assert (tmp_path / "unit" / "passwd-stdin").exists()


def test_default_step_does_not_mistake_an_empty_agent_for_a_key(tmp_path):
    """`ssh-add -L` on an empty agent prints "The agent has no identities."
    Read as a key line that is the blob "agent" — which any authorized_keys
    mentioning an agent (a comment, an option) would match."""
    ours = _our_pub(_throwaway_key(tmp_path))
    unit = ("no-agent-forwarding ssh-ed25519 AAAASOMEONEELSE deploy@build-agent-1\n")
    proc = _run_ensure_step(tmp_path, unit_keys=unit, private_key=False,
                            agent_keys="")
    assert proc.returncode == 0, proc.stderr
    assert "no key this host can use is on it" in proc.stderr
    assert not (tmp_path / "unit" / "passwd-stdin").exists()
    assert ours, "the throwaway pair exists; the host simply cannot use it here"


def test_default_step_ignores_the_agent_under_identities_only(tmp_path):
    """`IdentitiesOnly yes`: ssh offers the configured identity files only, so
    a key that sits in the agent proves nothing this step can rely on."""
    ours = _our_pub(_throwaway_key(tmp_path))
    proc = _run_ensure_step(tmp_path, unit_keys=ours, private_key=False, agent_keys=ours,
                            ssh_g="identityfile ~/.ssh/id_ed25519\nidentitiesonly yes\n"
                                  "identityagent /run/user/1000/agent\n")
    assert proc.returncode == 0
    assert "no key this host can use is on it" in proc.stderr
    assert not (tmp_path / "unit" / "passwd-stdin").exists()


def test_default_step_does_not_count_a_commented_out_key(tmp_path):
    """`# ssh-ed25519 ...` is how a key is switched off. Read as a key it
    would close the only working door."""
    ours = _our_pub(_throwaway_key(tmp_path))
    proc = _run_ensure_step(tmp_path, unit_keys=f"# {ours}disabled 2026-10\n")
    assert proc.returncode == 0, proc.stderr
    assert "no key this host can use is on it" in proc.stderr
    assert not (tmp_path / "unit" / "passwd-stdin").exists()


def test_default_step_matches_whole_keys_not_substrings(tmp_path):
    """A unit key whose text merely contains our key's type and name, or a
    comment quoting ours, is not our key."""
    ours = _our_pub(_throwaway_key(tmp_path))
    quoted = ours.replace("ssh-ed25519 ", "ssh-rsa ")          # same name, other key
    proc = _run_ensure_step(tmp_path, unit_keys=f"{quoted} # {ours.strip()}\n")
    assert proc.returncode == 0, proc.stderr
    assert "no key this host can use is on it" in proc.stderr
    assert not (tmp_path / "unit" / "passwd-stdin").exists()


def test_default_step_reads_an_identity_file_whose_path_has_a_space(tmp_path):
    key = _throwaway_key(tmp_path)
    moved = tmp_path / "home" / ".ssh" / "my key"
    moved.write_bytes(key.read_bytes())
    moved.chmod(0o600)
    proc = _run_ensure_step(tmp_path, unit_keys=_our_pub(key),
                            ssh_g=f"identityfile {moved}\nidentityagent /run/x\n")
    assert proc.returncode == 0, proc.stderr
    assert (tmp_path / "unit" / "passwd-stdin").exists()


def test_password_generation_does_not_depend_on_the_hosts_locale():
    """BSD tr (macOS) stops on raw bytes under a UTF-8 locale; the generated
    password would be empty and every default flow would stop there."""
    script = _ensure_step_script()
    assert "LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 16" in script


def test_a_passwd_failure_names_the_record_before_stopping(tmp_path):
    """`set -e` would end the script without a word. The password is on
    record and may have taken — the operator is told where to look."""
    ours = _our_pub(_throwaway_key(tmp_path))
    creds = tmp_path / "creds" / "device-credentials.jsonl"
    proc = _run_ensure_step(tmp_path, unit_keys=ours, passwd_fails=True, creds=creds)
    assert proc.returncode == 1
    assert "passwd root failed on 192.0.2.7" in proc.stderr and str(creds) in proc.stderr
    assert len(_records(creds)) == 1, "what may have taken is on record"


@pytest.mark.parametrize("why", [
    dict(shadow_len=None),          # /etc/shadow unreadable: the probe answers nothing
    dict(probe_fails=True),         # the dial itself fails
])
def test_default_step_touches_nothing_when_it_cannot_read_the_state(tmp_path, why):
    _throwaway_key(tmp_path)
    creds = tmp_path / "creds.jsonl"
    proc = _run_ensure_step(tmp_path, creds=creds, **why)
    assert proc.returncode == 1
    assert "root password not touched" in proc.stderr or "not touching it" in proc.stderr
    assert not (tmp_path / "unit" / "passwd-stdin").exists()
    assert not creds.exists()


def test_default_step_fails_loudly_when_the_password_did_not_take(tmp_path):
    ours = _our_pub(_throwaway_key(tmp_path))
    creds = tmp_path / "creds.jsonl"
    proc = _run_ensure_step(tmp_path, unit_keys=ours, passwd_takes=False, creds=creds)
    assert proc.returncode == 1
    assert "still blank or unverified" in proc.stderr
    assert len(_records(creds)) == 1, "recorded before it was set — that one is recoverable"


def test_default_step_runs_under_bash_too(tmp_path):
    ours = _our_pub(_throwaway_key(tmp_path))
    proc = _run_ensure_step(tmp_path, unit_keys=ours, shell="bash")
    assert proc.returncode == 0, proc.stderr
    assert (tmp_path / "unit" / "len").read_text().strip() == "63"


# --- the specimen gate (#1148 P2): a password only ever on THE unit ---------
# `CONWRT_EXPECT_MAC=<the unit's address>` names the unit the step may set a
# password on. The same variable the Python audit reads, the same rule: the
# hardware addresses are read over the key path before anything is set, and a
# unit that does not carry the address is left exactly as it is.

SPECIMEN = "b4:2d:56:00:00:03"
STRANGER = "00:11:22:33:44:55\n00:11:22:33:44:56\n"


def test_with_an_expected_address_the_step_records_it_and_sets_the_password(tmp_path):
    ours = _our_pub(_throwaway_key(tmp_path))
    creds = tmp_path / "creds.jsonl"
    proc = _run_ensure_step(tmp_path, unit_keys=ours, creds=creds, expect_mac=SPECIMEN,
                            addresses=f"lo\n00:00:00:00:00:00\nbr-lan\n{SPECIMEN}\n")
    assert proc.returncode == 0, proc.stderr
    assert (tmp_path / "unit" / "passwd-stdin").exists()
    assert _records(creds)[0]["mac"] == SPECIMEN, "a verified address is worth recording"
    calls = _calls(tmp_path)
    read = next(i for i, c in enumerate(calls) if "/sys/class/net/" in c)
    # the gate guards what the step SETS: read after the key proof (read-only
    # dials), before the password — and over the same key path
    assert read < next(i for i, c in enumerate(calls) if "passwd root" in c)
    assert calls[read].startswith("root@192.0.2.7 for i in /sys/class/net/*; do cat"), calls[read]


def test_the_expected_address_takes_the_dossier_notation(tmp_path):
    ours = _our_pub(_throwaway_key(tmp_path))
    proc = _run_ensure_step(tmp_path, unit_keys=ours, expect_mac=SPECIMEN.upper().replace(":", "-"),
                            addresses=f"{SPECIMEN}\n")
    assert proc.returncode == 0, proc.stderr
    assert (tmp_path / "unit" / "passwd-stdin").exists()


def test_a_unit_that_is_not_the_specimen_gets_nothing(tmp_path):
    """Another unit holds the address (a shared bench): no password on it, no
    record under ITS address — and the step stops, because the flow's next
    steps are aimed at the specimen too."""
    ours = _our_pub(_throwaway_key(tmp_path))
    creds = tmp_path / "creds.jsonl"
    proc = _run_ensure_step(tmp_path, unit_keys=ours, creds=creds, expect_mac=SPECIMEN,
                            addresses=STRANGER)
    assert proc.returncode == 1
    assert "wrong unit at 192.0.2.7" in proc.stderr and SPECIMEN in proc.stderr
    assert "00:11:22:33:44:55" in proc.stderr, "the operator is shown what answered"
    assert not (tmp_path / "unit" / "passwd-stdin").exists()
    assert not creds.exists()


def test_an_expected_address_that_cannot_be_read_refuses(tmp_path):
    ours = _our_pub(_throwaway_key(tmp_path))
    proc = _run_ensure_step(tmp_path, unit_keys=ours, expect_mac=SPECIMEN, addresses=None)
    assert proc.returncode == 1
    assert "could not read the hardware addresses on 192.0.2.7" in proc.stderr
    assert not (tmp_path / "unit" / "passwd-stdin").exists()


@pytest.mark.parametrize("bad", ["", "  ", "ap-lan4", "b4:2d:56"])
def test_an_expected_address_that_is_not_a_mac_refuses(tmp_path, bad):
    """The empty variable is the unset one (no gate). Anything else that is
    not a MAC address — a name, half an address, even blanks — names no unit,
    so nothing is set: the Python audit refuses the same values."""
    ours = _our_pub(_throwaway_key(tmp_path))
    proc = _run_ensure_step(tmp_path, unit_keys=ours, expect_mac=bad,
                            addresses=f"{SPECIMEN}\n")
    assert proc.returncode == (0 if bad == "" else 1), proc.stderr
    if bad:
        assert "is not a MAC address" in proc.stderr
        assert not (tmp_path / "unit" / "passwd-stdin").exists()
    else:
        assert (tmp_path / "unit" / "passwd-stdin").exists()


def test_without_an_expected_address_nothing_is_read(tmp_path):
    ours = _our_pub(_throwaway_key(tmp_path))
    proc = _run_ensure_step(tmp_path, unit_keys=ours)
    assert proc.returncode == 0, proc.stderr
    assert not any("/sys/class/net/" in c for c in _calls(tmp_path))
    assert _records(tmp_path / "creds" / "device-credentials.jsonl")[0]["mac"] == ""


def test_a_unit_that_already_has_a_password_is_left_alone_whoever_it_is(tmp_path):
    """The gate guards what the step SETS; a password that exists is never
    touched, so the specimen is not even read."""
    _throwaway_key(tmp_path)
    proc = _run_ensure_step(tmp_path, shadow_len="63", expect_mac=SPECIMEN, addresses=None)
    assert proc.returncode == 0, proc.stderr
    assert "already set" in proc.stdout
    assert not any("/sys/class/net/" in c for c in _calls(tmp_path))


def test_the_explicit_password_step_refuses_a_stranger_too(tmp_path):
    """The random-password add-on replaces whatever password the unit had:
    on a unit that is not the specimen, that is the last thing it may do."""
    _throwaway_key(tmp_path)
    creds = tmp_path / "creds.jsonl"
    proc = _run_step_script(tmp_path, _password_step_script(), shadow_len="63", creds=creds,
                            expect_mac=SPECIMEN, addresses=STRANGER)
    assert proc.returncode == 1
    assert "wrong unit at 192.0.2.7" in proc.stderr
    assert not (tmp_path / "unit" / "passwd-stdin").exists()
    assert not creds.exists()
    # the specimen itself: replaced, as asked
    proc = _run_step_script(tmp_path, _password_step_script(), shadow_len="63", creds=creds,
                            expect_mac=SPECIMEN, addresses=f"{SPECIMEN}\n")
    assert proc.returncode == 0, proc.stderr
    assert (tmp_path / "unit" / "passwd-stdin").exists()


# --- one proof, two implementations (#1148 P2): parity --------------------------
# "Is this line of authorized_keys a way back in?" is answered twice: in Python
# (conwrt.device_credentials._way_back_in — what adopt, configure and flash
# run) and in the rendered step above (the conwrt_keys awk — what a flow
# runs). The audit used to skip a line's options to find the blob, and counted
# a key that command=, from=, restrict or an expiry made useless — the blank
# door closed, no shell left. One rule now, and this table holds both to it:
# a bare key line of a type the client offers is the only proof.

OTHER = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEFOT1RIRVIta2V5"


def _of_type(blob: str, key_type: str) -> tuple[str, ...]:
    return (f"{key_type} {blob}",)


def _key_line_corpus(blob: str) -> list[tuple[str, str, bool, tuple[str, ...]]]:
    """The must-flag table: (name, the unit's authorized_keys, is it a proof,
    the keys this host can use). `blob` is our throwaway key's."""
    ours = f"ssh-ed25519 {blob}"
    return [
        # --- a bare key line: the only thing that is a way back in ---
        ("plain", f"{ours}\n", True, (ours,)),
        ("leading-spaces", f"   {ours} deploy@bench\n", True, (ours,)),
        ("leading-tab", f"\t{ours}\n", True, (ours,)),
        ("after-another-key", f"{OTHER} board@lab\n{ours}\n", True, (ours,)),
        ("after-a-comment-line", f"# bench keys\n\n{ours}\n", True, (ours,)),
        ("no-trailing-newline", ours, True, (ours,)),
        # CRLF: dropbear ends the line at the CR; OpenSSH's base64 decoder skips it
        ("crlf-file", f"{ours}\r\n", True, (ours,)),
        ("rsa-key", f"ssh-rsa {blob} old@bench\n", True, _of_type(blob, "ssh-rsa")),
        ("ecdsa-p256", f"ecdsa-sha2-nistp256 {blob}\n", True, _of_type(blob, "ecdsa-sha2-nistp256")),
        ("ecdsa-p384", f"ecdsa-sha2-nistp384 {blob}\n", True, _of_type(blob, "ecdsa-sha2-nistp384")),
        ("ecdsa-p521", f"ecdsa-sha2-nistp521 {blob}\n", True, _of_type(blob, "ecdsa-sha2-nistp521")),
        # --- an option in front: a restriction, never a way back in ---
        ("command", f'command="uptime" {ours}\n', False, (ours,)),
        ("from", f'from="192.168.1.0/24" {ours}\n', False, (ours,)),
        ("restrict", f"restrict {ours}\n", False, (ours,)),
        ("no-pty", f"no-pty {ours}\n", False, (ours,)),
        ("expiry-in-the-future", f'expiry-time="20991231235959" {ours}\n', False, (ours,)),
        ("expiry-in-the-past", f'expiry-time="20200101000000" {ours}\n', False, (ours,)),
        ("no-agent-forwarding-permitopen", f'no-agent-forwarding,permitopen="host:22" {ours}\n', False, (ours,)),
        ("cert-authority", f"cert-authority {ours}\n", False, (ours,)),
        ("option-glued-to-the-type", f"restrict,{ours}\n", False, (ours,)),
        # --- no key at all, the way the daemon reads it ---
        ("commented-out", f"# {ours} disabled\n", False, (ours,)),
        ("commented-out-indented", f"   # {ours}\n", False, (ours,)),
        ("quoted-inside-an-option", f'command="run {ours} now" ssh-rsa AAAAREAL x\n', False, (ours,)),
        ("quoted-inside-an-option-tightly", f'command="echo {ours}" ssh-rsa AAAAREAL x\n', False, (ours,)),
        ("quoted-inside-a-comment", f"{OTHER} # {ours}\n", False, (ours,)),
        ("empty-file", "", False, (ours,)),
        ("a-sentence", "The agent has no identities.\n", False, (ours,)),
        # --- not a line either daemon reads as a bare key ---
        ("tab-between-type-and-blob", f"ssh-ed25519\t{blob} x\n", False, (ours,)),
        ("two-spaces", f"ssh-ed25519  {blob}\n", False, (ours,)),
        ("blob-then-tab", f"{ours}\tcomment\n", False, (ours,)),
        ("comma-glued-to-the-blob", f"{ours},restrict\n", False, (ours,)),
        ("bare-cr-inside-the-line", f"ssh-ed25519 {blob[:20]}\r{blob[20:]} x\n", False, (ours,)),
        ("uppercase-type", f"SSH-ED25519 {blob}\n", False, (ours,)),
        ("another-type-over-the-same-blob", f"ssh-rsa {blob}\n", False, (ours,)),
        # --- a type this client does not offer: the key may be there, it is no way in ---
        ("ssh-dss", f"ssh-dss {blob}\n", False, _of_type(blob, "ssh-dss")),
        ("sk-ssh-ed25519", f"sk-ssh-ed25519@openssh.com {blob}\n", False,
         _of_type(blob, "sk-ssh-ed25519@openssh.com")),
        ("sk-ecdsa", f"sk-ecdsa-sha2-nistp256@openssh.com {blob}\n", False,
         _of_type(blob, "sk-ecdsa-sha2-nistp256@openssh.com")),
        ("ssh-xmss", f"ssh-xmss@openssh.com {blob}\n", False, _of_type(blob, "ssh-xmss@openssh.com")),
    ]


_CORPUS_IDS = [row[0] for row in _key_line_corpus("B")]


@pytest.mark.parametrize("name", _CORPUS_IDS)
def test_both_implementations_agree_on_what_is_a_way_back_in(tmp_path, monkeypatch, name):
    """Every row of the table through BOTH implementations: the Python audit
    (the proof itself) and the rendered step, run against a stub unit. A row
    for another key type puts that key in the agent: the throwaway file is
    ed25519."""
    from conwrt import device_credentials as dc

    key = _throwaway_key(tmp_path)
    blob = key.with_suffix(".pub").read_text().split()[1]
    _, unit, expect, host = next(row for row in _key_line_corpus(blob) if row[0] == name)
    monkeypatch.setattr(dc, "offered_public_keys", lambda ip, k: set(host))
    assert bool(dc._way_back_in(unit) & set(host)) == expect, "the Python audit"

    via_agent = host != (f"ssh-ed25519 {blob}",)
    proc = _run_step_script(tmp_path, _ensure_step_script(), unit_keys=unit,
                            private_key=not via_agent,
                            agent_keys="\n".join(host) + "\n" if via_agent else None)
    assert ((tmp_path / "unit" / "passwd-stdin").exists() == expect), (
        f"the rendered step: rc={proc.returncode}\n{proc.stderr}")


def test_the_table_has_its_must_flags_and_its_controls():
    verdicts = [expect for _, _, expect, _ in _key_line_corpus("B")]
    assert verdicts.count(True) >= 10 and verdicts.count(False) >= 25, "a guard is only as good as its table"
    assert len(set(_CORPUS_IDS)) == len(_CORPUS_IDS)


def test_the_step_and_the_audit_name_the_same_key_types():
    """The two spellings of the rule cannot drift apart unnoticed: the types
    in the rendered awk are the audit's tuple."""
    import re
    from conwrt import device_credentials as dc

    script = _ensure_step_script()
    function = script[script.index("conwrt_keys() {"):script.index("conwrt_keys_mentioned() {")]
    program = function[:function.index("\n  }")]
    types = set(re.findall(r"ssh-[a-z0-9-]+|ecdsa-sha2-nistp\d+", program))
    assert types == set(dc._WAY_IN_KEY_TYPES) and len(types) == 5
    assert "ssh-dss" not in program and "sk-" not in program


def test_a_restricted_copy_of_our_key_leaves_the_unit_blank_and_is_named(tmp_path):
    """The key IS on the unit; it is no way back in. The step says both —
    'no key this host can use is on it' would send the operator looking for
    the wrong thing."""
    ours = _our_pub(_throwaway_key(tmp_path))
    proc = _run_ensure_step(tmp_path, unit_keys=f'command="uptime" {ours}')
    assert proc.returncode == 0, proc.stderr
    assert "A key of this host is on it, but not as a way back in" in proc.stderr
    assert "options" in proc.stderr and "plain line" in proc.stderr
    assert "no key this host can use is on it" not in proc.stderr
    assert not (tmp_path / "unit" / "passwd-stdin").exists()


def test_our_dsa_key_on_the_unit_leaves_it_blank_and_is_named(tmp_path):
    key = _throwaway_key(tmp_path)
    dsa = "ssh-dss " + key.with_suffix(".pub").read_text().split()[1]
    proc = _run_ensure_step(tmp_path, unit_keys=dsa + "\n", private_key=False, agent_keys=dsa + "\n")
    assert proc.returncode == 0, proc.stderr
    assert "A key of this host is on it, but not as a way back in" in proc.stderr
    assert "ssh-dss" in proc.stderr
    assert not (tmp_path / "unit" / "passwd-stdin").exists()


# These tests render and request 24.10.x only for the test's sake (what they
# assert does not depend on the release being supported), so they take the
# product's one way past the minimum supported release — see the fixture.
pytestmark = pytest.mark.usefixtures("allow_unsupported_openwrt")
