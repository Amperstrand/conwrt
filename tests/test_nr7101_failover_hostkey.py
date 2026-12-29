"""Regressions for the NR7101 failover role's SSH host-key pin (conwrt#1466).

Measured on 2026-12-27: the role pinned the unit's host key on its **address**,
in `~/.ssh/known_hosts_nr7101`. The bench address then answered for different
hardware — a TollGate unit whose portal is on :2051 — and the converge died on

    @@@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!
    Offending ED25519 key in ~/.ssh/known_hosts_nr7101:1

which reads as an attack on a device we own. `StrictHostKeyChecking=accept-new`
does not soften that case, and it is right not to: the entry exists and differs.
But the two tempting resolutions — clear the entry, or `StrictHostKeyChecking=no`
— turn an unanswered security question into a silent yes, and the second one is
banned outright. Meanwhile `ip neigh` cannot name the occupant at all (the
address is routed, not L2-adjacent), so the MAC discriminator the host-key
playbook uses was unavailable.

The fix keys the pin on the DEVICE's seat, not the address: every ssh/scp that
touches the unit passes `-o HostKeyAlias=<seat>`, so a different box at the same
IP can neither satisfy nor invalidate the pin. These tests are hardware-free —
no network, no sshd: the served keys come from a file.

They are deliberately textual plus behavioural, like the role's own suite: the
probe is executed, the role and inventory are read.
"""
from __future__ import annotations

import pathlib
import re
import shutil
import subprocess

import pytest

REPO = pathlib.Path(__file__).parents[1]
ROLE = REPO / "ansible/roles/nr7101_failover"
TASKS = ROLE / "tasks/main.yml"
DEFAULTS = ROLE / "defaults/main.yml"
README = ROLE / "README.md"
INVENTORY = REPO / "ansible/inventory/nr7101.yml"
PLAYBOOK = REPO / "ansible/playbooks/nr7101-failover.yml"
MAKEFILE = REPO / "Makefile"
PROBE = REPO / "tools/nr7101/hostkey-probe.sh"
DOC = REPO / "docs/nr7101/FAILOVER-PBR.md"

SEAT = "nr7101-bench"


def read(path: pathlib.Path) -> str:
    assert path.is_file(), f"missing {path}"
    return path.read_text()


def needs_ssh_keygen():
    if shutil.which("ssh-keygen") is None or shutil.which("ssh-keyscan") is None:
        pytest.skip("openssh client tools not installed")


# --- fixtures: real keys, no sshd ---------------------------------------


def make_key(tmp_path, name: str) -> pathlib.Path:
    """A throwaway ed25519 keypair. Same idiom the role's suite uses for tmp."""
    key = tmp_path / name
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        check=True, capture_output=True,
    )
    return key


def fingerprint(key: pathlib.Path) -> str:
    """The SHA256 fingerprint exactly as `ssh-keygen -lf - -E sha256` prints it."""
    out = subprocess.run(
        ["ssh-keygen", "-lf", str(key) + ".pub", "-E", "sha256"],
        check=True, capture_output=True, text=True,
    ).stdout
    return out.split()[1]


def key_line(key: pathlib.Path) -> str:
    return (pathlib.Path(str(key) + ".pub")).read_text().strip()


def known_hosts(tmp_path, alias: str, key: pathlib.Path) -> pathlib.Path:
    """The pin, keyed on the seat: `<alias> <type> <base64> [comment]`."""
    path = tmp_path / "known_hosts_nr7101"
    path.write_text(f"{alias} {key_line(key)}\n")
    return path


def served_keys(tmp_path, address: str, key: pathlib.Path) -> pathlib.Path:
    """What `ssh-keyscan` prints: `[comment]` lines and `<host> <key>` lines."""
    path = tmp_path / "served.txt"
    path.write_text(
        f"# {address}:22 SSH-2.0-dropbear\n{address} {key_line(key)}\n"
    )
    return path


def run_probe(address: str, *args: str, home: pathlib.Path | None = None):
    assert PROBE.is_file(), (
        "the pre-connection identity probe is missing: without it a changed "
        "host key is only ever seen as an impersonation warning (conwrt#1466)"
    )
    import os

    env = {**os.environ}
    if home is not None:
        env["HOME"] = str(home)
    return subprocess.run(
        ["sh", str(PROBE), address, *args], capture_output=True, text=True,
        env=env, timeout=60,
    )


def verdict_line(res) -> str:
    lines = [l for l in res.stdout.splitlines() if l.startswith("hostkey-probe: ")]
    assert len(lines) == 1, (
        "the probe must print exactly ONE machine-readable line; got "
        f"{len(lines)}:\n{res.stdout}\n{res.stderr}"
    )
    return lines[0]


FIELDS = ("alias", "address", "served", "pinned", "verdict")


def field(line: str, name: str) -> str:
    """One `name=value` field of the verdict line.

    `served=`/`pinned=` carry TWO words — the key type and its fingerprint —
    because a fingerprint alone does not say which question was answered, so
    the value runs to the next field name rather than to the next space.
    """
    later = "|".join(f for f in FIELDS[FIELDS.index(name) + 1:]) or r"$^"
    m = re.search(rf"(?:^|\s){name}=(.*?)(?=\s(?:{later})=|\s*$)", line)
    assert m, f"the verdict line carries no {name}= field: {line}"
    return m.group(1).strip()


# --- 1. the probe: match -------------------------------------------------


def test_probe_reports_match_when_the_served_key_is_the_pinned_one(tmp_path):
    needs_ssh_keygen()
    key = make_key(tmp_path, "unit")
    alias, address = SEAT, "192.0.2.10"
    kh = known_hosts(tmp_path, alias, key)
    served = served_keys(tmp_path, address, key)

    res = run_probe(address, "--alias", alias, "--known-hosts", str(kh),
                    "--served-keys", str(served), home=tmp_path)

    assert res.returncode == 0, res.stdout + res.stderr
    line = verdict_line(res)
    assert field(line, "verdict") == "match"
    assert field(line, "alias") == alias
    assert field(line, "address") == address
    fp = fingerprint(key)
    assert fp in field(line, "served") and fp in field(line, "pinned"), line
    # the type travels with the fingerprint: a fingerprint alone does not say
    # whether an ed25519 question was answered by an RSA key.
    assert "ssh-ed25519" in field(line, "served"), line


# --- 2. the probe: mismatch, and it must be one glance -------------------


def test_probe_reports_mismatch_naming_both_fingerprints(tmp_path):
    """The measured shape of #1466: the pin is for one device, the address
    answers for another. The verdict must say so in those terms — not
    'REMOTE HOST IDENTIFICATION HAS CHANGED'."""
    needs_ssh_keygen()
    pinned_key = make_key(tmp_path, "unit")
    other_key = make_key(tmp_path, "tollgate")
    alias, address = SEAT, "192.0.2.11"
    kh = known_hosts(tmp_path, alias, pinned_key)
    served = served_keys(tmp_path, address, other_key)

    res = run_probe(address, "--alias", alias, "--known-hosts", str(kh),
                    "--served-keys", str(served), home=tmp_path)

    assert res.returncode == 1, (
        "a key that differs from the pin must be exit 1, not a pass: "
        + res.stdout + res.stderr
    )
    line = verdict_line(res)
    assert field(line, "verdict") == "mismatch", line
    served_fp, pinned_fp = fingerprint(other_key), fingerprint(pinned_key)
    assert served_fp in field(line, "served"), line
    assert pinned_fp in field(line, "pinned"), line
    assert served_fp != pinned_fp

    text = res.stdout + res.stderr
    assert address in text and alias in text, text
    assert "not the one pinned" in text, (
        "the verdict text must say the device answering the address is not "
        "the one pinned for the alias: " + text
    )
    assert "address reuse" in text, (
        "the likely cause has to be named, or the next reader hears an "
        "impersonation attempt: " + text
    )
    assert re.search(r"do NOT clear the pin|do not clear the pin", text), (
        "the tempting fix has to be refused in the text, not just avoided in "
        "the code: " + text
    )
    # both fingerprints, human-readable, on the plain-English side too
    assert served_fp in text and pinned_fp in text


def test_a_mismatch_leaves_the_pin_byte_identical(tmp_path):
    """No auto-repin, ever: that is the 'silent yes' #1466 rejects."""
    needs_ssh_keygen()
    pinned_key = make_key(tmp_path, "unit")
    other_key = make_key(tmp_path, "tollgate")
    kh = known_hosts(tmp_path, SEAT, pinned_key)
    served = served_keys(tmp_path, "192.0.2.12", other_key)
    before = kh.read_bytes()

    res = run_probe("192.0.2.12", "--alias", SEAT, "--known-hosts", str(kh),
                    "--served-keys", str(served), home=tmp_path)

    assert res.returncode == 1, res.stdout + res.stderr
    assert kh.read_bytes() == before, "the probe rewrote the pin on a mismatch"


# --- 3. the probe: unpinned ----------------------------------------------


def test_probe_reports_unpinned_and_states_the_one_time_pin_command(tmp_path):
    """Trust-on-first-use has not happened yet. Say exactly what to run; never
    run it."""
    needs_ssh_keygen()
    key = make_key(tmp_path, "unit")
    alias, address = SEAT, "192.0.2.13"
    kh = tmp_path / "known_hosts_nr7101"
    kh.write_text("")  # exists, empty: no entry for this alias
    served = served_keys(tmp_path, address, key)
    before = kh.read_bytes()

    res = run_probe(address, "--alias", alias, "--known-hosts", str(kh),
                    "--served-keys", str(served), home=tmp_path)

    assert res.returncode == 2, res.stdout + res.stderr
    line = verdict_line(res)
    assert field(line, "verdict") == "unpinned", line
    assert field(line, "pinned") == "none", line
    text = res.stdout + res.stderr
    assert f"HostKeyAlias={alias}" in text, (
        "the one-time command must pin under the SEAT alias, or the operator "
        "recreates the address-keyed pin: " + text
    )
    assert address in text
    assert "ssh " in text
    assert fingerprint(key) in text, "the command's key is not identified"
    assert kh.read_bytes() == before, "the probe pinned on its own"


# --- 4. nothing anywhere may opt out of host-key checking ----------------


def test_nothing_permits_strict_host_key_checking_no():
    """`StrictHostKeyChecking=no` is the silent yes. It is banned, in the role,
    the inventory, the playbook, the probe and the Makefile — comments included,
    because a comment that shows the option is a comment someone will paste."""
    for path in (TASKS, DEFAULTS, INVENTORY, PLAYBOOK, MAKEFILE, PROBE):
        body = read(path)
        assert "StrictHostKeyChecking=no" not in body, (
            f"{path.name} opts out of host-key checking"
        )
        assert "UserKnownHostsFile=/dev/null" not in body, (
            f"{path.name} discards the pin instead of using it"
        )


def test_no_code_clears_or_repins_a_host_key():
    """The other half of the silent yes: an automatic `ssh-keygen -R`."""
    for path in (TASKS, PROBE, MAKEFILE):
        body = read(path)
        for line in body.splitlines():
            code = line.split("#", 1)[0]
            assert "ssh-keygen -R" not in code, (
                f"{path.name} removes a host-key entry automatically: {line}"
            )
            assert "ssh-keygen -F" not in code or path is PROBE, (
                f"{path.name} reaches for the pin outside the read-only probe: "
                f"{line}"
            )


# --- 5. the pin is keyed on the seat, in every place that keys it -------


def _alias_from(text: str) -> str:
    m = re.search(r"HostKeyAlias=([^\s\"']+)", text)
    assert m, f"no HostKeyAlias= in: {text}"
    return m.group(1)


def test_role_default_alias_is_a_seat_name():
    body = read(DEFAULTS)
    m = re.search(r'(?m)^nr7101_failover_hostkey_alias:\s*"?([^"\n]+)"?\s*$', body)
    assert m, "nr7101_failover_hostkey_alias is missing from defaults/main.yml"
    alias = m.group(1).strip()
    assert alias == SEAT, alias
    # A seat, not hardware: no address, no MAC, no serial-ish digit run.
    assert "." not in alias, f"the alias looks like an address: {alias}"
    assert not re.search(r"([0-9a-fA-F]{2}:){5}", alias), alias
    assert not re.search(r"\d{6,}", alias), alias
    assert re.fullmatch(r"[a-z0-9][a-z0-9-]*", alias), alias


def test_inventory_keys_the_pin_on_the_same_seat():
    body = read(INVENTORY)
    args = body.split("ansible_ssh_common_args:", 1)
    assert len(args) == 2, "the inventory has no ansible_ssh_common_args block"
    alias = _alias_from(args[1])
    assert alias == SEAT, (
        "the inventory and the role must name the same seat, or the play and "
        f"the role's scp look at two different pins: {alias!r} vs {SEAT!r}"
    )
    assert "StrictHostKeyChecking=yes" in args[1], (
        "the inventory must REQUIRE the pin, not accept a new key: since "
        "conwrt#1483 the role asks the seat question on the controller before "
        "its first connection, so a pin made by this connection is a pin made "
        "before the unit was identified"
    )
    assert "StrictHostKeyChecking=accept-new" not in args[1], (
        "accept-new let the first connection against an unpinned seat write "
        "whatever answered into the pin file (conwrt#1483)"
    )
    assert "UserKnownHostsFile=" in args[1]
    assert "." not in alias and not re.search(r"\d{6,}", alias), alias


def test_every_role_ssh_and_scp_site_forwards_the_alias():
    """Both `opts=` blocks, and no ssh/scp that skips them: scp keys on the
    address unless it is handed the alias, so a forwarded ssh alone is not
    enough."""
    import yaml

    tasks = yaml.safe_load(read(TASKS))
    bodies: list[str] = []

    def walk(items):
        for task in items or []:
            if not isinstance(task, dict):
                continue
            for key in ("ansible.builtin.shell", "ansible.builtin.raw",
                        "shell", "raw", "ansible.builtin.command", "command"):
                if isinstance(task.get(key), str):
                    bodies.append(task[key])
            for group in ("block", "rescue", "always"):
                walk(task.get(group))

    walk(tasks)
    uses = [b for b in bodies
            if re.search(r"(?m)^\s*(ssh|scp)\s+\S", b)]
    assert uses, "no ssh/scp invocation found in the role — the test is blind"

    opts_lines = [l for b in bodies for l in b.splitlines()
                  if re.match(r"\s*opts=", l)]
    assert len(opts_lines) == 2, opts_lines
    for line in opts_lines:
        assert "HostKeyAlias={{ nr7101_failover_hostkey_alias }}" in line, (
            "an scp/ssh option set does not carry the seat alias, so it keys "
            "on the address: " + line
        )
        assert "UserKnownHostsFile={{ nr7101_failover_known_hosts }}" in line
        assert "StrictHostKeyChecking=yes" in line, (
            "an ssh/scp option set still accepts a new key; the seat is pinned "
            "once, deliberately, by seat-adopt.sh (conwrt#1483): " + line
        )
        assert "StrictHostKeyChecking=accept-new" not in line

    for body in uses:
        assert "$opts" in body, (
            "an ssh/scp in the role does not use the shared option set, so it "
            "cannot carry the alias:\n" + body
        )


def test_the_role_refuses_an_alias_that_is_not_a_seat_name():
    """A serial or an address pasted into the alias would put a unit
    identifier in the repo and re-create the defect under a new name."""
    body = read(TASKS)
    for line in body.splitlines():
        if "nr7101_failover_hostkey_alias is match" in line:
            return
    raise AssertionError(
        "the role does not validate nr7101_failover_hostkey_alias against a "
        "seat-name pattern, so a serial or address can become the pin's name"
    )


# --- 6. the bench refusal must name what it compared and what it found ---


def test_board_identity_refusal_names_what_it_compared_and_what_it_found():
    """'Refuse to touch a unit that is not an NR7101' with no message is the
    same class of failure as the host-key one: the operator sees a red task
    and has to guess which box answered. This is the box a TollGate unit at
    the bench address trips first."""
    body = read(TASKS)
    # Since conwrt#1483 the seat question runs first, on the controller — so the
    # identity gate is the FIRST UNIT task, not the first task in the file. The
    # task itself is unchanged; find it by name instead of by position.
    gate = body.split("- name: Refuse to touch a unit that is not an NR7101", 1)
    assert len(gate) == 2, "the board identity gate is gone"
    first_task = gate[1].split("- name:", 1)[0]
    assert "board_name" in first_task
    assert "zyxel,nr7101" in first_task
    assert "board-identity-mismatch" in first_task, (
        "the refusal prints no machine-readable reason: " + first_task[:600]
    )
    assert "board_name=" in first_task, (
        "the refusal does not name the path it compared: " + first_task[:600]
    )
    assert "expected=zyxel,nr7101" in first_task, (
        "the refusal does not name what it expected AND found: "
        + first_task[:600]
    )
    assert ">&2" in first_task, (
        "the reason must reach stderr, which ansible prints on a failure"
    )


def test_the_inventory_and_role_config_carry_no_unit_identifier():
    """The alias scheme must not smuggle a unit identifier in. The inventory's
    header says why: full MACs, serials and bench addresses are
    operator-private. Scoped to CODE — the comments here are the design record
    and are allowed to name the address a measurement was taken on, which is
    how the rest of this role's docs already work.

    Allowed address literals: 192.0.2.0/24 (RFC 5737 TEST-NET-1) and 1.1.1.1,
    the role's probe target."""
    import yaml

    allowed = re.compile(r"^192\.0\.2\.\d{1,3}$")
    paths = (INVENTORY, TASKS, DEFAULTS, PLAYBOOK, PROBE)
    offenders = []
    # The Makefile is a global file with unrelated targets; only its failover
    # section is this role's connection config.
    sources = [(p, read(p)) for p in paths]
    make = read(MAKEFILE)
    sources.append((MAKEFILE, make.split("NR7101 uplink failover", 1)[1].split(
        "phone-uplink-tests", 1)[0]))
    for path, body in sources:
        for i, raw in enumerate(body.splitlines(), 1):
            # `#` starts a comment in every file in this list. Strip it, but not
            # a `#` inside a URL fragment (`:2051`) — none appear in code.
            code = raw.split("#", 1)[0]
            if re.search(r"\b([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b", code):
                offenders.append(f"{path.name}:{i}: MAC-shaped literal")
            for addr in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", code):
                if not allowed.match(addr) and addr not in ("0.0.0.0", "1.1.1.1"):
                    offenders.append(f"{path.name}:{i}: address literal {addr}")
            if re.search(r"\b\d{8,}\b", code):
                offenders.append(f"{path.name}:{i}: serial-shaped digit run")
    assert not offenders, offenders

    # And the alias really is resolvable the way the playbook will see it.
    inv = yaml.safe_load(read(INVENTORY))
    host = inv["all"]["children"]["nr7101"]["hosts"]["nr7101-placeholder"]
    assert "HostKeyAlias=" in host["ansible_ssh_common_args"]


# --- 7. the operator-facing entry points ---------------------------------


def test_the_makefile_exposes_the_probe_and_passes_the_seat():
    body = read(MAKEFILE)
    m = re.search(r"(?m)^failover-hostkey:(.*)$", body)
    assert m, "no `make failover-hostkey` target"
    recipe = body[m.end():].split("\n## Usage", 1)[0]
    assert "tools/nr7101/hostkey-probe.sh" in recipe, recipe
    assert "$(HOST)" in recipe, recipe
    assert "FAILOVER_HOSTKEY_ALIAS" in recipe or "$(ALIAS)" in recipe, (
        "the target cannot be pointed at another seat's pin: " + recipe
    )
    # and the failover section's own ssh to the unit carries the alias
    section = body.split("NR7101 uplink failover", 1)[1].split(
        "phone-uplink-tests", 1)[0]
    for line in section.splitlines():
        if re.match(r"\s*@?ssh\s", line):
            assert "FAILOVER_SSH_OPTS" in line, (
                "a Makefile ssh to the unit keys on the address: " + line
            )
    assert "HostKeyAlias=$(FAILOVER_HOSTKEY_ALIAS)" in body


def test_the_probe_is_posix_sh():
    body = read(PROBE)
    assert subprocess.run(["sh", "-n", str(PROBE)],
                          capture_output=True).returncode == 0
    for banned in ("[[", "declare -", "${var^^", "local -n", "mapfile"):
        assert banned not in body, f"the probe is not POSIX sh: {banned}"
    assert "ssh-keyscan" in body, "the probe does not read the served keys"
    assert "ssh-keygen -lf" in body, "the probe does not fingerprint the keys"


def test_the_doc_records_the_seat_keyed_pin_and_the_one_time_rekey():
    body = read(DOC)
    assert "nr7101-bench" in body or "HostKeyAlias" in body, (
        "the design record does not mention the alias-keyed pin"
    )
    assert "make failover-hostkey" in body, (
        "the doc does not name the target that prints both fingerprints"
    )
    assert re.search(r"one-time|one time", body), (
        "the doc does not say the existing bench's pin has to be re-keyed "
        "once, deliberately"
    )
    assert "known_hosts_nr7101" in body



# --- 5. the stale pin a seat change leaves behind (conwrt#1471) ------------


def test_unpinned_names_a_legacy_address_keyed_pin_and_says_it_is_not_used(tmp_path):
    """A pin file full of old address-keyed entries reads as "the unit is pinned".

    Measured on 2026-12-27, right after the seat change landed: the operator's
    ~/.ssh/known_hosts_nr7101 still held two hashed ADDRESS-keyed entries and no
    seat entry. The probe therefore printed `pinned=none verdict=unpinned` while
    the file was 284 bytes and looked populated. An operator reading that pair
    of facts has one obvious next step: copy the old key onto the seat. That is
    how the wrong box gets pinned -- the address now answers for different
    hardware. The probe must name the legacy entry, its fingerprint, and say it
    is not the seat pin and no connection uses it.
    """
    needs_ssh_keygen()
    unit = make_key(tmp_path, "unit")     # the key the seat is meant to have
    other = make_key(tmp_path, "other")   # what answers at the address today
    alias, address = SEAT, "192.0.2.14"
    # The legacy pin, keyed on the ADDRESS: exactly what the role wrote before
    # the seat fix, and what is still on this host's disk.
    kh = tmp_path / "known_hosts_nr7101"
    kh.write_text(f"{address} {key_line(unit)}\n")
    served = served_keys(tmp_path, address, other)
    before = kh.read_bytes()

    res = run_probe(address, "--alias", alias, "--known-hosts", str(kh),
                    "--served-keys", str(served), home=tmp_path)

    assert res.returncode == 2, res.stdout + res.stderr
    line = verdict_line(res)
    assert field(line, "verdict") == "unpinned", line
    assert field(line, "pinned") == "none", (
        "an address-keyed entry is not the seat's pin and must never be read "
        "as one: " + line
    )
    text = res.stdout + res.stderr
    assert "ADDRESS-keyed" in text or "address-keyed" in text, (
        "the probe does not say that the entries it found are keyed on the "
        "address, so 'pinned=none' next to a non-empty file looks like a bug: "
        + text
    )
    assert fingerprint(unit) in text, (
        "the legacy entry is not identified by fingerprint, so the operator "
        "cannot tell whether it is the unit: " + text
    )
    assert "not" in text.lower() and f"HostKeyAlias={alias}" in text, (
        "the probe must say the legacy entry is not the seat pin AND give the "
        "one-time seat command: " + text
    )
    assert kh.read_bytes() == before, (
        "the probe rewrote the pin file; a stale entry is the operator's to "
        "retire, never the tool's"
    )


def test_a_legacy_address_entry_does_not_disturb_a_pinned_seat(tmp_path):
    """Once the seat is pinned, a leftover address-keyed entry is inert.

    The seat is what a connection is checked against, so a stale entry must not
    turn a match into a mismatch -- and a mismatch must not be explained away by
    the presence of a legacy entry.
    """
    needs_ssh_keygen()
    unit = make_key(tmp_path, "unit")
    stale = make_key(tmp_path, "stale")
    alias, address = SEAT, "192.0.2.15"
    kh = tmp_path / "known_hosts_nr7101"
    kh.write_text(
        f"{address} {key_line(stale)}\n"      # legacy, address-keyed
        f"{alias} {key_line(unit)}\n"        # the real seat pin
    )
    served = served_keys(tmp_path, address, unit)

    res = run_probe(address, "--alias", alias, "--known-hosts", str(kh),
                    "--served-keys", str(served), home=tmp_path)

    assert res.returncode == 0, res.stdout + res.stderr
    line = verdict_line(res)
    assert field(line, "verdict") == "match", line
    assert fingerprint(unit) in field(line, "pinned"), line
    assert fingerprint(stale) not in res.stdout, (
        "a legacy address-keyed entry leaked into the verdict of a pinned seat"
    )
