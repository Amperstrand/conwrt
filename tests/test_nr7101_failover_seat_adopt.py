"""conwrt#1483 — the converge pinned whatever answered at an unpinned seat.

Measured 2026-12-29: `192.168.1.1` was answering as a TollGate box while our
bench host had no unit at all. The role's ssh/scp options said
`StrictHostKeyChecking=accept-new`, so the first run against an unpinned seat
wrote the stranger's key under `nr7101-bench` — before the board identity gate
had read anything. The next real run would then have died as REMOTE HOST
IDENTIFICATION CHANGED: the impersonation-shaped refusal #1466/#1469 were filed
to make legible, triggered by our own tool.

The fix has two halves, and both are pinned here:

  * the script half — `tools/nr7101/seat-adopt.sh` is the only code that writes
    a pin, and it writes one only after reading `board_name` through a
    TEMPORARY known_hosts, so a refused box leaves the real pin file
    byte-identical;
  * the wiring half — the role asks which seat this is BEFORE its first
    connection to the unit, refuses an unpinned seat unless the operator says
    `-e nr7101_failover_accept_new_seat=true`, and never lets a changed pin
    through as an "adoption".

Hardware-free throughout: real `ssh-keygen` against generated keys, and a
stand-in `ssh` on PATH for the identity read.
"""

from __future__ import annotations

import os
import pathlib
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = REPO / "tools" / "nr7101" / "seat-adopt.sh"
MAKEFILE = REPO / "Makefile"
ROLE = REPO / "ansible" / "roles" / "nr7101_failover"
DEFAULTS = ROLE / "defaults" / "main.yml"
MAIN = ROLE / "tasks" / "main.yml"
DOC = REPO / "docs" / "nr7101" / "FAILOVER-PBR.md"

ED25519 = "ssh-ed25519"


def read(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8")


def needs_ssh_keygen():
    probe = subprocess.run(["sh", "-c", "command -v ssh-keygen"], capture_output=True, text=True)
    if probe.returncode != 0:
        pytest.skip("ssh-keygen not installed")


def make_key(tmp_path: pathlib.Path, name: str) -> pathlib.Path:
    key = tmp_path / name
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key)],
        check=True,
        capture_output=True,
    )
    return key


def key_fields(key: pathlib.Path) -> tuple[str, str]:
    """(type, base64) out of a generated public key."""
    ktype, blob, *_ = key.with_suffix(".pub").read_text(encoding="utf-8").split()
    return ktype, blob


def served_file(tmp_path: pathlib.Path, address: str, key: pathlib.Path) -> pathlib.Path:
    """ssh-keyscan-format fixture: `<address> <type> <base64>`."""
    ktype, blob = key_fields(key)
    path = tmp_path / "served.keys"
    path.write_text(f"# {address}:22 SSH-2.0-dropbear\n{address} {ktype} {blob}\n", encoding="utf-8")
    return path


def known_hosts(tmp_path: pathlib.Path, alias: str, key: pathlib.Path) -> pathlib.Path:
    ktype, blob = key_fields(key)
    path = tmp_path / "known_hosts_nr7101"
    path.write_text(f"{alias} {ktype} {blob}\n", encoding="utf-8")
    return path


def stub_ssh(tmp_path: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    """A stand-in `ssh` that records its argv and prints $STUB_BOARD.

    The identity read is the one thing that needs a live unit, so it is the one
    thing stood in for. Everything else — the scan input, the fingerprint, the
    pin file, the temporary pin's lifetime — is the real script against real
    ssh-keygen output.
    """
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    log = tmp_path / "ssh.argv"
    ssh = bindir / "ssh"
    ssh.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$@" > "{log}"\n'
        'rc="${STUB_RC:-0}"\n'
        '[ "$rc" = 0 ] || exit "$rc"\n'
        'printf "%s\\n" "${STUB_BOARD:-zyxel,nr7101}"\n'
        'exit 0\n',
        encoding="utf-8",
    )
    ssh.chmod(0o755)
    return bindir, log


def run_adopt(tmp_path, address, *args, board="zyxel,nr7101", rc=0):
    bindir, log = stub_ssh(tmp_path)
    env = dict(os.environ)
    env["PATH"] = f"{bindir}:{env['PATH']}"
    env["STUB_BOARD"] = board
    env["STUB_RC"] = str(rc)
    env["HOME"] = str(tmp_path)
    res = subprocess.run(
        ["sh", str(SCRIPT), address, *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    return res, log


def one_line(res) -> str:
    """The machine-readable line, so a test fails on the verdict and not the prose."""
    lines = [ln for ln in res.stdout.splitlines() if ln.startswith("seat-adopt:")]
    assert len(lines) == 1, f"expected exactly one seat-adopt line, got: {res.stdout!r}"
    return lines[0]


def field(line: str, name: str) -> str:
    for token in line.split():
        if token.startswith(f"{name}="):
            return token[len(name) + 1 :]
    raise AssertionError(f"no {name}= field in {line!r}")


# --------------------------------------------------------------------------
# The script half: a pin is written only after the identity read, and only once
# --------------------------------------------------------------------------


def test_adopting_an_unpinned_seat_pins_it_after_the_identity_read(tmp_path):
    """The happy path, and what makes it an identity-proof rather than a
    keyscan: ssh is called with StrictHostKeyChecking=yes through the temporary
    pin, and the entry that lands in the real file is the served key."""
    needs_ssh_keygen()
    unit = make_key(tmp_path, "unit")
    pin = tmp_path / "known_hosts_nr7101"

    res, log = run_adopt(
        tmp_path,
        "192.0.2.10",
        "--alias",
        "nr7101-bench",
        "--known-hosts",
        str(pin),
        "--served-keys",
        str(served_file(tmp_path, "192.0.2.10", unit)),
        board="zyxel,nr7101",
    )

    assert res.returncode == 0, res.stderr
    line = one_line(res)
    assert field(line, "verdict") == "pinned"
    assert field(line, "board") == "zyxel,nr7101"
    assert field(line, "alias") == "nr7101-bench"

    argv = log.read_text(encoding="utf-8")
    assert "StrictHostKeyChecking=yes" in argv, (
        "the identity read must not accept an unknown key; got: " + argv
    )
    assert "HostKeyAlias=nr7101-bench" in argv

    entry = pin.read_text(encoding="utf-8").strip().splitlines()
    assert len(entry) == 1, f"exactly one pin expected, got: {entry}"
    assert entry[0].startswith("nr7101-bench ")
    ktype, blob = key_fields(unit)
    assert f"{ktype} {blob}" in entry[0]


def test_a_wrong_unit_leaves_the_pin_file_byte_identical(tmp_path):
    """The #1483 invariant. The box answered, was not the unit, and the file the
    next run reads is exactly the file this run found — including the case where
    it did not exist at all."""
    needs_ssh_keygen()
    unit = make_key(tmp_path, "unit")
    pin = tmp_path / "known_hosts_nr7101"
    pin.write_text("# operator's file, must not be appended to\n", encoding="utf-8")
    before = pin.read_bytes()

    res, _ = run_adopt(
        tmp_path,
        "192.0.2.10",
        "--alias",
        "nr7101-bench",
        "--known-hosts",
        str(pin),
        "--served-keys",
        str(served_file(tmp_path, "192.0.2.10", unit)),
        board="tollgate,tollgate-v1",
    )

    assert res.returncode == 4, res.stderr
    line = one_line(res)
    assert field(line, "verdict") == "wrong-unit"
    assert field(line, "board") == "tollgate,tollgate-v1"
    assert pin.read_bytes() == before, "a refused seat must leave no pin behind"
    assert "tollgate,tollgate-v1" in res.stderr
    assert "zyxel,nr7101" in res.stderr, "the refusal must name what it expected"


def test_a_wrong_unit_with_no_pin_file_at_all_does_not_create_one(tmp_path):
    needs_ssh_keygen()
    unit = make_key(tmp_path, "unit")
    pin = tmp_path / "known_hosts_nr7101"

    res, _ = run_adopt(
        tmp_path,
        "192.0.2.10",
        "--alias",
        "nr7101-bench",
        "--known-hosts",
        str(pin),
        "--served-keys",
        str(served_file(tmp_path, "192.0.2.10", unit)),
        board="tollgate,tollgate-v1",
    )

    assert res.returncode == 4
    assert not pin.exists(), "the refused run created a pin file"


def test_an_existing_pin_is_never_replaced(tmp_path):
    """Adoption is first contact. A seat that already has an entry is either
    current (nothing to do) or changed (an operator decision) — and this script
    is not the operator."""
    needs_ssh_keygen()
    old = make_key(tmp_path, "old")
    new = make_key(tmp_path, "new")
    pin = known_hosts(tmp_path, "nr7101-bench", old)
    before = pin.read_bytes()

    res, log = run_adopt(
        tmp_path,
        "192.0.2.10",
        "--alias",
        "nr7101-bench",
        "--known-hosts",
        str(pin),
        "--served-keys",
        str(served_file(tmp_path, "192.0.2.10", new)),
        board="zyxel,nr7101",
    )

    assert res.returncode == 2, res.stderr
    assert field(one_line(res), "verdict") == "already"
    assert pin.read_bytes() == before
    assert not log.exists(), "an already-pinned seat must not be logged into at all"


def test_an_unproven_identity_writes_no_pin(tmp_path):
    """"Could not read the board" is not "the board is wrong" — but it is also
    not a proof, so it must not pin either. exit 5 says which one happened."""
    needs_ssh_keygen()
    unit = make_key(tmp_path, "unit")
    pin = tmp_path / "known_hosts_nr7101"

    res, _ = run_adopt(
        tmp_path,
        "192.0.2.10",
        "--alias",
        "nr7101-bench",
        "--known-hosts",
        str(pin),
        "--served-keys",
        str(served_file(tmp_path, "192.0.2.10", unit)),
        rc=255,
    )

    assert res.returncode == 5, res.stderr
    assert field(one_line(res), "verdict") == "unproven"
    assert not pin.exists()


def test_an_address_that_serves_no_key_writes_no_pin(tmp_path):
    pin = tmp_path / "known_hosts_nr7101"
    served = tmp_path / "empty.keys"
    served.write_text("# nothing answered\n", encoding="utf-8")

    res, _ = run_adopt(
        tmp_path,
        "192.0.2.10",
        "--alias",
        "nr7101-bench",
        "--known-hosts",
        str(pin),
        "--served-keys",
        str(served),
    )

    assert res.returncode == 3, res.stderr
    assert field(one_line(res), "verdict") == "unreachable"
    assert not pin.exists()


def test_the_identity_read_never_sees_the_real_pin_file(tmp_path):
    """The temporary pin is the mechanism, not a detail: if the identity read
    pointed at the real file, a wrong box would be pinned by the read itself."""
    needs_ssh_keygen()
    unit = make_key(tmp_path, "unit")
    pin = tmp_path / "known_hosts_nr7101"

    res, log = run_adopt(
        tmp_path,
        "192.0.2.10",
        "--alias",
        "nr7101-bench",
        "--known-hosts",
        str(pin),
        "--served-keys",
        str(served_file(tmp_path, "192.0.2.10", unit)),
    )
    assert res.returncode == 0, res.stderr
    argv = log.read_text(encoding="utf-8").splitlines()
    ukhf = [a for a in argv if a.startswith("UserKnownHostsFile=")]
    assert ukhf, "the identity read passed no UserKnownHostsFile: " + str(argv)
    used = ukhf[0].split("=", 1)[1]
    assert used != str(pin), "the identity read wrote to / read from the real pin file"
    assert not pathlib.Path(used).exists(), (
        "the temporary pin outlived the run: " + used
    )


def test_the_script_is_posix_sh(tmp_path):
    body = read(SCRIPT)
    assert body.startswith("#!/bin/sh\n"), "seat-adopt.sh must be a POSIX sh script"
    for bashism in ("[[", "local ", "function ", "echo -e", "source "):
        assert bashism not in body, f"bashism in a POSIX sh script: {bashism!r}"


# --------------------------------------------------------------------------
# The wiring half: the role asks BEFORE the first connection, and consent is a
# value the operator passes, not a default
# --------------------------------------------------------------------------


def test_the_makefile_read_paths_do_not_pin():
    """`failover-status` is a read. `accept-new` turns a read into a write of
    whatever answered, which is how the stranger got pinned on 2026-12-29."""
    block = read(MAKEFILE)
    start = block.index("FAILOVER_SSH_OPTS")
    opts = block[start : start + 400]
    assert "StrictHostKeyChecking=yes" in opts, (
        "the read paths must require a pin, not accept a new one:\n" + opts
    )
    assert "accept-new" not in opts, "a read path still pins silently:\n" + opts


def test_the_inventory_connection_does_not_pin_either():
    """The inventory's common args are the connection ansible actually opens;
    when the seat gate passes, the pin already exists, so `yes` is the right
    value there and `accept-new` was a second silent writer."""
    body = read(REPO / "ansible" / "inventory" / "nr7101.yml")
    assert "StrictHostKeyChecking=yes" in body
    assert "StrictHostKeyChecking=accept-new" not in body


def test_the_read_paths_say_which_command_makes_a_pin():
    """A refusal that names no remedy sends the operator to `ssh-keygen -R`,
    which is the one step this lane forbids."""
    block = read(MAKEFILE)
    assert "failover-adopt:" in block, "no make target adopts an unpinned seat"
    start = block.index("failover-adopt:")
    target = block[start : start + 400]
    assert "seat-adopt.sh" in target
    assert "FAILOVER_HOSTKEY_ALIAS" in target and "FAILOVER_KNOWN_HOSTS" in target, (
        "the adopt target must use the same seat + pin file as every read path:\n" + target
    )


def test_the_role_asks_which_seat_this_is_before_it_touches_the_unit():
    """Order is the fix. A probe that runs after the first `raw` task is a
    report about a connection that has already pinned."""
    body = read(MAIN)
    probe_at = body.find("hostkey-probe.sh")
    assert probe_at != -1, "the role never runs the seat probe"
    unit_at = body.find("Refuse to touch a unit that is not an NR7101")
    assert unit_at != -1
    assert probe_at < unit_at, (
        "the seat probe runs after the first unit task, so the connection it "
        "guards has already happened"
    )
    head = body[probe_at - 1200 : probe_at + 400]
    assert "delegate_to: localhost" in head, (
        "the probe must run on the controller, before any unit connection"
    )


def test_an_unpinned_seat_is_refused_unless_the_operator_asks():
    defaults = read(DEFAULTS)
    assert "nr7101_failover_accept_new_seat: false" in defaults, (
        "adopting an unpinned seat must be opt-in, and the default must be off"
    )
    body = read(MAIN)
    assert "nr7101_failover_accept_new_seat" in body, "the role never reads the opt-in"
    fail_at = body.find("seat-refused")
    assert fail_at != -1, (
        "no task tells the operator the seat is unpinned; the run would either "
        "pin silently or die with a key error"
    )
    around = body[max(0, fail_at - 600) : fail_at + 900]
    assert "ansible.builtin.fail" in around, "the unpinned seat is not a refusal"
    for want in ("alias=", "address=", "fingerprint="):
        assert want in around, f"the refusal does not name the {want.rstrip('=')}"


def test_adoption_is_gated_on_the_unpinned_verdict_and_nothing_else():
    """exit 1 from the probe is a CHANGED pin, not a missing one. A run that
    treated it as adoption would overwrite a pin on a box that failed to prove
    itself — the exact silent-yes this lane refuses."""
    body = read(MAIN)
    adopt_at = body.find("seat-adopt.sh")
    assert adopt_at != -1, "the role never adopts a seat, so a new bench cannot come up"
    around = body[max(0, adopt_at - 1500) : adopt_at + 900]
    flat = around.replace("'", "").replace('"', "")
    assert "== 2" in flat, (
        "adoption is not gated on the probe's `unpinned` (exit 2) verdict:\n" + around
    )
    assert "accept_new_seat" in around


def test_no_role_ssh_or_scp_site_accepts_a_new_key():
    body = read(MAIN)
    assert "StrictHostKeyChecking=accept-new" not in body, (
        "a role ssh site still pins silently; only seat-adopt.sh may write a pin"
    )


def test_the_doc_says_where_the_pin_comes_from():
    body = read(DOC)
    assert "seat-adopt" in body, (
        "the doc does not say which command makes a pin, so the next operator "
        "invents one (ssh-keygen -R is how this lane nearly re-pinned a stranger)"
    )
    assert "#1483" in body
