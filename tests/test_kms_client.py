"""The client of the fleet key service: its transport, its request, the
refusals, and ``conwrt fleet-derive``.

The service (Amperstrand/BIP85KMS, scheme ``conwrt-bip85-v1``) derives any
device's key from one mnemonic, an identifier and a purpose; conwrt asks it
over ssh. ``scripts/conwrt/kms.py`` is the whole client and nothing here
reaches a service:

* the transport's exact ssh command line and what goes to its stdin, with
  the process seam (``SshKmsTransport.runner``) replaced by a recorder;
* one round trip through a real ``subprocess.run``, against a fake ``ssh``
  put first on PATH;
* the request validated here the way the service validates it, and every
  refusal mapped to :class:`conwrt.kms.KmsError` with the service's line;
* the resolver the Python applier is given (``tests/test_kms_plan_reference.py``
  covers the applier's side);
* the command line: ``--check`` sends nothing, ``--out`` is a new 0600 file.

Placeholders only. The identifier is the service's own published test one
(``mac:020000000001`` — no unit carries it); every "value" is a stub's
plain words, never key material.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from conwrt import cmd_fleet_derive, kms  # noqa: E402
from profile import plan as profile_plan  # noqa: E402

# Every test here dials nothing, except the one that means the tier's ssh
# stub to answer: it takes `stubbed_dials` and asserts what the stub saw.
NO_DIAL = pytest.mark.usefixtures("no_dial_leaves")

ID = "mac:020000000001"
REF_WG = f"secret://kms/{ID}/wg"
REF_WIFI = f"secret://kms/{ID}/wifi:guest"
# Stub answers: plain words, so nothing in this tree looks like a key.
STUB_WG = "stub-wg-value"
STUB_WIFI = "stub-wifi-value"
STUB_PUBLIC = "STUB-PUBLIC-HALF"

CRATES = ROOT / "crates" / "conwrt-profiles"
SECRETS_RS = CRATES / "src" / "secrets.rs"
REFERENCE_TABLE = CRATES / "tests" / "fixtures" / "kms_reference.json"


# ---------------------------------------------------------------------------
# Doubles
# ---------------------------------------------------------------------------


def _endpoint(tmp_path: Path) -> kms.KmsEndpoint:
    key = tmp_path / "example-client-key"
    key.write_text("not a key: a stand-in the endpoint check may stat\n")
    return kms.KmsEndpoint(ssh_target="kms@192.0.2.10", identity=str(key))


# Where a real OpenSSH lives on the hosts this suite runs on. Looked up by
# path and never through PATH: there the test tier's ssh stub stands first,
# and running it is a recorded dial. `ssh -G` is the one thing the real
# binary is asked here — it prints a configuration and connects to nothing.
_OPENSSH_PATHS = ("/usr/bin/ssh", "/usr/local/bin/ssh", "/opt/homebrew/bin/ssh", "/opt/local/bin/ssh")


def _openssh() -> str | None:
    for candidate in _OPENSSH_PATHS:
        if os.access(candidate, os.X_OK):
            return candidate
    return None


class RecordingRunner:
    """Stands where ``subprocess.run`` stands: records what the transport
    gave it and answers as told."""

    def __init__(self, returncode: int = 0, stdout: bytes = b'{"scheme":"conwrt-bip85-v1","values":{}}\n',
                 stderr: bytes = b"", raises: Exception | None = None) -> None:
        self.returncode, self.stdout, self.stderr, self.raises = returncode, stdout, stderr, raises
        self.calls: list[tuple[list[str], dict]] = []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        if self.raises is not None:
            raise self.raises
        return subprocess.CompletedProcess(argv, self.returncode, self.stdout, self.stderr)


class StubTransport:
    """A key service answering from a table, with no ssh and no network.
    Records the REQUESTS it received — what the assertions are about, since
    no answer here holds anything worth asserting a secret by."""

    def __init__(self, values: dict[str, str], fail: Exception | None = None) -> None:
        self.values, self.fail, self.requests = dict(values), fail, []

    def request(self, request: dict) -> dict:
        self.requests.append(request)
        if self.fail is not None:
            raise self.fail
        missing = [p for p in request["purposes"] if p not in self.values]
        if missing:
            raise kms.KmsRefused(f"the key service refused the request: no such purpose {missing[0]}")
        public_only = request["public_only"]
        return {"scheme": kms.SCHEME, "values": {
            purpose: {
                "app": 128169,
                "path": "m/83696968'/128169'/32'/0'",
                **({} if public_only else {"value": self.values[purpose]}),
                "public": STUB_PUBLIC if purpose == "wg" else None,
            }
            for purpose in request["purposes"]
        }}


def _args(**overrides):
    """argparse.Namespace shaped like `conwrt fleet-derive`."""
    defaults = dict(id=ID, purposes=["wg"], derivation="bip85", public_only=False, out=None,
                    check=False, connect_timeout=kms.DEFAULT_CONNECT_TIMEOUT, timeout=kms.DEFAULT_TIMEOUT)
    defaults.update(overrides)
    import argparse
    return argparse.Namespace(**defaults)


def _stub_the_service(monkeypatch, stub: StubTransport, endpoint: kms.KmsEndpoint | None = None) -> dict:
    """The command talks to *stub* and to no other key service: the endpoint
    lookup and the transport are both replaced. What the stub was asked is
    the assertion."""
    seen: dict = {}

    def transport(found, **kwargs):
        seen.update(endpoint=found, **kwargs)
        return stub

    monkeypatch.setattr(cmd_fleet_derive, "SshKmsTransport", transport)
    monkeypatch.setattr(cmd_fleet_derive, "_endpoint", lambda: endpoint or kms.KmsEndpoint("kms@192.0.2.10", "/example/key"))
    return seen


def _reference_table() -> list[dict]:
    return json.loads(REFERENCE_TABLE.read_text())["references"]


def _other_schemes() -> list[dict]:
    """The rows the two parsers answer differently by design: a reference
    of a scheme the Rust planner knows and this layer does not."""
    return json.loads(REFERENCE_TABLE.read_text())["other_schemes"]


# ---------------------------------------------------------------------------
# The transport: the exact command line, and what goes on stdin
# ---------------------------------------------------------------------------


@NO_DIAL
class TestTheTransportWithoutTheStub:
    def test_the_ssh_command_line_is_pinned(self, tmp_path):
        # Written out by hand, not built from the module's own constants:
        # this list is the contract. Every option an operator's ssh config
        # could otherwise decide is pinned — above all no multiplexing: a
        # config with ControlMaster auto rides a connection another key
        # opened, and a key test on that proves nothing. No agent or X11
        # forwarding (ClearAllForwardings clears port forwards only), and
        # no key of ours loaded into the operator's agent.
        assert _endpoint(tmp_path).ssh_argv(7) == [
            "ssh",
            "-i", str(tmp_path / "example-client-key"),
            "-o", "IdentitiesOnly=yes",
            "-o", "BatchMode=yes",
            "-o", "ControlMaster=no",
            "-o", "ControlPath=none",
            "-o", "RequestTTY=no",
            "-o", "ClearAllForwardings=yes",
            "-o", "ForwardAgent=no",
            "-o", "ForwardX11=no",
            "-o", "AddKeysToAgent=no",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "ConnectTimeout=7",
            "kms@192.0.2.10",
            "bip85kms",
        ]

    def test_nothing_else_decides_the_connection(self, tmp_path):
        # No `-F`, `-J`, `-p`, `-t`: no config file of conwrt's own, no jump
        # host, no port, no pty. No user-known-hosts override, no password or
        # keyboard-interactive, no agent of the operator's, no persistence
        # of a master: the host key is checked against the operator's
        # known_hosts and the one key is offered first. (What the config
        # still decides — its own IdentityFile entries after that key —
        # `KmsEndpoint.ssh_argv` says.)
        argv = _endpoint(tmp_path).ssh_argv()
        for flag in ("-F", "-J", "-p", "-t", "-f", "-N", "-A", "-X", "-l"):
            assert flag not in argv, flag
        values = [argv[i + 1] for i, item in enumerate(argv) if item == "-o"]
        assert all("=" in value for value in values)
        for forbidden in ("UserKnownHostsFile", "PasswordAuthentication", "KbdInteractiveAuthentication",
                          "ProxyCommand", "ProxyJump", "IdentityAgent", "ControlPersist"):
            assert not any(value.startswith(forbidden + "=") for value in values), forbidden
        assert argv.count("-i") == 1 and argv[argv.index("-i") + 1] == str(tmp_path / "example-client-key")

    def test_the_pins_hold_against_a_config_that_sets_the_opposite(self, tmp_path):
        # `ssh -G` prints the configuration ssh WOULD use and connects to
        # nothing: the one honest proof that a command-line option beats a
        # config file. The config here sets, for every host, each thing the
        # client pins the other way — the shape of an operator's `~/.ssh/
        # config` that carries `ControlMaster auto` for the lab host.
        # The real OpenSSH is taken by path, never through PATH, where the
        # test tier's ssh stub stands first.
        ssh = _openssh()
        if ssh is None:
            pytest.skip("no OpenSSH at a known path — `ssh -G` cannot be run here")
        endpoint = _endpoint(tmp_path)
        config = tmp_path / "ssh_config"
        config.write_text(
            "Host *\n"
            "  ControlMaster auto\n"
            f"  ControlPath {tmp_path / 'stub-%C'}\n"
            "  ControlPersist 10m\n"
            "  ForwardAgent yes\n"
            "  ForwardX11 yes\n"
            "  AddKeysToAgent yes\n"
            "  LocalForward 8080 127.0.0.1:80\n"
            "  PermitLocalCommand yes\n"
            f"  IdentityFile {tmp_path / 'config-named-key'}\n"
        )
        pinned = endpoint.ssh_argv()
        assert pinned[-1] == kms.REMOTE_COMMAND and pinned[-2] == endpoint.ssh_target
        shown = subprocess.run(
            [ssh, "-G", "-F", str(config), *pinned[1:-1]],
            capture_output=True, text=True, check=True, timeout=30,
        ).stdout
        effective = {}
        for line in shown.splitlines():
            key, _, value = line.partition(" ")
            effective.setdefault(key, value.lower())

        def is_yes(key: str) -> bool:
            # OpenSSH prints a yes/no setting as `yes` or as `true`,
            # by version: both mean it.
            return effective[key] in ("yes", "true")

        assert effective["controlmaster"] in ("no", "false")
        # A ControlPath of `none` is printed as no line at all; the
        # config's path would be printed.
        assert effective.get("controlpath", "none") == "none"
        assert not is_yes("forwardagent")
        assert not is_yes("forwardx11")
        assert not is_yes("addkeystoagent")
        assert is_yes("clearallforwardings")
        assert not is_yes("requesttty")
        assert is_yes("batchmode")
        assert is_yes("stricthostkeychecking")
        assert is_yes("identitiesonly")
        # The config was read at all: what the client does not pin is the
        # config's (the operator's own machine, nothing the connection
        # proves to the service) — so the assertions above held against a
        # config in force, not an ignored one.
        assert is_yes("permitlocalcommand")

    def test_the_request_goes_on_stdin_as_the_services_json(self, tmp_path):
        runner = RecordingRunner(stdout=json.dumps({"scheme": kms.SCHEME, "values": {"wg": {"value": STUB_WG}}}).encode())
        transport = kms.SshKmsTransport(_endpoint(tmp_path), connect_timeout=4, timeout=9.5, runner=runner)
        answer = transport.request(kms.build_request(ID, ["root_pw", "wg"], False))

        assert answer["values"]["wg"]["value"] == STUB_WG
        [(argv, kwargs)] = runner.calls
        assert argv == _endpoint(tmp_path).ssh_argv(4)
        assert kwargs["input"] == (
            b'{"scheme":"conwrt-bip85-v1","id":"mac:020000000001","purposes":["root_pw","wg"],"public_only":false}'
        )
        assert kwargs["capture_output"] is True and kwargs["check"] is False
        assert kwargs["timeout"] == 9.5

    def test_the_request_is_exactly_four_keys_in_the_services_order(self):
        request = kms.build_request("mac:020000000001#2", ["wifi:guest"], True)
        assert list(request) == ["scheme", "id", "purposes", "public_only"]
        assert kms.serialize_request(request) == (
            b'{"scheme":"conwrt-bip85-v1","id":"mac:020000000001#2","purposes":["wifi:guest"],"public_only":true}'
        )

    def test_a_round_trip_through_a_real_process_against_a_fake_ssh(self, tmp_path, monkeypatch):
        # The real subprocess.run, a real pipe — and an `ssh` that is a
        # script: it writes its argv and its stdin to files and answers.
        seen_argv, seen_stdin = tmp_path / "argv", tmp_path / "stdin"
        fake = tmp_path / "bin"
        fake.mkdir()
        (fake / "ssh").write_text(
            "#!/bin/sh\n"
            f'printf "%s\\n" "$@" > "{seen_argv}"\n'
            f'cat > "{seen_stdin}"\n'
            f"printf '%s\\n' '{json.dumps({'scheme': kms.SCHEME, 'values': {'wg': {'value': STUB_WG, 'public': None}}})}'\n"
        )
        (fake / "ssh").chmod(0o755)
        monkeypatch.setenv("PATH", f"{fake}{os.pathsep}{os.environ['PATH']}")
        endpoint = _endpoint(tmp_path)

        answer = kms.SshKmsTransport(endpoint).request(kms.build_request(ID, ["wg"], False))

        assert answer["values"]["wg"] == {"value": STUB_WG, "public": None}
        assert seen_argv.read_text().splitlines() == endpoint.ssh_argv()[1:]
        assert seen_stdin.read_bytes() == kms.serialize_request(kms.build_request(ID, ["wg"], False))



class TestTheTransportAgainstTheTiersStub:
    def test_the_tiers_ssh_stub_is_mapped_to_unreachable(self, tmp_path, stubbed_dials):
        # The one test that lets a dial leave: the tier's ssh stub answers
        # 255, which is what ssh itself exits with when no session opens —
        # a key the service does not accept, an unknown host key, no route.
        with pytest.raises(kms.KmsUnreachable) as refused:
            kms.SshKmsTransport(_endpoint(tmp_path)).request(kms.build_request(ID, ["wg"], False))
        assert isinstance(refused.value, kms.KmsError)
        assert "could not reach the key service" in str(refused.value)
        # What the stub saw is `$*`: the arguments, without the program's name.
        [dial] = stubbed_dials()
        assert dial.startswith("-i ") and dial.endswith(" bip85kms")
        assert "ControlMaster=no" in dial and "StrictHostKeyChecking=yes" in dial


@NO_DIAL
class TestEveryOutcomeIsOneErrorTypeWithOneLine:
    """The service's exit codes and everything ssh can do, each mapped to
    the one error type, with one line that says what happened — and a
    caller that prints it needs no traceback."""

    @pytest.mark.parametrize(
        "runner,kind,carries",
        [
            # exit 1: refused. The audit line (when it goes to the client)
            # comes first; the reason is the LAST line, after its prefix.
            (RecordingRunner(1, stderr=(
                b"bip85kms-fleet-audit v=1 ts=2026-12-26T06:32:00.000Z key=- from=- root=- "
                b"event=derive result=refused reason=bad-id\n"
                b"bip85kms: error: id must be \"mac:<12 lowercase hex digits>\"\n")),
             kms.KmsRefused, "id must be \"mac:<12 lowercase hex digits>\""),
            (RecordingRunner(1, stderr=b"bip85kms: error: request is empty\n"),
             kms.KmsRefused, "request is empty"),
            (RecordingRunner(1, stderr=b""), kms.KmsRefused, "(no reason given)"),
            (RecordingRunner(1, stderr=b"bip85kms: error: line one\nsecond line of one reason\n"),
             kms.KmsRefused, "second line of one reason"),
            # The reason was lost and the audit line is what is left: it is
            # never taken for the reason (it names the identifier, the
            # purposes and key fingerprints — the operator's to read on the
            # host). A generic refusal instead.
            (RecordingRunner(1, stderr=(
                b"bip85kms-fleet-audit v=1 event=derive result=refused id=mac:020000000001 "
                b"purposes=wg key=stub-fingerprint\n")),
             kms.KmsRefused, "(no reason given)"),
            (RecordingRunner(255, stderr=b"bip85kms-fleet-audit v=1 event=derive result=ok id=mac:020000000001\n"),
             kms.KmsUnreachable, "exit 255"),
            # exit 2: the service's own argument or pin is malformed.
            (RecordingRunner(2, stderr=b"bip85kms: error: --expect-root must be exactly 8 hex digits\n"),
             kms.KmsUnreachable, "status 2"),
            # exit 255: ssh itself failed; its message is the reason.
            (RecordingRunner(255, stderr=b"kms@192.0.2.10: Permission denied (publickey).\n"),
             kms.KmsUnreachable, "Permission denied (publickey)."),
            (RecordingRunner(255, stderr=b"Host key verification failed.\n"),
             kms.KmsUnreachable, "Host key verification failed."),
            (RecordingRunner(255, stderr=b""), kms.KmsUnreachable, "exit 255"),
            (RecordingRunner(127), kms.KmsUnreachable, "status 127"),
            # exit 0 with something that is not the scheme's response.
            (RecordingRunner(0, stdout=b"not json\n"), kms.KmsUnreachable, "not with a response of scheme"),
            (RecordingRunner(0, stdout=b'{"scheme":"other-v9","values":{}}\n'),
             kms.KmsUnreachable, "not with a response of scheme"),
            (RecordingRunner(0, stdout=b"[]\n"), kms.KmsUnreachable, "not with a response of scheme"),
            (RecordingRunner(0, stdout=b'{"scheme":"conwrt-bip85-v1","values":[]}\n'),
             kms.KmsUnreachable, "not with a response of scheme"),
            # the process seam: a hang, a binary that is not there.
            (RecordingRunner(raises=subprocess.TimeoutExpired("ssh", 3)), kms.KmsUnreachable, "within 3 s"),
            (RecordingRunner(raises=FileNotFoundError(2, "No such file or directory", "ssh")),
             kms.KmsUnreachable, "could not be started"),
        ],
    )
    def test_it(self, tmp_path, runner, kind, carries):
        transport = kms.SshKmsTransport(_endpoint(tmp_path), timeout=3, runner=runner)
        with pytest.raises(kind) as raised:
            transport.request(kms.build_request(ID, ["wg"], False))
        message = str(raised.value)
        assert isinstance(raised.value, kms.KmsError), "one type for every caller"
        assert carries in message
        assert "\n" not in message and "\r" not in message, "one line"
        assert message.strip() == message and message
        assert STUB_WG not in message
        assert "bip85kms-fleet-audit" not in message and "stub-fingerprint" not in message, "no audit line as a reason"

    def test_a_refusal_carries_the_services_reason_and_not_the_request(self, tmp_path):
        runner = RecordingRunner(1, stderr=b"bip85kms: error: request is not valid JSON\n")
        with pytest.raises(kms.KmsRefused) as raised:
            kms.SshKmsTransport(_endpoint(tmp_path), runner=runner).request(
                kms.build_request(ID, ["wifi:guest"], False))
        assert str(raised.value) == "the key service refused the request: request is not valid JSON"

    def test_nothing_of_stderr_survives_a_success(self, tmp_path):
        # A deployment without --audit-file sends its audit line to the
        # client; it is the operator's to read on the host, not this
        # client's to repeat.
        runner = RecordingRunner(0, stderr=b"bip85kms-fleet-audit v=1 event=derive result=ok id=mac:020000000001\n")
        answer = kms.SshKmsTransport(_endpoint(tmp_path), runner=runner).request(
            kms.build_request(ID, ["wg"], False))
        assert list(answer) == ["scheme", "values"]


# ---------------------------------------------------------------------------
# The request, validated as the service validates it
# ---------------------------------------------------------------------------


@NO_DIAL
class TestTheRequest:
    @pytest.mark.parametrize("device_id", [ID, f"{ID}#1", f"{ID}#12", "mac:000000000000", "mac:0123456789ab"])
    def test_the_identifiers_the_service_accepts(self, device_id):
        assert kms.build_request(device_id, ["wg"], False)["id"] == device_id

    @pytest.mark.parametrize("device_id", [
        "", "020000000001", "02:00:00:00:00:01", "mac:02:00:00:00:00:01", "MAC:020000000001",
        "mac:02000000000", "mac:0200000000001", "mac:02000000000g", "mac:020000000001#0",
        "mac:020000000001#01", "mac:020000000001#", "mac:020000000001#1#2", "mac:020000000001 ",
        " serial:020000000001", "serial:020000000001", None,
    ])
    def test_identifiers_it_refuses_before_anything_is_sent(self, device_id):
        with pytest.raises(kms.KmsUsageError) as raised:
            kms.build_request(device_id, ["wg"], False)
        assert "mac:<12 lowercase hex>" in str(raised.value)

    @pytest.mark.parametrize("purpose", [
        *kms.FIXED_PURPOSES, "wifi:guest", "wifi:a", "wifi:0123456789abcdef", "wifi:net_name-1",
    ])
    def test_the_purposes_the_service_accepts(self, purpose):
        assert kms.build_request(ID, [purpose], False)["purposes"] == [purpose]

    @pytest.mark.parametrize("purpose", [
        "", "wifi:", "wifi:0123456789abcdef0", "wifi:has.dot", "Wifi:guest", "WIFI:guest", "wg ",
        "unknown", "ssh-hostkey", "root_pw:extra", "wifi:guest:extra", None,
    ])
    def test_purposes_it_refuses_before_anything_is_sent(self, purpose):
        with pytest.raises(kms.KmsUsageError) as raised:
            kms.build_request(ID, [purpose], False)
        assert "--purpose must be one key service purpose" in str(raised.value)

    def test_the_fixed_purposes_are_the_grammars(self):
        # FIXED_PURPOSES (the help text) and the pattern (the rule) name
        # the same purposes; `wifi:<net>` is the family beside them.
        fixed, _, family = (profile_plan.KMS_PURPOSE_PATTERN.removeprefix("(?:").removesuffix(")")
                            .partition("|wifi:"))
        assert sorted(fixed.split("|")) == sorted(kms.FIXED_PURPOSES)
        assert family == "[a-z0-9_-]{1,16}"

    def test_a_request_names_each_purpose_once(self):
        with pytest.raises(kms.KmsUsageError, match="names each purpose once"):
            kms.build_request(ID, ["wg", "wg"], False)

    def test_a_request_carries_one_to_32_purposes(self):
        assert len(kms.build_request(ID, list(kms.FIXED_PURPOSES) + [f"wifi:n{i}" for i in range(25)], False)["purposes"]) == 32
        with pytest.raises(kms.KmsUsageError, match="1 to 32 purposes; 0 given"):
            kms.build_request(ID, [], False)
        with pytest.raises(kms.KmsUsageError, match="1 to 32 purposes; 33 given"):
            kms.build_request(ID, list(kms.FIXED_PURPOSES) + [f"wifi:n{i}" for i in range(26)], False)

    def test_an_oversized_request_is_refused_here(self):
        with pytest.raises(kms.KmsUsageError, match=r"bytes; the key service reads at most 4096"):
            kms.serialize_request({"scheme": kms.SCHEME, "id": ID, "purposes": ["x" * 5000], "public_only": False})

    @pytest.mark.parametrize("case", _reference_table(), ids=lambda case: case["reference"])
    def test_a_reference_parses_as_the_table_says(self, case):
        """Every row of the shared table through the Python parser. The
        Rust planner's own test holds ``SecretRef::parse`` to the same rows."""
        if case["id"] is None:
            with pytest.raises(kms.KmsUsageError) as raised:
                kms.parse_reference(case["reference"])
            # The rule is named; the value that broke it is not echoed.
            assert "a key service reference is" in str(raised.value)
            assert case["reference"] not in str(raised.value)
        else:
            key = kms.parse_reference(case["reference"])
            assert (key.id, key.purpose, key.uri) == (case["id"], case["purpose"], case["reference"])

    @pytest.mark.parametrize("case", _other_schemes(), ids=lambda case: case["reference"])
    def test_another_schemes_reference_is_no_key_service_reference_here(self, case):
        """A row of ``other_schemes``. ``secret://file/<path>`` is the Rust
        planner's own scheme (ADR-0006: a path is a path, whatever its
        components look like) and this layer has no file scheme, so the two
        parsers answer it differently — the Rust test holds its side to the
        row's ``rust``. Here it is what every row of the section is: no key
        service reference, refused by name and not by value."""
        assert "secret://kms/" not in case["reference"]
        with pytest.raises(kms.KmsUsageError) as raised:
            kms.parse_reference(case["reference"])
        assert "a key service reference is" in str(raised.value)
        assert case["reference"] not in str(raised.value)

    def test_the_rust_planner_holds_the_same_two_patterns(self):
        """The way #1454 ties its marker and env names: the Rust literals,
        read as text — nothing is compiled here — equal the Python spelling."""
        for ours, declaration in ((profile_plan.KMS_ID_PATTERN, "KMS_ID_PATTERN: &str"),
                                  (profile_plan.KMS_PURPOSE_PATTERN, "KMS_PURPOSE_PATTERN: &str")):
            # rustfmt puts a long literal on its own line: the value may
            # follow the `=` after a line break.
            match = re.search(rf'^pub const {re.escape(declaration)}[^=\n]*=\s*r?("[^"\n]*");',
                              SECRETS_RS.read_text(), re.M)
            assert match, f"{declaration} not found in secrets.rs"
            assert json.loads(match.group(1)) == ours, declaration

    def test_one_table_two_suites(self):
        rust_tests = (CRATES / "tests" / "kms_reference.rs").read_text()
        assert 'include_str!("fixtures/kms_reference.json")' in rust_tests
        rows = _reference_table()
        assert len(rows) >= 40
        # Both kinds are in it: what parses, and what is refused.
        assert sum(1 for row in rows if row["id"] is not None) >= 10
        assert sum(1 for row in rows if row["id"] is None) >= 20
        # A refused row names neither; an accepted one names both.
        assert all((row["id"] is None) == (row["purpose"] is None) for row in rows)
        # A reference of another scheme the Rust planner knows is no row of
        # `references`: there the two parsers answer alike, and a
        # `secret://file/<path>` they answer differently, by design — it is
        # a row of `other_schemes`, which the Rust test reads too.
        assert not any(row["reference"].startswith("secret://file/") for row in rows)
        other = _other_schemes()
        assert other, "the table names no other scheme"
        assert all(set(row) == {"reference", "rust"} for row in other)
        assert 'table["other_schemes"]' in rust_tests

    def test_the_rust_planner_refuses_to_resolve_and_says_so_in_code(self):
        rust = SECRETS_RS.read_text()
        for phrase in ("Kms {", "id: String,", "purpose: String,", "HostSecretStore", "no Rust apply path does"):
            assert phrase in rust, phrase


# ---------------------------------------------------------------------------
# The endpoint: configuration only
# ---------------------------------------------------------------------------


@NO_DIAL
class TestTheEndpoint:
    def test_both_settings_in_the_environment_are_enough(self, tmp_path):
        key = tmp_path / "id_example"
        key.write_text("stand-in\n")
        endpoint = kms.load_endpoint(environ={kms.ENV_SSH_TARGET: "kms@example.org", kms.ENV_IDENTITY: str(key)})
        assert (endpoint.ssh_target, endpoint.identity) == ("kms@example.org", str(key))

    def test_the_environment_wins_one_setting_at_a_time(self, tmp_path):
        key = tmp_path / "id_example"
        key.write_text("stand-in\n")
        section = type("Section", (), {"ssh_target": "kms@192.0.2.10", "identity": str(key)})()
        both = kms.load_endpoint(section, environ={kms.ENV_SSH_TARGET: "other@example.org"})
        assert (both.ssh_target, both.identity) == ("other@example.org", str(key))
        one = kms.load_endpoint(section, environ={kms.ENV_IDENTITY: str(tmp_path / "id_example")})
        assert (one.ssh_target, one.identity) == ("kms@192.0.2.10", str(key))

    def test_no_endpoint_is_a_usage_error_naming_both(self):
        for environ in ({}, {kms.ENV_SSH_TARGET: "kms@example.org"}, {kms.ENV_IDENTITY: "/nowhere/example"}):
            with pytest.raises(kms.KmsUsageError) as raised:
                kms.load_endpoint(environ=environ)
            message = str(raised.value)
            assert kms.ENV_SSH_TARGET in message and kms.ENV_IDENTITY in message
            assert "[kms]" in message and "user@host" in message
            assert "\n" not in message

    def test_a_target_that_is_not_user_at_host_is_refused(self, tmp_path):
        key = tmp_path / "id_example"
        key.write_text("stand-in\n")
        for target in ("example.org", "@example.org", "kms@", "kms@two words", "kms@example.org -o ProxyCommand=x"):
            with pytest.raises(kms.KmsUsageError, match="must be user@host"):
                kms.load_endpoint(environ={kms.ENV_SSH_TARGET: target, kms.ENV_IDENTITY: str(key)})

    def test_an_identity_that_is_not_a_file_is_refused_by_name(self):
        with pytest.raises(kms.KmsUsageError, match="no such file"):
            kms.load_endpoint(environ={kms.ENV_SSH_TARGET: "kms@example.org", kms.ENV_IDENTITY: "/nowhere/example"})

    def test_an_identity_path_the_host_cannot_stat_is_one_line_too(self, tmp_path):
        # A name past the host's limit, under a directory that exists: the
        # lookup fails before there is a "missing file" to report. Still the
        # client's one type and one line.
        with pytest.raises(kms.KmsUsageError, match="cannot be read") as raised:
            kms.load_endpoint(environ={kms.ENV_SSH_TARGET: "kms@example.org",
                                       kms.ENV_IDENTITY: str(tmp_path / ("x" * 300))})
        assert kms.ENV_IDENTITY in str(raised.value) and "\n" not in str(raised.value)

    def test_the_identity_may_be_written_with_a_tilde(self, tmp_path, monkeypatch):
        home = tmp_path / "home"
        (home / ".ssh").mkdir(parents=True)
        (home / ".ssh" / "kms-example").write_text("stand-in\n")
        monkeypatch.setenv("HOME", str(home))
        endpoint = kms.load_endpoint(environ={kms.ENV_SSH_TARGET: "kms@example.org", kms.ENV_IDENTITY: "~/.ssh/kms-example"})
        assert endpoint.identity == str(home / ".ssh" / "kms-example")

    def test_the_config_file_section_alone_is_read_without_the_rest_of_the_profile(self, tmp_path, monkeypatch):
        # `[network.sta] band` is a value load_config refuses; the key
        # service client needs none of it and raises none of it.
        from config import load_kms_config
        key = tmp_path / "id_example"
        key.write_text("stand-in\n")
        config = tmp_path / "config.toml"
        config.write_text(
            '[kms]\nssh_target = "kms@192.0.2.10"\nidentity = "~/id_example"\n'
            '[network.sta]\nband = "bogus"\nssid = "example"\n'
        )
        monkeypatch.setenv("CONWRT_CONFIG", str(config))
        monkeypatch.setenv("HOME", str(tmp_path))
        section = load_kms_config()
        assert (section.ssh_target, section.identity) == ("kms@192.0.2.10", "~/id_example")
        endpoint = kms.load_endpoint(section)
        assert (endpoint.ssh_target, endpoint.identity) == ("kms@192.0.2.10", str(key))

    def test_load_config_carries_the_same_section(self, tmp_path, monkeypatch):
        from config import load_config
        config = tmp_path / "config.toml"
        config.write_text('[kms]\nssh_target = "kms@example.org"\nidentity = "/nowhere/example"\n')
        monkeypatch.setenv("CONWRT_CONFIG", str(config))
        cfg = load_config()
        assert (cfg.kms.ssh_target, cfg.kms.identity) == ("kms@example.org", "/nowhere/example")

    def test_a_missing_config_file_is_no_section(self, tmp_path, monkeypatch):
        from config import KmsConfig, load_kms_config
        monkeypatch.setenv("CONWRT_CONFIG", str(tmp_path / "absent.toml"))
        assert load_kms_config() == KmsConfig()


# ---------------------------------------------------------------------------
# The resolver the applier is given
# ---------------------------------------------------------------------------


@NO_DIAL
class TestTheResolver:
    def _resolver(self, **values) -> kms.ReferenceResolver:
        stub = StubTransport(values)
        resolver = kms.ReferenceResolver(transport_factory=lambda: stub)
        return resolver

    def test_it_asks_once_per_distinct_reference_and_the_request_is_the_assertion(self):
        stub = StubTransport({"wg": STUB_WG, "wifi:guest": STUB_WIFI})
        resolver = kms.ReferenceResolver(transport_factory=lambda: stub)
        script = f"uci set network.wg0.private_key='{REF_WG}'\nuci set wireless.guest.key='{REF_WIFI}'\necho again '{REF_WG}'\n"

        resolution = resolver(script)

        assert resolution.error == ""
        assert resolution.text == (
            f"uci set network.wg0.private_key='{STUB_WG}'\nuci set wireless.guest.key='{STUB_WIFI}'\n"
            f"echo again '{STUB_WG}'\n")
        assert resolution.secrets == (STUB_WG, STUB_WIFI)
        # What the service was ASKED: each distinct reference once, as its
        # own identifier and purpose, for a value.
        assert stub.requests == [
            {"scheme": "conwrt-bip85-v1", "id": ID, "purposes": ["wg"], "public_only": False},
            {"scheme": "conwrt-bip85-v1", "id": ID, "purposes": ["wifi:guest"], "public_only": False},
        ]
        assert resolver.requests == stub.requests

    def test_text_without_a_reference_asks_nothing(self):
        stub = StubTransport({"wg": STUB_WG})
        resolver = kms.ReferenceResolver(transport_factory=lambda: stub)
        resolution = resolver("uci set system.@system[0].hostname='example'\nsecret://file/etc/example.psk\n")
        assert resolution == ("uci set system.@system[0].hostname='example'\nsecret://file/etc/example.psk\n", (), "")
        assert stub.requests == [] and resolver._transport is None

    def test_the_identifier_is_used_as_given(self):
        stub = StubTransport({"wg": STUB_WG})
        resolver = kms.ReferenceResolver(transport_factory=lambda: stub)
        resolver.resolve("key='secret://kms/mac:020000000001#3/wg'")
        assert stub.requests[0]["id"] == "mac:020000000001#3"

    def test_two_references_that_share_a_prefix_resolve_each_to_its_own(self):
        stub = StubTransport({"wg": "stub-one", "wg_psk": "stub-two"})
        resolver = kms.ReferenceResolver(transport_factory=lambda: stub)
        resolution = resolver.resolve(f"a='{REF_WG}' b='secret://kms/{ID}/wg_psk'")
        assert resolution.text == "a='stub-one' b='stub-two'"
        assert [request["purposes"] for request in stub.requests] == [["wg"], ["wg_psk"]]

    def test_a_refusal_leaves_the_script_as_it_was_and_names_the_reason(self):
        stub = StubTransport({}, fail=kms.KmsRefused("the key service refused the request: no such purpose wg"))
        resolver = kms.ReferenceResolver(transport_factory=lambda: stub)
        resolution = resolver.resolve(f"key='{REF_WG}'")
        assert resolution == (f"key='{REF_WG}'", (), "the key service refused the request: no such purpose wg")

    def test_an_unreachable_service_is_one_line_too(self):
        stub = StubTransport({}, fail=kms.KmsUnreachable("ssh could not reach the key service (exit 255)"))
        resolver = kms.ReferenceResolver(transport_factory=lambda: stub)
        assert resolver.resolve(REF_WG).error == "ssh could not reach the key service (exit 255)"

    def test_a_failure_of_no_known_type_crosses_the_boundary_as_one_line(self):
        # Whatever a transport or an endpoint lookup raises that is not the
        # client's own type: the applier gets the one line, not the
        # exception — and not a word of what the transport said.
        class Broken(StubTransport):
            def request(self, request):
                raise RuntimeError(f"the transport said {STUB_WG}")

        def lookup():
            raise ValueError("embedded null byte")

        for factory, kind in ((lambda: Broken({}), "RuntimeError"), (lookup, "ValueError")):
            resolver = kms.ReferenceResolver(transport_factory=factory)
            resolution = resolver.resolve(f"key='{REF_WG}'")
            assert resolution == (f"key='{REF_WG}'", (), f"the key service client failed: {kind}")
            assert STUB_WG not in resolution.error and resolver.requests == []

    def test_an_endpoint_that_is_not_configured_is_a_usage_error_at_resolution(self, monkeypatch):
        monkeypatch.delenv(kms.ENV_SSH_TARGET, raising=False)
        monkeypatch.delenv(kms.ENV_IDENTITY, raising=False)
        resolver = kms.ReferenceResolver.for_config(None, environ={})
        resolution = resolver.resolve(REF_WG)
        assert kms.ENV_SSH_TARGET in resolution.error and kms.ENV_IDENTITY in resolution.error
        assert resolution.text == REF_WG and resolution.secrets == ()

    def test_check_says_a_configured_endpoint_is_ready_and_asks_for_nothing(self):
        stub = StubTransport({"wg": STUB_WG})
        built: list[str] = []

        def factory():
            built.append("transport")
            return stub

        resolver = kms.ReferenceResolver(transport_factory=factory)
        # What the applier asks before anything is sent: configuration
        # only — the transport is made (the endpoint is read), nothing is
        # requested of it.
        assert resolver.check() == ""
        assert resolver.check() == "" and built == ["transport"]
        assert stub.requests == [] and resolver.requests == []
        assert resolver.resolve(REF_WG).secrets == (STUB_WG,) and len(stub.requests) == 1

    @pytest.mark.parametrize("target,identity,needle", [
        ("", "/example/key", "not configured"),
        ("kms@192.0.2.10", "", "not configured"),
        ("kms@192.0.2.10 -o ProxyCommand=stub", "/example/key", "must be user@host"),
        ("kms@192.0.2.10", "/example/not-there", "no such file"),
        ("kms@192.0.2.10", "/example", "no such file"),
    ])
    def test_check_names_an_endpoint_that_is_missing_or_malformed_in_one_line(self, monkeypatch, target, identity, needle):
        monkeypatch.delenv(kms.ENV_SSH_TARGET, raising=False)
        monkeypatch.delenv(kms.ENV_IDENTITY, raising=False)
        resolver = kms.ReferenceResolver.for_config(None, environ={
            kms.ENV_SSH_TARGET: target, kms.ENV_IDENTITY: identity})
        problem = resolver.check()
        assert problem and needle in problem and "\n" not in problem
        if needle == "not configured":
            # Both settings named when either is missing.
            assert kms.ENV_SSH_TARGET in problem and kms.ENV_IDENTITY in problem
        assert resolver.requests == []

    def test_check_turns_a_failure_of_no_known_type_into_one_line(self):
        def lookup():
            raise ValueError("embedded null byte")

        resolver = kms.ReferenceResolver(transport_factory=lookup)
        assert resolver.check() == "the key service client failed: ValueError"

    @pytest.mark.parametrize("value", [
        "the first line of a key file\nits second line\nits last line\n",
        "it's a quote", 'say "hi"', "back\\slash", "a;b", "$(whoami)", "line one\nline two", "", "x" * 600,
        "has:colon", "has space", "tab\there",
    ])
    def test_a_value_that_cannot_be_written_inline_is_refused(self, value):
        # Whatever quotes or lines a value has, none of it is spliced into a
        # script: the purpose is refused by name, and the value is in no
        # message. (ssh_hostkey is an OpenSSH key file today: several
        # lines — no key-shaped text stands in for one here.)
        stub = StubTransport({"ssh_hostkey": value})
        resolver = kms.ReferenceResolver(transport_factory=lambda: stub)
        resolution = resolver.resolve(f"secret://kms/{ID}/ssh_hostkey")
        assert resolution.error.startswith("the ssh_hostkey value is not one line of plain characters")
        assert value == "" or value.strip() not in resolution.error
        assert resolution.text == f"secret://kms/{ID}/ssh_hostkey"

    def test_an_answer_with_no_value_is_refused(self):
        class PublicOnly(StubTransport):
            def request(self, request):
                answer = super().request(request)
                for entry in answer["values"].values():
                    entry.pop("value", None)
                return answer
        stub = PublicOnly({"wg": STUB_WG})
        resolver = kms.ReferenceResolver(transport_factory=lambda: stub)
        assert "no value for purpose wg" in resolver.resolve(REF_WG).error

    def test_a_prefix_that_is_no_reference_is_not_left_for_the_unit(self):
        stub = StubTransport({"wg": STUB_WG})
        resolver = kms.ReferenceResolver(transport_factory=lambda: stub)
        resolution = resolver.resolve("key='secret://kms/mac:020000000001/wgx'")
        assert "is not a reference" in resolution.error
        assert resolution.text == "key='secret://kms/mac:020000000001/wgx'"

    def test_forget_drops_what_the_run_fetched(self):
        stub = StubTransport({"wg": STUB_WG})
        resolver = kms.ReferenceResolver(transport_factory=lambda: stub)
        resolver.resolve(REF_WG)
        assert resolver._values
        resolver.forget()
        assert resolver._values == {}
        # Asked again afterwards, it is fetched again: nothing was kept.
        resolver.resolve(REF_WG)
        assert len(stub.requests) == 2

    def test_the_resolver_is_what_the_applier_is_given(self):
        from profile.apply import SecretResolution
        stub = StubTransport({"wg": STUB_WG})
        resolver = kms.ReferenceResolver(transport_factory=lambda: stub)
        assert resolver(REF_WG) == SecretResolution(STUB_WG, (STUB_WG,), "")

    def test_values_are_in_no_repr(self):
        stub = StubTransport({"wg": "stub-repr-secret"})
        resolver = kms.ReferenceResolver(transport_factory=lambda: stub)
        resolver.resolve(REF_WG)
        assert "stub-repr-secret" not in repr(resolver)


# ---------------------------------------------------------------------------
# The command line
# ---------------------------------------------------------------------------


@NO_DIAL
class TestFleetDeriveCommandLine:
    def _no_transport(self, monkeypatch):
        def forbidden(*args, **kwargs):
            raise AssertionError("a transport was built: this test sends nothing")
        monkeypatch.setattr(cmd_fleet_derive, "SshKmsTransport", forbidden)
        monkeypatch.delenv(kms.ENV_SSH_TARGET, raising=False)
        monkeypatch.delenv(kms.ENV_IDENTITY, raising=False)

    def test_check_prints_the_request_and_sends_nothing(self, monkeypatch, capsys):
        self._no_transport(monkeypatch)
        assert cmd_fleet_derive.cmd_fleet_derive(_args(purposes=["root_pw", "wg"], public_only=True, check=True)) == 0
        out, err = capsys.readouterr()
        # The request is the first line of stdout, as it would be sent;
        # the note that nothing was sent follows it there — stderr is for
        # errors, and this is not one.
        assert out.splitlines() == [
            '{"scheme":"conwrt-bip85-v1","id":"mac:020000000001","purposes":["root_pw","wg"],"public_only":true}',
            "fleet-derive: check only — nothing was sent and no endpoint was read",
        ]
        assert err == ""

    def test_check_needs_no_endpoint_and_refuses_out(self, monkeypatch, capsys, tmp_path):
        self._no_transport(monkeypatch)
        assert cmd_fleet_derive.cmd_fleet_derive(_args(check=True, out=str(tmp_path / "x.json"))) == 2
        assert "nothing to hold" in capsys.readouterr().err

    @pytest.mark.parametrize("overrides,needle", [
        (dict(id="mac:02:00:00:00:00:01"), "--id must be an identifier"),
        (dict(purposes=["nope"]), "--purpose must be one key service purpose"),
        (dict(purposes=["wg", "wg"]), "names each purpose once"),
        (dict(purposes=["wifi:has.dot"]), "--purpose must be one key service purpose"),
    ])
    def test_a_bad_identifier_or_purpose_is_a_usage_error(self, monkeypatch, capsys, overrides, needle):
        self._no_transport(monkeypatch)
        assert cmd_fleet_derive.cmd_fleet_derive(_args(**overrides)) == 2
        out, err = capsys.readouterr()
        assert out == "" and err.startswith("fleet-derive: error: ") and needle in err
        assert err.count("\n") == 1

    def test_a_missing_endpoint_is_a_usage_error_naming_both(self, monkeypatch, capsys, tmp_path):
        self._no_transport(monkeypatch)
        monkeypatch.setenv("CONWRT_CONFIG", str(tmp_path / "absent.toml"))
        assert cmd_fleet_derive.cmd_fleet_derive(_args()) == 2
        err = capsys.readouterr().err
        assert err.startswith("fleet-derive: error: ") and err.count("\n") == 1
        assert kms.ENV_SSH_TARGET in err and kms.ENV_IDENTITY in err

    def test_the_response_is_printed_and_stderr_stays_empty(self, monkeypatch, capsys, tmp_path):
        stub = StubTransport({"wg": STUB_WG, "root_pw": "stub-root"})
        seen = {}
        def transport(endpoint, **kwargs):
            seen.update(endpoint=endpoint, **kwargs)
            return stub
        monkeypatch.setattr(cmd_fleet_derive, "SshKmsTransport", transport)
        key = tmp_path / "id_example"
        key.write_text("stand-in\n")
        monkeypatch.setenv(kms.ENV_SSH_TARGET, "kms@example.org")
        monkeypatch.setenv(kms.ENV_IDENTITY, str(key))

        assert cmd_fleet_derive.cmd_fleet_derive(_args(purposes=["root_pw", "wg"], connect_timeout=6, timeout=12)) == 0

        out, err = capsys.readouterr()
        assert err == ""
        answer = json.loads(out)
        assert out == json.dumps(answer, indent=2) + "\n"
        assert answer["values"]["root_pw"]["value"] == "stub-root"
        assert stub.requests == [{"scheme": "conwrt-bip85-v1", "id": ID, "purposes": ["root_pw", "wg"], "public_only": False}]
        # The endpoint came from the environment, with the operator's bounds.
        assert seen["endpoint"] == kms.KmsEndpoint("kms@example.org", str(key))
        assert seen["connect_timeout"] == 6 and seen["timeout"] == 12

    def test_public_only_is_what_the_request_says(self, monkeypatch, capsys, tmp_path):
        stub = StubTransport({"wg": STUB_WG})
        _stub_the_service(monkeypatch, stub)
        assert cmd_fleet_derive.cmd_fleet_derive(_args(public_only=True)) == 0
        assert stub.requests[0]["public_only"] is True
        assert "value" not in json.loads(capsys.readouterr().out)["values"]["wg"]

    @pytest.mark.parametrize("kind,code", [(kms.KmsRefused, 1), (kms.KmsUnreachable, 1), (kms.KmsUsageError, 2)])
    def test_a_failure_is_one_line_no_traceback(self, monkeypatch, capsys, kind, code):
        stub = StubTransport({}, fail=kind("one line, no value"))
        _stub_the_service(monkeypatch, stub)
        assert cmd_fleet_derive.cmd_fleet_derive(_args()) == code
        out, err = capsys.readouterr()
        assert out == "" and err == "fleet-derive: error: one line, no value\n"

    def test_the_endpoint_comes_from_the_config_file_when_the_environment_is_silent(self, monkeypatch, capsys, tmp_path):
        stub = StubTransport({"wg": STUB_WG})
        seen = {}
        def transport(endpoint, **kwargs):
            seen["endpoint"] = endpoint
            return stub
        monkeypatch.setattr(cmd_fleet_derive, "SshKmsTransport", transport)
        monkeypatch.delenv(kms.ENV_SSH_TARGET, raising=False)
        monkeypatch.delenv(kms.ENV_IDENTITY, raising=False)
        key = tmp_path / "id_example"
        key.write_text("stand-in\n")
        config = tmp_path / "config.toml"
        config.write_text(f'[kms]\nssh_target = "kms@192.0.2.10"\nidentity = "{key}"\n')
        monkeypatch.setenv("CONWRT_CONFIG", str(config))

        assert cmd_fleet_derive.cmd_fleet_derive(_args()) == 0
        assert seen["endpoint"] == kms.KmsEndpoint("kms@192.0.2.10", str(key))

    def test_a_config_file_that_cannot_be_read_is_one_line(self, monkeypatch, capsys, tmp_path):
        self._no_transport(monkeypatch)
        config = tmp_path / "config.toml"
        config.write_text('[kms]\nssh_target = "unterminated\n')
        monkeypatch.setenv("CONWRT_CONFIG", str(config))
        assert cmd_fleet_derive.cmd_fleet_derive(_args()) == 2
        err = capsys.readouterr().err
        assert err.startswith("fleet-derive: error: config.toml could not be read: ") and err.count("\n") == 1

    def test_a_non_positive_timeout_is_a_usage_error(self, monkeypatch, capsys):
        self._no_transport(monkeypatch)
        assert cmd_fleet_derive.cmd_fleet_derive(_args(timeout=0)) == 2
        assert "must be positive" in capsys.readouterr().err
        assert cmd_fleet_derive.cmd_fleet_derive(_args(connect_timeout=-1)) == 2
        assert "must be positive" in capsys.readouterr().err

    @pytest.mark.parametrize("timeout", [float("nan"), float("inf"), float("-inf"), -1.5])
    def test_a_timeout_that_is_no_finite_positive_number_is_a_usage_error(self, monkeypatch, capsys, timeout):
        # `nan <= 0` is false, so a NaN once passed the check and became
        # subprocess's deadline — one that never expires.
        self._no_transport(monkeypatch)
        assert cmd_fleet_derive.cmd_fleet_derive(_args(timeout=timeout)) == 2
        err = capsys.readouterr().err
        assert err.startswith("fleet-derive: error: ") and "must be positive" in err and err.count("\n") == 1


@NO_DIAL
class TestOut:
    def _run(self, tmp_path, monkeypatch, **overrides):
        stub = StubTransport({"wg": STUB_WG})
        _stub_the_service(monkeypatch, stub)
        return cmd_fleet_derive.cmd_fleet_derive(_args(**overrides))

    def test_out_is_a_new_file_created_0600(self, tmp_path, monkeypatch, capsys):
        target = tmp_path / "answer.json"
        assert self._run(tmp_path, monkeypatch, out=str(target)) == 0
        out, err = capsys.readouterr()
        assert out == "" and err == ""
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
        assert json.loads(target.read_text())["values"]["wg"]["value"] == STUB_WG

    def test_out_refuses_a_file_that_exists_and_touches_nothing(self, tmp_path, monkeypatch, capsys):
        target = tmp_path / "answer.json"
        target.write_text("the operator's own file\n")
        before = target.stat().st_mtime_ns
        assert self._run(tmp_path, monkeypatch, out=str(target)) == 1
        out, err = capsys.readouterr()
        assert out == "" and "never overwritten" in err and STUB_WG not in err
        assert target.read_text() == "the operator's own file\n" and target.stat().st_mtime_ns == before

    @pytest.mark.parametrize("shape", ["file", "directory", "symlink", "dangling symlink", "symlink to a directory"])
    def test_a_taken_out_name_is_refused_before_the_service_is_asked(self, tmp_path, monkeypatch, capsys, shape):
        # A derivation is audited at the service; one whose answer cannot
        # be written is a needless one — so the name is looked at first,
        # and the transport is never built.
        def forbidden(*args, **kwargs):
            raise AssertionError("a transport was built although --out cannot be written")

        monkeypatch.setattr(cmd_fleet_derive, "SshKmsTransport", forbidden)
        monkeypatch.setattr(cmd_fleet_derive, "_endpoint", forbidden)
        target = tmp_path / "answer.json"
        if shape == "file":
            target.write_text("the operator's own file\n")
        elif shape == "directory":
            target.mkdir()
        elif shape == "symlink":
            (tmp_path / "elsewhere").write_text("something else\n")
            target.symlink_to(tmp_path / "elsewhere")
        elif shape == "dangling symlink":
            target.symlink_to(tmp_path / "not-there")
        elif shape == "symlink to a directory":
            (tmp_path / "adir").mkdir()
            target.symlink_to(tmp_path / "adir")

        assert cmd_fleet_derive.cmd_fleet_derive(_args(out=str(target))) == 1

        out, err = capsys.readouterr()
        assert out == "" and err.startswith(f"fleet-derive: error: --out {target}: ") and err.count("\n") == 1
        assert ("it is a directory" in err) == (shape == "directory")
        assert target.is_dir() == (shape in ("directory", "symlink to a directory")) and target.is_symlink() == (
            shape in ("symlink", "dangling symlink", "symlink to a directory"))

    def test_a_missing_directory_is_refused_before_the_service_is_asked(self, tmp_path, monkeypatch, capsys):
        stub = StubTransport({"wg": STUB_WG})
        _stub_the_service(monkeypatch, stub)
        assert self._run(tmp_path, monkeypatch, out=str(tmp_path / "nowhere" / "answer.json")) == 1
        err = capsys.readouterr().err
        assert err.startswith("fleet-derive: error: --out ") and "is not there" in err and err.count("\n") == 1
        assert stub.requests == []

    def test_out_is_not_widened_by_a_loose_umask(self, tmp_path, monkeypatch, capsys):
        old = os.umask(0)
        try:
            target = tmp_path / "answer.json"
            assert self._run(tmp_path, monkeypatch, out=str(target)) == 0
        finally:
            os.umask(old)
        capsys.readouterr()
        assert stat.S_IMODE(target.stat().st_mode) == 0o600

    def test_out_in_a_directory_that_is_not_there_is_one_line(self, tmp_path, monkeypatch, capsys):
        assert self._run(tmp_path, monkeypatch, out=str(tmp_path / "nowhere" / "answer.json")) == 1
        err = capsys.readouterr().err
        assert err.startswith("fleet-derive: error: --out ") and err.count("\n") == 1


@NO_DIAL
class TestTheCommandIsRegistered:
    def test_parser_and_dispatch(self, monkeypatch, capsys):
        import conwrt
        args = conwrt._build_parser().parse_args(["fleet-derive", "--id", ID, "--purpose", "wg", "--check"])
        assert args.command == "fleet-derive" and args.func is cmd_fleet_derive.cmd_fleet_derive
        assert (args.id, args.purposes, args.derivation, args.public_only, args.check) == (ID, ["wg"], "bip85", False, True)
        monkeypatch.delenv(kms.ENV_SSH_TARGET, raising=False)
        monkeypatch.delenv(kms.ENV_IDENTITY, raising=False)
        monkeypatch.setattr(sys, "argv", ["conwrt", "fleet-derive", "--id", ID, "--purpose", "wg", "--check"])
        assert conwrt.main() == 0
        # `fleet-derive` is a command of its own — not read as a flash of one.
        # (The request is stdout's first line; its note follows.)
        assert json.loads(capsys.readouterr().out.splitlines()[0])["purposes"] == ["wg"]

    def test_dry_run_spells_check(self):
        import conwrt
        args = conwrt._build_parser().parse_args(["fleet-derive", "--id", ID, "--purpose", "wg", "--dry-run"])
        assert args.check is True

    def test_the_only_derivation_is_bip85_and_the_flag_is_there_for_the_next(self, capsys):
        import conwrt
        with pytest.raises(SystemExit) as exc:
            conwrt._build_parser().parse_args(["fleet-derive", "--id", ID, "--purpose", "wg", "--derivation", "hkdf"])
        assert exc.value.code == 2
        assert "invalid choice: 'hkdf'" in capsys.readouterr().err
        assert cmd_fleet_derive.DERIVATIONS == ("bip85",)

    def test_help_says_what_is_not_resolved_here(self, capsys):
        import conwrt
        with pytest.raises(SystemExit) as exc:
            conwrt._build_parser().parse_args(["fleet-derive", "--help"])
        assert exc.value.code == 0
        text = capsys.readouterr().out
        assert "Rust apply paths" in text and "do not resolve" in text
        assert "secret://kms/<id>/<purpose>" in text
        assert kms.ENV_SSH_TARGET in text and kms.ENV_IDENTITY in text
        for purpose in kms.FIXED_PURPOSES:
            assert purpose in text

    def test_cli_builds_without_the_host_only_modules(self, monkeypatch, capsys):
        # The router ipk strips conwrt/kms.py and conwrt/cmd_fleet_derive.py
        # (scripts/build_ipk.sh); the parser must still build there.
        import conwrt
        from conwrt.cli import _build_parser
        monkeypatch.setitem(sys.modules, "conwrt.kms", None)
        monkeypatch.setitem(sys.modules, "conwrt.cmd_fleet_derive", None)
        parser = _build_parser()
        assert parser.parse_args(["list"]).command == "list"
        with pytest.raises(SystemExit) as exc:
            parser.parse_args(["fleet-derive", "--id", ID])
        assert exc.value.code == 2
        assert "fleet-derive" in capsys.readouterr().err

    def test_the_ipk_strips_the_client_and_its_command(self):
        # Read as text: the strip list of scripts/build_ipk.sh and the test
        # that checks it name both modules.
        stripped = {"conwrt/" + name for name in
                    re.findall(r'conwrt/([a-z_]+\.py)"', (ROOT / "scripts" / "build_ipk.sh").read_text())}
        assert {"conwrt/kms.py", "conwrt/cmd_fleet_derive.py"} <= stripped
        guarded = re.search(r'HOST_ONLY_CONWRT_MODULES = frozenset\(\{([^}]*)\}\)',
                            (ROOT / "tests" / "test_build_ipk.py").read_text())
        assert guarded, "HOST_ONLY_CONWRT_MODULES not found"
        assert {'"kms.py"', '"cmd_fleet_derive.py"'} <= set(guarded.group(1).split(", "))
