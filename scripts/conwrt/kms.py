"""The client of the fleet key service (Amperstrand/BIP85KMS, ``conwrt-bip85-v1``).

The service derives any device's key from one master mnemonic, the device's
identifier and a purpose, and stores nothing: ``purpose + identifier ->
key``. conwrt asks it over ssh — the service is a forced command behind
sshd, there is no port — and this module is the whole client:

* :func:`build_request` / :func:`parse_reference` — the request, validated
  here exactly as the service validates it, so a bad one is refused before
  anything is sent;
* :class:`SshKmsTransport` — one round trip: the request as JSON on ssh's
  stdin, the response as JSON from its stdout. Its ``runner`` is the seam a
  test replaces; no test reaches a service;
* :class:`ReferenceResolver` — what the Python applier behind ``conwrt
  configure`` is given (``profile.apply.apply_plan(resolve_secret=...)``): it
  replaces each ``secret://kms/<id>/<purpose>`` reference in a script with the
  key it names, once per distinct reference. The applier asks it for every
  reference of a plan BEFORE anything is sent to the unit — after
  :meth:`~ReferenceResolver.check` has read the endpoint, dialling nothing —
  so a run that cannot resolve one touches nothing.

Nothing derived is ever written anywhere by this module: no log, no stderr,
no file. A refusal or a failure is a :class:`KmsError` — one type, one line,
naming the rule or the failure and never a value — so no caller needs a
traceback to say what went wrong.

The endpoint is configuration, never a default: ``CONWRT_KMS_SSH_TARGET``
(``user@host``) and ``CONWRT_KMS_IDENTITY`` (the private key the service
accepts), or the ``[kms]`` section of config.toml; the environment wins.
Without both, :func:`load_endpoint` raises a usage error that names them.

This module is host-only: ``scripts/build_ipk.sh`` strips it from the router
ipk, and the applier runs without it there.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from profile.apply import SecretResolution
from profile.plan import (
    KMS_ID_PATTERN,
    KMS_PURPOSE_PATTERN,
    KMS_REFERENCE_IN_TEXT_RE,
    KMS_REFERENCE_PREFIX,
    KMS_REFERENCE_RE,
    kms_references,
)

#: The scheme of every request and response — the service refuses another.
SCHEME = "conwrt-bip85-v1"

#: The service's limits, refused here first so nothing is sent that it would refuse.
MAX_REQUEST_BYTES = 4096
MAX_PURPOSES = 32

ENV_SSH_TARGET = "CONWRT_KMS_SSH_TARGET"
ENV_IDENTITY = "CONWRT_KMS_IDENTITY"

#: What the client asks ssh to run. The service ignores it — a forced
#: command runs instead — but ssh needs a command to open no shell.
REMOTE_COMMAND = "bip85kms"

DEFAULT_CONNECT_TIMEOUT = 10
DEFAULT_TIMEOUT = 30

#: The purposes that need no parameter. ``wifi:<net>`` is the family beside
#: them; ``KMS_PURPOSE_PATTERN`` (profile/plan.py) is the grammar of both.
FIXED_PURPOSES = (
    "root_pw",
    "ssh_hostkey",
    "wg",
    "wg_psk",
    "nostr",
    "provision_key",
    "age",
)

_ID_RE = re.compile(KMS_ID_PATTERN)
_PURPOSE_RE = re.compile(KMS_PURPOSE_PATTERN)
# `user@host`: the host is a name, an address or an ssh alias; no whitespace
# anywhere, so the target is one word to ssh.
_SSH_TARGET_RE = re.compile(r"[A-Za-z0-9._-]+@[A-Za-z0-9._:\[\]-]+")
# What may be written into a script in place of a reference: one line, no
# quote, no backslash, no shell metacharacter, no colon — so the value can
# close no string and start no command, wherever the builder put the
# reference. Every purpose but ``ssh_hostkey`` (an OpenSSH key file, several
# lines) is one of these today.
_INLINE_SAFE_RE = re.compile(r"[A-Za-z0-9+/=._@-]{1,512}")
# How the service begins the one line it writes on a refusal.
_SERVICE_ERROR_PREFIX = "bip85kms: error: "
# How it begins the audit line it writes to stderr on every request,
# success included, when no audit file is configured.
_SERVICE_AUDIT_PREFIX = "bip85kms-fleet-audit"

_REFERENCE_RULE = (
    f"{KMS_REFERENCE_PREFIX}<id>/<purpose>, with <id> = mac:<12 lowercase hex> optionally "
    "followed by #n, and <purpose> one of " + ", ".join(FIXED_PURPOSES) + ", wifi:<net>"
)


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class KmsError(Exception):
    """Everything this client refuses or cannot do: one type for every
    caller. The message is one line that names the rule or the failure and
    carries no value — the command line prints it and exits, the applier
    logs it, and neither needs a traceback."""


class KmsUsageError(KmsError):
    """The request or the configuration is wrong; nothing was sent."""


class KmsRefused(KmsError):
    """The service refused the request; the message carries its one-line
    reason, which names the rule broken and never the request."""


class KmsUnreachable(KmsError):
    """ssh could not carry the request to the service or bring its answer
    back, or the answer is not the response the scheme defines."""


# ---------------------------------------------------------------------------
# The request
# ---------------------------------------------------------------------------


def validate_id(device_id: str) -> str:
    """The identifier as the service accepts it, or a usage error."""
    if not isinstance(device_id, str) or _ID_RE.fullmatch(device_id) is None:
        raise KmsUsageError(
            "--id must be an identifier the key service accepts: mac:<12 lowercase hex>, "
            "optionally followed by the collision suffix #n (n >= 1)"
        )
    return device_id


def validate_purpose(purpose: str) -> str:
    """The purpose as the service accepts it, or a usage error."""
    if not isinstance(purpose, str) or _PURPOSE_RE.fullmatch(purpose) is None:
        raise KmsUsageError(
            "--purpose must be one key service purpose: " + ", ".join(FIXED_PURPOSES)
            + ", or wifi:<net> with <net> = [a-z0-9_-]{1,16}"
        )
    return purpose


def build_request(device_id: str, purposes: Iterable[str], public_only: bool) -> dict[str, Any]:
    """The request object: exactly the four keys of the scheme, validated as
    the service validates them, in the order its documentation writes them."""
    validate_id(device_id)
    wanted = list(purposes)
    if not 1 <= len(wanted) <= MAX_PURPOSES:
        raise KmsUsageError(f"one request carries 1 to {MAX_PURPOSES} purposes; {len(wanted)} given")
    for purpose in wanted:
        validate_purpose(purpose)
    if len(set(wanted)) != len(wanted):
        raise KmsUsageError("--purpose repeats itself; a request names each purpose once")
    return {"scheme": SCHEME, "id": device_id, "purposes": wanted, "public_only": bool(public_only)}


def serialize_request(request: dict[str, Any]) -> bytes:
    """The request as the bytes that go to ssh's stdin: compact JSON, within
    the service's size limit."""
    body = json.dumps(request, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_REQUEST_BYTES:
        raise KmsUsageError(f"the request is {len(body)} bytes; the key service reads at most {MAX_REQUEST_BYTES}")
    return body


@dataclass(frozen=True)
class KmsKey:
    """One reference, split: the identifier and the purpose it names."""

    id: str
    purpose: str

    @property
    def uri(self) -> str:
        """The reference as it is written in a plan."""
        return f"{KMS_REFERENCE_PREFIX}{self.id}/{self.purpose}"


def parse_reference(reference: str) -> KmsKey:
    """The well-formed reference *reference*, or a usage error."""
    match = KMS_REFERENCE_RE.fullmatch(reference) if isinstance(reference, str) else None
    if match is None:
        raise KmsUsageError(f"a key service reference is {_REFERENCE_RULE}")
    return KmsKey(id=match["id"], purpose=match["purpose"])


# ---------------------------------------------------------------------------
# The endpoint
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class KmsEndpoint:
    """Where the service is and which key it accepts: the only two things a
    round trip needs."""

    #: ``user@host`` — the service account on the host that runs it.
    ssh_target: str
    #: Path of the private key the service's ``authorized_keys`` names.
    identity: str

    def ssh_argv(self, connect_timeout: int = DEFAULT_CONNECT_TIMEOUT) -> list[str]:
        """The exact ssh command line of one round trip.

        Pinned here, because the operator's ssh config must not decide
        them: a setting of theirs must not change what this connection
        proves. No prompt (``BatchMode``), no pty, no port forwarding
        (``ClearAllForwardings``), no agent or X11 forwarding and no key
        of ours loaded into the operator's agent (``ForwardAgent``,
        ``ForwardX11``, ``AddKeysToAgent`` — ``ClearAllForwardings``
        clears port forwards only), the host key checked against
        known_hosts (``StrictHostKeyChecking=yes``), and above all no
        multiplexing: a config with ``ControlMaster auto`` would ride a
        connection another key opened, and a key test on it proves nothing.
        A test holds this list against ``ssh -G`` under a config that
        sets every one of them the other way.

        What the config still decides, said here so no reader overclaims:

        * the given key is offered FIRST; ``IdentitiesOnly`` keeps the
          agent's keys out, not the ``IdentityFile`` entries the config
          names for that host. Those are offered after it — so if the
          given key is refused, a config key the service also accepts
          would authenticate instead, and the service's audit line names
          that key. Nothing client-side clears them short of ``-F
          /dev/null``, which would also drop the aliases a target may be
          written with.
        * ``PermitLocalCommand``/``LocalCommand``, ``VerifyHostKeyDNS`` and
          ``UpdateHostKeys``: the operator's own machine and known_hosts,
          not what this connection proves to the service.
        """
        return [
            "ssh",
            "-i", self.identity,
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
            "-o", f"ConnectTimeout={connect_timeout}",
            self.ssh_target,
            REMOTE_COMMAND,
        ]


def load_endpoint(kms_config: Any = None, environ: Mapping[str, str] | None = None) -> KmsEndpoint:
    """The endpoint from configuration only: the environment first, then
    *kms_config* (a ``config.KmsConfig`` — the ``[kms]`` section of
    config.toml), one setting at a time. A usage error names both settings
    when either is missing."""
    env = os.environ if environ is None else environ
    target = (env.get(ENV_SSH_TARGET, "") or getattr(kms_config, "ssh_target", "") or "").strip()
    identity = (env.get(ENV_IDENTITY, "") or getattr(kms_config, "identity", "") or "").strip()
    if not target or not identity:
        missing = [name for name, value in ((ENV_SSH_TARGET, target), (ENV_IDENTITY, identity)) if not value]
        raise KmsUsageError(
            "the key service's endpoint is not configured: set "
            + " and ".join(missing)
            + f" ({ENV_SSH_TARGET} = user@host of the service; {ENV_IDENTITY} = the private key it "
            "accepts), or [kms] ssh_target / identity in config.toml"
        )
    if _SSH_TARGET_RE.fullmatch(target) is None:
        raise KmsUsageError(f"{ENV_SSH_TARGET} must be user@host (no whitespace); it is not")
    identity = os.path.expanduser(identity)
    try:
        is_file = Path(identity).is_file()
    except OSError as exc:
        # A path the host will not even stat (a directory it may not
        # search, a name too long): still one usage error, never a traceback.
        raise KmsUsageError(
            f"{ENV_IDENTITY}: cannot be read: {exc.strerror or exc}"
        ) from None
    if not is_file:
        raise KmsUsageError(f"{ENV_IDENTITY}: no such file: {identity}")
    return KmsEndpoint(ssh_target=target, identity=identity)


# ---------------------------------------------------------------------------
# The transport
# ---------------------------------------------------------------------------


class KmsTransport(Protocol):
    """One round trip with the key service: the request object in, the
    response object out; a :class:`KmsError` for every other outcome."""

    def request(self, request: dict[str, Any]) -> dict[str, Any]: ...


#: The process seam: ``subprocess.run``'s shape, with bytes in and out.
Runner = Callable[..., subprocess.CompletedProcess[bytes]]


def _last_line(stream: bytes | str) -> str:
    """The last non-empty line of a stream, as text, cut to one short line."""
    if isinstance(stream, bytes):
        stream = stream.decode("utf-8", "replace")
    lines = [line.strip() for line in (stream or "").splitlines() if line.strip()]
    return lines[-1][:300] if lines else ""


def _reason_of(stream: bytes | str) -> str:
    """The service's reason in what it wrote to stderr: its last line
    without the error prefix — and ``""`` when that line is its audit
    line. The service writes the audit line first and its reason after
    it; if the reason is lost, the audit line is what is left, and it
    names the identifier, the purposes and key fingerprints — the
    operator's to read on the host, not this client's to repeat as a
    refusal."""
    line = _last_line(stream)
    if line.startswith(_SERVICE_AUDIT_PREFIX):
        return ""
    return line.removeprefix(_SERVICE_ERROR_PREFIX)


def parse_answer(returncode: int, stdout: bytes | str, stderr: bytes | str) -> dict[str, Any]:
    """The response object from what the round trip brought back, or the
    error that says what happened instead. What is kept of stderr is its
    last line — the service writes its reason there, after its audit line
    when that goes to the client — and never more; an audit line is never
    taken for the reason."""
    if returncode == 0:
        try:
            answer = json.loads(stdout)
        except (UnicodeDecodeError, ValueError):
            answer = None
        if (
            not isinstance(answer, dict)
            or answer.get("scheme") != SCHEME
            or not isinstance(answer.get("values"), dict)
        ):
            raise KmsUnreachable(
                "the key service answered, but not with a response of scheme " + SCHEME
            )
        return answer
    reason = _reason_of(stderr)
    if returncode == 1:
        raise KmsRefused(f"the key service refused the request: {reason or '(no reason given)'}")
    if returncode == 255:
        raise KmsUnreachable(
            "ssh could not reach the key service — the key is not accepted there, the host key "
            f"is not known, or the host does not answer ({reason or 'exit 255'})"
        )
    raise KmsUnreachable(
        f"the key service exited with status {returncode}: {reason or '(nothing on stderr)'}"
    )


@dataclass
class SshKmsTransport:
    """The transport: the request on ssh's stdin, the response from its
    stdout, over the exact command line of :meth:`KmsEndpoint.ssh_argv`.

    ``runner`` is the seam a test replaces (it receives the argv and the
    request bytes and returns what a process would); the default is
    ``subprocess.run``. Nothing of stderr is kept on success — it may hold
    the service's audit line, which is the operator's to read on the host.
    """

    endpoint: KmsEndpoint
    connect_timeout: int = DEFAULT_CONNECT_TIMEOUT
    timeout: float = DEFAULT_TIMEOUT
    runner: Runner | None = field(default=None)

    def request(self, request: dict[str, Any]) -> dict[str, Any]:
        body = serialize_request(request)
        argv = self.endpoint.ssh_argv(self.connect_timeout)
        runner = self.runner or subprocess.run
        try:
            done = runner(argv, input=body, capture_output=True, timeout=self.timeout, check=False)
        except subprocess.TimeoutExpired:
            raise KmsUnreachable(
                f"the key service did not answer within {self.timeout:g} s"
            ) from None
        except OSError as exc:
            raise KmsUnreachable(f"ssh could not be started: {exc.strerror or exc}") from None
        return parse_answer(done.returncode, done.stdout, done.stderr)


# ---------------------------------------------------------------------------
# Resolution: the one consumer path
# ---------------------------------------------------------------------------


def value_of(answer: dict[str, Any], purpose: str) -> str:
    """The value the response carries for *purpose*, checked to be something
    a script can hold: a non-empty string of plain characters on one line.
    Anything else — no value (a ``public_only`` answer), a key file of
    several lines — is refused here rather than spliced into a script."""
    entry = answer.get("values", {}).get(purpose)
    if not isinstance(entry, dict) or not isinstance(entry.get("value"), str):
        raise KmsUnreachable(f"the key service's answer carries no value for purpose {purpose}")
    value = entry["value"]
    if _INLINE_SAFE_RE.fullmatch(value) is None:
        raise KmsError(
            f"the {purpose} value is not one line of plain characters and cannot be written "
            "into a script; it needs a consumer that writes a file"
        )
    return value


@dataclass
class ReferenceResolver:
    """Resolves ``secret://kms/<id>/<purpose>`` references for ONE apply run.

    :meth:`resolve` is the one consumer path: the applier hands it each
    script a plan will send — all of them before the first write — and gets
    back that script with each reference replaced by the key it names.
    :meth:`check` is asked first: whether the endpoint is configured at
    all, read without a dial. Each distinct reference is asked of the
    service once per run; the values live in this object until
    :meth:`forget` and go nowhere else — not a log, not stderr, not a file.

    ``requests`` is what was asked, in order: request objects, which carry
    identifiers and purposes and never a value.
    """

    transport_factory: Callable[[], KmsTransport] | None = field(default=None)
    _transport: KmsTransport | None = field(default=None, repr=False)
    _values: dict[str, str] = field(default_factory=dict, repr=False)
    requests: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def for_config(
        cls, kms_config: Any = None, environ: Mapping[str, str] | None = None,
    ) -> ReferenceResolver:
        """The resolver of the configured endpoint (*kms_config*: a
        ``config.KmsConfig``, or nothing for the environment alone). Nothing
        is read or reached until a script with a reference is resolved."""
        return cls(transport_factory=lambda: SshKmsTransport(load_endpoint(kms_config, environ)))

    def forget(self) -> None:
        """Drop every value this run fetched."""
        self._values.clear()

    def check(self) -> str:
        """Whether a reference can be asked for in this run, seen from
        configuration alone: ``""``, or the one line that says why not.

        Reads the endpoint — the environment, ``[kms]``, whether the
        identity is a file — and dials nothing. The applier asks this
        before anything is sent, so a run that could not resolve a key
        touches no unit; as at :meth:`resolve`, no exception and no value
        crosses the boundary."""
        try:
            self._require_transport()
        except KmsError as exc:
            return str(exc)
        except Exception as exc:
            return f"the key service client failed: {type(exc).__name__}"
        return ""

    def _require_transport(self) -> KmsTransport:
        if self._transport is None:
            if self.transport_factory is None:
                raise KmsUsageError("no key service transport was given")
            self._transport = self.transport_factory()
        return self._transport

    def _fetch(self, reference: str) -> str:
        key = parse_reference(reference)
        transport = self._require_transport()
        request = build_request(key.id, [key.purpose], public_only=False)
        answer = transport.request(request)
        self.requests.append(request)
        return value_of(answer, key.purpose)

    def __call__(self, text: str) -> SecretResolution:
        return self.resolve(text)

    def resolve(self, text: str) -> SecretResolution:
        """*text* with every reference replaced by its value, and the values
        written into it; or, when any of it must not be sent, the reason on
        one line and *text* as it was."""
        try:
            references = kms_references(text)
            resolved = text
            for reference in references:
                if reference not in self._values:
                    self._values[reference] = self._fetch(reference)
            if references:
                resolved = KMS_REFERENCE_IN_TEXT_RE.sub(
                    lambda match: self._values[match.group(0)], text
                )
            if KMS_REFERENCE_PREFIX in resolved:
                # A `secret://kms/` the grammar does not know — none at all,
                # one left over, a builder having glued text to one: it is no
                # reference, and must not reach a unit as if it were a key.
                raise KmsError(
                    f"the script carries a \"{KMS_REFERENCE_PREFIX}\" text that is not a reference "
                    f"({_REFERENCE_RULE})"
                )
        except KmsError as exc:
            return SecretResolution(text, (), str(exc))
        except Exception as exc:
            # A failure of the transport that is not the client's own type.
            # The applier's boundary is crossed by no exception — and by no
            # word of what the transport said: its type names it.
            return SecretResolution(text, (), f"the key service client failed: {type(exc).__name__}")
        return SecretResolution(
            resolved,
            tuple(self._values[reference] for reference in references),
        )
