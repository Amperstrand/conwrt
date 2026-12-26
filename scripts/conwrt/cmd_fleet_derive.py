#!/usr/bin/env python3
"""conwrt fleet-derive — ask the fleet key service for a device's keys.

The service (Amperstrand/BIP85KMS, scheme ``conwrt-bip85-v1``) derives any
device's key from its master mnemonic, the device's identifier and a
purpose, and stores nothing. This command is its client on the command
line; the library is ``conwrt/kms.py``.

    conwrt fleet-derive --id mac:020000000001 --purpose wg
    conwrt fleet-derive --id mac:020000000001 --purpose root_pw --purpose wg_psk
    conwrt fleet-derive --id mac:020000000001 --purpose wg --public-only
    conwrt fleet-derive --id mac:020000000001 --purpose root_pw --out root-pw.json
    conwrt fleet-derive --id mac:020000000001 --purpose wg --check

The endpoint is configuration, never a default and never a flag:
``CONWRT_KMS_SSH_TARGET`` (``user@host``) and ``CONWRT_KMS_IDENTITY`` (the
private key the service accepts), or ``[kms] ssh_target`` / ``identity`` in
config.toml — the environment wins. Without both the command exits 2 and
names them.

What comes back is the service's response, on stdout — or in ``--out``, a
new file created 0600, refused before the service is asked when its name
is taken (a file, a symbolic link, a directory). A value is written
nowhere else: not to stderr, not to a log. ``--check`` prints the request
and sends nothing, and reads no endpoint; its one note goes to stdout as
well — stderr carries errors only.

Exit codes: 0 served; 1 the service refused, could not be reached, or the
output file exists; 2 usage — a bad identifier or purpose, the endpoint not
configured, a timeout that is not a positive finite number, a flag that
does not combine. Every error is one line.

Not in this command: the Rust apply paths (``conwrt profile apply
--execute``, ``conwrt apply``) do not resolve a ``secret://kms/…``
reference. Their planner accepts the shape and their run refuses it by
name; the Python applier behind ``conwrt configure`` is the path that
resolves one.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from conwrt import kms  # noqa: E402

#: What ``--derivation`` may name. Today one: the service's scheme
#: ``conwrt-bip85-v1``. The flag exists so another derivation can be added
#: without a breaking change.
DERIVATIONS = ("bip85",)

_NAME = "fleet-derive"

#: Looked up through the module, so a test hands the command a transport
#: that answers without ssh (no test reaches a service).
SshKmsTransport = kms.SshKmsTransport


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        _NAME,
        help="Ask the fleet key service for a device's keys (nothing derived is logged)",
        description="Ask the fleet key service (Amperstrand/BIP85KMS) for a device's keys. "
                    "The response is printed, or written to --out (a new file, 0600); a value "
                    "is written nowhere else.",
        epilog="The endpoint is configuration: CONWRT_KMS_SSH_TARGET (user@host) and "
               "CONWRT_KMS_IDENTITY (the private key the service accepts), or [kms] ssh_target "
               "/ identity in config.toml — the environment wins. The Rust apply paths "
               "(`conwrt profile apply --execute`, `conwrt apply`) do not resolve a "
               "secret://kms/<id>/<purpose> reference: only the Python applier behind "
               "`conwrt configure` does.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--id", required=True, metavar="ID",
                   help="the device's identifier, used as given: mac:<12 lowercase hex>, "
                        "optionally followed by the collision suffix #n")
    p.add_argument("--purpose", dest="purposes", action="append", required=True, metavar="PURPOSE",
                   help="repeatable: " + ", ".join(kms.FIXED_PURPOSES) + ", or wifi:<net> "
                        "(<net> = [a-z0-9_-]{1,16})")
    p.add_argument("--derivation", choices=DERIVATIONS, default="bip85",
                   help="the derivation the service applies (default: bip85, the only one today — "
                        "scheme " + kms.SCHEME + ")")
    p.add_argument("--public-only", action="store_true",
                   help="ask for public halves only: the response carries no value")
    p.add_argument("--out", default=None, metavar="PATH",
                   help="write the response to PATH — a new file, created 0600; an existing file "
                        "is refused, never overwritten (default: stdout)")
    p.add_argument("--check", "--dry-run", dest="check", action="store_true",
                   help="print the request exactly as it would be sent, and send nothing "
                        "(no endpoint is read)")
    p.add_argument("--connect-timeout", type=int, default=kms.DEFAULT_CONNECT_TIMEOUT, metavar="SECONDS",
                   help=f"ssh's connect timeout (default: {kms.DEFAULT_CONNECT_TIMEOUT})")
    p.add_argument("--timeout", type=float, default=kms.DEFAULT_TIMEOUT, metavar="SECONDS",
                   help=f"the whole round trip's bound (default: {kms.DEFAULT_TIMEOUT})")
    p.set_defaults(func=cmd_fleet_derive)


def _endpoint() -> kms.KmsEndpoint:
    """The configured endpoint. Both settings in the environment is enough —
    the config file is then not read; otherwise its ``[kms]`` section fills
    what the environment does not name."""
    env = os.environ
    if env.get(kms.ENV_SSH_TARGET, "").strip() and env.get(kms.ENV_IDENTITY, "").strip():
        return kms.load_endpoint()
    from config import load_kms_config
    try:
        section = load_kms_config()
    except (OSError, ValueError, TypeError) as exc:
        raise kms.KmsUsageError(f"config.toml could not be read: {exc}") from None
    return kms.load_endpoint(section)


def _out_refusal(path: Path) -> str:
    """Why *path* cannot hold the response — one line, or ``""`` when it
    can. Looked at before the service is asked (a derivation is audited
    there, and one whose answer cannot be written is a needless one) and
    again when the file is made."""
    if os.path.lexists(path):
        # lexists: a dangling symbolic link is a name that is taken too.
        if path.is_dir() and not os.path.islink(path):
            return "it is a directory"
        return "the file exists; it is never overwritten"
    if not path.parent.is_dir():
        return "the directory it would sit in is not there"
    return ""


def _say_out_refusal(path: Path, why: str) -> int:
    print(f"{_NAME}: error: --out {path}: {why}", file=sys.stderr)
    return 1


def _write_response(response: dict, out: str) -> int:
    """The response into a new file, 0600; an existing one is never touched."""
    path = Path(out).expanduser()
    why = _out_refusal(path)
    if why:
        return _say_out_refusal(path, why)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        # A name that was taken between the look and the create.
        return _say_out_refusal(path, "the file exists; it is never overwritten")
    except OSError as exc:
        print(f"{_NAME}: error: --out {path}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(response, indent=2) + "\n")
    except OSError as exc:
        # Not a truncated file of secrets: what could not be written whole
        # is removed.
        try:
            path.unlink()
        except OSError:
            pass
        print(f"{_NAME}: error: --out {path}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    return 0


def cmd_fleet_derive(args: argparse.Namespace) -> int:
    try:
        request = kms.build_request(args.id, args.purposes, args.public_only)
    except kms.KmsUsageError as exc:
        print(f"{_NAME}: error: {exc}", file=sys.stderr)
        return 2
    if args.check:
        if args.out:
            print(f"{_NAME}: error: --check sends nothing, so --out has nothing to hold; "
                  "the request is printed", file=sys.stderr)
            return 2
        # Exactly the bytes ssh would be given, as one line — then the note
        # that it was only printed, on stdout too: stderr carries errors.
        sys.stdout.write(kms.serialize_request(request).decode("utf-8") + "\n")
        sys.stdout.write(f"{_NAME}: check only — nothing was sent and no endpoint was read\n")
        return 0
    try:
        if not (args.timeout > 0) or math.isinf(args.timeout) or args.connect_timeout <= 0:
            # `not (x > 0)`, not `x <= 0`: a NaN fails the first and passes
            # the second — and is a deadline that never expires.
            raise kms.KmsUsageError("--timeout and --connect-timeout must be positive seconds")
        out_path = Path(args.out).expanduser() if args.out else None
        if out_path is not None:
            why = _out_refusal(out_path)
            if why:
                return _say_out_refusal(out_path, why)
        transport = SshKmsTransport(
            _endpoint(), connect_timeout=args.connect_timeout, timeout=args.timeout,
        )
        response = transport.request(request)
    except kms.KmsError as exc:
        print(f"{_NAME}: error: {exc}", file=sys.stderr)
        return 2 if isinstance(exc, kms.KmsUsageError) else 1
    if args.out:
        return _write_response(response, args.out)
    sys.stdout.write(json.dumps(response, indent=2) + "\n")
    return 0
