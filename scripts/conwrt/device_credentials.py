"""Random root-password issuance with a local-only recovery record.

Blank root passwords are the recovery primitive for never-adopted bench
units (rom-audit gate in bench_adopt.py) — but on any device that also
runs system-auth services (uhttpd/LuCI on :80/:443/:8080) a blank root
password is a remote-root hole. This module gives conwrt one policy:

- devices conwrt CONFIGURES get a blank-password audit; blanks are
  replaced with a random password (never removing an existing one)
- every issued password is appended to data/device-credentials.jsonl
  (gitignored via the data/* rule) keyed by the unit's most stable MAC
  (`mac_probe`) so it can be recovered
- flash/ASU builds with no --password get a random one baked in

Lockout safety: setting a password only ever ADDS an auth method —
installed SSH keys keep working, so a recorded password cannot lock
us out.

One audit for every conwrt path that ends with a configured device
(`configure`, `adopt`, the post-flash chain): :func:`ensure_root_password`. Eight properties of it
are load-bearing — six learned on the bench (2026-12-06, two mesh units
left with a blank root hash after `adopt` + a use-case apply), the other two
in the adversarial review of that fix (#1148):

- a successful dial PROVES NOTHING about the key. On a blank unit dropbear
  accepts a keyless `none` login, so every probe gets in — with a wrong key
  or none at all (OpenSSH even reports `using "none"` when the right key IS
  offered). Key access is therefore proven from the unit's authorized_keys
  against keys this host can use, never from a dial that worked; a blank
  password is replaced only then (2026-12-11, on the test VM).
- a key the unit HOLDS is not yet a way back in. The proof is a bare key
  line — nothing in front of it — of a type the client offers. A line that
  starts with an option is a restriction: `command=` runs one forced command
  instead of the shell, `from=` and an expiry refuse the login, `restrict`
  and `no-pty` cut the pty, and dropbear refuses the whole line for an
  option it does not know. An `ssh-dss` or `sk-*` key is one no stock client
  will offer. The audit used to skip a line's options to find the blob, and
  closed the blank door on a unit whose only copy of our key was restricted
  (#1148). One rule for the Python audit and the flow step, under a parity
  test.
- a FAILED probe is not a blank hash. "Blank" is only ever concluded from a
  probe that succeeded and answered; otherwise nothing is touched. (An
  unreadable shadow file must never end in `passwd root` overwriting a
  password that exists.)
- a failed dial is retried before the unit is called unreachable. A dropbear
  (re)start right before the audit is routine — the ssh-hardening use case
  ends with one — and on the test VM 4 of 5 `configure` runs met that
  restart window (2026-12-09);
- the new password travels over stdin, never in a command line (process
  lists, transport logs);
- an existing password is never replaced;
- the recovery record is written BEFORE the password is set — a password
  that exists nowhere but on the unit is a lockout;
- the unit is THE unit. Wherever a specimen's address is known — adopt's
  dossier MAC, flash's ``--expect-mac`` or router MAC, the ``CONWRT_EXPECT_MAC``
  variable for any rung — the hardware addresses are read over the key path
  before anything else, and a unit that does not carry that address is left
  exactly as it is (#1148: on a shared bench the management address can be
  another unit's, and it used to get the password and the recovery record).

The recovery record is local (gitignored). The bench's own secret store is
where an issued password has to be documented — the audit says so in its log
line, because conwrt cannot write that store itself.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import string
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

_CHARSET = string.ascii_letters + string.digits
_LENGTH = 16
_AUTHORIZED_KEYS_CMD = "cat /etc/dropbear/authorized_keys 2>/dev/null"
# Key types as they appear in an authorized_keys line (the token before the blob).
_KEY_TYPES = frozenset({
    "ssh-rsa", "ssh-dss", "ssh-ed25519", "ssh-xmss@openssh.com",
    "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
})
# The audit runs right after the use cases, and ssh-hardening ends by
# restarting dropbear: a dial refused in that window is retried, not read as
# "unreachable" (nor — before that — as a blank hash).
_PROBE_ATTEMPTS = 5
_PROBE_RETRY_DELAY = 2.0
# The start of a reference of any `secret://` scheme (held equal to
# `profile.plan.SECRET_SCHEME_PREFIX` by a test; this module takes no import
# from the plan layer). A reference names a key; it is not a password: the
# key service's is fleet identity v3, and nothing here resolves another's.
_SECRET_SCHEME_PREFIX = "secret://"


@dataclass
class PasswordAudit:
    """Outcome of :func:`ensure_root_password`.

    reached  — the device answered the hash probe at all (False: unreachable
               or /etc/shadow unreadable; nothing was changed)
    ok       — a root password exists on the unit afterwards. False for every
               refusal, correct or not (``reason`` and ``left_blank`` say
               which): callers must report it, never read it as success
    changed  — a password was set by this call
    left_blank — the unit is still blank because no key of this host is on
               it (the pre-adoption state; nothing was changed)
    not_the_specimen — the unit that answered is not proven to be the one this
               run may touch: it carries none of the expected hardware
               addresses, or they could not be read. Nothing was changed, and
               the unit may well be another one on a shared bench
    """

    ok: bool
    reached: bool = True
    changed: bool = False
    left_blank: bool = False
    not_the_specimen: bool = False
    reason: str = ""
    mac: str = ""
    record_path: Path | None = None


def generate(length: int = _LENGTH) -> str:
    return "".join(secrets.choice(_CHARSET) for _ in range(length))


def credentials_path() -> Path:
    return Path(os.environ.get("CONWRT_CREDENTIALS_FILE", "data/device-credentials.jsonl"))


def record(
    password: str,
    mac: str = "",
    model: str = "",
    ip: str = "",
    source: str = "",
    path: Path | None = None,
    evidence: str = "issued",
) -> Path:
    """Append one recovery record; ``evidence`` says on what basis it claims
    the password is the unit's.

    ``issued`` — conwrt chose this password and wrote this line right before
    setting it (the run's log says whether the read-back confirmed it);
    ``assumed`` — the run gave the unit that password by other means (it set
    it itself, or asked an image build to bake it) and found a password
    present: probably that one, not verified — that would need a password
    login. A run that merely WANTED a password on the unit records nothing
    for a unit that already has one.
    """
    target = path or credentials_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mac": mac,
        "model": model,
        "ip": ip,
        "source": source,
        "root_password": password,
        "evidence": evidence,
    }
    line = json.dumps(entry, sort_keys=True) + "\n"
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line.encode())
    finally:
        os.close(fd)
    mode = target.stat().st_mode & 0o777
    if mode & 0o077:
        target.chmod(0o600)
    return target


def blank_password_probe() -> str:
    """SSH command answering ``len=<n>`` for root's shadow field.

    ``len=0`` is a blank password. An unreadable shadow file or a missing
    root line prints NOTHING, which is a third state, not "blank" — parse it
    with :func:`shadow_len`.
    """
    return "awk -F: '$1==\"root\" {print \"len=\" length($2)}' /etc/shadow"


_SHADOW_LEN = re.compile(r"len=(\d+)\s*")


def shadow_len(probe_stdout: str) -> int | None:
    """Root's shadow-field length from a probe answer; None when it did not answer."""
    m = _SHADOW_LEN.fullmatch(probe_stdout)
    return int(m.group(1)) if m else None


def is_blank(shadow_field: str) -> bool:
    """True for an empty shadow FIELD (legacy helper; not a probe result)."""
    return shadow_field.strip() == ""


def set_password_cmd() -> str:
    """The remote command that reads the new password from stdin.

    The password itself never enters a command line.
    """
    return "passwd root"


def set_password_input(password: str) -> str:
    """What to feed :func:`set_password_cmd` over stdin: the password, twice."""
    return f"{password}\n{password}\n"


# The specimen gate. A rung that sets a password names the unit it may set it
# on; this is the one place the address is read (AGENTS.md: "Verify the
# SPECIMEN, Not Just the Model" — model identity is not enough on a bench with
# several identical units). Every hardware address the unit has, on one line
# each; read-only; POSIX sh (BusyBox ash).
_ADDRESSES_CMD = 'for i in /sys/class/net/*; do cat "$i/address" 2>/dev/null; done'
# The same name the flow step reads (flows/render.py — that module must not
# import this one): a caller that knows no specimen (configure) still gets the
# gate from the environment.
_EXPECT_MAC_ENV = "CONWRT_EXPECT_MAC"


def hardware_addresses_cmd() -> str:
    """SSH command printing every interface address of the unit, one per line."""
    return _ADDRESSES_CMD


def mac_digits(mac: str) -> str:
    """A MAC as its 12 lower-case hex digits, in whichever notation a dossier
    keeps it (``aa:bb:cc:00:11:22``, ``AA-BB-CC-00-11-22``, ``aabb.cc00.1122``);
    ``''`` for anything that is not a MAC address."""
    stripped = re.sub(r"[:.\-]", "", mac)
    return stripped.lower() if re.fullmatch(r"[0-9a-fA-F]{12}", stripped) else ""


def _default_runner(ip, command, key=None, **kwargs):
    from ssh_utils import run_ssh  # lazy: keeps this module free of conwrt imports
    return run_ssh(ip, command, key=key, **kwargs)


def _answered(resp) -> int | None:
    """Shadow-field length when the probe truly answered; None otherwise."""
    if resp.returncode != 0:
        return None
    return shadow_len(resp.stdout)


def _probe_root_hash(run, ip: str, ssh_key: str | None) -> tuple[int | None, str]:
    """Root's shadow-field length once a probe answers; ``(None, why)`` when none does."""
    why = "no attempt was made"
    for attempt in range(1, _PROBE_ATTEMPTS + 1):
        try:
            resp = run(ip, blank_password_probe(), key=ssh_key)
        except (subprocess.SubprocessError, OSError) as exc:
            why = f"{type(exc).__name__}: {exc}"
        else:
            length = _answered(resp)
            if length is not None:
                return length, ""
            why = f"rc {resp.returncode}"
            stderr = getattr(resp, "stderr", "") or ""
            stderr = "; ".join(line.strip() for line in stderr.splitlines()
                               if line.strip() and not line.startswith("Warning: Permanently added"))
            if "Permission denied" in stderr:
                why += ", no key of ours is accepted"
            elif stderr:
                why += f": {stderr[:160]}"
        if attempt < _PROBE_ATTEMPTS:
            time.sleep(_PROBE_RETRY_DELAY)
    return None, why


# One authorized_keys line as the daemons read it: optional comma-separated
# options (quoted values may hold spaces — and key-looking text), then the
# key type and its blob. What follows the blob is a comment, not a key.
_OPTION = r'!?[A-Za-z0-9-]+="(?:[^"\\]|\\.)*"|!?[A-Za-z0-9-]+=\S+|!?[A-Za-z0-9-]+'
_KEY_LINE = re.compile(
    r"^\s*(?:(?:%s)(?:,(?:%s))*[ \t]+)?(?P<type>%s)[ \t]+(?P<blob>[A-Za-z0-9+/=]+)"
    % (_OPTION, _OPTION, "|".join(sorted(_KEY_TYPES, key=len, reverse=True))))


def _public_key_blobs(text: str) -> set[str]:
    """``type base64`` of each key in an authorized_keys, agent or ssh-keygen answer.

    NOT the proof. This reads THROUGH a line's options to find the key, which
    is right for what this host holds (``ssh-keygen``, ``ssh-add`` and
    ``.pub`` files carry no options) and wrong for what the unit holds: a
    line with options is a restriction (#1148 — the proof is
    :func:`_way_back_in`). It stays the reader that names a key the unit
    merely holds, so a refusal can say "your key is on it, but behind
    options". A commented-out line is no key here either.
    """
    found: set[str] = set()
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        match = _KEY_LINE.match(line)
        if match:
            found.add(f"{match['type']} {match['blob']}")
    return found


# Key types that are a way back in from a stock OpenSSH client: ed25519, the
# three nistp curves, and RSA (an `ssh-rsa` key, signed as rsa-sha2-256/512).
# Never `ssh-dss`: no OpenSSH has offered DSA by default since 7.0, and 9.8
# dropped it. Never an `sk-*` FIDO key: a token and a touch are part of using
# one. (`ssh -Q key` lists both anyway — it shows what a build was compiled
# with, not what a login will send.) Checked against a real dropbear in
# tests/integration/test_root_password_options_vm.py; pinned to the flow
# step's awk by a parity test (tests/test_flows_tollgate_password.py).
_WAY_IN_KEY_TYPES = ("ssh-rsa", "ssh-ed25519", "ecdsa-sha2-nistp256",
                     "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521")
# A line that is a way back in — the grammar BOTH daemons read as a bare key
# (OpenSSH auth_check_authkey_line → sshkey_read; dropbear checkpubkey_line):
# optional blanks, the key type, ONE space, the base64 blob, then a space or
# the end of the line. Nothing in front of the type: an option there is a
# restriction — command= runs one forced command instead of the shell, from=
# and an expiry refuse the login, restrict and no-pty cut the pty, and
# dropbear refuses the whole line for an option it does not know. And nothing
# looser than dropbear reads: a tab or a second space after the type, a blob
# that runs into what follows it — OpenSSH would take those, dropbear would
# not, and OpenWrt ships dropbear.
_WAY_IN_LINE = re.compile(
    r"[ \t]*(%s) ([A-Za-z0-9+/=]+)(?: |$)" % "|".join(_WAY_IN_KEY_TYPES))


def _way_back_in(text: str) -> set[str]:
    """``type base64`` of each line of an authorized_keys that is a way back in.

    :func:`_WAY_IN_LINE`, one key per line. The line ends at a newline, or at
    the CR of a CRLF file (dropbear ends it there; OpenSSH's base64 decoder
    skips the CR) — a CR anywhere else stays in the line and spoils the blob,
    as it does for dropbear.
    """
    found: set[str] = set()
    for line in text.split("\n"):
        if line.endswith("\r"):
            line = line[:-1]
        match = _WAY_IN_LINE.match(line)
        if match:
            found.add(f"{match[1]} {match[2]}")
    return found


def _usable_public_keys(private_path: str) -> set[str]:
    """Blobs of a private key file this host can use WITHOUT a prompt.

    ``ssh-keygen -y`` under the empty passphrase: an encrypted key that is
    not in the agent fails here — and then it is not a way back in either.
    """
    path = os.path.expanduser(private_path or "")
    if not os.path.isfile(path):
        return set()
    try:
        shown = subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", path],
                               capture_output=True, text=True, timeout=10, check=False)
    except (subprocess.SubprocessError, OSError):
        return set()
    return _public_key_blobs(shown.stdout) if shown.returncode == 0 else set()


def _shown(*argv: str) -> str:
    """stdout of a local command that must not prompt; "" when it fails."""
    try:
        done = subprocess.run(list(argv), capture_output=True, text=True,
                              timeout=10, check=False, stdin=subprocess.DEVNULL)
    except (subprocess.SubprocessError, OSError):
        return ""
    return done.stdout if done.returncode == 0 else ""


def _pub_half(identity: str) -> str:
    """Text of an identity file's ``.pub`` side ("" when there is none)."""
    pub = os.path.expanduser(identity or "")
    if not pub.endswith(".pub"):
        pub += ".pub"
    try:
        with open(pub, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def _offered_keys(ip: str, ssh_key: str | None) -> set[str]:
    """Every key this host can use for root@ip, of any type (see
    :func:`offered_public_keys`, which keeps the ones that are a way back in)."""
    keys: set[str] = set()
    private = ""
    if ssh_key:
        private = ssh_key[:-4] if ssh_key.endswith(".pub") else ssh_key
        keys |= _usable_public_keys(private)
    agent: set[str] = set()
    identities: list[str] = []
    use_agent = bool(os.environ.get("SSH_AUTH_SOCK"))
    identities_only = False
    # `-i` is passed along so the dial key is one of the identity files named
    for line in _shown("ssh", "-G", *(["-i", private] if private else []),
                       f"root@{ip}").splitlines():
        name, _, value = line.partition(" ")
        if name == "identityfile" and value:
            identities.append(value)
        elif name == "identityagent" and value == "none":
            use_agent = False
        elif name == "identitiesonly" and value == "yes":
            identities_only = True
    if use_agent:
        agent = _public_key_blobs(_shown("ssh-add", "-L"))
    if identities_only:
        configured: set[str] = set()
        for identity in identities:
            configured |= _public_key_blobs(_pub_half(identity))
        agent &= configured
    keys |= agent
    for identity in identities:
        keys |= _usable_public_keys(identity)
    return keys


def offered_public_keys(ip: str, ssh_key: str | None) -> set[str]:
    """Public keys this host can prove it can use for root@ip — as a way back in.

    Everything ``ssh`` would really offer for that login, and nothing else:

    - ``ssh_key`` — the key conwrt dials with (``-i``). A ``.pub`` path names
      the key just the same, so its private half is read instead.
    - the identity files the client configuration names (``ssh -G``);
    - the agent's keys — unless the client is told not to use the agent, and,
      under ``IdentitiesOnly yes``, only those that ARE configured identities.

    A key counts only when it is usable WITHOUT a prompt (``ssh-keygen -y``
    succeeds) or sits decrypted in the agent: an encrypted key that is
    nowhere loaded is no way back in. And only of a type the client offers
    (:data:`_WAY_IN_KEY_TYPES`): the unit's line for an `ssh-dss` key would
    have to match one the client never sends.
    """
    return {key for key in _offered_keys(ip, ssh_key)
            if key.partition(" ")[0] in _WAY_IN_KEY_TYPES}


def _key_proof(run, ip: str, ssh_key: str | None) -> tuple[set[str], set[str]]:
    """``(way back in, merely there)``: our keys the unit holds as bare key
    lines, and — when it holds none that way — our keys it holds at all
    (behind options, or of a type this client will not offer), so that a
    refusal can name the key the operator sees on the unit.

    The file's ownership and permissions are deliberately NOT part of this:
    on the test VM (dropbear, OpenWrt 25.12.5) a key in a world-writable
    authorized_keys still logs in, so reading them would only refuse units
    that are perfectly reachable.
    """
    resp = run(ip, _AUTHORIZED_KEYS_CMD, key=ssh_key)
    if resp.returncode != 0:
        return set(), set()
    offered = offered_public_keys(ip, ssh_key)
    proven = _way_back_in(resp.stdout) & offered
    if proven:
        return proven, set()
    # The types the client will not offer are not in `offered` — they are
    # still ours, and the unit may hold nothing else of this host's.
    return set(), _public_key_blobs(resp.stdout) & (offered | _offered_keys(ip, ssh_key))


def ensure_root_password(
    ip: str,
    ssh_key: str | None,
    provided: str | None = None,
    model_id: str = "",
    source: str = "configure",
    log_fn=None,
    runner=None,
    hint: str = "",
    expect_mac: str = "",
    delivered: bool = True,
    replace: bool = False,
) -> PasswordAudit:
    """No managed device left with a blank root password.

    A blank root password is the bench recovery primitive, but with
    system-auth services (uhttpd/LuCI, a mesh gate) listening it is a
    remote-root hole on any shared interface. Setting a password only ADDS
    an auth method, so it cannot lock out a key that works — and that is
    proven first, from authorized_keys, not assumed from a dial that got in
    (see the module docstring: on a blank unit every dial gets in). A unit
    with no key of this host on it is left untouched (the bench pre-adoption
    state whose only door IS the blank password).

    ``runner`` defaults to ``ssh_utils.run_ssh``; it must accept
    ``key=`` and ``input=`` and return an object with ``returncode`` and
    ``stdout``. Every issued password is appended to the credentials file
    keyed by the unit's most stable MAC — and written there BEFORE it is set:
    a password that exists only on the unit is a lockout. ``hint`` replaces
    the closing advice of the no-key refusal (``adopt`` has a better one).

    ``provided`` is the password this run wants on the unit: set if the unit
    is blank. ``delivered`` says whether this run also gave it to the unit by
    other means — an image build asked to bake it — so that a password the
    unit already HAS is probably that one, and is recorded as assumed. A run
    that only wanted it there (a prebuilt image plus ``--password``) records
    nothing for a unit that came up with a password of its own: that one is
    not this password, and saying so in the recovery record is how a lockout
    gets written down (#1148).

    A password that exists is never replaced — unless the run was given one
    and says so with ``replace`` (an operator's explicit ``--password``). That
    needs a proven key like any other set, and the record is written first.

    ``expect_mac`` is the specimen: a hardware address of THE unit this run
    may set a password on. When one is known — given here, else in the
    ``CONWRT_EXPECT_MAC`` environment — the unit's addresses are read over
    the key path right after the probe answered, before the key proof, the
    record or ``passwd``; a unit that carries none of it, or whose addresses
    cannot be read, is refused whole (``not_the_specimen``). The dossier's
    notation does not matter (:func:`mac_digits`); any of the unit's
    interfaces may carry the address. Without an expected address nothing is
    read: the rung cannot tell units apart it was never told apart.
    """
    say = log_fn or (lambda _msg: None)
    run = runner or _default_runner

    def refused(reason: str, ok: bool = False, reached: bool = True,
                left_blank: bool = False, stranger: bool = False) -> PasswordAudit:
        say(f"  ⚠ {reason}")
        return PasswordAudit(ok=ok, reached=reached, reason=reason, left_blank=left_blank,
                             not_the_specimen=stranger)

    if provided and _SECRET_SCHEME_PREFIX in provided:
        # Before any dial: a `secret://kms/<id>/root_pw` reference is not a
        # password — nor is a reference of another scheme, which nothing
        # here resolves. The root password does not come from the key
        # service yet (fleet identity v3, where one setter records the value
        # first); set as given, the unit would carry the reference for its
        # password and the credentials file would record it.
        return refused("root password not changed: a secret://kms/<id>/<purpose> reference cannot be "
                       "the root password yet (fleet identity v3), nor can a value of any other "
                       "secret:// scheme; give the password itself, or none")

    def specimen() -> PasswordAudit | None:
        """The refusal when the unit that answered is not proven to be the
        specimen; None when it is, or when none was named."""
        named = expect_mac or os.environ.get(_EXPECT_MAC_ENV, "")
        if not named:
            return None
        want = mac_digits(named)
        if not want:
            return refused(f"root password not checked and not changed: {named!r} is not a MAC "
                           "address — the unit this run may set a password on could not be "
                           "named", stranger=True)
        try:
            resp = run(ip, hardware_addresses_cmd(), key=ssh_key)
        except (subprocess.SubprocessError, OSError) as exc:
            return refused(f"root password not checked and not changed: {ip} stopped answering "
                           f"while its hardware addresses were read ({type(exc).__name__}) — the "
                           f"specimen {named} could not be verified", stranger=True)
        shown = [token for token in resp.stdout.split() if mac_digits(token)]
        if resp.returncode != 0 or not shown:
            return refused(f"root password not checked and not changed: no hardware address "
                           f"readable on {ip} — the specimen {named} is not verified", stranger=True)
        if want not in {mac_digits(token) for token in shown}:
            return refused(f"root password not checked and not changed: specimen mismatch at {ip} — "
                           f"expected {named}, the unit carries {' '.join(shown)}: another unit "
                           "holds that address (AGENTS.md: verify the SPECIMEN) — wrong unit, STOP",
                           stranger=True)
        return None

    def stable_mac() -> str:
        """The unit's most stable MAC; '' (after saying why) when it may be random
        or could not be read — the record is then filed without a key."""
        try:
            resp = run(ip, mac_probe(), key=ssh_key)
        except (subprocess.SubprocessError, OSError) as exc:
            say(f"  ⚠ no stable MAC read from {ip} ({type(exc).__name__}) — the record is "
                "filed without one")
            return ""
        if resp.returncode != 0:
            say(f"  ⚠ no stable MAC read from {ip} (rc {resp.returncode}) — the record is "
                "filed without one")
            return ""
        mac, warning = parse_mac_probe(resp.stdout)
        if warning:
            say(f"  ⚠ {warning}")
            return ""
        return mac

    current, why = _probe_root_hash(run, ip, ssh_key)
    if current is None:
        return refused(f"root password not checked and not changed: the probe on {ip} did not answer "
                       f"in {_PROBE_ATTEMPTS} attempts (last: {why}) — device unreachable, no key "
                       "of ours accepted, or /etc/shadow unreadable", reached=False)
    stranger = specimen()
    if stranger is not None:
        return stranger
    replacing = current > 0
    if replacing and not (replace and provided):
        if provided and not delivered:
            # Wanted on the unit, carried to it by nothing (a prebuilt image plus
            # --password): the password it has is the image's own, not this one.
            say(f"  ⚠ root password already set on {ip} — this run did not give it the password it "
                "was asked for. An existing password is never replaced, and that one is not "
                "recorded as the unit's")
        elif provided:
            # Not verifiable over ssh (that would need a password login):
            # recorded as what THIS run gave the unit, and said to be assumed.
            mac = stable_mac()
            try:
                record(provided, mac=mac, model=model_id, ip=ip, source=f"{source}-explicit",
                       evidence="assumed")
            except OSError as exc:
                return refused(f"root password already set, but the recovery record could not "
                               f"be written ({exc}) — fix CONWRT_CREDENTIALS_FILE, then re-run")
            say("  root password already set — the password this run provided is recorded for "
                "recovery (assumed to be the unit's; not verified)")
        return PasswordAudit(ok=True)

    try:
        proven, present = _key_proof(run, ip, ssh_key)
    except (subprocess.SubprocessError, OSError) as exc:
        return refused(f"root password not checked and not changed: {ip} stopped answering "
                       f"while its keys were read ({type(exc).__name__}: {exc})")
    if not proven:
        # The operator can SEE this key on the unit. Say why it is no way
        # back in, or "no key of ours is on it" reads as plain wrong.
        why = []
        if present:
            restricted = sorted(k for k in present if k.partition(" ")[0] in _WAY_IN_KEY_TYPES)
            unusable = sorted({k.partition(" ")[0] for k in present} - set(_WAY_IN_KEY_TYPES))
            if restricted:
                why.append("it is on the unit only behind options (command=, from=, restrict, "
                           "an expiry) or on a line no daemon reads as a bare key")
            if unusable:
                why.append(f"its type is one this client will not offer ({', '.join(unusable)})")
        if replacing:
            # An existing password is being replaced on the word of a key: no
            # proof, and the old one stays — it may be the only way in.
            if present:
                return refused(f"root password left as it is: a key of this host is on {ip}, but "
                               f"not as a way back in — {'; '.join(why)}. Put the key on as a "
                               "plain line, then re-run.")
            return refused(f"root password left as it is: a password was given for {ip}, but no "
                           "SSH key this host can use is on it — the password on the unit may be "
                           f"the only way in. {hint or 'Install a key first, then re-run.'}")
        if present:
            return refused(f"blank root password left in place: a key of this host is on {ip}, but not "
                           f"as a way back in — {'; '.join(why)}. Put the key on as a plain line, "
                           "then re-run to harden.", left_blank=True)
        return refused(f"blank root password left in place: no SSH key this host can use is on "
                       f"{ip} — the blank password is the only way in, so setting one would "
                       f"close it. {hint or 'Install a key first, then re-run to harden.'}",
                       left_blank=True)
    password = provided or generate()
    mac = stable_mac()
    try:
        path = record(password, mac=mac, model=model_id, ip=ip,
                      source=f"{source}-explicit" if replacing else source)
    except OSError as exc:
        # A password that exists nowhere but on the unit is a lockout waiting
        # to happen: no record, nothing set.
        return refused(f"root password NOT set: the recovery record could not be written "
                       f"({exc}) — fix CONWRT_CREDENTIALS_FILE, then re-run")
    try:
        passwd = run(ip, set_password_cmd(), key=ssh_key, input=set_password_input(password))
        after = _answered(run(ip, blank_password_probe(), key=ssh_key))
    except (subprocess.SubprocessError, OSError) as exc:
        return refused(f"root password was SENT to {ip} and recorded to {path}, but the unit "
                       f"could not be checked afterwards ({type(exc).__name__}: {exc}) — if "
                       "the blank login is refused now, the recorded password is the way in")
    if replacing:
        # The shadow field reads non-blank before and after: that proves
        # nothing about which password the unit has now. Only the operator's
        # own password was asked for, so nobody is locked out either way.
        if passwd.returncode != 0 or not after:
            state = ("the password field reads blank now — the blank login is the way in"
                     if not after else "the old one is still the unit's")
            return refused(f"failed to replace the root password on {ip} (passwd rc "
                           f"{passwd.returncode}) — {state}; the new one is recorded to {path}")
        say(f"  root password replaced with the one this run was given, recorded to {path} "
            f"before it was set (mac={mac}). Not verified: the unit's password login is "
            "not tried.")
        return PasswordAudit(ok=True, changed=True, mac=mac, record_path=path)
    if not after:
        return refused(f"failed to set root password (still blank or unverifiable; passwd rc "
                       f"{passwd.returncode}) — it is recorded to {path}; if {ip} accepts it, "
                       "that is the password")
    say(f"  root password was BLANK — {'the configured password' if provided else 'a random password'} "
        f"set and recorded to {path} (mac={mac}). "
        "SSH key login stays the preferred way in; file the password in the bench's secret store.")
    return PasswordAudit(ok=True, changed=True, mac=mac, record_path=path)


# One decision place for "which address identifies this unit" (#1029). POSIX sh,
# BusyBox ash and dash alike, run after a cd into the netfs root; reads only.
_RANDOM_FLAG = "random"
_NET_ROOT = "/sys/class/net"
_MAC_PROBE = (
    # la: locally administered, the U/L bit is the second hex digit (2/6/a/e)
    "la() { case \"$1\" in ?[26aeae]:*) return 0 ;; esac; return 1; }\n"
    "usable() { case \"$1\" in ''|00:00:00:00:00:00) return 1 ;; esac; return 0; }\n"
    "up() { [ \"$(( $(cat \"$1/flags\" 2>/dev/null || echo 0) & 1 ))\" = 1 ]; }\n"
    # candidates, most preferred first
    "cands() {\n"
    "  for i in lan lan[0-9]* ethernet ethernet[0-9]*; do\n"
    "    [ -f \"$i/address\" ] && echo \"$i\"\n"
    "  done\n"
    "  for i in br-lan br-* *; do\n"
    "    [ -d \"$i/bridge\" ] && [ -f \"$i/address\" ] && up \"$i\" && echo \"$i\"\n"
    "  done\n"
    "  for i in *; do\n"
    "    [ -f \"$i/address\" ] && up \"$i\" && grep -q '^DEVTYPE=vlan$' \"$i/uevent\" 2>/dev/null && echo \"$i\"\n"
    "  done\n"
    "  [ -f eth0/address ] && echo eth0\n"
    "  for i in *; do\n"
    "    [ -f \"$i/address\" ] && [ \"$(cat \"$i/type\" 2>/dev/null)\" = 1 ] && echo \"$i\"\n"
    "  done\n"
    "  true\n"
    "}\n"
    # a vendor address anywhere beats a random one
    "for i in $(cands); do\n"
    "  m=$(cat \"$i/address\")\n"
    "  usable \"$m\" || continue\n"
    "  la \"$m\" && continue\n"
    "  echo \"$i\" >&2\n"
    "  echo \"$m\"\n"
    "  exit 0\n"
    "done\n"
    # last resort: every address is locally administered — say so
    "for i in $(cands); do\n"
    "  m=$(cat \"$i/address\")\n"
    "  usable \"$m\" || continue\n"
    "  echo \"$i\" >&2\n"
    "  echo \"$m random $i\"\n"
    "  exit 0\n"
    "done\n"
    "exit 0\n"
)


def mac_probe(net_root: str = _NET_ROOT) -> str:
    """SSH command printing the address that keeps identifying the unit across reboots.

    Chosen by stability, not by name order (#1029): the labelled LAN port
    (``lan``, ``lan1..``, ``ethernet`` — the device-tree label names the
    interface), then a bridge or VLAN that is up, then ``eth0``, then any other
    ethernet device. A locally administered address (U/L bit set: what a DSA
    CPU conduit port such as ``eth0`` gets anew on every boot) never outranks a
    vendor address and is used only when the unit has nothing else.

    stdout is the bare address, or ``<address> random <iface>`` for that last
    resort; the interface the address came from is printed on stderr. Read it
    with ``parse_mac_probe``. Read-only; POSIX sh (BusyBox ash).
    """
    return f"cd '{net_root}' 2>/dev/null || exit 0\n" + _MAC_PROBE


def parse_mac_probe(out: str) -> tuple[str, str]:
    """``(mac, warning)`` from mac_probe() output.

    ``warning`` is '' for a vendor (globally unique, reboot-stable) address.
    When the unit offered only a locally administered address the address is
    still returned — it is all the unit has — with a warning that it may be
    random: it must not become the key of a credential record.
    """
    fields = out.split()
    if not fields:
        return "", ""
    mac = fields[0]
    if _RANDOM_FLAG not in fields[1:]:
        return mac, ""
    iface = fields[-1] if len(fields) > 2 else "?"
    return mac, (f"no stable MAC on this unit: only a locally administered address on "
                 f"{iface} ({mac}) — it may be random on DSA boards and change on every "
                 f"reboot; not using it as the record key")
