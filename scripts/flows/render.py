"""Renderers that turn a Flow into a host shell script or Markdown instructions.

Each Step kind maps to router-side ``Op``\\s (applied over SSH) and/or host-side
shell commands (run on the operator's machine: curl/scp). The shell target wraps
router ops in an ``ssh root@$IP sh <<EOF`` heredoc; the Markdown target emits
them as fenced blocks. Command text always flows through ``render_shell`` so the
shell and Markdown transports cannot drift.
"""
from __future__ import annotations

import os
from typing import Any

from profile.ops import (
    Comment,
    Op,
    ServiceAction,
    ShellCommand,
    UciCommit,
    UciSet,
    render_shell,
)
from profile.render_markdown import render_markdown
from profile.target import FIRMWARE_NONE, FIRMWARE_UNCHECKED, derive_target_profile
from shell_safe import sh_quote

from . import Flow, Step

_BAND_TO_RADIO = {"2.4ghz": "radio0", "5ghz": "radio1", "6ghz": "radio2"}


def _band_radio(band: str) -> str:
    return _BAND_TO_RADIO.get(band, "radio1")


def _wifi_sta_ops(step: Step, params: dict[str, Any]) -> list[Op]:
    band = str(params.get("upstream_band") or step.band or "5ghz")
    radio = _band_radio(band)
    ssid = str(params.get(step.ssid_param, ""))
    key = str(params.get(step.key_param, ""))
    default_ap = f"default_{radio}"
    ops: list[Op] = [
        Comment(f"WiFi STA uplink ({band}) — join upstream SSID"),
        UciSet(config="wireless", section=radio, values={"disabled": "0"}),
        ShellCommand(command="uci -q delete wireless.sta1; uci set wireless.sta1=wifi-iface"),
        UciSet(config="wireless", section="sta1", values={
            "device": radio, "mode": "sta", "ssid": ssid,
            "encryption": step.encryption, "key": key, "network": "wwan",
        }),
        UciSet(config="wireless", section=default_ap, values={"disabled": "1"}),
        ShellCommand(command="uci -q delete network.wwan; uci set network.wwan=interface"),
        UciSet(config="network", section="wwan", values={"proto": "dhcp"}),
        UciCommit(config="wireless"),
        UciCommit(config="network"),
        ShellCommand(command="wifi reload"),
    ]
    return ops


def _install_repo_package_ops(step: Step, target: dict[str, Any]) -> list[Op]:
    pm = target["pkg_manager"]
    pkg = step.package
    if pm == "apk":
        update, install = "apk update", f"apk add {pkg}"
    else:
        update, install = "opkg update", f"opkg install {pkg}"
    return [
        Comment(f"install {pkg} from {pm} repo"),
        ShellCommand(command=f"{update} >/dev/null 2>&1 || true"),
        # #466: a swallowed install rc let the recipe continue through
        # configuration + LAN move with the package absent — fail here.
        ShellCommand(command=(
            f"{install} || {{ echo 'ERROR: {pkg} install failed — aborting recipe' >&2 ; exit 1 ; }}"
        )),
        # enable/start ONLY when the package ships an init script (library
        # packages legitimately have none); a present init that fails to
        # start must abort — the old trailing `|| true` erased both.
        ShellCommand(command=f"[ -f /etc/init.d/{pkg} ] && /etc/init.d/{pkg} enable || true"),
        ShellCommand(command=(
            f"[ ! -f /etc/init.d/{pkg} ] || /etc/init.d/{pkg} start || "
            f"{{ echo 'ERROR: {pkg} failed to start — aborting recipe' >&2 ; exit 1 ; }}"
        )),
    ]


def _install_package(step: Step, target: dict[str, Any]) -> tuple[list[str], list[Op]]:
    if step.artifact_urls:
        url = step.artifact_urls.get(target["arch"], "")
        if not url:
            fmt = "apk" if target["pkg_manager"] == "apk" else "ipk"
            url = step.artifact_urls.get(fmt, "")
    else:
        url = step.artifact_url
    if not url:
        return ([f"# no artifact URL for arch={target['arch']} ({step.package})"], [])
    filename = url.rsplit("/", 1)[-1]
    ext = os.path.splitext(filename)[1] or ".ipk"
    remote = f"/tmp/{filename}"
    pm = target["pkg_manager"]
    install = f"apk add --allow-untrusted {remote}" if pm == "apk" else f"opkg install {remote}"
    host = [
        f"curl -L -o {sh_quote(filename)} {sh_quote(url)}",
    ]
    # Blossom artifacts carry their sha256 in the filename — verify the
    # download before shipping it to the device.
    import re as _re
    if _re.fullmatch(r"[0-9a-f]{64}", filename.rsplit(".", 1)[0]):
        expected = filename.rsplit(".", 1)[0]
        # #466: stock macOS has no GNU sha256sum (documented supported
        # host) — select at RUN time so the recipe runs wherever rendered.
        host.append(
            f"if command -v sha256sum >/dev/null 2>&1 ; then "
            f"echo {sh_quote(expected + '  ' + filename)} | sha256sum -c - ; else "
            f"echo {sh_quote(expected + '  ' + filename)} | shasum -a 256 -c - ; fi || "
            f"{{ echo 'ERROR: {filename} failed sha256 verification — refusing to flash' >&2 ; exit 1 ; }}")
    host.append(f"scp -O {sh_quote(filename)} root@$IP:{remote}")
    native_ext = ".apk" if pm == "apk" else ".ipk"
    router: list[Op] = [Comment(f"install {step.package} ({pm})")]
    if ext != native_ext:
        router.append(Comment(f"WARNING: artifact is {ext} but {target['model_id']} uses {pm}; needs a {native_ext} build"))
    router.append(ShellCommand(command=install))
    return host, router


def _apply_use_case_ops(step: Step, flow_params: dict[str, Any] | None = None) -> list[Op]:
    """Render a use case, with flow-level params filling what the step omits.

    An unknown use case raises. Returning a Comment here would be the worst
    possible output: the render succeeds, the flow emits a complete-looking
    script, and the step that actually configures the device silently did
    nothing — a router that looks configured and is not. A missing preset is
    a bug in the flow definition.

    A step's own `use_case_params` are literal values chosen by the flow author;
    flow-level params are what the operator supplies at run time. Steps
    keep precedence: an explicit literal is never clobbered by a flow default.
    """
    from use_cases import get as get_use_case

    uc = get_use_case(step.use_case)
    # Bound to a local so a type checker can narrow it: `getattr(...)` inline
    # in the condition leaves the call below an Optional call.
    build = getattr(uc, "build_configure_ops", None)
    if uc is None or not build:
        raise ValueError(
            f"flow step references use case {step.use_case!r}, which is not "
            f"registered (or has no build_configure_ops). Refusing to render a "
            f"script that would silently skip it."
        )

    merged: dict[str, Any] = {}
    for name in uc.params:
        if flow_params and name in flow_params:
            merged[name] = flow_params[name]
    merged.update(step.use_case_params)
    return list(build(merged))

# Default of conwrt.device_credentials.credentials_path(). A literal on
# purpose: flows/ must not import the conwrt package (import cycle), and a
# test pins the two together.
_DEFAULT_CREDENTIALS_FILE = "data/device-credentials.jsonl"

# One rule for "a key line that is a way back in", for both sides of the
# step's proof AND for the Python audit (conwrt.device_credentials._way_back_in
# — a parity test runs this very program against it, over a must-flag table):
# optional blanks, a key type the client offers (never ssh-dss, never an sk-*
# key that needs a token), ONE space, the base64 blob, then a space or the end
# of the line. NOTHING in front of the type: a line that starts with an option
# is a restriction — command= runs one forced command instead of the shell,
# from= and an expiry refuse the login, restrict and no-pty cut the pty — and
# dropbear refuses the whole line for an option it does not know. A
# commented-out key is no key. The CR of a CRLF file ends the line (dropbear)
# or is skipped (OpenSSH); a CR elsewhere spoils the blob, as it does on
# dropbear. CR is built with sprintf("%c", 13): `\r` inside a regex is not
# portable awk. POSIX awk: mawk, gawk, BusyBox, BSD.
_KEY_LINE_AWK = (
    "BEGIN { CR = sprintf(\"%c\", 13) }\n"
    "{ sub(CR \"$\", \"\"); if ($0 ~ /^[ \\t]*(ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp256|"
    "ecdsa-sha2-nistp384|ecdsa-sha2-nistp521) [A-Za-z0-9+\\/=]+( |$)/) print $1 \".\" $2 }"
)
# The reader that only MENTIONS a key — the audit's
# conwrt.device_credentials._public_key_blobs: it reads through a line's
# options. Never a proof; it is what lets the refusal say "your key IS on it,
# but no way back in" instead of a "no key of ours is on it" that reads wrong.
_KEY_MENTION_AWK = (
    "/^[ \\t]*#/ { next } NF >= 2 { for (i = 1; i < NF; i++) "
    "if ($i ~ /^(ssh-|ecdsa-|sk-)/) { print $i \".\" $(i + 1); break } }"
)

# The specimen gate, in front of every password a flow step sets — the Python
# audit's rule too (conwrt.device_credentials.ensure_root_password, which
# reads the same variable): `CONWRT_EXPECT_MAC=<a hardware address of THE
# unit>` names the unit the step may set a password on. The unit's addresses
# are read over the key path right here — before anything is generated,
# recorded or set — and a unit that does not carry the address, or whose
# addresses cannot be read, is left exactly as it is, loudly. A name that is
# not a MAC address names no unit. POSIX sh: dash, BusyBox ash, bash, macOS.
# The address as the unit itself prints it goes into the recovery record.
_SPECIMEN_GATE_LINES = [
    "# the specimen gate (AGENTS.md: verify the SPECIMEN): with CONWRT_EXPECT_MAC set to an",
    "# address of THE unit, nothing is generated, recorded or set on a unit that lacks it",
    "CONWRT_UNIT_MAC=",
    'if [ -n "${CONWRT_EXPECT_MAC:-}" ]; then',
    "  CONWRT_WANT=$(printf '%s\\n' \"$CONWRT_EXPECT_MAC\" | tr -d ':.-' | tr 'A-F' 'a-f')",
    "  case \"$CONWRT_WANT\" in *[!0-9a-f]*) CONWRT_WANT= ;; esac",
    '  if [ "${#CONWRT_WANT}" -ne 12 ]; then',
    '    echo "conwrt flow: CONWRT_EXPECT_MAC ($CONWRT_EXPECT_MAC) is not a MAC address — '
    'not touching $IP" >&2; exit 1',
    "  fi",
    "  CONWRT_MACS=$(ssh root@\"$IP\" "
    "'for i in /sys/class/net/*; do cat \"$i/address\" 2>/dev/null; done' 2>/dev/null) \\",
    '    || { echo "conwrt flow: could not read the hardware addresses on $IP — '
    'not touching it" >&2; exit 1; }',
    "  for CONWRT_A in $CONWRT_MACS; do",
    '    if [ "$(printf \'%s\\n\' "$CONWRT_A" | tr -d \':.-\' | tr \'A-F\' \'a-f\')" = "$CONWRT_WANT" ]; then',
    "      CONWRT_UNIT_MAC=$CONWRT_A; break",
    "    fi",
    "  done",
    '  if [ -z "$CONWRT_UNIT_MAC" ]; then',
    '    { echo "conwrt flow: wrong unit at $IP — CONWRT_EXPECT_MAC names $CONWRT_EXPECT_MAC, "',
    '      echo "conwrt flow: and this unit carries:";',
    "      printf '%s\\n' \"$CONWRT_MACS\" | sed 's/^/conwrt flow:   /';",
    '      echo "conwrt flow: nothing was set on it — the rest of this flow aims at the specimen too."; } >&2',
    "    exit 1",
    "  fi",
    "fi",
]


def _issue_password_lines(model: str) -> list[str]:
    """Generate, record, set — shared by both password steps (no echo).

    The password is generated on the host and appended to the same
    credentials file the Python audit writes (``conwrt.device_credentials.record``)
    BEFORE it is set: a password that only ever appeared on a console is a
    lockout waiting to happen. The script runs under ``set -e``, so a record
    that cannot be written aborts the run before anything is set. An empty
    generated value is refused — setting it would produce exactly the blank
    password this is about. And it is all done on THE unit or on none: the
    specimen gate (``CONWRT_EXPECT_MAC``) comes first.
    """
    record = (
        '{"ip": "%s", "mac": "%s", "model": "%s", "root_password": "%s", '
        '"source": "flow", "evidence": "issued", "ts": "%s"}\\n'
    )
    return [
        *_SPECIMEN_GATE_LINES,
        # LC_ALL=C: BSD tr (macOS) stops with "Illegal byte sequence" on raw
        # bytes under a UTF-8 locale — and an empty password is the thing to avoid
        "PW=$(LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 16)",
        '[ -n "$PW" ] || { echo "conwrt flow: no password generated; refusing to set an empty one" >&2; exit 1; }',
        f"CONWRT_CREDS={sh_quote(_DEFAULT_CREDENTIALS_FILE)}",
        'CONWRT_CREDS="${CONWRT_CREDENTIALS_FILE:-$CONWRT_CREDS}"',
        'mkdir -p "$(dirname "$CONWRT_CREDS")"',
        f"( umask 077; printf {sh_quote(record)} \\",
        f'    "$IP" "$CONWRT_UNIT_MAC" {sh_quote(model)} "$PW" "$(date -u +%Y-%m-%dT%H:%M:%S+00:00)" >> "$CONWRT_CREDS" )',
        # `set -e` would end the script here without a word — but the password
        # is on record, and it may have taken: say so
        'printf \'%s\\n%s\\n\' "$PW" "$PW" | ssh root@"$IP" passwd root \\',
        '  || { echo "conwrt flow: passwd root failed on $IP — the password is recorded in '
        '$CONWRT_CREDS and may or may not have taken; check the unit" >&2; exit 1; }',
    ]


def _password_step(target: dict[str, Any]) -> tuple[list[str], list[Op]]:
    """Set a NEW random root password — the explicit form.

    Asked for by name (the ``random-password`` add-on), so it replaces
    whatever root password the unit had. The flow DEFAULT is the gentler
    :func:`_ensure_password_step`.
    """
    host = [
        "# an explicitly requested NEW root password (replaces the old one),",
        "# generated on this host and recorded BEFORE it is set",
        *_issue_password_lines(target.get("model_id", "")),
        'echo "root password: $PW (recorded in $CONWRT_CREDS)"',
    ]
    return (host, [])


def _ensure_password_step(target: dict[str, Any]) -> tuple[list[str], list[Op]]:
    """The flow default: no unit left with a blank root password — safely.

    Three things this step must never do, each learned the hard way:

    - replace a password that exists (it is the default on EVERY flow now;
      an operator's own password is not conwrt's to overwrite);
    - close the only door: on a unit without a usable key the blank password
      is the way in for the rest of this flow, exactly as for anyone else;
    - trust a login that worked as proof of the key. On a blank unit dropbear
      accepts a keyless login — any key or none (2026-12-11, on the test VM:
      OpenSSH reports `using "none"` even when the right key is offered). So
      the key is proven the data way: a key this host can use (usable without
      a prompt, or loaded in the agent) appears in the unit's authorized_keys.
      (The file's ownership and permissions are NOT part of that proof: on the
      test VM dropbear honours even a world-writable authorized_keys.)

    And a key the unit merely HOLDS is no proof (#1148): only a bare key line
    is a way back in — ``conwrt_keys`` below is the same rule as the Python
    audit's, and a parity test holds the two together.

    Same policy as the Python audit (``conwrt.device_credentials``).
    """
    model = target.get("model_id", "")
    host = [
        "# no unit left with a blank root password — but never through the only door",
        "conwrt_root_len() {",
        "  ssh root@\"$IP\" sh <<'CONWRT_EOF'",
        "awk -F: '$1==\"root\" {print length($2)}' /etc/shadow",
        "CONWRT_EOF",
        "}",
        'CONWRT_LEN=$(conwrt_root_len) || { echo "conwrt flow: could not read the root password '
        'state on $IP — not touching it" >&2; exit 1; }',
        'case "$CONWRT_LEN" in',
        "  ''|*[!0-9]*) echo \"conwrt flow: /etc/shadow did not answer on $IP — root password "
        'not touched" >&2; exit 1 ;;',
        "esac",
        'if [ "$CONWRT_LEN" -gt 0 ]; then',
        '  echo "root password already set on $IP — left as it is"',
        "else",
        "  # the keys this host can use: its identity files, used without a prompt, or the agent's",
        '  CONWRT_G=$(ssh -G "root@$IP" 2>/dev/null || true)',
        # under IdentitiesOnly yes the agent serves the configured identities only —
        # so its keys prove nothing here (an identity file still does, below)
        '  CONWRT_ONLY=$(printf \'%s\\n\' "$CONWRT_G" '
        "| awk '$1 == \"identitiesonly\" && $2 == \"yes\" {print \"yes\"}')",
        "  CONWRT_OURS=$(",
        '    if [ -z "$CONWRT_ONLY" ] && [ -n "${SSH_AUTH_SOCK:-}" ] '
        '&& ! printf \'%s\\n\' "$CONWRT_G" | grep -q \'^identityagent none$\'; then',
        "      ssh-add -L 2>/dev/null || true",
        "    fi",
        '    printf \'%s\\n\' "$CONWRT_G" | awk \'/^identityfile /{print substr($0, 14)}\' '
        "| while IFS= read -r CONWRT_ID; do",
        '      case "$CONWRT_ID" in',
        '        [~]/*) CONWRT_ID="$HOME/${CONWRT_ID#?/}" ;;',
        "      esac",
        '      ssh-keygen -y -P "" -f "$CONWRT_ID" 2>/dev/null || true',
        "    done",
        "    true",
        "  )",
        "  # a key this host can use, read from the unit's authorized_keys — never from a",
        "  # login that worked: on a blank unit dropbear lets every login in. A way back",
        "  # in is a BARE key line of a type this client offers: nothing in front of it",
        "  # (an option there is a restriction — and no key at all, on dropbear)",
        "  conwrt_keys() {",
        f"    awk '{_KEY_LINE_AWK}'",
        "  }",
        "  # reads THROUGH options: only to name a key of ours the unit merely holds",
        "  conwrt_keys_mentioned() {",
        f"    awk '{_KEY_MENTION_AWK}'",
        "  }",
        '  CONWRT_KEYS_TEXT=$(ssh root@"$IP" cat /etc/dropbear/authorized_keys 2>/dev/null || true)',
        '  CONWRT_ONUNIT=$(printf \'%s\\n\' "$CONWRT_KEYS_TEXT" | conwrt_keys)',
        "  CONWRT_PROVEN=",
        "  # only lines that ARE a key count: an empty agent answers `ssh-add -L` with a sentence.",
        "  # Type and blob both (joined with a '.'), so a comment quoting our key, or a",
        "  # key of another type over the same text, is not ours.",
        '  for CONWRT_KEY in $(printf \'%s\\n\' "$CONWRT_OURS" | conwrt_keys); do',
        "    for CONWRT_HELD in $CONWRT_ONUNIT; do",
        '      if [ "$CONWRT_HELD" = "$CONWRT_KEY" ]; then CONWRT_PROVEN=$CONWRT_KEY; break; fi',
        "    done",
        '    if [ -n "$CONWRT_PROVEN" ]; then break; fi',
        "  done",
        '  if [ -z "$CONWRT_PROVEN" ]; then',
        "    {",
        "      # the operator can SEE a key of ours on the unit: say why it is no way back in,",
        "      # or 'no key of ours is on it' reads as plain wrong",
        "      CONWRT_NAMED=",
        '      for CONWRT_KEY in $(printf \'%s\\n\' "$CONWRT_OURS" | conwrt_keys_mentioned); do',
        '        for CONWRT_HELD in $(printf \'%s\\n\' "$CONWRT_KEYS_TEXT" | conwrt_keys_mentioned); do',
        '          if [ "$CONWRT_HELD" = "$CONWRT_KEY" ]; then CONWRT_NAMED=$CONWRT_KEY; break; fi',
        "        done",
        '        if [ -n "$CONWRT_NAMED" ]; then break; fi',
        "      done",
        '      case "$CONWRT_NAMED" in',
        "        ssh-rsa.*|ssh-ed25519.*|ecdsa-sha2-nistp256.*|ecdsa-sha2-nistp384.*|ecdsa-sha2-nistp521.*)",
        '          echo "conwrt flow: the root password on $IP is BLANK. A key of this host is on it, but not as a way back in:"',
        '          echo "conwrt flow: it is on the unit only behind options (command=, from=, restrict, an expiry) or on a line no daemon reads as a bare key." ;;',
        "        ?*)",
        '          echo "conwrt flow: the root password on $IP is BLANK. A key of this host is on it, but not as a way back in:"',
        '          echo "conwrt flow: its type is one this client will not offer (${CONWRT_NAMED%%.*})." ;;',
        "        *)",
        '          echo "conwrt flow: the root password on $IP is BLANK, and no key this host can use is on it." ;;',
        "      esac",
        '      echo "conwrt flow: left as it is — the blank password is the only way in, for the rest of this flow too."',
        '      echo "conwrt flow: to close it: put a key of yours on the unit as a plain line (ssh-copy-id root@$IP gets in),"',
        '      echo "conwrt flow: then run: conwrt configure --ip $IP"',
        "    } >&2",
        "  else",
        *("    " + line for line in _issue_password_lines(model)),
        '    CONWRT_LEN=$(conwrt_root_len) || { echo "conwrt flow: could not read back the root password '
        'on $IP — it was just set to the password recorded in $CONWRT_CREDS; check the unit" >&2; exit 1; }',
        '    case "$CONWRT_LEN" in',
        "      ''|*[!0-9]*|0) echo \"conwrt flow: root password on $IP is still blank or unverified "
        "(len='$CONWRT_LEN') — check the unit\" >&2; exit 1 ;;",
        "    esac",
        '    echo "root password: $PW (was BLANK — set and recorded in $CONWRT_CREDS)"',
        "  fi",
        "fi",
    ]
    return (host, [])


def _set_password_ops(step: Step) -> list[Op]:
    pw = sh_quote(step.password)
    return [
        Comment("set root password"),
        ShellCommand(command=f"printf '%s\\n%s\\n' {pw} {pw} | passwd root"),
    ]


def _hostname_ops(step: Step) -> list[Op]:
    return [
        Comment(f"set hostname to {step.hostname}"),
        UciSet(config="system", section="@system[0]", values={"hostname": step.hostname}),
        UciCommit(config="system"),
        ShellCommand(command=f"echo {sh_quote(step.hostname)} > /proc/sys/kernel/hostname"),
        ShellCommand(command="/etc/init.d/dnsmasq restart 2>/dev/null || true"),
    ]


def _wan_ssh_ops() -> list[Op]:
    return [
        Comment("enable SSH on the WAN port"),
        ShellCommand(command="uci -q delete firewall.wan_ssh; uci set firewall.wan_ssh=rule"),
        UciSet(config="firewall", section="wan_ssh",
               values={"src": "wan", "dest_port": "22", "proto": "tcp", "target": "ACCEPT"}),
        UciCommit(config="firewall"),
        ServiceAction(name="firewall", action="restart"),
    ]


def _identity_lan_ops(lan_ip: str, default_ip: str) -> list[Op]:
    """LAN move to the device's identity-derived CGNAT address.

    Two render modes, one safety invariant: an unfilled or invalid address
    must never reach ``uci set network.lan.ipaddr``.

    - ``lan_ip`` still a ``{{placeholder}}`` (web-bundle render, filled
      client-side by the wizard): emit a self-guarding script — it assigns
      the template value to ``LAN_IP``, refuses to continue if the value is
      empty or still contains a brace, and only then applies it (double
      quotes, per the uci expansion rule).
    - ``lan_ip`` a concrete address (CLI render): validate it parses as an
      IPv4 address up front, then set the literal.

    Both paths read the value back with ``uci get`` before committing, per
    the verification discipline in AGENTS.md.
    """
    if "{{" in lan_ip:
        return [
            Comment(f"move LAN off {default_ip} → identity-derived CGNAT address (100.64.0.0/10)"),
            ShellCommand(command=f"LAN_IP={sh_quote(lan_ip)}"),
            ShellCommand(
                command='case "$LAN_IP" in ""|*"{"*) '
                        'echo "ERROR: lan_ip was not filled in. Derive this device\'s CGNAT LAN address:" ; '
                        'echo "  python3 scripts/derive_device_secret.py --mnemonic <fleet> --mac <mac>   (ipv4 field)" >&2 ; '
                        'exit 1;; esac'
            ),
            ShellCommand(command='uci set network.lan.ipaddr="$LAN_IP"'),
            UciSet(config="network", section="lan", values={"netmask": "255.255.255.0"}),
            ShellCommand(
                command='uci get network.lan.ipaddr | grep -qxF "$LAN_IP" || '
                        "{ echo 'ERROR: uci read-back mismatch for network.lan.ipaddr' >&2 ; exit 1 ; }"
            ),
            UciCommit(config="network"),
            ShellCommand(command='(/etc/init.d/network restart &) ; echo "LAN moving to $LAN_IP — reconnect on that subnet"'),
        ]
    import ipaddress

    try:
        ipaddress.ip_address(lan_ip)
    except ValueError:
        raise ValueError(f"lan_ip must be an IPv4 address, got {lan_ip!r}") from None
    return [
        Comment(f"move LAN off {default_ip} → {lan_ip} (identity-derived CGNAT)"),
        UciSet(config="network", section="lan", values={"ipaddr": lan_ip, "netmask": "255.255.255.0"}),
        ShellCommand(
            command=f"uci get network.lan.ipaddr | grep -qxF {sh_quote(lan_ip)} || "
                    "{ echo 'ERROR: uci read-back mismatch for network.lan.ipaddr' >&2 ; exit 1 ; }"
        ),
        UciCommit(config="network"),
        ShellCommand(command=f"(/etc/init.d/network restart &) ; echo 'LAN moving to {lan_ip} — reconnect on that subnet'"),
    ]


def _set_lan_ip_ops(step: Step, target: dict[str, Any], params: dict[str, Any]) -> list[Op]:
    default_ip = target.get("default_ip", "192.168.1.1")
    lan_ip = str(params.get("lan_ip") or "").strip()
    if lan_ip:
        return _identity_lan_ops(lan_ip, default_ip)
    gw = target.get("lan_gateway", "")
    subnet = target.get("lan_subnet", "")
    if not gw or gw == default_ip:
        return [Comment(
            "skip LAN move — no lan_ip given and the model's lan_subnet does not differ from "
            f"the OpenWrt default ({default_ip}). Derive this device's identity CGNAT address "
            "with `python3 scripts/derive_device_secret.py --mnemonic <fleet> --mac <mac>` "
            "and pass it as the lan_ip param"
        )]
    return [
        Comment(f"move LAN off {default_ip} → {gw} ({subnet})"),
        UciSet(config="network", section="lan", values={"ipaddr": gw, "netmask": "255.255.255.0"}),
        ShellCommand(
            command=f"uci get network.lan.ipaddr | grep -qxF {sh_quote(gw)} || "
                    "{ echo 'ERROR: uci read-back mismatch for network.lan.ipaddr' >&2 ; exit 1 ; }"
        ),
        UciCommit(config="network"),
        ShellCommand(command=f"(/etc/init.d/network restart &) ; echo 'LAN moving to {gw} — reconnect on that subnet'"),
    ]


def _step_parts(step: Step, target: dict[str, Any], params: dict[str, Any]) -> tuple[list[str], list[Op]]:
    if step.kind == "wifi_sta":
        return ([], _wifi_sta_ops(step, params))
    if step.kind == "install_package":
        return _install_package(step, target)
    if step.kind == "install_repo_package":
        return ([], _install_repo_package_ops(step, target))
    if step.kind == "apply_use_case":
        return ([], _apply_use_case_ops(step, params))
    if step.kind == "password":
        return _password_step(target)
    if step.kind == "ensure_password":
        return _ensure_password_step(target)
    if step.kind == "set_password":
        return ([], _set_password_ops(step))
    if step.kind == "hostname":
        return ([], _hostname_ops(step))
    if step.kind == "wan_ssh":
        return ([], _wan_ssh_ops())
    if step.kind == "set_lan_ip":
        return ([], _set_lan_ip_ops(step, target, params))
    return ([], [])  # "flash" and unknowns are documentation-only


# --- the flow's default root-password step -----------------------------------
# One definition for the CLI (`conwrt flow`) and the web wizard
# (scripts/generate_site.py), so the published page cannot drift from what
# the CLI runs.
ENSURE_PASSWORD_TITLE = "Set a root password if the unit has none"
ENSURE_PASSWORD_DETAIL = (
    "No unit left with a blank root password (owner decision 2026-12-06). An existing "
    "password is left as it is; a blank one gets a random 16-character password — generated "
    "on the host, recorded in the credentials file, set, and printed once — but only when a "
    "key this host can use is already on the unit as a plain key line: nothing in front of "
    "it (a line with options is a restriction) and of a type this client offers. Otherwise "
    "the blank password is the only way in, and the step says so and leaves it. "
    "`--addon random-password` is the explicit way to force a new one. "
    "Set `CONWRT_EXPECT_MAC` to the unit's address to refuse any other unit.")
_PASSWORD_STEP_KINDS = ("password", "set_password", "ensure_password")


def ensure_password_step() -> Step:
    return Step(kind="ensure_password", title=ENSURE_PASSWORD_TITLE, detail=ENSURE_PASSWORD_DETAIL)


def flow_sets_password(flow: Flow) -> bool:
    """The flow, or one of its add-ons, already has a password step."""
    return any(step.kind in _PASSWORD_STEP_KINDS for step in flow.steps)


def with_default_password_step(flow: Flow) -> Flow:
    """The flow with the default password step where it belongs.

    Added when the flow sets no password itself (two password steps used to
    overwrite each other's printed password), before the first step that
    does anything but after leading documentation-only `flash` steps: the
    instructions then read flash, password, rest — never a password that the
    flash wipes.
    """
    if flow_sets_password(flow):
        return flow
    steps = list(flow.steps)
    steps.insert(_first_executable_step(steps), ensure_password_step())
    return Flow(name=flow.name, description=flow.description, params=flow.params, steps=steps)


def _first_executable_step(steps) -> int:
    """Index of the first step that is not documentation-only."""
    return next((i for i, s in enumerate(steps) if s.kind != "flash"), len(steps))


def _firmware(target: dict[str, str], model: dict[str, Any]) -> tuple[str, str]:
    """What a render says of its firmware: (the shell line's text, the markdown line's).

    Three things it can be. The URL of the release's image for the model.
    That the release publishes none for the model's profile — a snapshot-only
    species, a custom build, a profile renamed — in so many words, because
    the line used to name a file that does not exist (#1413). Or the URL by
    the old rule, marked unchecked: no source could name the file, and a
    bake refuses to publish the render (generate_site._render_problem).
    """
    url = target["firmware_url"]
    if not target["firmware_checked"]:
        # said first: "none" is a checked statement — the release was asked,
        # and publishes no image — never made of a URL no source named
        remark = " " + FIRMWARE_UNCHECKED
        return url + remark, f"`{url}`" + remark
    if not url:
        said = FIRMWARE_NONE.format(release=target["version"], kind=target["image_kind"],
                                    profile=model["openwrt"]["profile"], target=target["target"])
        return said, said
    return url, f"`{url}`"


def render_flow_shell(flow: Flow, model: dict[str, Any], params: dict[str, Any],
                      version: str | None = None) -> str:
    target = derive_target_profile(model, version=version)
    ip = target["default_ip"]
    firmware, _ = _firmware(target, model)
    out: list[str] = [
        "#!/bin/sh",
        f"# conwrt flow: {flow.name} on {target['model_id']}",
        f"# OpenWrt {target['version']} · {target['arch']} · {target['pkg_manager']}",
        f"# firmware: {firmware}",
        "set -e",
        f"IP=${{IP:-{ip}}}",
        "",
    ]
    for step in flow.steps:
        out.append(f"# --- {step.title} ---")
        if step.kind == "flash":
            out.append(f"# {step.detail}")
            out.append(f"# flash with conwrt, e.g.: python3 scripts/conwrt.py --model-id {target['model_id']} --image <{target['version']} image>")
            out.append("")
            continue
        host_cmds, router_ops = _step_parts(step, target, params)
        out.extend(host_cmds)
        if router_ops:
            out.append("ssh root@$IP sh <<'CONWRT_EOF'")
            out.append(render_shell(router_ops))
            out.append("CONWRT_EOF")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def render_flow_markdown(flow: Flow, model: dict[str, Any], params: dict[str, Any],
                         version: str | None = None) -> str:
    target = derive_target_profile(model, version=version)
    _, firmware = _firmware(target, model)
    out: list[str] = [
        f"# {flow.name} on {model.get('description', target['model_id'])}",
        "",
        f"> OpenWrt **{target['version']}** · arch `{target['arch']}` · "
        f"package manager `{target['pkg_manager']}`",
        ">",
        f"> Firmware: {firmware}",
        "",
    ]
    for step in flow.steps:
        out.append(f"## {step.title}")
        out.append("")
        if step.detail:
            out.append(step.detail)
            out.append("")
        if step.kind == "flash":
            out.append("```sh")
            out.append(f"# flash with conwrt, then SSH back in once the router is at {target['default_ip']}")
            out.append(f"python3 scripts/conwrt.py --model-id {target['model_id']} --image <firmware.bin>")
            out.append("```")
            out.append("")
            continue
        host_cmds, router_ops = _step_parts(step, target, params)
        if host_cmds:
            out.append("```sh")
            out.extend(host_cmds)
            out.append("```")
            out.append("")
        if router_ops:
            out.append(render_markdown(router_ops))
    return "\n".join(out).rstrip() + "\n"
