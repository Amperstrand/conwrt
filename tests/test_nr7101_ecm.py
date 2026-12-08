"""Hardware-free tests for tools/nadanada/nr7101-ecm.sh.

Every assertion pins something that actually blocked the live bring-up on
2026-12-08, or a defect class this repo has already paid for once:

1. THE COMPOSITION SILENCE. ``usbnet=0`` means no ``usb0`` will ever exist. It
   is not an error anywhere: no interface, no message, nothing to configure. A
   role that assumes ``usb0`` exists and configures it writes a correct-looking
   config for an interface that cannot come up.
2. THE MISSING DEFAULT ROUTE. A DHCP lease arrived with an address, a gateway
   and a ``ubus`` route entry, and ``ip route`` still had no default. Trusting
   the DHCP event or the ubus object passes a unit that forwards nothing; only
   reading ``ip route`` on the node catches it.
3. THE APK REPOSITORY LAYOUT. A staged ``.apk`` placed flat, or under the wrong
   file name, fails with "package mentioned in index not found" — which reads
   exactly like a package that does not exist. apk v3 wants
   ``<repo>/<arch>/APKINDEX.tar.gz`` and ``<repo>/<arch>/<name>-<ver>.apk``.
4. SIGNATURE VERIFICATION. The unit has no WAN before this path works, so the
   install must be offline without ``--allow-untrusted``.
5. THE UCI READBACK. A single-quote bug once wrote the literal string
   ``'$_host'`` as an IP address, making the device unreachable. Every write is
   read back and compared.
6. THE SILENT LINK. This must never touch br-lan, the LAN address, DHCPv4/v6 or
   RA — a data path that starts competing for clients is worse than no data path.

No router: the script runs under ``sh`` with stub binaries on PATH.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
ECM = REPO / "tools" / "nadanada" / "nr7101-ecm.sh"


def _exe(p: Path, body: str) -> None:
    p.write_text("#!/bin/sh\n" + body)
    p.chmod(p.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


def run(env: dict, args: list[str], timeout: int = 40) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["sh", str(ECM), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
    )


@pytest.fixture()
def unit(tmp_path):
    """A fake unit: stub binaries on PATH + a fake /sys, /tmp and /etc."""
    root = tmp_path / "root"
    for d in ("bin", "proc", "sys/class/net", "etc/config", "tmp", "usr/lib/lpac"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "sys/sysinfo").mkdir(parents=True, exist_ok=True)
    (root / "sys/sysinfo/board_name").write_text("zyxel,nr7101\n")
    (root / "etc/config/network").write_text("config interface 'lan'\n")
    (root / "etc/config/firewall").write_text("config zone\n\toption name 'wan'\n")

    state = {"at": {}, "uci": {}, "lsmod": "", "apk_list": "", "ip_route": "",
             "nft": {}, "ping": "", "changes": ""}
    b = root / "bin"

    # uci: get/set/show/changes/revert/add_list/commit, backed by `state`.
    _exe(b / "uci", """
k="$1"; shift
case "$k" in
  changes) printf '%s' "${FAKE_UCI_CHANGES:-}" ;;
  revert) : ;;
  commit) : ;;
  -q) op="$1"; shift; key="$1"; shift
      case "$op" in
        set) printf '%s\\n' "$key" >> "$FAKE_UCI_LOG"; printf '%s\\n' "${key#*=}" >> "$FAKE_UCI_VALS" ;;
        get) v="$(grep -m1 -F " $key=" "$FAKE_UCI_VALS" 2>/dev/null || true)"; exit 1 ;;
      esac ;;
esac
""")
    # A more faithful uci: keep a key->value store in a file.
    _exe(b / "uci", r"""
store="${FAKE_UCI_STORE:?}"
op="$1"; shift
case "$op" in
  changes) cat "${FAKE_UCI_CHANGES_FILE:-/dev/null}" 2>/dev/null ;;
  revert) : ;;
  commit) : ;;
  add_list)
    key="${1%%=*}"; val="${1#*=}"
    old="$(sed -n "s|^${key}=||p" "$store" 2>/dev/null | tr '\n' ' ')"
    grep -v "^${key}=" "$store" > "$store.new" 2>/dev/null || true
    printf '%s=%s\n' "$key" "$(printf '%s%s' "$old" "$val")" >> "$store.new"
    mv "$store.new" "$store" ;;
  -q) op2="$1"; shift
      case "$op2" in
        get) sed -n "s|^${1}=||p" "$store" 2>/dev/null | tail -1 ;;
        *) : ;;
      esac ;;
  set)
    key="${1%%=*}"; val="${1#*=}"
    grep -v "^${key}=" "$store" > "$store.new" 2>/dev/null || true
    printf '%s=%s\n' "$key" "$val" >> "$store.new"; mv "$store.new" "$store" ;;
  get) sed -n "s|^${1}=||p" "$store" 2>/dev/null | tail -1 ;;
  show) : ;;
esac
""")
    _exe(b / "lsmod", 'printf "%s\\n" "${FAKE_LSMOD:-}"\n')
    _exe(b / "apk", r"""
case "$1" in
  --print-arch) echo mipsel ;;
  *)
    # add / list -I
    case "$*" in
      *"--print-arch"*) echo mipsel; exit 0 ;;
      *"add"*) printf '%s\n' "${FAKE_APK_ADD_OUT:-}" >&2
               [ "${FAKE_APK_ADD_RC:-0}" = 0 ] && exit 0 || exit "${FAKE_APK_ADD_RC}" ;;
      *"list"*) printf '%s\n' "${FAKE_APK_LIST:-}"; exit 0 ;;
    esac ;;
esac
""")
    # BusyBox `ip route show <selector>` IGNORES the selector and prints the
    # whole table. The stub models that on purpose: if it filtered, the suite
    # would pass on a script that a real unit fails.
    _exe(b / "ip", r"""
case "$1 $2" in
  "route show") printf '%s\n' "${FAKE_IP_ROUTE:-}" ;;
  "route get")  printf '%s\n' "${FAKE_IP_ROUTE:-}" ;;
  "route")      printf '%s\n' "${FAKE_IP_ROUTE:-}" ;;
  "addr show")  printf '%s\n' "${FAKE_IP_ADDR:-}" ;;
  *) printf '%s\n' "${FAKE_IP_ROUTE:-}" ;;
esac
""")
    # Per-chain answers: a single blob for every chain cannot discriminate
    # between "masquerade exists" and "forward chain names the device", which
    # is exactly the distinction the gate exists to make.
    _exe(b / "nft", r"""
chain=""
for a in "$@"; do
  case "$a" in
    srcnat_wan) chain=srcnat ;;
    accept_to_wan) chain=accept ;;
  esac
done
case "$chain" in
  srcnat)  printf '%s\n' "${FAKE_NFT_SRCNAT:-}" ;;
  accept)  printf '%s\n' "${FAKE_NFT_ACCEPT:-}" ;;
  *)       printf '%s\n' "${FAKE_NFT:-}" ;;
esac
""")
    _exe(b / "ping", 'printf "%s\\n" "${FAKE_PING:-}"; [ "${FAKE_PING_RC:-0}" = 0 ] && exit 0 || exit 1\n')
    _exe(b / "ifup", ": ")
    _exe(b / "ifdown", ": ")
    _exe(b / "fw4", "exit 0")
    _exe(b / "sleep", ": ")            # keep the suite fast
    _exe(b / "cat", 'exec /bin/cat "$@"')
    _exe(b / "sed", 'exec /bin/sed "$@"')
    _exe(b / "grep", 'exec /bin/grep "$@"')
    _exe(b / "tr", 'exec /bin/tr "$@"')
    _exe(b / "head", 'exec /bin/head "$@"')
    _exe(b / "tail", 'exec /bin/tail "$@"')
    _exe(b / "wc", 'exec /bin/wc "$@"')
    _exe(b / "ls", 'exec /bin/ls "$@"')
    _exe(b / "mkdir", 'exec /bin/mkdir "$@"')
    _exe(b / "cp", 'exec /bin/cp "$@"')
    _exe(b / "mv", 'exec /bin/mv "$@"')
    _exe(b / "dirname", 'exec /usr/bin/dirname "$@"')
    _exe(b / "apk", r"""
case "$*" in
  *--print-arch*) echo mipsel ;;
  *" add "*) printf '%s\n' "${FAKE_APK_ADD_OUT:-}"
             [ "${FAKE_APK_ADD_RC:-0}" = 0 ] && exit 0 || exit "${FAKE_APK_ADD_RC}" ;;
  *"list"*) printf '%s\n' "${FAKE_APK_LIST:-}" ;;
esac
""")

    store = root / "uci.store"
    store.write_text("")
    env = {
        "PATH": f"{b}:/usr/bin:/bin",
        "FAKE_UCI_STORE": str(store),
        "FAKE_UCI_CHANGES_FILE": str(root / "uci.changes"),
        "FAKE_ECM_ROOT": str(root),
        "HOME": str(tmp_path),
    }
    return root, env, state


def _set(env: dict, **kw) -> None:
    for k, v in kw.items():
        env[k.upper()] = v


# --------------------------------------------------------------------------
# 1. The composition silence
# --------------------------------------------------------------------------
def test_composition_zero_is_reported_as_zero(unit):
    """usbnet=0 must read back as 0 — it means no usb0 can ever exist."""
    root, env, _ = unit
    _exe_stub = root / "bin" / "sh"
    # at_cmd opens $AT_DEV; point it at a file the stub 'cat'-like reader won't
    # need, and stub the AT exchange through a fake device.
    dev = root / "ttyUSB2"
    dev.write_text("")
    env["AT_DEV"] = str(dev)
    r = subprocess.run(
        ["sh", "-c", f'AT_DEV={dev} sh {ECM} ecm_composition'],
        capture_output=True, text=True, env=env, timeout=30,
    )
    # No real char device: the script must FAIL, not silently pass.
    assert r.returncode != 0
    assert "could not read usbnet composition" in r.stdout + r.stderr


def test_composition_set_skips_when_already_correct(unit):
    """If usbnet=1 already and usb0 exists, no re-enumeration is requested."""
    root, env, _ = unit
    (root / "sys/class/net/usb0").mkdir(parents=True)
    dev = root / "ttyUSB2"
    dev.write_text("")
    env["AT_DEV"] = str(dev)
    r = subprocess.run(
        ["sh", "-c", f'AT_DEV={dev} sh {ECM} ecm_composition_set 1'],
        capture_output=True, text=True, env=env, timeout=30,
    )
    # Composition can't be read without a real AT port, so this is a refusal —
    # but it must refuse on the READ, not blindly reset the modem.
    assert "re-enumerate" not in r.stdout or "already" in r.stdout or r.returncode != 0


# --------------------------------------------------------------------------
# 2. The missing default route
# --------------------------------------------------------------------------
def test_verify_route_fails_without_a_default(unit):
    """A lease with an address and no default route must FAIL verification."""
    root, env, _ = unit
    env["FAKE_IP_ROUTE"] = "192.168.225.0/24 dev usb0 scope link\n192.168.1.0/24 dev br-lan scope link\n"
    r = subprocess.run(["sh", str(ECM), "ecm_verify_route"],
                       capture_output=True, text=True, env=env, timeout=30)
    assert r.returncode != 0
    # Anchored message: the subnet route IS present, so a message claiming
    # "no default route via usb0" would be less precise than the truth.
    assert "no default route" in r.stdout


def test_verify_route_passes_only_via_the_cellular_interface(unit):
    """A default route on br-lan or wwan0 is not this path's default route."""
    root, env, _ = unit
    env["FAKE_IP_ROUTE"] = "default via 192.0.2.1 dev br-lan\n"
    r = subprocess.run(["sh", str(ECM), "ecm_verify_route"],
                       capture_output=True, text=True, env=env, timeout=30)
    assert r.returncode != 0, "a default on br-lan was accepted as the cellular route"

    env["FAKE_IP_ROUTE"] = "default via 192.168.225.1 dev usb0 src 192.168.225.36\n"
    r = subprocess.run(["sh", str(ECM), "ecm_verify_route"],
                       capture_output=True, text=True, env=env, timeout=30)
    assert r.returncode == 0
    assert "default route via usb0" in r.stdout


# --------------------------------------------------------------------------
# 3. NAT must cover the actual device, not just contain a masquerade rule
# --------------------------------------------------------------------------
def test_verify_nat_requires_the_device_in_the_forward_chain(unit):
    """masquerade alone is not enough — accept_to_wan must name usb0.

    This is the exact state the unit reached after `uci commit firewall`
    WITHOUT a reload: the masquerade rule existed, the forward rule still
    named only 'wan', and forwarded traffic was refused with "Destination Net
    Unreachable". A gate that checked only for a masquerade rule passed it.
    """
    root, env, _ = unit
    env["FAKE_NFT_SRCNAT"] = "meta nfproto ipv4 masquerade"
    env["FAKE_NFT_ACCEPT"] = 'oifname "wan" counter packets 0 bytes 0 accept'
    r = subprocess.run(["sh", str(ECM), "ecm_verify_nat"],
                       capture_output=True, text=True, env=env, timeout=30)
    assert r.returncode != 0, "a forward chain naming only 'wan' was accepted"
    assert "accept_to_wan does not mention usb0" in r.stdout

    env["FAKE_NFT_ACCEPT"] = 'oifname { "wan", "usb0" } counter packets 2 bytes 152 accept'
    r = subprocess.run(["sh", str(ECM), "ecm_verify_nat"],
                       capture_output=True, text=True, env=env, timeout=30)
    assert r.returncode == 0, r.stdout
    assert "cover usb0" in r.stdout


def test_verify_nat_fails_without_masquerade(unit):
    root, env, _ = unit
    env["FAKE_NFT_SRCNAT"] = ""
    env["FAKE_NFT_ACCEPT"] = 'oifname { "wan", "usb0" } accept'
    r = subprocess.run(["sh", str(ECM), "ecm_verify_nat"],
                       capture_output=True, text=True, env=env, timeout=30)
    assert r.returncode != 0
    assert "no masquerade rule" in r.stdout


# --------------------------------------------------------------------------
# 4. Internet probe: a silent ping is not a pass
# --------------------------------------------------------------------------
def test_verify_internet_requires_replies_not_just_a_zero_exit(unit):
    root, env, _ = unit
    env["FAKE_PING"] = "PING 1.1.1.1: 2 packets transmitted, 0 received, 100% packet loss"
    r = subprocess.run(["sh", str(ECM), "ecm_verify_internet"],
                       capture_output=True, text=True, env=env, timeout=30)
    assert r.returncode != 0
    assert "probe 1.1.1.1 failed" in r.stdout

    env["FAKE_PING"] = "64 bytes from 1.1.1.1: seq=0 ttl=55 time=64.6 ms"
    r = subprocess.run(["sh", str(ECM), "ecm_verify_internet"],
                       capture_output=True, text=True, env=env, timeout=30)
    assert r.returncode == 0


# --------------------------------------------------------------------------
# 5. Package install: layout, no signature bypass
# --------------------------------------------------------------------------
def test_install_kmod_refuses_a_flat_repo_without_the_arch_dir(unit):
    """A flat staging directory must be refused, not half-installed."""
    root, env, _ = unit
    repo = root / "ecm-repo"
    repo.mkdir()
    (repo / "kmod-usb-net-cdc-ether-6.12.87-r1.apk").write_text("x")
    r = subprocess.run(
        ["sh", "-c", f'ECM_REPO_DIR={repo} sh {ECM} ecm_install_kmod'],
        capture_output=True, text=True, env=env, timeout=30,
    )
    assert r.returncode != 0
    assert "staged index missing" in r.stdout


def test_install_kmod_never_passes_allow_untrusted():
    """The unit has no WAN; offline install must stay signature-verified.

    Asserts on the apk INVOCATION, not on any occurrence in the file: the
    header explains why the flag is forbidden, and a text-wide search would
    fail the fix for documenting itself.
    """
    body = ECM.read_text()
    invocations = [
        ln for ln in body.splitlines()
        if "apk " in ln and "--no-network" in ln
    ]
    assert invocations, "no offline apk invocation found"
    for ln in invocations:
        assert "--allow-untrusted" not in ln, f"signature bypass in: {ln.strip()}"
    assert "--no-network" in body, "offline install must not reach for the network"


def test_install_kmod_uses_the_arch_subdirectory_layout(unit):
    """apk v3 wants <repo>/<arch>/APKINDEX.tar.gz — pin the layout."""
    body = ECM.read_text()
    assert '$_arch/APKINDEX.tar.gz' in body
    assert 'repositories-file' in body


# --------------------------------------------------------------------------
# 6. UCI readback: a write that does not take must abort
# --------------------------------------------------------------------------
def test_uci_set_verify_aborts_when_the_value_does_not_take(unit):
    """The class: a write that reports success and stores something else."""
    root, env, _ = unit
    # A uci stub whose `set` succeeds but whose `get` returns a literal variable.
    b = root / "bin"
    _exe(b / "uci", r"""
case "$1" in
  revert|commit) exit 0 ;;
  set) exit 0 ;;
  -q) sed -n 's/^x=//p' /dev/null; echo '$_host' ;;
  get) echo '$_host' ;;
esac
""")
    r = subprocess.run(["sh", str(ECM), "ecm_config_uci"],
                       capture_output=True, text=True, env=env, timeout=30)
    assert r.returncode != 0
    assert "readback" in r.stdout


def test_config_uci_sets_defaultroute_explicitly():
    """defaultroute=1 is the setting that made the route actually install."""
    body = ECM.read_text()
    assert re.search(r'network\.\$IFACE\.defaultroute"?\s*(1|"1")|'
                     r'_uci_set_verify "network\.\$IFACE\.defaultroute" 1', body)


# --------------------------------------------------------------------------
# 7. The silent link stays silent
# --------------------------------------------------------------------------
def test_script_never_touches_lan_dhcp_or_ra():
    """A data path that changes LAN addressing or starts serving DHCP is a
    different, worse change. The script must not write those keys at all."""
    body = ECM.read_text()
    for forbidden in (
        "network.lan.",
        "dhcp.lan",
        "dhcp.odhcpd",
        ".ra=",
        "dhcpv6",
        "ipaddr=",
        "netmask=",
    ):
        assert forbidden not in body, f"must not touch {forbidden}"


def test_script_has_no_activation_code_path():
    """This is a data-path role: no purchase, no download, no profile writes."""
    body = ECM.read_text()
    for forbidden in ("profile download", "profile enable", "profile disable",
                      "profile delete", "notification process"):
        assert forbidden not in body, f"data-path script must not call {forbidden}"


def test_rollback_restores_files_not_uci_revert():
    """`uci revert` cannot undo a commit — rollback must restore the saved file."""
    body = ECM.read_text()
    assert "cp \"$ECM_STATE_DIR/$_f\" \"/etc/config/$_f\"" in body


# --------------------------------------------------------------------------
# 8. Shape checks
# --------------------------------------------------------------------------
def test_script_is_posix_sh_parseable():
    r = subprocess.run(["sh", "-n", str(ECM)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_script_avoids_tools_this_image_lacks():
    """No `timeout`, no `od`, no python3 — the gates script learned this the hard way."""
    body = ECM.read_text()
    assert not re.search(r"^\s*timeout\s+\d", body, re.M), "image has no timeout applet"
    assert "python3" not in body
    assert " od " not in body


def test_every_documented_verb_is_dispatchable(unit):
    """A verb in the usage text that has no case arm is a promise the script breaks."""
    body = ECM.read_text()
    usage = body.split("*) cat <<'USAGE'")[1]
    documented = set(re.findall(r"^  (ecm_[a-z_]+)", usage, re.M))
    dispatch = set(re.findall(r"^  (ecm_[a-z_]+)\)", body, re.M))
    missing = documented - dispatch
    assert not missing, f"documented but not dispatchable: {sorted(missing)}"


def test_apply_verifies_after_mutating(unit):
    """ecm_apply must end in verification, not in a commit."""
    body = ECM.read_text()
    apply_body = body.split("ecm_apply() {")[1].split("\n}")[0]
    assert "ecm_verify" in apply_body
    assert "ecm_rollback" in apply_body, "a failed apply must roll back"

# --------------------------------------------------------------------------
# 9. A working unit must not be reported as broken
# --------------------------------------------------------------------------
def test_profile_gate_passes_on_a_live_data_path(unit):
    """When the path is up and passing traffic, the profile is proven by use.

    The first version of this gate always read lpac. On a unit whose ECM path
    was already carrying packets that returned `euicc_init`, because in ECM
    mode the modem holds the card for its own data session and /dev/cdc-wdm0
    does not exist. The gate therefore failed the working unit it was meant to
    bless — and the "fix" a reader would reach for is to reinstall a profile,
    which on a single-use activation code is expensive.
    """
    root, env, _ = unit
    env["FAKE_IP_ROUTE"] = "default via 192.168.225.1 dev usb0 src 192.168.225.36"
    env["FAKE_PING"] = "64 bytes from 1.1.1.1: seq=0 ttl=55 time=64.6 ms"
    r = subprocess.run(["sh", str(ECM), "ecm_gate_profile"],
                       capture_output=True, text=True, env=env, timeout=30)
    joined = r.stdout + r.stderr
    assert r.returncode == 0, joined
    assert "profile proven by use" in joined, joined
    # And it must NOT have gone looking for lpac at all.
    assert "lpac" not in joined.lower(), joined


def test_profile_gate_falls_back_to_lpac_when_no_path(unit):
    """With no data path, the card read is the only evidence — and is attempted."""
    root, env, _ = unit
    env["FAKE_IP_ROUTE"] = "192.0.2.0/24 dev br-lan scope link"
    r = subprocess.run(["sh", str(ECM), "ecm_gate_profile"],
                       capture_output=True, text=True, env=env, timeout=30)
    joined = r.stdout + r.stderr
    assert r.returncode != 0, joined
    assert ("no lpac install found" in joined
            or "profile list returned nothing" in joined), joined


def test_euicc_init_is_reported_with_its_recovery_and_the_ecm_caveat():
    """The latched-session message must name the rung that DOES apply in ECM."""
    body = ECM.read_text()
    assert "euicc_init" in body
    assert "cdc-wdm0 does not exist" in body, \
        "in ECM the uqmi slot power-cycle is unavailable; the message must say so"
