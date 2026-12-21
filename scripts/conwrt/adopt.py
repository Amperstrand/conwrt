"""`conwrt adopt` — the post-flash adoption sequence as a gate ladder (#689).

Every flash lands the same way: default IP, rogue DHCP/RA armed (the house
has been poisoned by this class twice), no SSH key. The 2026-11-11 recovery
rebuilt that state by hand THREE times, hitting five separate v4 failure
modes before switching to the v6 door. This module is that sequence as
code, driven v6-first through :mod:`conwrt.v6door`.

The ladder (blankdl-trigger style: read back every value, name the
failure, DO NOT proceed on a failed gate):

1. alive     — the derived fe80:: answers (ping via the on-link switch)
2. shell     — the door runs a command and reports a board string
3. rogue     — dhcp.lan.ignore=1, ra=disabled, dhcpv6=disabled, each
               READ BACK; then committed, dnsmasq/odhcpd restarted, and read
               back again (a staged value never reaches the servers, and an
               uncommitted one is re-armed by the next reboot)
4. mgmt-ip   — network.lan.ipaddr staged in CIDR form (<ip>/24, never a
               bare netmask — migrates to /32 across release upgrades),
               READ BACK before commit
5. key       — the management SSH key installed (idempotent), hostname set,
               READ BACK
6. v4        — best-effort ping/SSH via the new management IP; REPORTED,
               never fatal (v6 remains the management plane)
7. password  — the LAST rung, and not through the door: a random root
               password if the hash is blank, over the key-authenticated
               path (management IP, else link-local from an on-link host).
               The unit that answers must be THE unit: its hardware
               addresses are read over that path and compared with the
               dossier's MAC before anything is set.

Rung 7 closes the blank-password door on purpose — "no managed device
keeps a blank root password" (owner decision 2026-12-06; both WS-AP3915i
mesh units were left blank by a `key`-then-stop adopt). It is last because
every earlier rung NEEDS that door, and the audit it calls proves — from
the unit's authorized_keys, never from a login that worked (a blank unit
lets every login in) — that a key of this host is on the unit before it
replaces the blank password. It is also the specimen gate one rung earlier
than the flash (#1148): on a shared bench another unit can hold the
management address, and that unit must not get the password nor the
recovery record. Consequence: `adopt` is not re-runnable
on a unit it has completed — the door it dials is shut. That is the point;
use the key (configure) or re-flash.

Output: a JSON adoption report (``--json``) for the executor, or the
human gate log. ``--dry-run`` prints the exact command ladder without
dialing.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Optional

from conwrt import device_credentials as dc
from conwrt.v6door import Door, DoorResult, derive_linklocal, probe_alive


class AdoptError(Exception):
    """A gate refused to pass — the message names the gate and the values."""


@dataclass
class AdoptPlan:
    mac: str
    mgmt_ip: str                 # CIDR form, e.g. 192.168.104.51/24
    hostname: str
    ssh_key: str                 # the management pubkey line
    via_switch: Optional[str] = None
    vlan: int = 0
    iface: Optional[str] = None  # LocalDoor alternative
    key_path: Optional[str] = None  # private key for the password rung
    set_password: bool = True    # False = --no-password: rung 7 is skipped


@dataclass
class GateReport:
    name: str
    ok: bool
    detail: str = ""


@dataclass
class AdoptReport:
    plan_mac: str
    linklocal: str
    gates: list[GateReport] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps(
            {
                "adopted": all(g.ok for g in self.gates),
                "mac": self.plan_mac,
                "linklocal": self.linklocal,
                "gates": [
                    {"gate": g.name, "ok": g.ok, "detail": g.detail}
                    for g in self.gates
                ],
            },
            indent=2,
        )


def _readback(door: Door, cmd: str) -> str:
    r: DoorResult = door.run(cmd)
    if r.rc != 0:
        raise AdoptError(f"door command failed (rc={r.rc}): {cmd}\n{r.out[-200:]}")
    return r.out


def gate_alive(plan: AdoptPlan) -> GateReport:
    addr = derive_linklocal(plan.mac)
    if not plan.via_switch:
        return GateReport("alive", True, "skipped: no switch vantage (LocalDoor)")
    if probe_alive(plan.via_switch, plan.vlan, plan.mac):
        return GateReport("alive", True, f"{addr} answers")
    raise AdoptError(f"alive: {addr} does not answer from {plan.via_switch}")


def gate_shell(door: Door) -> GateReport:
    out = _readback(door, "uname -a")
    if "Linux" not in out:
        raise AdoptError(f"shell: not a Linux shell: {out[:120]!r}")
    return GateReport("shell", True, out.split(",")[0][:80])


# The rogue gate's two commands; `--dry-run` prints them verbatim.
_ROGUE_STAGE = (
    "uci revert dhcp 2>/dev/null; "
    "uci set dhcp.lan.ignore='1'; uci set dhcp.lan.ra='disabled'; "
    "uci set dhcp.lan.dhcpv6='disabled'; "
    "echo ---READBACK---; "
    "uci get dhcp.lan.ignore; uci get dhcp.lan.ra; uci get dhcp.lan.dhcpv6"
)
# The number of the three keys still staged is read back first: after the
# commit it must be 0, so the three values after it are what the file holds.
_ROGUE_COMMIT = (
    "uci commit dhcp && echo COMMITTED; "
    "/etc/init.d/dnsmasq restart 2>/dev/null || true; "
    "/etc/init.d/odhcpd restart 2>/dev/null || true; "
    "echo ---READBACK---; "
    "uci changes dhcp | grep -c -E 'dhcp\\.lan\\.(ignore|ra|dhcpv6)='; "
    "uci get dhcp.lan.ignore; uci get dhcp.lan.ra; uci get dhcp.lan.dhcpv6"
)
_ROGUE_WANT = ["1", "disabled", "disabled"]


def gate_rogue(door: Door) -> GateReport:
    """Quiet the rogue DHCP/RA: stage and READ BACK, then commit, restart the
    servers and read back again.

    A staged value reaches neither dnsmasq nor odhcpd, and an uncommitted one
    is re-armed by the next reboot: the commit and the restart ARE the gate.
    """
    out = _readback(door, _ROGUE_STAGE)
    got = out.split("---READBACK---")[-1].split()
    if got != _ROGUE_WANT:
        raise AdoptError(f"rogue: readback {got} != {_ROGUE_WANT} (raw: {out[-200:]})")
    out = _readback(door, _ROGUE_COMMIT)
    got = out.split("---READBACK---")[-1].split()
    want = ["0", *_ROGUE_WANT]
    if "COMMITTED" not in out or got != want:
        raise AdoptError(f"rogue: readback after commit {got} != {want} (raw: {out[-200:]})")
    return GateReport(
        "rogue", True, "dhcp ignored, ra/dhcpv6 disabled (read back, committed, servers restarted)")


def gate_mgmt_ip(door: Door, plan: AdoptPlan) -> GateReport:
    """Stage the management IP in CIDR form — READ BACK, then commit."""
    staged = (
        "uci revert network 2>/dev/null; "
        "uci set network.lan.proto='static'; "
        "uci delete network.lan.ipaddr 2>/dev/null; "
        f"uci add_list network.lan.ipaddr='{plan.mgmt_ip}'; "
        "echo ---READBACK---; "
        "uci get network.lan.proto; uci get network.lan.ipaddr"
    )
    out = _readback(door, staged)
    got = out.split("---READBACK---")[-1].split()
    if got != ["static", plan.mgmt_ip]:
        raise AdoptError(
            f"mgmt-ip: readback {got} != ['static', '{plan.mgmt_ip}'] "
            f"(raw: {out[-200:]})"
        )
    # CIDR form proven — commit. The network restart drops v4 defaults;
    # the v6 door keeps the session usable regardless.
    out = _readback(door, "uci commit network; echo COMMITTED")
    if "COMMITTED" not in out:
        raise AdoptError(f"mgmt-ip: commit failed: {out[-200:]}")
    return GateReport("mgmt-ip", True, f"{plan.mgmt_ip} staged, read back, committed")


def gate_key(door: Door, plan: AdoptPlan) -> GateReport:
    """Install the management key idempotently + hostname, READ BACK."""
    key = plan.ssh_key.replace("'", "'\\''")  # embed safely in the shell line
    cmd = (
        "mkdir -p /etc/dropbear; "
        f"grep -qF '{plan.ssh_key.split()[1]}' /etc/dropbear/authorized_keys 2>/dev/null "
        f"|| echo '{key}' >> /etc/dropbear/authorized_keys; "
        "chmod 600 /etc/dropbear/authorized_keys; "
        f"uci set system.@system[0].hostname='{plan.hostname}'; uci commit system; "
        "echo ---READBACK---; "
        "wc -l < /etc/dropbear/authorized_keys; uci get system.@system[0].hostname"
    )
    out = _readback(door, cmd)
    tail = out.split("---READBACK---")[-1].split()
    if len(tail) < 2 or not tail[0].isdigit() or tail[-1] != plan.hostname:
        raise AdoptError(f"key: readback unexpected: {tail} (raw: {out[-200:]})")
    return GateReport("key", True, f"key present ({tail[0]} line(s)), hostname={tail[-1]}")


def gate_v4(plan: AdoptPlan, timeout_s: int = 60) -> GateReport:
    """Best-effort v4 convenience check — reported, never fatal."""
    ip = plan.mgmt_ip.split("/")[0]
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            if subprocess.run(["ping", "-c1", "-W2", ip],
                              capture_output=True, timeout=5).returncode == 0:
                return GateReport("v4", True, f"{ip} answers (convenience path)")
        except subprocess.TimeoutExpired:
            pass
        time.sleep(5)
    return GateReport("v4", False, f"{ip} not answering yet (v6 remains the door)")


def _key_runner(ip, command, key=None, **kwargs):
    from ssh_utils import run_ssh  # lazy: the door import graph stays untouched
    return run_ssh(ip, command, key=key, **kwargs)


def gate_password(plan: AdoptPlan, runner=None) -> GateReport:
    """The last rung: never leave an adopted unit with a blank root password.

    Deliberately NOT run through the door — every earlier rung needs the
    blank-password door and this rung closes it. It goes over the
    key-authenticated path instead: the management IP, or the link-local
    address when adopt is dialled from an on-link host. The audit proves key
    access from the unit's authorized_keys, not from a login that worked (on
    a blank unit every login works); if no path from THIS host answers, or no
    key of this host is on the unit, nothing is changed and the rung fails —
    loudly: the unit is then keyed but blank until it is finished from a
    host that reaches it. (Known limit: with ``--via`` there is no key path
    through the switch, so a management IP this host cannot route to ends
    the adoption here.)

    The rung sets a password only on THE unit: ``plan.mac`` goes to the
    audit as the specimen, and the unit that answers an address must carry
    it (hardware addresses read over the key path) or nothing is set there.
    When another unit holds the management address, the rung goes on to the
    specimen's own link-local address — derived from the dossier MAC, so it
    names one unit — and finishes there; the report says what sat at the
    other address. If nothing is the specimen, the mismatch is what the
    gate reports: it is the finding that matters, not the last dial's.
    """
    if not plan.set_password:
        return GateReport("password", True, "skipped (--no-password): root password left as it was")
    targets = [plan.mgmt_ip.split("/")[0]]
    if plan.iface:
        targets.append(f"{derive_linklocal(plan.mac)}%{plan.iface}")
    result = None
    stranger = None
    try:
        for target in targets:
            result = dc.ensure_root_password(
                target, plan.key_path, source="adopt", runner=runner or _key_runner,
                log_fn=lambda msg: print(msg, file=sys.stderr),
                hint="the key adopt installed (--key) is not one this host can use — give the "
                     "rung a private key with --key-file, or load it in the ssh-agent.",
                expect_mac=plan.mac)
            if result.not_the_specimen:
                stranger = stranger or result
            if result.reached and result.ok:
                break
    except Exception as exc:  # a transport error inside a gate names the gate
        raise AdoptError(f"password: {exc}") from exc
    if result is None or not result.ok:
        raise AdoptError(f"password: {(stranger or result).reason if (stranger or result) else 'no path to the unit'}")
    if result.changed:
        detail = f"random root password set, recorded to {result.record_path}"
    else:
        detail = "root password already set (left as it was)"
    if stranger is not None:
        detail += (f" — but {targets[0]} answered as another unit ({stranger.reason}): "
                   "nothing was set there")
    return GateReport("password", True, detail)


def run_adoption(plan: AdoptPlan, door: Door, v4_timeout: int = 60,
                 password_runner=None) -> AdoptReport:
    report = AdoptReport(plan.mac, derive_linklocal(plan.mac))
    ladder = [
        ("alive", lambda: gate_alive(plan)),
        ("shell", lambda: gate_shell(door)),
        ("rogue", lambda: gate_rogue(door)),
        ("mgmt-ip", lambda: gate_mgmt_ip(door, plan)),
        ("key", lambda: gate_key(door, plan)),
        ("v4", lambda: gate_v4(plan, v4_timeout)),
        ("password", lambda: gate_password(plan, password_runner)),
    ]
    for name, gate in ladder:
        try:
            report.gates.append(gate())
        except AdoptError as e:
            # The failing gate is this rung — a raw door error inside a
            # gate names the gate, not the transport boilerplate.
            report.gates.append(GateReport(name, False, str(e)))
            break
    return report


def _dry_run_ladder(plan: AdoptPlan) -> list[str]:
    return [
        f"# gate alive: ping {derive_linklocal(plan.mac)} from {plan.via_switch}",
        "uname -a",
        _ROGUE_STAGE,
        _ROGUE_COMMIT,
        "uci revert network; uci set network.lan.proto='static'; "
        f"uci add_list network.lan.ipaddr='{plan.mgmt_ip}'; uci get network.lan.ipaddr; "
        "uci commit network",
        "mkdir -p /etc/dropbear; (grep key || echo key) >> authorized_keys; hostname",
        f"ping {plan.mgmt_ip.split('/')[0]}",
        "# gate password (not through the door; with the key): "
        f"{dc.blank_password_probe()}  # on {plan.mgmt_ip.split('/')[0]}"
        + (f", then on {derive_linklocal(plan.mac)}%{plan.iface}" if plan.iface else "")
        + f"; the unit must carry {plan.mac} ({dc.hardware_addresses_cmd()}), or nothing is set"
        + "; if len=0: passwd root (password over stdin), re-probe, record to "
        + str(dc.credentials_path())
        + ("" if plan.set_password else "  -- SKIPPED: --no-password"),
    ]


def add_parser(subparsers) -> None:
    p = subparsers.add_parser(
        "adopt", help="post-flash adoption as one command: v6 door, quiet the "
                      "rogue DHCP, CIDR mgmt IP, SSH key, random root password, "
                      "JSON report (#689)")
    p.add_argument("--mac", required=True, help="unit MAC (registry dossier)")
    p.add_argument("--ip", required=True, help="management IP in CIDR form (e.g. 192.168.104.51/24)")
    p.add_argument("--hostname", required=True)
    p.add_argument("--key", required=True, help="management SSH public key line")
    p.add_argument("--via", help="on-link switch host (SwitchDoor vantage)")
    p.add_argument("--vlan", type=int, default=0)
    p.add_argument("--iface", help="local on-link interface (LocalDoor)")
    p.add_argument("--key-file",
                   help="private key for the password rung (default: ssh-agent / default identity)")
    p.add_argument("--no-password", action="store_true",
                   help="skip the password rung: the unit keeps whatever root password it has "
                        "(possibly blank) — only for a unit that is about to be re-flashed")
    p.add_argument("--json", action="store_true", help="machine-readable report")
    p.add_argument("--dry-run", action="store_true",
                   help="print the exact ladder; dial nothing")
    p.set_defaults(func=_main)


def _main(args) -> int:
    plan = AdoptPlan(
        mac=args.mac, mgmt_ip=args.ip, hostname=args.hostname, ssh_key=args.key,
        via_switch=args.via, vlan=args.vlan, iface=args.iface,
        key_path=args.key_file, set_password=not args.no_password,
    )
    if args.dry_run:
        for line in _dry_run_ladder(plan):
            print(line)
        return 0
    if args.via:
        from conwrt.v6door import SwitchDoor
        door: Door = SwitchDoor(args.via, args.vlan, args.mac)
    elif args.iface:
        from conwrt.v6door import LocalDoor
        door = LocalDoor(args.iface, args.mac)
    else:
        print("need --via/--vlan or --iface", file=sys.stderr)
        return 2
    report = run_adoption(plan, door)
    if args.json:
        print(report.to_json())
    else:
        for g in report.gates:
            print(f"[{'PASS' if g.ok else 'FAIL'}] {g.name}: {g.detail}")
    return 0 if all(g.ok for g in report.gates) else 1


cmd_adopt = _main
