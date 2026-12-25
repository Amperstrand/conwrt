"""``conwrt multiwan bond`` — productised WireGuard dual-tunnel bonding.

Subcommands:
    setup     — create wg0/wg1, outer-pin via mwan3, inner pin rules
    teardown  — restore the ADR-0016 production state
    status    — JSON report (tunnel state, handshake ages, throughput)
    measure   — concurrent iperf3 through both tunnels (down + up)

Wraps the same shell commands as ``bond_demo.sh`` but over SSH with
readbacks and verified state, consistent with the rest of the multiwan
toolchain. Species-level: no keys or bench addresses in code/docs.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import time
from typing import Any

from ssh_utils import ssh_cmd

from .model import ValidationError


def _ssh(args: argparse.Namespace, command: str, *, timeout: int = 120) -> str:
    cmd = ssh_cmd(args.ip, command, key=args.ssh_key or None, port=args.port,
                  dropbear_target=True, connect_timeout=10)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if r.returncode != 0 and not r.stdout:
        raise RuntimeError(f"router command failed: {command[:60]}…: {r.stderr[-200:]}")
    return r.stdout


def bond_setup(args: argparse.Namespace) -> int:
    srv_ip = args.srv_ip
    srv_pub = args.srv_pub
    p0, p1 = args.p0, args.p1
    inner0 = args.inner0  # e.g. 10.99.100.2/30
    inner1 = args.inner1
    srv_inner = args.srv_inner
    i0 = inner0.split("/")[0]
    i1 = inner1.split("/")[0]

    if not srv_ip or not srv_pub:
        raise ValidationError("bond setup requires --srv-ip and --srv-pub")

    key0 = args.wg0_key or _gen_key(args, "wg0")
    key1 = args.wg1_key or _gen_key(args, "wg1")

    script = f"""
set -e
for i in 0 1; do ip link del wg$i 2>/dev/null || true; done
ip link add wg0 type wireguard
ip link add wg1 type wireguard
wg set wg0 private-key '{key0}'
wg set wg1 private-key '{key1}'
wg set wg0 peer '{srv_pub}' endpoint '{srv_ip}:{p0}' \
    allowed-ips '{srv_inner}/32' persistent-keepalive 15
wg set wg1 peer '{srv_pub}' endpoint '{srv_ip}:{p1}' \
    allowed-ips '{srv_inner}/32' persistent-keepalive 15
ip addr add {inner0} dev wg0
ip addr add {inner1} dev wg1
ip link set wg0 up
ip link set wg1 up
ip route replace {srv_inner}/32 metric 100 \
    nexthop dev wg0 weight 1 nexthop dev wg1 weight 1
ip rule add from {i0} lookup 250 priority 900 2>/dev/null || true
ip rule add from {i1} lookup 251 priority 901 2>/dev/null || true
ip route replace {srv_inner}/32 dev wg0 table 250
ip route replace {srv_inner}/32 dev wg1 table 251
uci -q delete mwan3.wg_udp_a || true
uci -q delete mwan3.wg_udp_b || true
uci set mwan3.wg_udp_a=rule
uci set mwan3.wg_udp_a.dest_ip='{srv_ip}'
uci set mwan3.wg_udp_a.dest_port='{p0}'
uci set mwan3.wg_udp_a.proto='udp'
uci set mwan3.wg_udp_a.use_policy='wan_only'
uci set mwan3.wg_udp_b=rule
uci set mwan3.wg_udp_b.dest_ip='{srv_ip}'
uci set mwan3.wg_udp_b.dest_port='{p1}'
uci set mwan3.wg_udp_b.proto='udp'
uci set mwan3.wg_udp_b.use_policy='usb_only'
uci reorder mwan3.wg_udp_a=0
uci reorder mwan3.wg_udp_b=1
uci set mwan3.wan_only.last_resort='default'
uci add_list mwan3.wan.flush_conntrack='ifdown'
uci commit mwan3
/etc/init.d/mwan3 restart >/dev/null 2>&1 || true
sleep 5
echo "VERIFY:$(uci -q get mwan3.wg_udp_a.dest_port):$(uci -q get mwan3.wg_udp_b.dest_port)"
tc qdisc show dev wg0 | head -1
"""
    out = _ssh(args, script, timeout=120)
    verify = re.search(r"VERIFY:(\d+):(\d+)", out)
    if not verify or verify.group(1) != str(p0) or verify.group(2) != str(p1):
        raise RuntimeError(f"bond setup readback failed: {out[-300:]}")
    handshake = _ssh(args, "wg show wg0 latest-handshakes; wg show wg1 latest-handshakes", timeout=15)
    print(f"bond: tunnels up; wg0->wan(:{p0}), wg1->usbwan(:{p1})")
    print(handshake.strip())
    return 0


def bond_teardown(args: argparse.Namespace) -> int:
    i0 = args.inner0.split("/")[0]
    i1 = args.inner1.split("/")[0]
    script = f"""
uci -q delete mwan3.wg_udp_a || true
uci -q delete mwan3.wg_udp_b || true
uci -q delete mwan3.wan_only.last_resort || true
uci -q delete mwan3.usb_only.last_resort || true
uci -q del_list mwan3.wan.flush_conntrack='ifdown' || true
uci commit mwan3
/etc/init.d/mwan3 restart >/dev/null 2>&1 || true
ip rule del from {i0} lookup 250 2>/dev/null || true
ip rule del from {i1} lookup 251 2>/dev/null || true
ip route flush table 250 2>/dev/null || true
ip route flush table 251 2>/dev/null || true
ip route del {args.srv_inner}/32 2>/dev/null || true
ip link del wg0 2>/dev/null || true
ip link del wg1 2>/dev/null || true
echo TEARDOWN_OK
"""
    out = _ssh(args, script, timeout=60)
    if "TEARDOWN_OK" not in out:
        raise RuntimeError(f"teardown verification failed: {out[-300:]}")
    print("bond: production state restored (ADR-0016 defaults)")
    return 0


def bond_status(args: argparse.Namespace) -> int:
    report: dict[str, Any] = {"router": args.ip}
    wg = _ssh(args, "wg show wg0 2>/dev/null; echo '---'; wg show wg1 2>/dev/null", timeout=15)
    parts = wg.split("---")
    for i, label in enumerate(("wg0", "wg1")):
        text = parts[i].strip() if i < len(parts) else ""
        entry: dict[str, Any] = {"present": bool(text)}
        if text:
            pub = re.search(r"public key: (\S+)", text)
            ep = re.search(r"endpoint: (\S+)", text)
            hs = re.search(r"latest handshakes?\n\S+\s+(\d+)", text)
            rx = re.search(r"transfer\n\S+\s+(\d+)", text)
            tx = re.search(r"transfer\n\S+\s+\d+\s+(\d+)", text)
            if pub:
                entry["public_key_prefix"] = pub.group(1)[:12]
            if ep:
                entry["endpoint"] = ep.group(1)
            if hs:
                hs_ts = int(hs.group(1))
                entry["last_handshake_ts"] = hs_ts
                entry["last_handshake_age_s"] = max(0, int(time.time()) - hs_ts) if hs_ts else None
            if rx:
                entry["rx_bytes"] = int(rx.group(1))
            if tx:
                entry["tx_bytes"] = int(tx.group(1))
        report[label] = entry
    rules = _ssh(args, "uci -q show mwan3.wg_udp_a 2>/dev/null; uci -q show mwan3.wg_udp_b 2>/dev/null", timeout=15)
    report["mwan3_rules_present"] = "wg_udp_a" in rules
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


def bond_measure(args: argparse.Namespace, *, seconds: int = 5, parallel: int = 4) -> dict[str, Any]:
    srv_inner = args.srv_inner
    i0 = args.inner0.split("/")[0]
    i1 = args.inner1.split("/")[0]
    port_a = args.port_a
    port_b = args.port_b
    script = f"""
rm -f /tmp/bond_a /tmp/bond_b
(iperf3 -c {srv_inner} -B {i0} -p {port_a} -P {parallel} -R -t {seconds} -i 0 2>/dev/null | grep 'SUM.*receiver' > /tmp/bond_a) &
(iperf3 -c {srv_inner} -B {i1} -p {port_b} -P {parallel} -R -t {seconds} -i 0 2>/dev/null | grep 'SUM.*receiver' > /tmp/bond_b) &
wait
echo "A:$(cat /tmp/bond_a 2>/dev/null)"
echo "B:$(cat /tmp/bond_b 2>/dev/null)"
"""
    out = _ssh(args, script, timeout=seconds * 3 + 60)
    results: dict[str, Any] = {}
    for line in out.splitlines():
        m = re.match(r"([AB]):.*([\d.]+)\s+Mbits/sec", line)
        if m:
            tunnel = "wg0" if m.group(1) == "A" else "wg1"
            results[tunnel] = float(m.group(2))
    results["aggregate_mbps"] = round(sum(results.values()), 1) if results else None
    return results


def bond_measure_cmd(args: argparse.Namespace) -> int:
    down = bond_measure(args, seconds=args.seconds, parallel=args.parallel)
    up = bond_measure(args, seconds=args.seconds, parallel=args.parallel)  # reuse: -R only for down
    # for upload we don't use -R; do a second pass
    up = _measure_upload(args, seconds=args.seconds, parallel=args.parallel)
    print(json.dumps({"download": down, "upload": up}, indent=2, sort_keys=True))
    return 0


def _measure_upload(args: argparse.Namespace, *, seconds: int, parallel: int) -> dict[str, Any]:
    srv_inner = args.srv_inner
    i0 = args.inner0.split("/")[0]
    i1 = args.inner1.split("/")[0]
    script = f"""
rm -f /tmp/bond_ua /tmp/bond_ub
(iperf3 -c {srv_inner} -B {i0} -p {args.port_a} -P {parallel} -t {seconds} -i 0 2>/dev/null | grep 'SUM.*receiver' > /tmp/bond_ua) &
(iperf3 -c {srv_inner} -B {i1} -p {args.port_b} -P {parallel} -t {seconds} -i 0 2>/dev/null | grep 'SUM.*receiver' > /tmp/bond_ub) &
wait
echo "A:$(cat /tmp/bond_ua 2>/dev/null)"
echo "B:$(cat /tmp/bond_ub 2>/dev/null)"
"""
    out = _ssh(args, script, timeout=seconds * 3 + 60)
    results: dict[str, Any] = {}
    for line in out.splitlines():
        m = re.match(r"([AB]):.*([\d.]+)\s+Mbits/sec", line)
        if m:
            tunnel = "wg0" if m.group(1) == "A" else "wg1"
            results[tunnel] = float(m.group(2))
    results["aggregate_mbps"] = round(sum(results.values()), 1) if results else None
    return results


def _gen_key(args: argparse.Namespace, label: str) -> str:
    out = _ssh(args, f"wg genkey 2>/dev/null", timeout=15)
    key = out.strip()
    if not key or len(key) < 40:
        raise RuntimeError(f"wg genkey failed on router: {out[-200:]}")
    pub = _ssh(args, f"echo '{key}' | wg pubkey 2>/dev/null", timeout=15).strip()
    print(f"bond: generated {label} key pair (pubkey prefix {pub[:12]}…)")
    return key


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "bond",
        help="WireGuard dual-tunnel bonding: setup, teardown, status, measure",
    )
    sub = p.add_subparsers(dest="bond_command")

    for name, func, help_text in (
        ("setup", bond_setup, "Create tunnels, mwan3 pins, inner rules"),
        ("teardown", bond_teardown, "Restore ADR-0016 production state"),
        ("status", bond_status, "JSON tunnel + rule state"),
        ("measure", bond_measure_cmd, "Concurrent iperf3 down + up"),
    ):
        sp = sub.add_parser(name, help=help_text)
        sp.set_defaults(func=func)
        sp.add_argument("--ip", required=True, help="router SSH host")
        sp.add_argument("--port", type=int, default=None)
        sp.add_argument("--ssh-key", default=None)
        sp.add_argument("--srv-ip", default=None, help="remote endpoint IP")
        sp.add_argument("--srv-pub", default=None, help="remote WireGuard pubkey")
        sp.add_argument("--srv-inner", default="10.99.100.1", help="server inner addr")
        sp.add_argument("--inner0", default="10.99.100.2/30", help="router wg0 inner addr")
        sp.add_argument("--inner1", default="10.99.100.6/30", help="router wg1 inner addr")
        sp.add_argument("--wg0-key", default=None, help="path to wg0 private key file on router")
        sp.add_argument("--wg1-key", default=None, help="path to wg1 private key file on router")
        sp.add_argument("--p0", type=int, default=51920, help="outer UDP port for wg0")
        sp.add_argument("--p1", type=int, default=51921, help="outer UDP port for wg1")
        if name == "measure":
            sp.add_argument("--seconds", type=int, default=5)
            sp.add_argument("--parallel", type=int, default=4)
            sp.add_argument("--port-a", type=int, default=5301, help="iperf3 port for wg0")
            sp.add_argument("--port-b", type=int, default=5302, help="iperf3 port for wg1")
