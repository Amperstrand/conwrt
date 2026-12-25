"""``conwrt multiwan sqm-autotune`` — measure bufferbloat, fit CAKE, verify.

One command that turns the "is my uplink bloated?" question into numbers:

1. measure the idle RTT of an uplink (source-bound ping),
2. measure RTT under bidirectional load (the bufferbloat baseline),
3. probe the uplink's raw TCP capacity (needs an iperf3 server, e.g. the
   ``bench-endpoint`` host),
4. compute CAKE rates at a conservative fraction of capacity
   (default 80 %, with floors), write the UCI ``sqm`` instance, enable and
   start the service,
5. re-measure under load and print a before/after report (JSON with
   ``--json``).

Rollback: the pre-existing ``sqm`` instance (if any) is saved to
``/etc/conwrt/sqm-autotune.bak`` and restored by ``--rollback``.

Species-level notes live in ``docs/multiwan/SQM-AUTOTUNE.md``.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from typing import Any

from ssh_utils import ssh_cmd

from .model import ValidationError


def _ssh(args: argparse.Namespace, command: str, *, timeout: int = 120) -> str:
    cmd = ssh_cmd(args.ip, command, key=args.ssh_key or None, port=args.port,
                  dropbear_target=True, connect_timeout=10)
    r = subprocess.run(cmd, input=None, capture_output=True, text=True,
                       timeout=timeout, check=False)
    if r.returncode != 0 and not r.stdout:
        raise RuntimeError(f"router command failed: {command[:60]}…: {r.stderr[-200:]}")
    return r.stdout


# ---------------------------------------------------------------------------
# measurement primitives


def _parse_ping_values(text: str) -> list[float]:
    out: list[float] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line == "timeout":
            continue  # caller counts timeouts separately
        try:
            out.append(float(line))
        except ValueError:
            continue
    return out


def _stats(values: list[float], timeouts: int = 0) -> dict[str, Any]:
    if not values:
        return {"samples": 0, "timeouts": timeouts}
    srt = sorted(values)
    return {
        "samples": len(values),
        "timeouts": timeouts,
        "avg_ms": round(sum(values) / len(values), 1),
        "p50_ms": round(srt[len(srt) // 2], 1),
        "p95_ms": round(srt[int(len(srt) * 0.95)], 1),
        "max_ms": round(max(values), 1),
    }


def measure_under_load(args: argparse.Namespace, src_ip: str, host: str, *,
                       seconds: int = 10, remote_port: int = 5201) -> dict[str, Any]:
    """Ping 1pps via *src_ip* while 4-stream iperf3 down+up runs against *host*."""
    script = f"""
rm -f /tmp/sqm-ping.txt
(while true; do
  P=$(ping -I {src_ip} -c 1 -W 2 {host} 2>/dev/null | grep -o 'time=[0-9.]*' | cut -d= -f2)
  echo "${{P:-timeout}}" >> /tmp/sqm-ping.txt
  sleep 1
done) >/dev/null 2>&1 & echo $! > /tmp/sqm-ping.pid
iperf3 -c {host} -B {src_ip} -p {remote_port} -P 4 -R -t {seconds} -i 0 >/dev/null 2>&1
iperf3 -c {host} -B {src_ip} -p {remote_port} -P 4 -t {seconds} -i 0 >/dev/null 2>&1
kill $(cat /tmp/sqm-ping.pid) 2>/dev/null
cat /tmp/sqm-ping.txt
"""
    out = _ssh(args, script, timeout=seconds * 3 + 60)
    timeouts = sum(1 for line in out.splitlines() if line.strip() == "timeout")
    return _stats(_parse_ping_values(out), timeouts)


def measure_idle(args: argparse.Namespace, src_ip: str, host: str) -> dict[str, Any]:
    out = _ssh(args, f"ping -I {src_ip} -c 10 {host} 2>&1", timeout=40)
    values = [float(x) for x in re.findall(r"time=([\d.]+)", out)]
    return _stats(values)


def _iperf_mbps(args: argparse.Namespace, src_ip: str, host: str, *, reverse: bool,
                seconds: int = 4, remote_port: int = 5201) -> float | None:
    flags = "-R " if reverse else ""
    out = _ssh(args, f"iperf3 -c {host} -B {src_ip} -p {remote_port} {flags}-P 4 -t {seconds} -i 0 2>/dev/null | grep receiver",
               timeout=seconds * 3 + 30)
    m = re.search(r"([\d.]+)\s+Mbits/sec", out)
    return float(m.group(1)) if m else None


def sqm_rates(download_mbps: float | None, upload_mbps: float | None, *,
              fraction: float = 0.8, min_down_kbit: int = 20000,
              min_up_kbit: int = 2000) -> dict[str, int]:
    """CAKE rates at *fraction* of measured capacity, with sane floors."""
    down = int(max(min_down_kbit, (download_mbps or 0) * 1000 * fraction))
    up = int(max(min_up_kbit, (upload_mbps or 0) * 1000 * fraction))
    return {"download": down, "upload": up}


# ---------------------------------------------------------------------------
# apply / rollback


def _current_sqm(args: argparse.Namespace, iface: str) -> dict[str, Any] | None:
    out = _ssh(args, f"uci -q show sqm.{iface} 2>/dev/null", timeout=15)
    if not out.strip():
        return None
    data: dict[str, Any] = {}
    for line in out.splitlines():
        key, _, val = line.partition("=")
        data[key.split(".")[-1]] = val
    return data


def apply_sqm(args: argparse.Namespace, iface: str, rates: dict[str, int],
              diffserv: str = "off") -> None:
    diffserv_lines = ""
    if diffserv != "off":
        diffserv_lines = (f"uci set sqm.{iface}.eqdisc_opts='{{ds}}'\n"
                           f"uci set sqm.{iface}.iqdisc_opts='{{ds}} wash'")
    script = f"""
uci -q delete sqm.{iface} || true
uci set sqm.{iface}=queue
uci set sqm.{iface}.enabled='1'
uci set sqm.{iface}.interface='{iface}'
uci set sqm.{iface}.download='{rates["download"]}'
uci set sqm.{iface}.upload='{rates["upload"]}'
uci set sqm.{iface}.qdisc='cake'
uci set sqm.{iface}.script='piece_of_cake.qos'
{diffserv_lines.format(ds=diffserv)}
uci set sqm.{iface}.verbosity='1'
uci commit sqm
command -v uci >/dev/null && [ "$(uci -q get sqm.{iface}.download)" = '{rates["download"]}' ] || exit 31
[ "$(uci -q get sqm.{iface}.upload)" = '{rates["upload"]}' ] || exit 32
/etc/init.d/sqm enable >/dev/null 2>&1 || true
/etc/init.d/sqm start >/dev/null 2>&1 || /etc/init.d/sqm restart >/dev/null 2>&1
tc qdisc show dev {iface} | grep -q 'qdisc cake' || exit 33
"""
    out = _ssh(args, script, timeout=60)
    if "exit 31" in out or "exit 32" in out or "exit 33" in out or out.strip():
        # _ssh only raises when there is no stdout; surface silent failures
        raise RuntimeError(f"sqm apply verification failed: {out[-300:]}")


def rollback_sqm(args: argparse.Namespace, iface: str) -> None:
    script = f"""
if [ -f /etc/conwrt/sqm-autotune.bak ]; then
    uci -q import sqm < /etc/conwrt/sqm-autotune.bak || true
else
    uci -q delete sqm.{iface} || true
fi
uci commit sqm
/etc/init.d/sqm restart >/dev/null 2>&1 || true
tc qdisc show dev {iface} | head -1
"""
    print(_ssh(args, script, timeout=60).strip())


def sqm_autotune(args: argparse.Namespace) -> int:
    if not getattr(args, "force", False) and not args.rollback:
        shaped = _ssh(args, f"tc qdisc show dev {args.iface} 2>/dev/null | grep -c 'qdisc cake'", timeout=15).strip()
        if shaped and shaped != "0":
            raise ValidationError(
                f"{args.iface} is already shaped with CAKE; run with --rollback first "
                "(or --force to re-fit from the shaped rate, which would compound downward)")
    src_ip = args.src_ip or _detect_src(args, args.iface)
    if not src_ip:
        raise ValidationError(f"could not detect source IP for {args.iface}")
    report: dict[str, Any] = {
        "router": args.ip, "iface": args.iface, "src_ip": src_ip,
        "remote": args.remote, "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

    report["idle"] = measure_idle(args, src_ip, args.remote)
    print(f"[sqm] idle: {report['idle']}", flush=True)
    report["before"] = measure_under_load(args, src_ip, args.remote, seconds=args.seconds, remote_port=args.remote_port)
    print(f"[sqm] before: {report['before']}", flush=True)

    if args.rollback:
        rollback_sqm(args, args.iface)
        report["after"] = measure_under_load(args, src_ip, args.remote, seconds=args.seconds, remote_port=args.remote_port)
        report["rollback"] = True
    else:
        down = _iperf_mbps(args, src_ip, args.remote, reverse=True)
        up = _iperf_mbps(args, src_ip, args.remote, reverse=False)
        report["capacity_mbps"] = {"download": down, "upload": up}
        rates = sqm_rates(down, up, fraction=args.fraction)
        report["sqm_rates_kbit"] = rates
        report["diffserv"] = getattr(args, "diffserv", "off")
        bak = _current_sqm(args, args.iface)
        if bak:
            report["previous_instance"] = bak
            _ssh(args, "mkdir -p /etc/conwrt; uci export sqm > /etc/conwrt/sqm-autotune.bak", timeout=15)
        apply_sqm(args, args.iface, rates, diffserv=getattr(args, 'diffserv', 'off'))
        time.sleep(2)
        report["after"] = measure_under_load(args, src_ip, args.remote, seconds=args.seconds, remote_port=args.remote_port)
        print(f"[sqm] after: {report['after']}", flush=True)
        b, a = report["before"], report["after"]
        if b.get("avg_ms") and a.get("avg_ms"):
            report["improvement"] = {
                "avg_ms_delta": round(b["avg_ms"] - a["avg_ms"], 1),
                "p95_ms_delta": round(b.get("p95_ms", 0) - a.get("p95_ms", 0), 1),
            }

    print(json.dumps(report, indent=2, sort_keys=True))
    if args.output:
        from pathlib import Path
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 0


def _detect_src(args: argparse.Namespace, iface: str) -> str | None:
    out = _ssh(args, f"ip addr show dev {iface} 2>/dev/null | grep 'inet ' | head -1", timeout=15)
    m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", out)
    return m.group(1) if m else None


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "sqm-autotune",
        help="Measure uplink bufferbloat, fit CAKE rates, apply and verify",
    )
    p.add_argument("--ip", required=True, help="router SSH host")
    p.add_argument("--port", type=int, default=None)
    p.add_argument("--ssh-key", default=None)
    p.add_argument("--iface", required=True, help="uplink device to shape (e.g. usb0)")
    p.add_argument("--src-ip", default=None, help="uplink source IP (default: detect)")
    p.add_argument("--remote", required=True, help="iperf3 server host (bench-endpoint)")
    p.add_argument("--remote-port", type=int, default=5201, help="iperf3 server port on --remote")
    p.add_argument("--seconds", type=int, default=10, help="load window per direction")
    p.add_argument("--fraction", type=float, default=0.8, help="capacity fraction for CAKE rates")
    p.add_argument("--diffserv", default="off", choices=("off", "diffserv3", "diffserv4"),
                   help="CAKE tin structure (off = besteffort; diffserv3/4 honour DSCP)")
    p.add_argument("--rollback", action="store_true", help="restore the pre-autotune sqm config")
    p.add_argument("--force", action="store_true", help="re-fit even if the iface is already CAKE-shaped")
    p.add_argument("--output", default=None, help="JSON report path")
    p.set_defaults(func=sqm_autotune)
