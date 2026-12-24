"""``conwrt multiwan bench`` — physical multi-WAN benchmark tooling.

Two commands:

* ``bench-endpoint`` — provision the remote test endpoint ("the other end")
  on a Linux host over SSH: upload ``remote_endpoint.py``, run it detached,
  open the firewall port if ufw is present, and verify reachability.
* ``bench`` — run the ping/HTTP/throughput/failover/policy matrix against a
  router (mwan3/mwan4) with one remote endpoint, attributing traffic per
  uplink by source-bound requests and conntrack marks, and writing one JSON
  result file.

The bench is deliberately conservative on metered uplinks: throughput and
bulk sizes are configurable per uplink and default to small values for the
secondary.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from ssh_utils import scp_cmd, ssh_cmd

from .model import backend_config, backend_service


# ---------------------------------------------------------------------------
# remote process helpers


def _run(cmd: list[str], *, timeout: int = 60, input_text: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, input=input_text, capture_output=True, text=True,
                          timeout=timeout, check=False)


def _ssh(args: argparse.Namespace, command: str, *, timeout: int = 60) -> subprocess.CompletedProcess:
    cmd = ssh_cmd(args.ip, command, key=_key(args), port=args.port,
                  dropbear_target=True, connect_timeout=10)
    return _run(cmd, timeout=timeout, input_text=None)


def _scp(args: argparse.Namespace, local: Path, remote: str, *, timeout: int = 120) -> subprocess.CompletedProcess:
    cmd = scp_cmd(args.ip, str(local), remote, key=_key(args), port=args.port,
                  dropbear_target=True)
    return _run(cmd, timeout=timeout)


def _key(args: argparse.Namespace) -> str | None:
    return getattr(args, "ssh_key", None) or os.environ.get("CONWRT_SSH_KEY") or None


def endpoint_setup(args: argparse.Namespace) -> int:
    """Provision remote_endpoint.py on a Linux host over SSH."""
    endpoint = Path(__file__).resolve().parent / "remote_endpoint.py"
    if args.stop:
        r = _ssh(args,
                 "if [ -f /run/multiwan-endpoint.pid ]; then "
                 "kill $(cat /run/multiwan-endpoint.pid) 2>/dev/null; "
                 "rm -f /run/multiwan-endpoint.pid; fi; echo stopped", timeout=20)
        print(r.stdout.strip() or r.stderr.strip())
        return 0
    r = _scp(args, endpoint, "/usr/local/bin/multiwan-endpoint.py")
    if r.returncode != 0:
        print(r.stderr, file=sys.stderr)
        return 1
    fw = ""
    if args.open_firewall:
        fw = (
            f"command -v ufw >/dev/null 2>&1 && ufw allow {args.http_port}/tcp "
            f"comment 'multiwan bench endpoint' >/dev/null 2>&1 || true; "
            + (f"ufw allow {args.udp_port}/udp comment 'multiwan bench endpoint' >/dev/null 2>&1 || true; "
               if args.udp_port else "")
        )
    run = (
        f"{fw}"
        "if [ -f /run/multiwan-endpoint.pid ]; then "
        "kill $(cat /run/multiwan-endpoint.pid) 2>/dev/null; rm -f /run/multiwan-endpoint.pid; "
        "sleep 0.5; fi; "
        f"setsid nohup python3 /usr/local/bin/multiwan-endpoint.py "
        f"--http-port {args.http_port} "
        + (f"--udp-port {args.udp_port} --udp-log /var/log/multiwan-udp.log " if args.udp_port else "")
        + "--pidfile /run/multiwan-endpoint.pid "
        ">/var/log/multiwan-endpoint.log 2>&1 & "
        "sleep 1; "
        "curl -sS -m 3 http://127.0.0.1:%d/probe" % args.http_port
    )
    r = _ssh(args, run, timeout=40)
    ok = "ok" in r.stdout
    print(json.dumps({
        "endpoint": f"{args.ip}:{args.http_port}",
        "probe_ok": ok,
        "pid": r.stdout.strip().splitlines()[0] if r.stdout else None,
        "stderr": r.stderr[-300:] if not ok else "",
    }))
    return 0 if ok else 2


# ---------------------------------------------------------------------------
# bench helpers


def _sh(args: argparse.Namespace, command: str, *, timeout: int = 90) -> str:
    r = _ssh(args, command, timeout=timeout)
    if r.returncode != 0 and not r.stdout:
        raise RuntimeError(f"router command failed: {command[:80]}…: {r.stderr[-200:]}")
    return r.stdout


def _detect_src_ip(args: argparse.Namespace, iface: str) -> str | None:
    out = _sh(args, f"ip addr show dev {iface} 2>/dev/null | grep 'inet ' | head -1")
    m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", out)
    return m.group(1) if m else None


def _pct(values: list[float], q: float) -> float | None:
    if not values:
        return None
    vals = sorted(values)
    if len(vals) == 1:
        return round(vals[0], 6)
    k = q * (len(vals) - 1)
    f = int(k)
    c = min(f + 1, len(vals) - 1)
    frac = k - f
    return round(vals[f] * (1 - frac) + vals[c] * frac, 6)


def _stats(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"count": 0}
    return {
        "count": len(values),
        "mean": round(sum(values) / len(values), 6),
        "p50": _pct(values, 0.5),
        "p95": _pct(values, 0.95),
        "max": round(max(values), 6),
    }


_PING_LOSS_RE = re.compile(r"(\d+) packets transmitted, (\d+) (?:packets )?received", re.I)
_PING_RTT_RE = re.compile(r"round-trip min/avg/max(?:/[a-z]+)? = ([\d.]+)/([\d.]+)/([\d.]+)")


def _ping(args: argparse.Namespace, src_ip: str, host: str, *, count: int, size: int,
          interval: int = 1) -> dict[str, Any]:
    interval_opt = f"-i {interval} " if interval and interval >= 1 else ""
    out = _sh(
        args,
        f"ping -I {src_ip} -c {count} -s {size} {interval_opt}{host} 2>&1",
        timeout=max(30, int(count * max(1, interval) + 20)),
    )
    loss = retn = None
    m = _PING_LOSS_RE.search(out)
    if m:
        sent, received = int(m.group(1)), int(m.group(2))
        retn = round(100.0 * (sent - received) / max(1, sent), 2)
    rtt = {}
    m = _PING_RTT_RE.search(out)
    if m:
        rtt = {"min_ms": float(m.group(1)), "avg_ms": float(m.group(2)), "max_ms": float(m.group(3))}
    return {"size": size, "count": count, "loss_percent": retn, "rtt_ms": rtt}


def _curl_times(args: argparse.Namespace, src_ip: str, url: str, count: int) -> list[float]:
    out = _sh(
        args,
        f"for i in $(seq 1 {count}); do curl -sS -m 5 --interface {src_ip} -o /dev/null "
        f"-w '%{{http_code}} %{{time_total}}\\n' '{url}'; done",
        timeout=max(30, count * 6),
    )
    times: list[float] = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].startswith("2"):
            try:
                times.append(float(parts[1]))
            except ValueError:
                pass
    return times


def _curl_parallel(args: argparse.Namespace, src_ip: str, url: str, workers: int) -> dict[str, Any]:
    """One request per worker in parallel; returns wall time + per-request times."""
    out = _sh(
        args,
        f"start=$(cut -d' ' -f1 /proc/uptime); "
        f"for i in $(seq 1 {workers}); do "
        f"curl -sS -m 10 --interface {src_ip} -o /dev/null -w '%{{http_code}} %{{time_total}}\\n' '{url}' & "
        f"done; wait; end=$(cut -d' ' -f1 /proc/uptime); "
        f"awk -v a=$start -v b=$end 'BEGIN{{printf \"WALL %f\\n\", b-a}}'",
        timeout=60,
    )
    times = _parse_curl_lines(out)
    wall = None
    m = re.search(r"WALL ([0-9.]+)", out)
    if m:
        wall = float(m.group(1))
    return {"workers": workers, "wall_s": wall, "times": times,
            "ok": sum(1 for _, code, _t in times if code.startswith("2"))}


def _parse_curl_lines(text: str) -> list[tuple[str, str, float]]:
    out: list[tuple[str, str, float]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0][:1] in "12345" and not line.startswith("WALL"):
            try:
                out.append((line, parts[0], float(parts[1])))
            except ValueError:
                pass
    return out


def _iperf(args: argparse.Namespace, src_ip: str, host: str, *, seconds: int,
           reverse: bool, bitrate: str | None) -> dict[str, Any]:
    cmd = f"iperf3 -J -c {host} -B {src_ip} -t {seconds} -p {getattr(args, 'iperf_port', 5201)}"
    if reverse:
        cmd += " -R"
    if bitrate:
        cmd += f" -b {bitrate}"
    out = _sh(args, cmd, timeout=seconds + 30)
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return {"error": "iperf3 JSON parse failed", "raw_tail": out[-300:]}
    end = data.get("end", {})
    if reverse:
        bps = end.get("sum_sent", {}).get("bits_per_second") or end.get("sum_received", {}).get("bits_per_second")
    else:
        bps = end.get("sum_sent", {}).get("bits_per_second")
    err = data.get("error")
    return {"seconds": seconds, "reverse": reverse, "bitrate": bitrate,
            "mbps": round(bps / 1e6, 2) if bps else None,
            "retransmits": end.get("sum_sent", {}).get("retransmits"),
            "error": err}


def _mark_counts(args: argparse.Namespace, marks: dict[str, int]) -> dict[str, int]:
    out = _sh(args, "grep -o 'mark=[0-9]*' /proc/net/nf_conntrack 2>/dev/null", timeout=15)
    counts: dict[str, int] = {name: 0 for name in marks}
    counts["other"] = 0
    for value in re.findall(r"mark=(\d+)", out):
        matched = False
        for name, mark in marks.items():
            if int(value) == mark:
                counts[name] += 1
                matched = True
                break
        if not matched:
            counts["other"] += 1
    return counts


def _burst(args: argparse.Namespace, *, url: str, requests: int, marks: dict[str, int],
           src_ip: str | None = None) -> dict[str, Any]:
    """Run N default-policy requests (optionally source-bound) and attribute marks."""
    bind = f"--interface {src_ip} " if src_ip else ""
    before = _mark_counts(args, marks)
    out = _sh(
        args,
        f"for i in $(seq 1 {requests}); do curl -sS -m 5 {bind}-o /dev/null -w '%{{http_code}} %{{time_total}}\\n' '{url}'; done",
        timeout=max(60, requests * 6),
    )
    after = _mark_counts(args, marks)
    delta = {k: max(0, after[k] - before.get(k, 0)) for k in after}
    times = _parse_curl_lines(out)
    lats = [t for _l, _c, t in times]
    ok = sum(1 for _l, c, _t in times if c.startswith("2"))
    total = sum(delta.get(k, 0) for k in marks)
    dist = {k: delta.get(k, 0) for k in marks}
    dist_pct = {k: round(100.0 * v / total, 1) if total else None for k, v in dist.items()}
    return {"requests": requests, "ok": ok, "marks": dist, "marks_percent": dist_pct,
            "latency": _stats(lats)}


def _set_policy(args: argparse.Namespace, policy: str, *, cfg: str, rules: list[str] | None) -> list[str]:
    """Set use_policy/use_strategy on the given (or all) rule sections and restart."""
    option = "use_strategy" if args.backend == "mwan4" else "use_policy"
    if not rules:
        out = _sh(args, f"uci show {cfg} 2>/dev/null | grep '=rule' | cut -d. -f2 | cut -d= -f1")
        rules = [x.strip() for x in out.splitlines() if x.strip()]
    cmds = [f"uci set {cfg}.{r}.{option}='{policy}'" for r in rules]
    _sh(args, "uci revert %s >/dev/null 2>&1 || true; %s; uci commit %s; /etc/init.d/%s restart >/dev/null 2>&1"
        % (cfg, "; ".join(cmds), cfg, backend_service(args.backend)), timeout=120)
    return rules


def _wait_online(args: argparse.Namespace, *, uplinks: list[str], timeout: float = 60) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        out = _sh(args, "mwan3 status 2>/dev/null || mwan4 status 2>/dev/null", timeout=20)
        if all(re.search(rf"interface {re.escape(u)}(?:\s+\(\w+\))?\s+is\s+online", out) for u in uplinks):
            return True
        time.sleep(2)
    return False


# ---------------------------------------------------------------------------
# bench scenarios


def _bench(args: argparse.Namespace) -> int:
    cfg = backend_config(args.backend)
    remote = args.remote
    url = f"http://{remote}:{args.http_port}/probe"
    uplinks: dict[str, str] = {}
    srcs: dict[str, str] = {}
    for spec in args.uplink or []:
        name, iface = spec.split("=", 1)
        uplinks[name] = iface
        srcs[name] = _detect_src_ip(args, iface) or ""
    marks_raw: dict[str, str] = {}
    for chunk in (args.marks or "").split(","):
        if "=" in chunk:
            k, v = chunk.split("=", 1)
            marks_raw[k.strip()] = v.strip()
    marks = {k: int(v, 0) for k, v in marks_raw.items()}
    bytes_caps = parse_bytes_spec(getattr(args, "bytes", None))
    rules: list[str] | None = None
    if args.policy_rules:
        rules = [x for x in args.policy_rules.split(",") if x]

    results: dict[str, Any] = {
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "router": args.ip,
        "remote": remote,
        "http_port": args.http_port,
        "backend": args.backend,
        "uplinks": {name: {"iface": iface, "src_ip": srcs[name]} for name, iface in uplinks.items()},
        "marks": marks,
        "scenarios": {},
    }
    primary = args.primary if args.primary else next(iter(uplinks))
    secondary = next((u for u in uplinks if u != primary), None)
    original_policy = args.policy

    def record(name: str, data: dict[str, Any]) -> None:
        results["scenarios"][name] = data
        print(f"[bench] {name}: {json.dumps(data)[:220]}", flush=True)

    # -- per-uplink baselines ------------------------------------------------
    # Each uplink is measured under its own `<name>_only` policy (or the
    # --uplink-policy mapping): source-binding alone does not pin the route
    # when a faster default route exists, so the policy is what makes the
    # baseline honest. The egress IP is recorded as a cross-check.
    policy_map: dict[str, str] = {}
    for chunk in (getattr(args, "uplink_policy", "") or "").split(","):
        if "=" in chunk:
            k, v = chunk.split("=", 1)
            policy_map[k.strip()] = v.strip()
    for name, iface in uplinks.items():
        src = srcs[name]
        entry: dict[str, Any] = {"iface": iface, "src_ip": src}
        baseline_policy = policy_map.get(name, f"{name}_only")
        entry["baseline_policy"] = baseline_policy
        _set_policy(args, baseline_policy, cfg=cfg, rules=rules)
        time.sleep(6)
        try:
            entry["egress_ip"] = _sh(
                args, f"curl -sS -m 8 --interface {src} https://api.ipify.org 2>/dev/null", timeout=20,
            ).strip()
        except Exception as exc:  # noqa: BLE001 — non-fatal sanity check
            entry["egress_ip"] = None
            entry["egress_ip_error"] = str(exc)
        entry["ping_64"] = _ping(args, src, remote, count=args.ping_count, size=64)
        entry["ping_1200"] = _ping(args, src, remote, count=args.ping_count, size=1200)
        times = _curl_times(args, src, url, args.http_count)
        entry["http_seq"] = {"count": len(times), "latency": _stats(times)}
        entry["http_parallel"] = _curl_parallel(args, src, url, args.parallel)
        bytes_caps_entry = bytes_caps.get(name) if bytes_caps else None
        if args.iperf and src:
            entry["iperf_up"] = _iperf(args, src, remote, seconds=args.iperf_seconds,
                                       reverse=False,
                                       bitrate=bytes_caps_entry.get("up") if isinstance(bytes_caps_entry, dict) else None)
            entry["iperf_down"] = _iperf(args, src, remote, seconds=args.iperf_seconds,
                                         reverse=True,
                                         bitrate=bytes_caps_entry.get("down") if isinstance(bytes_caps_entry, dict) else None)
        record(f"uplink_{name}", entry)

    # -- policy matrix -------------------------------------------------------
    matrix: dict[str, Any] = {}
    matrix_policies = args.matrix_policies if args.matrix_policies is not None else \
        ["hot_standby", "balanced", f"{primary}_only", f"{secondary}_only"]
    for policy in matrix_policies:
        if secondary is None and policy.endswith("_only") and policy != f"{primary}_only":
            continue
        _set_policy(args, policy, cfg=cfg, rules=rules)
        t_wait0 = time.monotonic()
        online = _wait_online(args, uplinks=list(uplinks), timeout=90)
        entry = {"active_policy": policy,
                 "uplinks_online": online,
                 "online_wait_s": round(time.monotonic() - t_wait0, 1)}
        if args.matrix_requests:
            entry["burst"] = _burst(args, url=url, requests=args.matrix_requests, marks=marks)
        matrix[policy] = entry
    record("policy_matrix", matrix)

    # -- failover under each of the two interesting policies ----------------
    failover_policies = args.failover_policies if args.failover_policies is not None else ["hot_standby", "balanced"]
    for policy in failover_policies:
        _set_policy(args, policy, cfg=cfg, rules=rules)
        _wait_online(args, uplinks=list(uplinks), timeout=90)
        probe_log = "/tmp/mw-bench-probe.log"
        _sh(args, f"rm -f {probe_log}; (while true; do "
                  f"read up rest < /proc/uptime; "
                  f"out=$(curl -sS -m 2 -o /dev/null -w '%{{http_code}}' '{url}' 2>/dev/null); rc=$?; "
                  f"echo \"$up $rc $out\" >> {probe_log}; sleep 0.5; done) >/dev/null 2>&1 & "
                  f"echo $! > /tmp/mw-bench-probe.pid", timeout=15)
        t_down_out = _sh(args, f"read up rest < /proc/uptime; ifdown {primary}; echo UP:$up", timeout=20)
        t_down = float(re.search(r"UP:([0-9.]+)", t_down_out).group(1))
        deadline = time.monotonic() + 45
        first_fail = first_ok = None
        while time.monotonic() < deadline and (first_ok is None):
            log = _sh(args, f"cat {probe_log} 2>/dev/null", timeout=10)
            fails = [float(x.split()[0]) for x in log.splitlines() if x.split() and x.split()[1] != "0"]
            oks = [float(x.split()[0]) for x in log.splitlines() if x.split() and x.split()[1] == "0"]
            if fails and first_fail is None:
                first_fail = min(f for f in fails if f >= t_down - 0.05) if any(f >= t_down - 0.05 for f in fails) else None
                if first_fail is None:
                    first_fail = min(fails)
            if first_fail is not None:
                after = [o for o in oks if o > first_fail]
                if after:
                    first_ok = min(after)
            time.sleep(0.5)
        _sh(args, f"ifup {primary}", timeout=20)
        time.sleep(12)
        failback = _burst(args, url=url, requests=20, marks=marks)
        _sh(args, "[ -f /tmp/mw-bench-probe.pid ] && kill $(cat /tmp/mw-bench-probe.pid) 2>/dev/null; rm -f /tmp/mw-bench-probe.pid", timeout=10)
        conv = round((first_ok - t_down) * 1000, 1) if (first_ok and t_down) else None
        record(f"failover_{policy}", {
            "fault_uptime": t_down,
            "first_failure_uptime": first_fail,
            "first_success_uptime": first_ok,
            "convergence_ms": conv,
            "failback_burst": failback,
        })

    # -- balanced aggregation ------------------------------------------------
    _set_policy(args, "balanced", cfg=cfg, rules=rules)
    _wait_online(args, uplinks=list(uplinks), timeout=90)
    agg = _burst(args, url=url, requests=args.matrix_requests or 40, marks=marks)
    bulk = "http://%s:%d/bulk?bytes=%d" % (remote, args.http_port, args.bulk_bytes)
    b0 = _mark_counts(args, marks)
    t0 = time.time()
    _sh(args, f"curl -sS -m 60 -o /dev/null '{bulk}'; curl -sS -m 60 -o /dev/null '{bulk}'", timeout=150)
    elapsed = time.time() - t0
    b1 = _mark_counts(args, marks)
    agg_marks = {k: max(0, b1[k] - b0.get(k, 0)) for k in b1}
    record("balanced_aggregate", {
        "probe_burst": agg,
        "bulk_two_streams": {
            "bytes_each": args.bulk_bytes, "elapsed_s": round(elapsed, 2),
            "aggregate_mbps": round((2 * args.bulk_bytes * 8) / max(0.001, elapsed) / 1e6, 2),
            "marks_delta": agg_marks,
        },
    })

    # -- restore ------------------------------------------------------------
    _set_policy(args, original_policy, cfg=cfg, rules=rules)
    time.sleep(6)
    results["restored_policy"] = original_policy
    results["final_online"] = _wait_online(args, uplinks=list(uplinks), timeout=45)
    record("restore", {"policy": original_policy, "all_uplinks_online": results["final_online"]})

    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n")
        print(f"wrote {out}", flush=True)
    return 0


# ---------------------------------------------------------------------------
# CLI


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    ep = subparsers.add_parser(
        "bench-endpoint",
        help="Provision the remote multi-WAN test endpoint over SSH",
    )
    ep.add_argument("--ip", required=True, help="remote endpoint host")
    ep.add_argument("--port", type=int, default=None)
    ep.add_argument("--ssh-key", default=None)
    ep.add_argument("--http-port", type=int, default=18080)
    ep.add_argument("--udp-port", type=int, default=18081)
    ep.add_argument("--open-firewall", action="store_true", help="run `ufw allow` if ufw exists")
    ep.add_argument("--stop", action="store_true")
    ep.set_defaults(func=endpoint_setup)

    b = subparsers.add_parser(
        "bench",
        help="Run the physical multi-WAN benchmark matrix on a router",
    )
    b.add_argument("--ip", required=True, help="router SSH host")
    b.add_argument("--port", type=int, default=None)
    b.add_argument("--ssh-key", default=None)
    b.add_argument("--backend", default="mwan3", choices=("mwan3", "mwan3-nft", "mwan4"))
    b.add_argument("--remote", required=True, help="remote endpoint IP/hostname")
    b.add_argument("--http-port", type=int, default=18080)
    b.add_argument("--uplink", action="append", required=True,
                   help="logical=iface mapping, e.g. --uplink wan=eth0 --uplink wanb=usb0")
    b.add_argument("--primary", default=None, help="primary uplink name (default: first)")
    b.add_argument("--policy", default="hot_standby", help="policy to restore at the end")
    b.add_argument("--policy-rules", default=None,
                   help="comma-separated rule sections to switch (default: all rule sections)")
    b.add_argument("--marks", default="wan=0x100,wanb=0x200",
                   help="uplink name=connmark map for attribution")
    b.add_argument("--uplink-policy", default=None,
                   help="per-uplink policy used for the baseline tests, "
                        "e.g. \"wan=wan_only,wanb=wanb_only\" (default: <name>_only)")
    b.add_argument("--ping-count", type=int, default=50)
    b.add_argument("--http-count", type=int, default=20)
    b.add_argument("--parallel", type=int, default=16)
    b.add_argument("--matrix-requests", type=int, default=40)
    b.add_argument("--matrix-policies", nargs="*", default=None)
    b.add_argument("--failover-policies", nargs="*", default=["hot_standby", "balanced"])
    b.add_argument("--bytes", default="wanb=up:8M,down:8M",
                   help="per-uplink iperf bitrate caps, e.g. wan=up:100M,down:100M,wanb=up:8M,down:8M")
    b.add_argument("--iperf", action="store_true", default=True)
    b.add_argument("--no-iperf", dest="iperf", action="store_false")
    b.add_argument("--iperf-port", type=int, default=5201)
    b.add_argument("--iperf-seconds", type=int, default=4)
    b.add_argument("--bulk-bytes", type=int, default=4_000_000,
                   help="bytes per stream for the balanced aggregation bulk test")
    b.add_argument("--output", default=None, help="JSON results path")
    b.set_defaults(func=_bench)


def main(argv: list[str] | None = None) -> int:  # pragma: no cover - CLI wrapper
    parser = argparse.ArgumentParser(description=__doc__)
    add_parser(parser)
    args = parser.parse_args(argv)
    return args.func(args)


def parse_bytes_spec(spec: str | None) -> dict[str, dict[str, str]]:
    """Parse ``wan=up:100M+down:100M,wanb=up:8M+down:8M`` into nested dicts."""
    out: dict[str, dict[str, str]] = {}
    if not spec:
        return out
    for chunk in spec.split(","):
        if "=" not in chunk:
            continue
        name, caps = chunk.split("=", 1)
        entry: dict[str, str] = {}
        for cap in caps.split("+"):
            if ":" in cap:
                direction, value = cap.split(":", 1)
                if direction in ("up", "down"):
                    entry[direction] = value
        if entry:
            out[name.strip()] = entry
    return out


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
