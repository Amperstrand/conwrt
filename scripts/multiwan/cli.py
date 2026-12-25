"""``conwrt multiwan`` command implementation."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from ssh_utils import scp_cmd, ssh_cmd

from .model import BACKENDS, load_config, render_config_json
from .render import (
    render_apply_script,
    render_policy_script,
    render_rollback_script,
)
from .status import diagnose, remote_status_script

PACKAGE_INFO = {
    "mwan3": {
        "package": "mwan3",
        "source": "OpenWrt official feed (net/mwan3)",
        "openwrt_25_12": "2.12.0-r3 (feed); 2.12.5-1 on master",
        "upstream": "https://github.com/openwrt/packages/tree/master/net/mwan3",
        "license": "GPL-2.0",
        "install": "apk add mwan3 (plus iptables-nft / ip6tables-nft on 24.10+)",
    },
    "mwan3-nft": {
        "package": "mwan3",
        "version": "3.6.12-1",
        "source": "dl12345/mwan3 GitHub release (OpenWrt 25.12)",
        "release_base": "https://github.com/dl12345/mwan3/releases/download/v3.6.12-1/",
        "x86_64_asset": "mwan3-3.6.12-1_openwrt-25.12_x86_64.apk",
        "sha256_x86_64": "f919b3650794500ddd1cc96cb54ae0a240062eadd23af6708de1c9e6bd764699",
        "asset_naming": "mwan3-<ver>_openwrt-<release>_<arch>.apk",
        "upstream": "https://github.com/dl12345/mwan3",
        "license": "GPL-2.0 (Makefile declaration; no repo LICENSE file at audit)",
        "conflicts": "mwan3 (official feed package)",
        "install": "apk add --allow-untrusted /tmp/<asset> (deps from OpenWrt feed)",
    },
    "mwan4": {
        "package": "mwan4",
        "version": "0.1.1-r4",
        "source": "MOSSDeF package repo (OpenWrt 25.12)",
        "x86_64_url": "https://raw.githubusercontent.com/mossdef-org/repo.mossdef.org/main/releases/25.12/x86_64/mwan4-0.1.1-r4.apk",
        "sha256_x86_64": "64bd46e385bdc2d3a273a943dfbb65b5279ec9b7f2238bcfd8720274449681a6",
        "repo_base": "https://github.com/mossdef-org/repo.mossdef.org",
        "upstream": "https://github.com/mossdef-org/mwan4",
        "license": "AGPL-3.0-or-later",
        "conflicts": "mwan3",
        "install": "apk add --allow-untrusted /tmp/mwan4-0.1.1-r4.apk (deps from OpenWrt feed)",
    },
}


def add_parser(subparsers: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = subparsers.add_parser(
        "multiwan",
        help="Backend-neutral multi-WAN policy: validate, render, apply, switch, diagnose, rollback",
    )
    sub = parser.add_subparsers(dest="multiwan_command")

    validate = sub.add_parser("validate", help="Validate a multi-WAN config file")
    validate.add_argument("--config", required=True, help="TOML or JSON multi-WAN config")
    validate.add_argument("--json", action="store_true", dest="json_output")
    validate.set_defaults(func=cmd_validate)

    render = sub.add_parser("render", help="Render UCI ops or a remote shell script")
    render.add_argument("--config", required=True)
    render.add_argument("--json", action="store_true", dest="json_output",
                        help="Print the normalized logical config as JSON")
    render.add_argument("--apply-script", action="store_true",
                        help="Print the full idempotent apply script (default)")
    render.add_argument("--policy-script", metavar="POLICY", default=None,
                        help="Print a runtime policy-switch script for POLICY")
    render.set_defaults(func=cmd_render)

    rollback_script = sub.add_parser("rollback-script", help="Print the rollback script")
    rollback_script.add_argument("--backend", required=True, choices=BACKENDS)
    rollback_script.set_defaults(func=cmd_rollback_script)

    apply_p = sub.add_parser("apply", help="Apply a config to a router over SSH")
    apply_p.add_argument("--config", required=True)
    apply_p.add_argument("--ip", required=True)
    apply_p.add_argument("--port", type=int, default=None)
    apply_p.add_argument("--ssh-key", default=None)
    apply_p.add_argument("--dry-run", action="store_true",
                         help="Print the generated script instead of running it")
    apply_p.add_argument("--install", action="store_true",
                         help="Install the backend package from the OpenWrt feed (mwan3 only)")
    apply_p.add_argument("--package", action="append", default=[],
                         help="Local .apk/.ipk to upload and install before applying (repeatable)")
    apply_p.set_defaults(func=cmd_apply)

    policy = sub.add_parser("policy", help="Switch the active policy at runtime")
    policy.add_argument("--config", required=True)
    policy.add_argument("--policy", required=True)
    policy.add_argument("--ip", required=True)
    policy.add_argument("--port", type=int, default=None)
    policy.add_argument("--ssh-key", default=None)
    policy.add_argument("--dry-run", action="store_true")
    policy.set_defaults(func=cmd_policy)

    status = sub.add_parser("status", help="Collect and diagnose backend status")
    status.add_argument("--backend", required=True, choices=BACKENDS)
    status.add_argument("--ip", required=True)
    status.add_argument("--port", type=int, default=None)
    status.add_argument("--ssh-key", default=None)
    status.add_argument("--json", action="store_true", dest="json_output")
    status.set_defaults(func=cmd_status)

    rollback = sub.add_parser("rollback", help="Restore the previous backend config")
    rollback.add_argument("--backend", required=True, choices=BACKENDS)
    rollback.add_argument("--ip", required=True)
    rollback.add_argument("--port", type=int, default=None)
    rollback.add_argument("--ssh-key", default=None)
    rollback.add_argument("--dry-run", action="store_true")
    rollback.set_defaults(func=cmd_rollback)

    pkg = sub.add_parser("package-info", help="Show pinned package sources and license notes")
    pkg.add_argument("--backend", choices=BACKENDS, default=None)
    pkg.add_argument("--json", action="store_true", dest="json_output")
    pkg.set_defaults(func=cmd_package_info)

    from .sqm import add_parser as add_sqm_parser
    add_sqm_parser(sub)

    from .bond import add_parser as add_bond_parser
    add_bond_parser(sub)

    from .policy_auto import add_parser as add_policy_auto_parser
    add_policy_auto_parser(sub)

    from .bench import add_parser as add_bench_parser
    add_bench_parser(sub)
    return parser


def _key(args: argparse.Namespace) -> str | None:
    return args.ssh_key or os.environ.get("CONWRT_SSH_KEY") or None


def _remote(args: argparse.Namespace, command: str, *, input_text: str | None = None,
            timeout: int = 180) -> subprocess.CompletedProcess:
    cmd = ssh_cmd(
        args.ip, command, key=_key(args), port=args.port, dropbear_target=True,
        connect_timeout=10,
    )
    return subprocess.run(
        cmd, input=input_text, capture_output=True, text=True, timeout=timeout, check=False,
    )


def _upload(args: argparse.Namespace, local: Path) -> None:
    cmd = scp_cmd(
        args.ip, str(local), f"/tmp/{local.name}", key=_key(args), port=args.port,
        dropbear_target=True,
    )
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"scp failed: {r.stderr.strip() or r.stdout.strip()}")


def _run_script(args: argparse.Namespace, script: str, name: str,
                timeout: int = 180) -> subprocess.CompletedProcess:
    remote = f"/tmp/conwrt-multiwan-{name}.sh"
    command = f"cat > {remote} && chmod +x {remote} && sh {remote}"
    return _remote(args, command, input_text=script, timeout=timeout)


def _install_packages(args: argparse.Namespace) -> None:
    packages: list[Path] = []
    for raw in args.package:
        path = Path(raw)
        if not path.is_file():
            raise FileNotFoundError(f"package not found: {path}")
        _upload(args, path)
        packages.append(path)
    if packages:
        names = " ".join(f"/tmp/{p.name}" for p in packages)
        command = (
            f"if command -v apk >/dev/null 2>&1; then "
            f"apk update >/dev/null && apk add --allow-untrusted {names}; "
            f"else opkg update >/dev/null && opkg install {names}; fi"
        )
        r = _remote(args, command, timeout=300)
        if r.returncode != 0:
            raise RuntimeError(f"package install failed: {r.stderr.strip() or r.stdout.strip()}")
    if getattr(args, "install", False):
        config = load_config(args.config)
        if config.backend != "mwan3":
            raise RuntimeError(
                f"--install only supports the OpenWrt feed backend mwan3; "
                f"use --package for {config.backend}"
            )
        command = (
            "if command -v apk >/dev/null 2>&1; then "
            "apk update && apk add mwan3; "
            "else opkg update && opkg install mwan3; fi"
        )
        r = _remote(args, command, timeout=300)
        if r.returncode != 0:
            raise RuntimeError(f"mwan3 install failed: {r.stderr.strip() or r.stdout.strip()}")


def cmd_validate(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if args.json_output:
        print(render_config_json(cfg), end="")
    else:
        print(
            f"valid: backend={cfg.backend} uplinks={len(cfg.uplinks)} "
            f"policies={len(cfg.policies)} active_policy={cfg.active_policy}"
        )
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if args.json_output:
        print(render_config_json(cfg), end="")
    elif args.policy_script:
        print(render_policy_script(cfg, args.policy_script), end="")
    else:
        print(render_apply_script(cfg), end="")
    return 0


def cmd_rollback_script(args: argparse.Namespace) -> int:
    print(render_rollback_script(args.backend), end="")
    return 0


def cmd_apply(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    script = render_apply_script(cfg)
    if args.dry_run:
        print(script, end="")
        return 0
    _install_packages(args)
    r = _run_script(args, script, f"apply-{cfg.backend}")
    if r.stdout:
        print(r.stdout, end="")
    if r.returncode != 0:
        print(r.stderr, file=sys.stderr, end="")
        return r.returncode
    return 0


def cmd_policy(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    script = render_policy_script(cfg, args.policy)
    if args.dry_run:
        print(script, end="")
        return 0
    r = _run_script(args, script, f"policy-{cfg.backend}")
    if r.stdout:
        print(r.stdout, end="")
    if r.returncode != 0:
        print(r.stderr, file=sys.stderr, end="")
        return r.returncode
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    r = _remote(args, remote_status_script(args.backend), timeout=60)
    if r.returncode != 0 and not r.stdout:
        print(r.stderr, file=sys.stderr, end="")
        return r.returncode
    report = diagnose(args.backend, r.stdout)
    if args.json_output:
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["healthy"] else 2
    print(f"backend: {report['backend']}")
    print(f"service: {'running' if report['service_running'] else 'stopped'}")
    print(f"healthy: {'yes' if report['healthy'] else 'no'}")
    for name, info in report["interfaces"].items():
        line = f"interface {name}: {info['status']} (tracking {info['tracking']})"
        if info.get("online"):
            line += f" online {info['online']}"
        print(line)
    for family in ("ipv4", "ipv6"):
        policies = report["policies"].get(family, {})
        if policies:
            parts = []
            for pname, pdata in policies.items():
                members = ", ".join(
                    f"{m['uplink']}:{m['weight_percent']}%" if m["weight_percent"] is not None else m["uplink"]
                    for m in pdata["members"]
                )
                parts.append(f"{pname}=[{members}]")
            print(f"policies {family}: " + "; ".join(parts))
    for warning in report["warnings"]:
        print(f"warning: {warning}")
    return 0 if report["healthy"] else 2


def cmd_rollback(args: argparse.Namespace) -> int:
    script = render_rollback_script(args.backend)
    if args.dry_run:
        print(script, end="")
        return 0
    r = _run_script(args, script, f"rollback-{args.backend}")
    if r.stdout:
        print(r.stdout, end="")
    if r.returncode != 0:
        print(r.stderr, file=sys.stderr, end="")
        return r.returncode
    return 0


def cmd_package_info(args: argparse.Namespace) -> int:
    if args.backend:
        data = {args.backend: PACKAGE_INFO[args.backend]}
    else:
        data = PACKAGE_INFO
    if args.json_output:
        print(json.dumps(data, indent=2, sort_keys=True))
    else:
        for backend, info in data.items():
            print(f"{backend}:")
            for key, value in info.items():
                print(f"  {key}: {value}")
    return 0
