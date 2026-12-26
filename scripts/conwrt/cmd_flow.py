#!/usr/bin/env python3
# pyright: reportMissingImports=false, reportOptionalMemberAccess=false
"""Handler for `conwrt flow` — deploy or generate a composite flow.

list              show available flows
script            print a runnable host shell script
instructions      print Markdown instructions
run               execute the flow against an already-flashed router at --ip
                  (the unit's own release is read over SSH and judged first)
"""
from __future__ import annotations

import os
import subprocess
import sys
from types import SimpleNamespace
from typing import Optional

from flows import registry as flow_registry
from flows.render import render_flow_markdown, render_flow_shell, with_default_password_step
from model_loader import load_model
from profile.target import (
    MIN_SUPPORTED_RELEASE,
    UnresolvedTrack,
    UnsupportedRelease,
    require_supported_release,
)

#: What `flow run` asks the unit before anything runs: the release file when
#: the unit has one, a sentinel when it has none — so "reports no OpenWrt
#: release" and "could not read" are two different answers.
_RELEASE_READ_COMMAND = (
    "if [ -r /etc/openwrt_release ]; then cat /etc/openwrt_release; "
    "else echo NO_OPENWRT_RELEASE; fi"
)
_NO_RELEASE_SENTINEL = "NO_OPENWRT_RELEASE"


class UnitReleaseUnreadable(Exception):
    """The unit's release could not be read over SSH. Nothing is run: an
    unread unit is an unjudged one (fail closed)."""


def _unit_release(ip: str) -> Optional[str]:
    """The OpenWrt release the unit at *ip* reports (`DISTRIB_RELEASE`), read
    over SSH the way the rendered script itself reaches the unit — the
    operator's own ssh configuration and keys.

    ``None`` when the unit reports no OpenWrt release at all (stock or other
    firmware: there is no OpenWrt version to judge). ``""`` when it has a
    release file that names no release (judged like any other version that
    names none). Raises :class:`UnitReleaseUnreadable` when the read itself
    fails: no session, a timeout, a shell that cannot answer.
    """
    command = ["ssh", "-o", "ConnectTimeout=8", f"root@{ip}", _RELEASE_READ_COMMAND]
    try:
        read = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise UnitReleaseUnreadable(f"ssh to {ip} did not answer: {exc}") from exc
    lines = read.stdout.strip().splitlines()
    if _NO_RELEASE_SENTINEL in lines:
        return None
    if read.returncode != 0:
        stderr = read.stderr.strip().splitlines()
        why = stderr[-1].strip() if stderr else f"ssh exited {read.returncode}"
        raise UnitReleaseUnreadable(f"ssh to {ip} failed: {why}")
    for line in lines:
        if "=" in line:
            key, value = line.split("=", 1)
            if key.strip() == "DISTRIB_RELEASE":
                return value.strip().strip("'\"")
    return ""


def _parse_overrides(items: list[str]) -> dict[str, str]:
    params: dict[str, str] = {}
    for raw in items or []:
        if "=" not in raw:
            raise SystemExit(f"--set must be KEY=VALUE, got: {raw!r}")
        key, value = raw.split("=", 1)
        params[key] = value
    return params


def _resolve_flow(args) -> tuple[object, dict[str, str]]:
    flows = flow_registry()
    flow = flows.get(args.flow)
    if flow is None:
        known = ", ".join(sorted(flows)) or "none"
        raise SystemExit(f"Unknown flow {args.flow!r}. Known: {known}")
    params = _parse_overrides(args.overrides)
    missing = [name for name, pdef in flow.params.items() if pdef.required and name not in params]
    if missing:
        raise SystemExit(f"Missing required params for flow {args.flow!r}: {', '.join(missing)}")
    return flow, params


def cmd_flow(args: SimpleNamespace) -> int:
    flow_command = getattr(args, "flow_command", None) or "list"

    if flow_command == "list":
        flows = flow_registry()
        if not flows:
            print("No flows registered.")
            return 0
        for name, flow in sorted(flows.items()):
            print(f"  {name:20s} {flow.description[:72]}")
        return 0

    flow, params = _resolve_flow(args)
    from flows import Flow as _Flow, Step as _Step
    from flows import addons as _addons
    flow = _Flow(name=flow.name, description=flow.description,
                 params=flow.params, steps=list(flow.steps))

    for name in getattr(args, "addon", None) or []:
        addon = _addons.get(name)
        if addon is None:
            known = ", ".join(sorted(_addons.registry())) or "none"
            raise SystemExit(f"Unknown add-on {name!r}. Known: {known}")
        missing = [k for k, pdef in addon.params.items() if pdef.required and not params.get(k)]
        if missing:
            raise SystemExit(f"Add-on {name!r} requires --set {missing[0]}=VALUE")
        if addon.build_step is not None:
            flow.steps.append(addon.build_step({k: params.get(k, "") for k in addon.params}))

    # A flow must not leave a blank root password behind (owner decision
    # 2026-12-06; until then this step was opt-in via --set-password, and
    # `adopt` + a use-case apply left two bench units with a blank root hash).
    # Default ON; --no-password is the explicit way out. Decided AFTER the
    # add-ons so a flow that already sets a password — its own step or an
    # add-on — is left alone (flows.with_default_password_step). The default
    # step never replaces a password that exists; --addon random-password is
    # the explicit way to do that.
    wants_password = getattr(args, "set_password", False) or not getattr(args, "no_password", False)
    if wants_password:
        flow = with_default_password_step(flow)

    model = load_model(args.model_id)

    try:
        if flow_command == "script":
            sys.stdout.write(render_flow_shell(flow, model, params, version=args.version))
        elif flow_command == "instructions":
            sys.stdout.write(render_flow_markdown(flow, model, params, version=args.version))
        elif flow_command == "run":
            script = render_flow_shell(flow, model, params, version=args.version)
            # The unit decides before anything runs (the minimum supported
            # release, as on every other deploy path): what it reports over
            # SSH is judged here — below 25.12.7 is refused, a unit that
            # reports no OpenWrt release (stock or other firmware) has none
            # to judge, and a unit whose release cannot be read is not run
            # against. The override proceeds, with its warning.
            try:
                reported = _unit_release(args.ip)
            except UnitReleaseUnreadable as unreadable:
                raise SystemExit(
                    f"{unreadable} — nothing was run. `flow run` judges the release of the unit "
                    f"it is pointed at (the minimum supported release is {MIN_SUPPORTED_RELEASE}) "
                    f"and will not deploy onto a unit it could not read. Read it yourself "
                    f"(`ssh root@{args.ip} cat /etc/openwrt_release`); if it is at or above "
                    f"{MIN_SUPPORTED_RELEASE}, `flow script` prints what `run` would have executed."
                ) from None
            if reported is not None:
                require_supported_release(reported)
            env = {**os.environ, "IP": args.ip}
            # Three answers, named apart: the release; a release file that names
            # none (seen here only under the override — it is refused otherwise);
            # and no OpenWrt release file at all.
            said = reported or ("no stable release named" if reported == "" else "release not reported")
            sys.stderr.write(f"[flow] running {flow.name} on {args.model_id} at {args.ip} "
                             f"(OpenWrt {said})\n")
            return subprocess.run(["sh", "-c", script], env=env).returncode
        else:
            raise SystemExit(f"Unknown flow command: {flow_command!r}")
    except UnresolvedTrack as e:
        # a track that names no release is not rendered as itself
        # (releases/26/ is a 404): one line, nothing on stdout, exit 1
        raise SystemExit(str(e)) from None
    except UnsupportedRelease as e:
        # a version below the minimum supported release (25.12.7), or one
        # that names no stable release, is not rendered: the refusal — the
        # version found, the minimum, the way out — one line, exit 1
        raise SystemExit(str(e)) from None
    return 0
