#!/usr/bin/env python3
# pyright: reportMissingImports=false, reportOptionalMemberAccess=false
"""Handler for `conwrt flow` — deploy or generate a composite flow.

list              show available flows
script            print a runnable host shell script
instructions      print Markdown instructions
run               execute the flow against an already-flashed router at --ip
"""
from __future__ import annotations

import os
import subprocess
import sys
from types import SimpleNamespace

from flows import registry as flow_registry
from flows.render import render_flow_markdown, render_flow_shell, with_default_password_step
from model_loader import load_model
from profile.target import UnresolvedTrack, UnsupportedRelease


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
            env = {**os.environ, "IP": args.ip}
            sys.stderr.write(f"[flow] running {flow.name} on {args.model_id} at {args.ip}\n")
            sys.stderr.write("[flow] (assumes the router is already flashed and reachable)\n")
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
