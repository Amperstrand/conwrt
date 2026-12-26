"""Flow-level params must reach the use case that a step applies.

`_apply_use_case_ops(step)` rendered a use case from `step.use_case_params`
only; the flow-level `params` never reached it. That was invisible because every
flow hardcodes its literals (e.g. `tollgate.py` passes `"gateway_name":
"TollGate"` as a constant). It breaks the moment a preset has a required
operator-supplied field: the flow can declare the parameter, collect it from the
operator, and still render the empty default.

These tests drive the real render path so they fail on the gap itself rather than
on a copy of it. They register a throwaway use case rather than depending on any
particular preset existing.
"""
from __future__ import annotations

import sys
from pathlib import Path

import subprocess

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))



PROBE = "flow-param-probe"


def _render(step_params: dict, flow_params: dict) -> str:
    """Render in a SUBPROCESS so the probe use case never enters this process's
    registry: tests/test_readme_status.py compares the README's generated preset
    census against the registry, so an in-process registration would fail it."""
    code = f"""
import sys
sys.path.insert(0, {str(Path(__file__).resolve().parents[1] / "scripts")!r})
from flows import Flow, Step
from flows.render import render_flow_shell
from profile.ops import ShellCommand, render_shell
from use_cases import ParamDef, UseCase, register

def ops(p):
    return [ShellCommand(command=f"echo server={{p.get('server', '')}}")]

register(UseCase(name={PROBE!r}, description="probe",
                 params={{"server": ParamDef(type=str, required=True, description="s")}},
                 build_configure=lambda p: render_shell(ops(p)),
                 build_configure_ops=ops, configure_via="ssh"))

model = {{"id": "test-model", "vendor": "Test", "description": "d",
          "openwrt": {{"target": "x/y", "device": "t,d", "profile": "t_d", "version": "25.12.6"}},
          "capabilities": ["ethernet", "wifi"], "mac_oui": []}}
flow = Flow(name="probe-flow", description="", params={{}},
            steps=[Step(kind="apply_use_case", title="apply", detail="",
                        use_case={PROBE!r}, use_case_params={step_params!r})])
sys.stdout.write(render_flow_shell(flow, model, {flow_params!r}))
"""
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert out.returncode == 0, f"render subprocess failed: {out.stderr[-800:]}"
    return out.stdout


def test_flow_params_reach_a_step_with_no_params_of_its_own():
    """A step declaring nothing must inherit the flow's value."""
    shell = _render({}, {"server": "from-flow.example"})
    assert "server=from-flow.example" in shell, (
        "the flow-level param never reached the use case — the operator's value "
        "would be collected and silently discarded"
    )


def test_step_params_win_over_flow_params():
    """An explicit per-step literal must not be clobbered by a flow default."""
    shell = _render({"server": "from-step.example"}, {"server": "from-flow.example"})
    assert "server=from-step.example" in shell, "per-step value must win"
    assert "from-flow.example" not in shell, "flow value must not replace a per-step value"


def test_params_the_use_case_does_not_declare_are_ignored():
    """Flow params unrelated to the use case must not leak into its params."""
    shell = _render({}, {"server": "ok.example", "unrelated_flow_only": "SHOULD-NOT-APPEAR"})
    assert "server=ok.example" in shell
    assert "SHOULD-NOT-APPEAR" not in shell


# These tests render and request 24.10.x only for the test's sake (what they
# assert does not depend on the release being supported), so they take the
# product's one way past the minimum supported release — see the fixture.
pytestmark = pytest.mark.usefixtures("allow_unsupported_openwrt")
