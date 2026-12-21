"""A missing use case must fail loudly, not render a script that does nothing.

`_apply_use_case_ops` returns a Comment when the preset is unknown:

    return [Comment(f"use case '{step.use_case}' unavailable or has no ops")]

That is the most dangerous possible output: the render succeeds, the flow prints
a complete-looking shell script, and the step that actually configures the device
silently did nothing. Anyone running it gets a router that appears flashed and
configured but is not. A missing preset is a bug in the flow, and it must stop the
render rather than be written into a comment.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from flows import Flow, Step  # noqa: E402
from flows.render import render_flow_shell  # noqa: E402


def _model() -> dict:
    return {
        "id": "test-model",
        "vendor": "Test",
        "description": "d",
        "openwrt": {"target": "x/y", "device": "t,d", "profile": "t_d", "version": "25.12.6"},
        "capabilities": ["ethernet"],
        "mac_oui": [],
    }


def _flow_referencing(use_case: str) -> Flow:
    return Flow(
        name="missing-preset-probe",
        description="",
        params={},
        steps=[
            Step(
                kind="apply_use_case",
                title="apply",
                detail="",
                use_case=use_case,
                use_case_params={},
            )
        ],
    )


def test_unknown_use_case_raises_instead_of_rendering_a_comment():
    flow = _flow_referencing("no-such-use-case-exists")
    with pytest.raises(Exception) as exc:
        render_flow_shell(flow, _model(), {})
    msg = str(exc.value).lower()
    assert "no-such-use-case-exists" in msg, (
        f"the error must name the missing use case so the flow author can fix it; got: {exc.value}"
    )


def test_unknown_use_case_error_is_not_silently_a_comment():
    """Guard against the exact old behaviour: a rendered script with a comment."""
    flow = _flow_referencing("no-such-use-case-exists")
    try:
        shell = render_flow_shell(flow, _model(), {})
    except Exception:
        return  # desired: it raised
    pytest.fail(
        "rendering succeeded for a missing use case; the generated script would "
        f"silently skip the step. Output was:\n{shell[:400]}"
    )
