"""The site bundle needs `{{placeholder}}` values to pass the shell-safety gates.

`scripts/generate_site.py::_placeholder_params` renders every flow with `{{name}}`
tokens and substitutes them in the browser. The radius-nas validators reject them,
which is correct for real values but breaks preview generation.

The fix accepts a whole-value placeholder ONLY. The security property that matters
is therefore two-sided, and both sides are asserted here:

  1. a clean `{{name}}` is accepted, so previews can be built;
  2. anything with a placeholder EMBEDDED in it is still rejected, so the charset
     gate has not been weakened. `{{x}};reboot` must never render.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from use_cases.radius_nas import _radius_nas_ops as build_configure_ops  # noqa: E402


def _ops(**overrides):
    params = {
        "auth_server": "rad.example.net",
        "auth_secret": "abcdefghijklmnopqrstuvwx",
    }
    params.update(overrides)
    return build_configure_ops(params)


def test_whole_value_placeholders_are_accepted():
    """The preview path: both required fields as whole-value tokens."""
    ops = _ops(auth_server="{{auth_server}}", auth_secret="{{auth_secret}}")
    assert ops, "expected configure ops for a placeholder-only preview"


def test_placeholder_in_secret_is_rejected_when_embedded():
    """A token buried in a value must not slip past the charset gate."""
    for bad in (
        "{{x}}; " + "reboot",
        "a'{{x}}",
        "{{x}}'",
        "{{x}}\nfoo",
        "{{ x }}",
        "prefix{{auth_secret}}",
        "{{auth_secret}}suffix",
    ):
        with pytest.raises(ValueError):
            _ops(auth_secret=bad)


def test_placeholder_in_host_is_rejected_when_embedded():
    for bad in (
        "{{x}}; " + "reboot",
        "a'{{x}}",
        "host{{x}}",
        "{{x}}.evil",
    ):
        with pytest.raises(ValueError):
            _ops(auth_server=bad)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("auth_server", "{{auth_server}}"),
        ("auth_server", "rad.example.net"),
        ("auth_secret", "{{auth_secret}}"),
        ("auth_secret", "abcdefghijklmnopqrstuvwx"),
    ],
)
def test_terminal_newline_is_rejected(field, value):
    with pytest.raises(ValueError):
        _ops(**{field: value + "\n"})


def test_real_values_still_validate():
    """The gate must not have been loosened for ordinary values."""
    assert _ops()
    with pytest.raises(ValueError):
        _ops(auth_secret="short")
    with pytest.raises(ValueError):
        _ops(auth_secret="has space")
