"""Tests for the ap-nostr-id use case."""
from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from use_cases import get
from generate_nostr_keypair import generate_keypair, bech32_decode, convertbits

_TEST_NSEC = "nsec1jt6qv89h8usuxa32cgh27nwlef8ua5r8yvhrj3u6wkatam4wfy0qflw0ch"
_TEST_NPUB = "npub1q03x4aa0y2ct287uf5qfhccke9x6zjm07shr2c04w3q5w8qln0g5ykugtm6"


def test_use_case_is_registered() -> None:
    uc = get("ap-nostr-id")
    assert uc is not None
    assert uc.name == "ap-nostr-id"
    assert uc.configure_via == "ssh"
    assert uc.packages == []
    assert uc.test_status == "untested"


def test_build_configure_with_provided_params() -> None:
    uc = get("ap-nostr-id")
    assert uc is not None
    out = uc.build_configure({"npub": _TEST_NPUB, "nsec": _TEST_NSEC})
    assert isinstance(out, str)
    assert "/etc/tollgate/ap-nsec" in out
    assert "/etc/tollgate/ap-npub" in out
    assert "chmod 600" in out
    assert "chmod 644" in out
    assert "nas_identifier" in out
    assert _TEST_NSEC in out
    assert _TEST_NPUB in out


def test_nas_identifier_set_to_npub_value() -> None:
    uc = get("ap-nostr-id")
    assert uc is not None
    out = uc.build_configure({"npub": _TEST_NPUB, "nsec": _TEST_NSEC})
    assert f"nas_identifier='{_TEST_NPUB}'" in out


def test_wifi_iface_iteration_pattern() -> None:
    uc = get("ap-nostr-id")
    assert uc is not None
    out = uc.build_configure({"npub": _TEST_NPUB, "nsec": _TEST_NSEC})
    assert "grep '=wifi-iface'" in out
    assert "uci show wireless" in out
    assert "uci commit wireless" in out


def test_does_not_overwrite_existing_keys() -> None:
    uc = get("ap-nostr-id")
    assert uc is not None
    out = uc.build_configure({"npub": _TEST_NPUB, "nsec": _TEST_NSEC})
    assert "[ -f /etc/tollgate/ap-nsec ] ||" in out
    assert "[ -f /etc/tollgate/ap-npub ] ||" in out


def test_wifi_reload_at_end() -> None:
    uc = get("ap-nostr-id")
    assert uc is not None
    out = uc.build_configure({"npub": _TEST_NPUB, "nsec": _TEST_NSEC})
    assert "wifi reload" in out


def test_param_validation_rejects_npub_without_prefix() -> None:
    from use_cases.ap_nostr_id import _resolve_params
    with pytest.raises(ValueError, match="npub must start with 'npub1'"):
        _resolve_params({"npub": "bad_prefix123", "nsec": _TEST_NSEC})


def test_param_validation_rejects_nsec_without_prefix() -> None:
    from use_cases.ap_nostr_id import _resolve_params
    with pytest.raises(ValueError, match="nsec must start with 'nsec1'"):
        _resolve_params({"npub": _TEST_NPUB, "nsec": "bad_prefix456"})


def test_param_validation_rejects_partial_pair() -> None:
    from use_cases.ap_nostr_id import _resolve_params
    with pytest.raises(ValueError, match="both be provided or both be empty"):
        _resolve_params({"npub": _TEST_NPUB, "nsec": ""})
    with pytest.raises(ValueError, match="both be provided or both be empty"):
        _resolve_params({"npub": "", "nsec": _TEST_NSEC})


def test_no_key_is_generated_when_params_empty() -> None:
    """Rendering with no key must refuse, not mint one on the render host.

    Regression guard: auto-generation here made every default render a
    different identity, and the wizard bundle — which renders every flow with
    default parameters — would have published a fresh private key.
    """
    from use_cases.ap_nostr_id import _resolve_params
    with pytest.raises(ValueError, match="does not generate keys"):
        _resolve_params({})
    uc = get("ap-nostr-id")
    assert uc is not None
    with pytest.raises(ValueError, match="does not generate keys"):
        uc.build_configure({})


def test_key_params_are_required() -> None:
    uc = get("ap-nostr-id")
    assert uc is not None
    for name in ("npub", "nsec"):
        assert uc.params[name].required, f"{name} must be a required param"
        assert not uc.params[name].allow_empty, f"{name} must not accept an empty value"


def test_render_never_reaches_the_key_generator(monkeypatch) -> None:
    """Poison the generator: a render path that reaches it fails loudly."""
    import generate_nostr_keypair

    def _poisoned():
        raise AssertionError("ap-nostr-id rendered a key through generate_keypair()")

    monkeypatch.setattr(generate_nostr_keypair, "generate_keypair", _poisoned)
    uc = get("ap-nostr-id")
    assert uc is not None
    out = uc.build_configure({"npub": _TEST_NPUB, "nsec": _TEST_NSEC})
    assert _TEST_NPUB in out and _TEST_NSEC in out


def test_operator_supplied_keypair_lands_in_the_script() -> None:
    """The supported path: a keypair generated host-side, passed in whole.

    The pair is made in the test so no key — real or not — lives in the repo.
    """
    nsec, npub = generate_keypair()
    uc = get("ap-nostr-id")
    assert uc is not None
    out = uc.build_configure({"npub": npub, "nsec": nsec})
    # the script carries printf '%s\\n' — one backslash before the n, as the Rust twin renders it
    assert f"printf '%s\\n' '{nsec}' > /etc/tollgate/ap-nsec" in out
    assert f"printf '%s\\n' '{npub}' > /etc/tollgate/ap-npub" in out
    assert f"nas_identifier='{npub}'" in out
    assert "{{" not in out


def test_rejects_body_outside_the_bech32_charset() -> None:
    """A quote-bearing value closes the single-quoted shell line and runs
    arbitrary shell on the router. Same gate as the Rust validator."""
    from use_cases.ap_nostr_id import _resolve_params
    for field, prefix, good in (("npub", "npub1", _TEST_NSEC), ("nsec", "nsec1", _TEST_NPUB)):
        other = "nsec" if field == "npub" else "npub"
        for body in ("q';reboot;", "q" * 58 + "\n", "QQQQ", "1bbb"):
            with pytest.raises(ValueError, match="must be bech32"):
                _resolve_params({field: prefix + body, other: good})


def test_accepts_a_whole_value_placeholder() -> None:
    """The site bundle renders previews as `{{name}}` tokens."""
    from use_cases.ap_nostr_id import _resolve_params
    r = _resolve_params({"npub": "{{npub}}", "nsec": "{{nsec}}"})
    assert r == {"npub": "{{npub}}", "nsec": "{{nsec}}"}


@pytest.mark.parametrize("value", ["{{x}}';reboot;", "a{{x}}", "{{npub}}\n", "npub1{{npub}}"])
def test_placeholder_is_accepted_only_as_the_whole_value(value: str) -> None:
    from use_cases.ap_nostr_id import _resolve_params
    with pytest.raises(ValueError):
        _resolve_params({"npub": value, "nsec": _TEST_NSEC})


def test_build_configure_deterministic_with_provided_params() -> None:
    uc = get("ap-nostr-id")
    assert uc is not None
    params = {"npub": _TEST_NPUB, "nsec": _TEST_NSEC}
    out1 = uc.build_configure(params)
    out2 = uc.build_configure(params)
    assert out1 == out2


def test_secret_file_is_created_private_on_the_first_apply(tmp_path) -> None:
    """A first apply must create the key file private (mode 600).

    Review finding on #1128, reproduced on a unit: the chmod ran only when the
    file already existed, so the first write left the private key world-readable
    until a second apply. This executes the generated script under BusyBox.
    """
    busybox = shutil.which("busybox")
    if busybox is None:
        pytest.skip("busybox not available to execute the script")
    uc = get("ap-nostr-id")
    assert uc is not None
    root = tmp_path.resolve()
    bin_dir = root / "bin"
    bin_dir.mkdir()
    for tool in ("uci", "wifi"):  # no wireless sections to touch, no reload
        stub = bin_dir / tool
        stub.write_text("#!/bin/sh\nexit 0\n")
        stub.chmod(0o755)
    tollgate = root / "etc" / "tollgate"
    tollgate.mkdir(parents=True)
    script = uc.build_configure({"npub": _TEST_NPUB, "nsec": _TEST_NSEC}).replace(
        "/etc/tollgate", str(tollgate))
    env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}")
    subprocess.run([busybox, "sh", "-c", script], env=env, check=True, capture_output=True)
    assert (tollgate / "ap-nsec").stat().st_mode & 0o777 == 0o600
    assert (tollgate / "ap-npub").stat().st_mode & 0o777 == 0o644
    # a second apply leaves an existing key alone and its mode intact
    (tollgate / "ap-nsec").write_text("nsec1existing\n")
    subprocess.run([busybox, "sh", "-c", script], env=env, check=True, capture_output=True)
    assert (tollgate / "ap-nsec").read_text() == "nsec1existing\n"
    assert (tollgate / "ap-nsec").stat().st_mode & 0o777 == 0o600


def test_generate_keypair_produces_valid_output() -> None:
    nsec, npub = generate_keypair()
    assert nsec.startswith("nsec1")
    assert npub.startswith("npub1")
    _, nsec_data = bech32_decode(nsec)
    priv_bytes = bytes(convertbits(nsec_data, 5, 8, pad=False))
    assert len(priv_bytes) == 32
    _, npub_data = bech32_decode(npub)
    pub_bytes = bytes(convertbits(npub_data, 5, 8, pad=False))
    assert len(pub_bytes) == 33
    assert pub_bytes[0] in (0x02, 0x03)
