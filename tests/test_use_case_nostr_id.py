"""Tests for the ap-nostr-id use case."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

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


_UCI_STUB = """#!/bin/sh
echo "$*" >> "$UCI_LOG"
[ "$1" = show ] && echo "wireless.wifi0=wifi-iface"
exit 0
"""


@pytest.fixture()
def busybox() -> str:
    found = shutil.which("busybox")
    if found is None:
        pytest.skip("busybox not available to execute the script")
    return found


def _unit(tmp_path) -> tuple[Path, Path, dict]:
    """A stand-in unit: `/etc/tollgate` redirected into tmp_path, and `uci` /
    `wifi` stubs on PATH. `uci` records its arguments in $UCI_LOG and answers
    `show wireless` with one wifi-iface."""
    root = tmp_path.resolve()
    bin_dir = root / "bin"
    bin_dir.mkdir()
    (bin_dir / "uci").write_text(_UCI_STUB)
    (bin_dir / "wifi").write_text("#!/bin/sh\nexit 0\n")
    for stub in bin_dir.iterdir():
        stub.chmod(0o755)
    tollgate = root / "etc" / "tollgate"
    tollgate.mkdir(parents=True)
    log = root / "uci.log"
    env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", UCI_LOG=str(log))
    return tollgate, log, env


def _apply(busybox: str, env: dict, tollgate: Path, *, set_e: bool = False) -> subprocess.CompletedProcess:
    """Run the rendered script on the stand-in unit; under `set -e` when asked,
    the way 2.x runs its plans."""
    uc = get("ap-nostr-id")
    assert uc is not None
    script = uc.build_configure({"npub": _TEST_NPUB, "nsec": _TEST_NSEC}).replace(
        "/etc/tollgate", str(tollgate))
    Path(env["UCI_LOG"]).write_text("")
    return subprocess.run(
        [busybox, "sh", "-c", ("set -e\n" if set_e else "") + script],
        env=env, capture_output=True, text=True,
    )


def _stamped(log: Path) -> list[str]:
    return [line for line in log.read_text().splitlines() if "nas_identifier" in line]


def test_secret_file_is_created_private_on_the_first_apply(tmp_path, busybox) -> None:
    """A first apply must create the key file private (mode 600).

    Review finding on #1128, reproduced on a unit: the chmod ran only when the
    file already existed, so the first write left the private key world-readable
    until a second apply. This executes the generated script under BusyBox.
    """
    tollgate, log, env = _unit(tmp_path)
    assert _apply(busybox, env, tollgate).returncode == 0
    assert (tollgate / "ap-nsec").stat().st_mode & 0o777 == 0o600
    assert (tollgate / "ap-npub").stat().st_mode & 0o777 == 0o644
    assert _stamped(log) == [f"set wireless.wifi0.nas_identifier={_TEST_NPUB}"]


def test_the_same_pair_applies_again_and_leaves_the_files_alone(tmp_path, busybox) -> None:
    tollgate, log, env = _unit(tmp_path)
    assert _apply(busybox, env, tollgate).returncode == 0
    before = {name: (tollgate / name).read_bytes() for name in ("ap-npub", "ap-nsec")}
    assert _apply(busybox, env, tollgate, set_e=True).returncode == 0
    assert {name: (tollgate / name).read_bytes() for name in before} == before
    assert (tollgate / "ap-nsec").stat().st_mode & 0o777 == 0o600
    assert len(_stamped(log)) == 1


@pytest.mark.parametrize("set_e", [False, True])
@pytest.mark.parametrize("foreign", ["ap-npub", "ap-nsec"])
def test_another_key_on_the_unit_is_refused_and_nothing_is_stamped(tmp_path, busybox, foreign, set_e) -> None:
    """#1133. The key files were never overwritten, but nas_identifier was
    stamped from the supplied npub regardless: a unit that held another key
    went on identifying itself with a public key that matched no private key
    on disk, and nothing at apply time said so. Now the script names the file
    and exits before it writes anything."""
    tollgate, log, env = _unit(tmp_path)
    kept = "npub1someoneelse\n" if foreign == "ap-npub" else "nsec1someoneelse\n"
    (tollgate / foreign).write_text(kept)
    done = _apply(busybox, env, tollgate, set_e=set_e)
    assert done.returncode == 1
    assert f"another key is already on this unit: {tollgate / foreign}." in done.stderr
    assert (tollgate / foreign).read_text() == kept
    other = "ap-nsec" if foreign == "ap-npub" else "ap-npub"
    assert not (tollgate / other).exists(), "the other half of the supplied pair is not written beside it"
    assert _stamped(log) == []


def test_two_foreign_key_files_are_both_named(tmp_path, busybox) -> None:
    tollgate, log, env = _unit(tmp_path)
    (tollgate / "ap-npub").write_text("npub1someoneelse\n")
    (tollgate / "ap-nsec").write_text("nsec1someoneelse\n")
    done = _apply(busybox, env, tollgate)
    assert done.returncode == 1
    assert f": {tollgate / 'ap-npub'} {tollgate / 'ap-nsec'}." in done.stderr
    assert _stamped(log) == []


def test_the_guard_runs_before_anything_is_written() -> None:
    uc = get("ap-nostr-id")
    assert uc is not None
    lines = uc.build_configure({"npub": _TEST_NPUB, "nsec": _TEST_NSEC}).splitlines()
    guard = next(i for i, line in enumerate(lines) if line.startswith("_other=''; "))
    assert "/etc/tollgate/ap-npub" in lines[guard] and "/etc/tollgate/ap-nsec" in lines[guard]
    assert lines[guard].count("exit 1") == 1
    for later in ("mkdir -p /etc/tollgate", "> /etc/tollgate/ap-nsec", "> /etc/tollgate/ap-npub",
                  "uci set wireless.$_s.nas_identifier"):
        assert guard < next(i for i, line in enumerate(lines) if later in line), later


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
