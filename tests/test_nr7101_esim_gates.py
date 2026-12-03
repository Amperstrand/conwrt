"""Hardware-free tests for the NR7101 eSIM pre-flight gates and the
provisioner's own gate logic.

Every assertion here pins a mistake that was actually paid for on live
hardware. The pattern is the same in each case: a check that looked correct,
passed review, and was wrong in the one situation it existed to protect.

Pinned classes:
1. THE EMPTY-CARD GATE. The provisioner required the literal word "iccid" in
   the profile list, i.e. it demanded a profile ALREADY be installed. On a
   fresh eUICC ``profile list`` correctly answers ``{"code":0,"data":[]}`` and
   the script died with "transport check failed — FIX THIS BEFORE SPENDING THE
   CODE", aborting every run on precisely the case it was meant to guard.
2. THE DRIVER-HOME TRAP. ``LPAC_DRIVER_HOME`` must point at the directory that
   CONTAINS ``driver/`` (``.../lib/lpac``), not the install root. Pointed at the
   root, lpac says "No APDU driver found" — which reads exactly like a missing
   driver bundle and sends you hunting the wrong fault.
3. THE SLOT NAMESPACE TRAP. AT numbers the PHYSICAL slot (this card is 2); QMI
   numbers the LOGICAL one (the same card is 1). A cold re-power aimed at the
   AT number toggles the OTHER card.
4. THE DEMO DRIVER. ``LPAC_APDU=at`` (AT+CGLA) is upstream's "for demo purposes
   only" backend, slated for removal; a 255-byte STORE DATA block becomes a
   ~530-char CGLA line, which is not the proven carrier on the RG502Q.
5. THE POWER-CYCLE PROOF. A power-off that returns success while the card still
   answers is not a reset. Both ends must be proven.

No router, no network, no card: the gates script is driven through ``sh`` with
stub binaries on PATH, and the provisioner's gate text is inspected statically.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
GATES = REPO / "tools" / "nadanada" / "nr7101-esim-gates.sh"
PROVISION = REPO / "tools" / "nadanada" / "nadanada-provision-lpac.sh"


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def _write_stub(dirpath: Path, name: str, body: str) -> None:
    """Write an executable stub command into dirpath."""
    p = dirpath / name
    p.write_text("#!/bin/sh\n" + body)
    p.chmod(p.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


@pytest.fixture()
def gate_env(tmp_path):
    """A fake unit: a fake LPAC_HOME tree plus stub uqmi and lpac.

    Returns (env, respond) where respond is the mutable dict the stubs read, so
    a test can change what the "card" answers between calls.
    """
    home = tmp_path / "lpac"
    (home / "bin").mkdir(parents=True)
    (home / "lib" / "lpac" / "lib").mkdir(parents=True)
    (home / "lib" / "lpac" / "driver").mkdir(parents=True)
    (home / "lib" / "lpac" / "driver" / "driver_http_curl.so").write_bytes(b"\x7fELF")
    (home / "bin" / "lpac").write_text("#!/bin/sh\n")

    respond = tmp_path / "respond"
    respond.mkdir()

    # stub lpac: answers from files, so each test controls every reply
    _write_stub(
        respond,
        "lpac",
        """
sub="$1"; shift
case "$sub" in
  version)      cat "$STUB_DIR/version.out" 2>/dev/null ;;
  chip)         cat "$STUB_DIR/chip.out" 2>/dev/null ;;
  profile)      cat "$STUB_DIR/profile.out" 2>/dev/null ;;
  notification) cat "$STUB_DIR/notification.out" 2>/dev/null ;;
esac
""",
    )

    # stub uqmi: the four actions the gates use. The ACTION is not the last
    # option on the line (e.g. --uim-channel-open <aid> --uim-slot=1), so match
    # on the set of args rather than the trailing one.
    _write_stub(
        respond,
        "uqmi",
        """
has() { w="$1"; shift; for a in "$@"; do [ "$a" = "$w" ] && return 0; done; return 1; }
if [ -f "$STUB_DIR/imei.out" ] && has --get-imei "$@";        then cat "$STUB_DIR/imei.out" 2>/dev/null
elif has --uim-channel-open "$@";  then cat "$STUB_DIR/open.out" 2>/dev/null
elif has --uim-channel-close "$@"; then exit 0
elif has --uim-get-sim-state "$@"; then cat "$STUB_DIR/state.out" 2>/dev/null
elif has --uim-power-off "$@";     then echo '{}'
elif has --uim-power-on "$@";      then exit 0
fi
""",
    )

    # stub ldd: closure status from a file
    _write_stub(respond, "ldd", 'cat "$STUB_DIR/ldd.out" 2>/dev/null; exit 0\n')

    env = dict(os.environ)
    env.update(
        {
            "PATH": f"{respond}:{os.environ.get('PATH', '')}",
            "STUB_DIR": str(respond),
            "LPAC_HOME": str(home),
            "LPAC_BIN": str(respond / "lpac"),
            "WDM_DEV": "/dev/null",
            "REPOWER_SECS": "0",
        }
    )

    def set_out(name: str, text: str) -> None:
        (respond / name).write_text(text)

    return env, set_out


def run_gate(env, *args, timeout=30):
    return subprocess.run(
        ["sh", str(GATES), *args], env=env, capture_output=True, text=True, timeout=timeout
    )


# --------------------------------------------------------------------------
# class 1: the empty-card gate
# --------------------------------------------------------------------------
def test_provisioner_accepts_an_empty_euicc():
    """A fresh card answers {"code":0,"data":[]} — success, not transport failure.

    This is the regression that made the published provisioner unable to
    install onto an empty eUICC at all.
    """
    text = PROVISION.read_text()

    # The old, wrong assertion required an ICCID to be PRESENT in the read.
    assert "grep -q '\"iccid\"'" not in text, (
        "the empty-card gate is back: it demands a profile already be installed, "
        "so every run on a fresh eUICC aborts before spending the code"
    )
    # The correct assertion is that the READ succeeded.
    assert 'grep -qE \'"code":[[:space:]]*0\'' in text, "code:0 is the property that proves the transport"
    # and the profile count must be recorded separately, not used as a gate
    assert "BEFORE_PROFILES" in text


def test_gate_card_readable_passes_on_empty_card(gate_env):
    env, set_out = gate_env
    set_out("profile.out", '{"type":"lpa","payload":{"code":0,"message":"success","data":[]}}\n')
    r = run_gate(env, "gate_card_readable")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "PASS" in r.stdout
    assert "0 profile(s)" in r.stdout


def test_gate_card_readable_passes_with_a_profile(gate_env):
    """The gate must not confuse 'has profiles' with 'readable' either way."""
    env, set_out = gate_env
    set_out(
        "profile.out",
        '{"type":"lpa","payload":{"code":0,"message":"success","data":[{"iccid":"89000000000000000001"}]}}\n',
    )
    r = run_gate(env, "gate_card_readable")
    assert r.returncode == 0
    assert "1 profile(s)" in r.stdout


def test_gate_card_readable_fails_on_a_real_transport_error(gate_env):
    env, set_out = gate_env
    set_out("profile.out", '{"type":"lpa","payload":{"code":-1,"message":"euicc_init","data":""}}\n')
    r = run_gate(env, "gate_card_readable")
    assert r.returncode != 0
    assert "FAIL" in r.stdout


# --------------------------------------------------------------------------
# class 2: the driver-home trap
# --------------------------------------------------------------------------
def test_gate_transport_does_not_inherit_a_root_driver_home(gate_env):
    """LPAC_DRIVER_HOME is derived, and must land on the dir containing driver/.

    Pointed at the install ROOT, lpac answers "No APDU driver found" while the
    bundle is perfect — a fault report aimed at the wrong layer.
    """
    env, set_out = gate_env
    set_out("chip.out", '{"type":"lpa","payload":{"code":0,"message":"success","data":{"eidValue":"0"}}}\n')
    # Deliberately poison it: the resolver must override this.
    env["LPAC_DRIVER_HOME"] = env["LPAC_HOME"]
    r = run_gate(env, "gate_transport")
    assert r.returncode == 0, r.stdout + r.stderr

    text = GATES.read_text()
    assert "lpac_home_dir()" in text, "the driver-home discovery helper is missing"
    assert '[ -d "$cand/driver" ]' in text, "discovery must test for driver/ itself"


def test_gate_closure_fails_on_a_dangling_symlink(gate_env, tmp_path):
    """A shipped symlink whose target is absent is a release defect, not a mystery."""
    env, set_out = gate_env
    libdir = Path(env["LPAC_HOME"]) / "lib" / "lpac" / "lib"
    (libdir / "libcurl.so.4").symlink_to("libcurl.so.4.8.0")  # target not created
    set_out("ldd.out", "")
    r = run_gate(env, "gate_closure")
    assert r.returncode != 0
    assert "dangling symlink" in r.stdout


def test_gate_closure_fails_on_an_unresolved_library(gate_env):
    """The libatomic class: a real NEEDED entry with no file anywhere."""
    env, set_out = gate_env
    set_out("ldd.out", "\tlibatomic.so.1 => not found\n")
    r = run_gate(env, "gate_closure")
    assert r.returncode != 0
    assert "unresolved" in r.stdout


def test_gate_closure_passes_on_a_complete_bundle(gate_env):
    env, set_out = gate_env
    set_out("ldd.out", "\tlibc.so => /lib/libc.so (0x0)\n\tlibcurl.so.4 => /x/libcurl.so.4 (0x0)\n")
    r = run_gate(env, "gate_closure")
    assert r.returncode == 0
    assert "closure complete" in r.stdout


# --------------------------------------------------------------------------
# class 3 + 4: slot namespace, and the demo driver
# --------------------------------------------------------------------------
def test_cold_repower_uses_the_logical_slot_and_proves_both_ends(gate_env):
    """Slot numbering is LOGICAL for QMI; both ends of the cycle are asserted.

    A power-off that returns success while the card still answers has been
    mistaken for a reset — so the sequence must confirm the card DISAPPEARS and
    then RETURNS READY.
    """
    env, set_out = gate_env
    set_out("open.out", '{"channel_id": 1, "sw1": 144, "sw2": 0}\n')
    # the stub reports "ready" every time, so "gaproven" must FAIL the
    # disappears-check — that is exactly the bug this pins.
    set_out(
        "state.out",
        '{"card_slot": 1, "card_application_state": "ready"}\n',
    )
    r = run_gate(env, "gate_cold_repower", timeout=60)
    assert r.returncode != 0
    assert "not a real reset" in r.stdout, (
        "a power-off that leaves the card answering must be refused, not reported as a reset"
    )

    text = GATES.read_text()
    # the documented default is the LOGICAL slot, with the trap named
    assert 'SIM_SLOT="${SIM_SLOT:-1}"' in text
    assert "PHYSICAL" in text and "LOGICAL" in text


def test_slot_identity_refuses_a_slot_that_is_not_a_euicc(gate_env):
    """A plain SIM refuses the ISD-R AID; aiming a re-power at it is the hazard."""
    env, set_out = gate_env
    set_out("open.out", '{"channel_id": 1, "sw1": 106, "sw2": 130}\n')  # 6A82 file not found
    r = run_gate(env, "gate_slot_identity")
    assert r.returncode != 0
    assert "did not answer the ISD-R AID" in r.stdout


def test_transport_gate_rejects_the_demo_driver(gate_env):
    """``at`` is upstream's demo backend and slated for removal."""
    env, set_out = gate_env
    set_out("chip.out", '{"type":"lpa","payload":{"code":0,"message":"success","data":{}}}\n')
    env["LPAC_APDU"] = "at"
    r = run_gate(env, "gate_transport")
    assert r.returncode != 0
    assert "demo backend" in r.stdout


def test_transport_gate_accepts_at_csim(gate_env):
    env, set_out = gate_env
    set_out("chip.out", '{"type":"lpa","payload":{"code":0,"message":"success","data":{}}}\n')
    env["LPAC_APDU"] = "at_csim"
    r = run_gate(env, "gate_transport")
    assert r.returncode == 0


# --------------------------------------------------------------------------
# class 5: artifact identity, and the IMEI fallback
# --------------------------------------------------------------------------
def test_artifact_gate_enforces_a_supplied_hash(gate_env):
    """A stale extract is a variable that looks like a constant.

    The release was re-uploaded with a fix; the old tree was still in place and
    a fixed defect kept being re-reported.
    """
    env, set_out = gate_env
    env["LPAC_SHA256_EXPECTED"] = "0" * 64  # certainly wrong
    r = run_gate(env, "gate_artifact")
    assert r.returncode != 0
    assert "!= expected" in r.stdout


def test_artifact_gate_tolerates_no_supplied_hash(gate_env):
    """No hash given = no claim made; better than failing for the wrong reason."""
    env, _ = gate_env
    env.pop("LPAC_SHA256_EXPECTED", None)
    r = run_gate(env, "gate_artifact")
    assert r.returncode == 0
    assert "no expected sha256" in r.stdout


def test_imei_gate_warns_rather_than_fails_when_absent(gate_env):
    """The IMEI is optional in the fork (`if (param_user->imei)`)."""
    env, set_out = gate_env
    set_out("imei.out", '"Not supported"\n')
    r = run_gate(env, "gate_imei")
    assert r.returncode == 0, "a missing IMEI must not block a download that works without it"
    assert "WARN" in r.stdout


def test_imei_gate_accepts_a_valid_15_digit_imei(gate_env):
    env, set_out = gate_env
    set_out("imei.out", '"123456789012345"\n')
    r = run_gate(env, "gate_imei")
    assert r.returncode == 0
    assert "PASS" in r.stdout


def test_imei_gate_rejects_a_wrong_length(gate_env):
    env, set_out = gate_env
    set_out("imei.out", '"12345"\n')
    r = run_gate(env, "gate_imei")
    assert r.returncode == 0
    assert "not 15 digits" in r.stdout


# --------------------------------------------------------------------------
# the provisioner must actually call the repower before the paid step
# --------------------------------------------------------------------------
def test_provisioner_runs_g3_before_the_download():
    """The biggest omission: the original script had no cold re-power at all."""
    text = PROVISION.read_text()
    assert "PHASE 4b" in text, "the G3 phase is missing from the provisioner"
    assert "gate_cold_repower" in text, "the provisioner must delegate to the tested sequence"

    # and it must run BEFORE the download, not after
    i_repower = text.index("PHASE 4b")
    i_download = text.index("PHASE 5")
    assert i_repower < i_download, "G3 must precede the paid download"

    # skipping must be possible but explicit and loud
    assert "NADANADA_SKIP_REPOWER" in text


def test_provisioner_refuses_to_spend_without_a_clean_session():
    """If the repower cannot be proven, the code must not be spent."""
    text = PROVISION.read_text()
    i = text.index("PHASE 4b")
    block = text[i : i + 2000]
    assert "die " in block, "a failed re-power must die, not continue to the download"
    assert "do NOT spend the code" in block


def test_gates_script_has_no_state_mutating_default():
    """Nothing in the gate set may touch the card unless explicitly asked."""
    text = GATES.read_text()
    # the only mutation is the opt-in repower
    assert "run_all" in text and "--repower" in text
    # run_all must not repower by default
    i = text.index("run_all()")
    block = text[i : i + 900]
    assert 'repower=0' in block
    assert '[ "${1:-}" = "--repower" ]' in block
