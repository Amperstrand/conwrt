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
    driver = home / "lib" / "lpac" / "driver" / "driver_http_curl.so"
    # The closure gate ends with the loader itself (LD_PRELOAD of the driver),
    # and a loader that cannot load its preload object is FAILING the gate on
    # purpose. So the "complete bundle" fixture needs a driver that really
    # loads: a real shared library of the test host, under the driver's name.
    loadable = _loadable_lib()
    if loadable:
        driver.symlink_to(loadable)
    else:
        driver.write_bytes(b"\x7fELF")
    (home / "bin" / "lpac").write_text("#!/bin/sh\n")

    respond = tmp_path / "respond"
    respond.mkdir()

    # stub lpac: answers from files, so each test controls every reply. The
    # driver home it was given is logged, and "chip.flake" makes the FIRST
    # chip read fail and later ones succeed (the port-contention class).
    _write_stub(
        respond,
        "lpac",
        """
printf '%s\\n' "${LPAC_DRIVER_HOME:-}" >> "$STUB_DIR/driver-home.log"
sub="$1"; shift
case "$sub" in
  version)      cat "$STUB_DIR/version.out" 2>/dev/null ;;
  chip)
    if [ -f "$STUB_DIR/chip.flake" ] && [ ! -f "$STUB_DIR/chip.flaked" ]; then
      touch "$STUB_DIR/chip.flaked"; cat "$STUB_DIR/chip.flake"
    else
      cat "$STUB_DIR/chip.out" 2>/dev/null
    fi ;;
  profile)      cat "$STUB_DIR/profile.out" 2>/dev/null ;;
  notification) cat "$STUB_DIR/notification.out" 2>/dev/null ;;
esac
""",
    )

    # stub uqmi: the actions the gates use. The ACTION is not the last
    # option on the line (e.g. --uim-channel-open <aid> --uim-slot=1), so match
    # on the set of args rather than the trailing one.
    # state.seq (one "RC|REPLY" per line) replays a different answer per call;
    # poweroff.rc / poweron.rc make that verb refuse.
    _write_stub(
        respond,
        "uqmi",
        """
has() { w="$1"; shift; for a in "$@"; do [ "$a" = "$w" ] && return 0; done; return 1; }
if [ -f "$STUB_DIR/imei.out" ] && has --get-imei "$@";        then cat "$STUB_DIR/imei.out" 2>/dev/null
elif has --uim-channel-open "$@";  then cat "$STUB_DIR/open.out" 2>/dev/null
elif has --uim-channel-close "$@"; then exit 0
elif has --uim-get-sim-state "$@"; then
  if [ -f "$STUB_DIR/state.seq" ]; then
    n="$(cat "$STUB_DIR/state.n" 2>/dev/null || echo 1)"; echo $((n + 1)) > "$STUB_DIR/state.n"
    line="$(sed -n "${n}p" "$STUB_DIR/state.seq")"
    printf '%s\\n' "${line#*|}"; exit "${line%%|*}"
  fi
  cat "$STUB_DIR/state.out" 2>/dev/null
elif has --uim-power-off "$@";     then [ ! -f "$STUB_DIR/poweroff.rc" ] || exit "$(cat "$STUB_DIR/poweroff.rc")"; echo '{}'
elif has --uim-power-on "$@";      then [ ! -f "$STUB_DIR/poweron.rc" ] || exit "$(cat "$STUB_DIR/poweron.rc")"; exit 0
fi
""",
    )

    # stub ldd: closure status (and exit status) from files
    _write_stub(respond, "ldd", 'cat "$STUB_DIR/ldd.out" 2>/dev/null\n[ -f "$STUB_DIR/ldd.rc" ] && exit "$(cat "$STUB_DIR/ldd.rc")"\nexit 0\n')

    # stub for the loader probe's helper binary: records what it was asked to
    # preload, then answers from files
    _write_stub(
        respond,
        "true-bin",
        'printf \'%s\' "${LD_PRELOAD:-}" > "$STUB_DIR/preload.seen"\n'
        'cat "$STUB_DIR/preload.out" 2>/dev/null\n'
        '[ -f "$STUB_DIR/preload.rc" ] && exit "$(cat "$STUB_DIR/preload.rc")"\n'
        "exit 0\n",
    )

    # no real waiting in a hardware-free suite
    _write_stub(respond, "sleep", "exit 0\n")

    env = dict(os.environ)
    env.update(
        {
            "PATH": f"{respond}:{os.environ.get('PATH', '')}",
            "STUB_DIR": str(respond),
            "LPAC_HOME": str(home),
            "LPAC_BIN": str(respond / "lpac"),
            "WDM_DEV": "/dev/null",
            "REPOWER_SECS": "0",
            "LPAC_SETTLE": "0",
            "TRUE_BIN": str(respond / "true-bin"),
            "GATE_DRIVER_LOADABLE": "1" if loadable else "0",
        }
    )

    def set_out(name: str, text: str) -> None:
        (respond / name).write_text(text)

    def stub_file(name: str) -> Path:
        return respond / name

    return env, set_out, stub_file


def _loadable_lib():
    """The path of a shared library this very process can load, or None.

    Taken from our own maps after a dlopen, so it is always the running ABI:
    a same-named library of another architecture makes the loader refuse the
    preload ("wrong ELF class") and fails the gate, as it should.
    """
    import ctypes

    for soname in ("libm.so.6", "libc.so.6"):
        try:
            ctypes.CDLL(soname)
        except OSError:
            continue
        with open("/proc/self/maps") as f:
            for line in f:
                parts = line.split(None, 5)
                if len(parts) == 6 and parts[5].strip().endswith(soname):
                    return parts[5].strip()
    return None


def _need_loadable_driver(env):
    if env.get("GATE_DRIVER_LOADABLE") != "1":
        pytest.skip("no loadable shared library found on this host for the loader probe")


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
    env, set_out, _ = gate_env
    set_out("profile.out", '{"type":"lpa","payload":{"code":0,"message":"success","data":[]}}\n')
    r = run_gate(env, "gate_card_readable")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "PASS" in r.stdout
    assert "0 profile(s)" in r.stdout


def test_gate_card_readable_passes_with_a_profile(gate_env):
    """The gate must not confuse 'has profiles' with 'readable' either way."""
    env, set_out, _ = gate_env
    set_out(
        "profile.out",
        '{"type":"lpa","payload":{"code":0,"message":"success","data":[{"iccid":"89000000000000000001"}]}}\n',
    )
    r = run_gate(env, "gate_card_readable")
    assert r.returncode == 0
    assert "1 profile(s)" in r.stdout


def test_gate_card_readable_fails_on_a_real_transport_error(gate_env):
    env, set_out, _ = gate_env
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
    env, set_out, stub_file = gate_env
    set_out("chip.out", '{"type":"lpa","payload":{"code":0,"message":"success","data":{"eidValue":"0"}}}\n')
    # Deliberately poison it: the resolver must override this.
    env["LPAC_DRIVER_HOME"] = env["LPAC_HOME"]
    r = run_gate(env, "gate_transport")
    assert r.returncode == 0, r.stdout + r.stderr

    text = GATES.read_text()
    assert "lpac_home_dir()" in text, "the driver-home discovery helper is missing"
    assert '[ -d "$cand/driver" ]' in text, "discovery must test for driver/ itself"
    # and the environment lpac actually RECEIVED (not just what the source says)
    seen = stub_file("driver-home.log").read_text().splitlines()
    assert seen and all(v.endswith("/lib/lpac") for v in seen), seen
    assert seen[-1] != env["LPAC_HOME"], "the poisoned root value reached lpac"


def test_gate_closure_fails_on_a_dangling_symlink(gate_env, tmp_path):
    """A shipped symlink whose target is absent is a release defect, not a mystery."""
    env, set_out, _ = gate_env
    libdir = Path(env["LPAC_HOME"]) / "lib" / "lpac" / "lib"
    (libdir / "libcurl.so.4").symlink_to("libcurl.so.4.8.0")  # target not created
    set_out("ldd.out", "")
    r = run_gate(env, "gate_closure")
    assert r.returncode != 0
    assert "dangling symlink" in r.stdout


def test_gate_closure_fails_on_an_unresolved_library(gate_env):
    """The libatomic class: a real NEEDED entry with no file anywhere."""
    env, set_out, _ = gate_env
    set_out("ldd.out", "\tlibatomic.so.1 => not found\n")
    r = run_gate(env, "gate_closure")
    assert r.returncode != 0
    assert "unresolved" in r.stdout


def test_gate_closure_passes_on_a_complete_bundle(gate_env):
    env, set_out, _ = gate_env
    _need_loadable_driver(env)
    set_out("ldd.out", "\tlibc.so => /lib/libc.so (0x0)\n\tlibcurl.so.4 => /x/libcurl.so.4 (0x0)\n")
    r = run_gate(env, "gate_closure")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "closure complete" in r.stdout


def test_closure_loader_probe_is_handed_the_driver(gate_env):
    """The loader is the arbiter, so the probe must receive the driver itself."""
    env, _, stub_file = gate_env
    _need_loadable_driver(env)
    r = run_gate(env, "gate_closure")
    assert r.returncode == 0, r.stdout + r.stderr
    assert stub_file("preload.seen").read_text().endswith("/driver_http_curl.so")


def test_gate_closure_fails_on_musl_ldd(gate_env):
    """OpenWrt's ldd is the musl loader: it reports on stderr and exits 127.

    It never prints "not found". A gate that greps stdout for "not found" and
    discards the status passes a bundle that cannot load (the libatomic class).
    """
    env, set_out, _ = gate_env
    set_out(
        "ldd.out",
        "Error loading shared library libatomic.so.1: No such file or directory "
        "(needed by driver_http_curl.so)\n",
    )
    set_out("ldd.rc", "127")
    r = run_gate(env, "gate_closure")
    assert r.returncode != 0, "a musl 'Error loading shared library' answer must fail the gate"
    assert "unresolved" in r.stdout


def test_gate_closure_fails_when_the_loader_cannot_preload(gate_env):
    """ldd clean but the loader refuses: a bundle that passes ldd and cannot load."""
    env, set_out, _ = gate_env
    set_out("ldd.out", "\tlibc.so => /lib/libc.so (0x0)\n")
    set_out("preload.out", "Error loading shared library libcurl.so.4: No such file or directory\n")
    set_out("preload.rc", "127")
    r = run_gate(env, "gate_closure")
    assert r.returncode != 0
    assert "could not preload" in r.stdout


def test_gate_closure_fails_closed_without_a_curl_driver(gate_env):
    """No curl driver = no proof, and the paid download needs that driver."""
    env, _, _ = gate_env
    Path(env["LPAC_HOME"], "lib", "lpac", "driver", "driver_http_curl.so").unlink()
    r = run_gate(env, "gate_closure")
    assert r.returncode != 0, "'skipping' with rc 0 must not read as a passed gate"
    assert "cannot be proven" in r.stdout


def test_read_gates_retry_once_on_the_contention_signature(gate_env):
    """lpac_stable must have callers: the first read flakes, the retry succeeds."""
    env, set_out, stub_file = gate_env
    set_out("chip.flake", '{"type":"lpa","payload":{"code":-1,"message":"euicc_init","data":"AT command timeout"}}\n')
    set_out("chip.out", '{"type":"lpa","payload":{"code":0,"message":"success","data":{"eidValue":"0"}}}\n')
    r = run_gate(env, "gate_transport")
    assert r.returncode == 0, r.stdout + r.stderr
    assert stub_file("chip.flaked").exists(), "the flaky reply was never consumed: the read did not go through lpac_stable"


# --------------------------------------------------------------------------
# class 3 + 4: slot namespace, and the demo driver
# --------------------------------------------------------------------------
def test_cold_repower_uses_the_logical_slot_and_proves_both_ends(gate_env):
    """Slot numbering is LOGICAL for QMI; both ends of the cycle are asserted.

    A power-off that returns success while the card still answers has been
    mistaken for a reset — so the sequence must confirm the card DISAPPEARS and
    then RETURNS READY.
    """
    env, set_out, _ = gate_env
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
    # and the slot must not be left powered off behind a failed gate
    assert "RECOVER: power-on re-issued" in r.stdout

    text = GATES.read_text()
    # the documented default is the LOGICAL slot, with the trap named
    assert 'SIM_SLOT="${SIM_SLOT:-1}"' in text
    assert "PHYSICAL" in text and "LOGICAL" in text


READY = '{"card_slot": 1, "card_application_state": "ready"}'


def test_cold_repower_passes_when_the_card_disappears_and_returns(gate_env):
    """{} is the measured no-card answer; then ready. Both ends proven."""
    env, set_out, _ = gate_env
    set_out("open.out", '{"channel_id": 1, "sw1": 144, "sw2": 0}\n')
    set_out("state.seq", "0|{}\n0|{}\n" + ("0|" + READY + "\n") * 40)
    r = run_gate(env, "gate_cold_repower", timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "card confirmed absent" in r.stdout
    assert "PASS  card ready again" in r.stdout


def test_failed_probe_is_not_proof_that_the_card_is_gone(gate_env):
    """A probe that fails is NOT the card disappearing.

    The old loop read "anything without card_application_state" as gone, so a
    timed-out probe (exit 1, empty output) passed the proof and the run went on
    to the paid step with a latched session.
    """
    env, set_out, _ = gate_env
    set_out("open.out", '{"channel_id": 1, "sw1": 144, "sw2": 0}\n')
    set_out("state.seq", ("1|\n2|\n" * 6))  # every probe fails; the card is never seen gone
    r = run_gate(env, "gate_cold_repower", timeout=60)
    assert r.returncode != 0, "failed probes were counted as the card being gone"
    assert "not a real reset" in r.stdout
    assert "rc=1" in r.stdout or "rc=2" in r.stdout, "the verdict must show what the probe answered"


def test_cold_repower_refuses_a_power_off_that_is_not_proven(gate_env):
    env, set_out, _ = gate_env
    set_out("open.out", '{"channel_id": 1, "sw1": 144, "sw2": 0}\n')
    set_out("poweroff.rc", "1")
    r = run_gate(env, "gate_cold_repower", timeout=60)
    assert r.returncode != 0
    assert "power-off refused" in r.stdout


def test_cold_repower_names_the_manual_command_when_power_on_is_refused(gate_env):
    """The eUICC is left powered off: the gate must say so and say the fix."""
    env, set_out, _ = gate_env
    set_out("open.out", '{"channel_id": 1, "sw1": 144, "sw2": 0}\n')
    set_out("state.seq", "0|{}\n0|{}\n")
    set_out("poweron.rc", "1")
    r = run_gate(env, "gate_cold_repower", timeout=60)
    assert r.returncode != 0
    assert "POWERED OFF" in r.stdout
    assert "--uim-power-on" in r.stdout


def test_slot_identity_requires_9000_not_just_sw1(gate_env):
    """9000 is both bytes; sw1 0x90 with a non-zero sw2 is not a proof."""
    env, set_out, _ = gate_env
    set_out("open.out", '{"channel_id": 1, "sw1": 144, "sw2": 100}\n')
    r = run_gate(env, "gate_slot_identity")
    assert r.returncode != 0, "sw1 0x90 with sw2 0x64 was accepted as 9000"
    assert "did not answer the ISD-R AID" in r.stdout


def test_slot_identity_refuses_a_slot_that_is_not_a_euicc(gate_env):
    """A plain SIM refuses the ISD-R AID; aiming a re-power at it is the hazard."""
    env, set_out, _ = gate_env
    set_out("open.out", '{"channel_id": 1, "sw1": 106, "sw2": 130}\n')  # 6A82 file not found
    r = run_gate(env, "gate_slot_identity")
    assert r.returncode != 0
    assert "did not answer the ISD-R AID" in r.stdout


def test_transport_gate_rejects_the_demo_driver(gate_env):
    """``at`` is upstream's demo backend and slated for removal."""
    env, set_out, _ = gate_env
    set_out("chip.out", '{"type":"lpa","payload":{"code":0,"message":"success","data":{}}}\n')
    env["LPAC_APDU"] = "at"
    r = run_gate(env, "gate_transport")
    assert r.returncode != 0
    assert "demo backend" in r.stdout


def test_transport_gate_accepts_at_csim(gate_env):
    env, set_out, _ = gate_env
    set_out("chip.out", '{"type":"lpa","payload":{"code":0,"message":"success","data":{}}}\n')
    env["LPAC_APDU"] = "at_csim"
    r = run_gate(env, "gate_transport")
    assert r.returncode == 0


def test_transport_gate_rejects_a_backend_nobody_validated(gate_env):
    """An unknown backend used to be a note, and then chip info decided.

    The paid step must run with the backend the gates validated. A backend
    nobody has run on a unit is not a pass, whatever chip info answers. The
    stub answers ``code:0`` here, so only the backend can fail this.
    """
    env, set_out, _ = gate_env
    set_out("chip.out", '{"type":"lpa","payload":{"code":0,"message":"success","data":{}}}\n')
    env["LPAC_APDU"] = "qmi"
    r = run_gate(env, "gate_transport")
    assert r.returncode != 0
    assert "not a backend validated on a unit" in r.stdout
    assert "PASS" not in r.stdout


def test_transport_gate_rejects_an_unknown_hex_case(gate_env):
    """lpac upper-cases the APDUs only when LPAC_APDU_AT_HEX reads UPPER, in
    any case. Any other value leaves them as sent, silently, so a typo runs
    lower-case hex on a modem that may reject it."""
    env, set_out, _ = gate_env
    set_out("chip.out", '{"type":"lpa","payload":{"code":0,"message":"success","data":{}}}\n')
    env["LPAC_APDU_AT_HEX"] = "UPPRE"
    r = run_gate(env, "gate_transport")
    assert r.returncode != 0
    assert "only UPPER or LOWER" in r.stdout
    assert "PASS" not in r.stdout


def test_transport_gate_states_the_backend_and_hex_case_it_ran_with(gate_env):
    """The evidence log must show the settings the gates ran with: the paid
    step has to run with the same ones."""
    env, set_out, _ = gate_env
    set_out("chip.out", '{"type":"lpa","payload":{"code":0,"message":"success","data":{}}}\n')
    env["LPAC_APDU_AT_HEX"] = "upper"  # read case-insensitively by the driver
    r = run_gate(env, "gate_transport")
    assert r.returncode == 0
    assert "[gate] backend at_csim, APDU hex case upper" in r.stdout


# --------------------------------------------------------------------------
# class 5: artifact identity, and the IMEI fallback
# --------------------------------------------------------------------------
def test_artifact_gate_enforces_a_supplied_hash(gate_env):
    """A stale extract is a variable that looks like a constant.

    The release was re-uploaded with a fix; the old tree was still in place and
    a fixed defect kept being re-reported.
    """
    env, set_out, _ = gate_env
    env["LPAC_SHA256_EXPECTED"] = "0" * 64  # certainly wrong
    r = run_gate(env, "gate_artifact")
    assert r.returncode != 0
    assert "!= expected" in r.stdout


def test_artifact_gate_tolerates_no_supplied_hash(gate_env):
    """No hash given = no claim made; better than failing for the wrong reason."""
    env, _, _ = gate_env
    env.pop("LPAC_SHA256_EXPECTED", None)
    r = run_gate(env, "gate_artifact")
    assert r.returncode == 0
    assert "no expected sha256" in r.stdout


def test_imei_gate_warns_rather_than_fails_when_absent(gate_env):
    """The IMEI is optional in the fork (`if (param_user->imei)`)."""
    env, set_out, _ = gate_env
    set_out("imei.out", '"Not supported"\n')
    r = run_gate(env, "gate_imei")
    assert r.returncode == 0, "a missing IMEI must not block a download that works without it"
    assert "WARN" in r.stdout


def test_imei_gate_accepts_a_valid_15_digit_imei(gate_env):
    env, set_out, _ = gate_env
    set_out("imei.out", '"123456789012345"\n')
    r = run_gate(env, "gate_imei")
    assert r.returncode == 0
    assert "PASS" in r.stdout


def test_imei_gate_rejects_a_wrong_length(gate_env):
    env, set_out, _ = gate_env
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
    # run_all must not repower by default, and must refuse what it does not know
    i = text.index("run_all() {")
    block = text[i : i + 1200]
    assert "repower=0" in block
    assert "--repower) repower=1" in block
    assert "unknown argument" in block


# --------------------------------------------------------------------------
# run_all: the verdict must say what was and was not proven
# --------------------------------------------------------------------------
def _all_reads_green(set_out):
    set_out("chip.out", '{"type":"lpa","payload":{"code":0,"message":"success","data":{"eidValue":"0"}}}\n')
    set_out("profile.out", '{"type":"lpa","payload":{"code":0,"message":"success","data":[]}}\n')
    set_out(
        "notification.out",
        '{"type":"lpa","payload":{"code":0,"message":"success","data":[]}}\n',
    )


def test_run_all_rejects_unknown_arguments(gate_env):
    """--repowerr used to mean 'no re-power' and still print a passing verdict."""
    env, _, _ = gate_env
    r = run_gate(env, "run_all", "--repowerr")
    assert r.returncode == 2
    assert "unknown argument" in r.stdout


def test_run_all_does_not_claim_g3_when_it_was_not_run(gate_env):
    env, set_out, _ = gate_env
    _need_loadable_driver(env)
    _all_reads_green(set_out)
    r = run_gate(env, "run_all")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "ALL GATES PASSED" not in r.stdout, "a run without the re-power printed the full-pass verdict"
    assert "NOT proven" in r.stdout


# --------------------------------------------------------------------------
# the provisioner, EXECUTED against a fake router (PATH shims)
#
# The gates above used to be the only tests here, and the provisioner's own
# logic (lines that decide whether a paid code is spent) was inspected as text
# only. These run it: a dead transport that still "passed" Gate 0, an IMEI path
# that never ran, and a re-power verdict taken from ssh's exit status.
# --------------------------------------------------------------------------
@pytest.fixture()
def provisioner(tmp_path):
    """A fake router: PATH shims for ssh, the relay, timeout, sleep, openssl."""
    shim = tmp_path / "shim"
    shim.mkdir()
    evidence = tmp_path / "evidence"
    ca = tmp_path / "ca.pem"
    ca.write_text("FAKE CA BUNDLE\n")
    relay = tmp_path / "relay.py"  # only needs to exist and be executable
    relay.write_text("#!/bin/sh\n")
    relay.chmod(0o755)

    _write_stub(shim, "sleep", "exit 0\n")
    _write_stub(shim, "timeout", 'shift; exec "$@"\n')  # drop the duration
    _write_stub(shim, "getent", "exit 0\n")
    _write_stub(
        shim,
        "openssl",
        """
case "$1" in
  s_client)   echo "Verify return code: 0 (ok)" ;;
  *)          echo "subject=O = GSM Association, CN = GSM Association - RSP2 Root CI1" ;;
esac
""",
    )
    # ssh: every invocation is logged; each router command answers from a file
    _write_stub(
        shim,
        "ssh",
        """
printf '%s\\n' "$*" >> "$SHIM/ssh.args"
case "$*" in
  *--get-imei*)         cat "$SHIM/imei.out" 2>/dev/null ;;
  *gate_cold_repower*)  cat > /dev/null; cat "$SHIM/repower.out" 2>/dev/null
                        [ ! -f "$SHIM/repower.rc" ] || exit "$(cat "$SHIM/repower.rc")" ;;
esac
exit 0
""",
    )
    # python3: the relay. relay.py does NOT propagate lpac's exit status, which
    # is exactly why the provisioner has to verdict on the transcript.
    _write_stub(
        shim,
        "python3",
        """
printf '%s\\n' "$*" >> "$SHIM/relay.args"
case "$*" in
  *"profile list"*)      cat "$SHIM/profile-list.out" 2>/dev/null ;;
  *"notification list"*) cat "$SHIM/notification-list.out" 2>/dev/null ;;
  *"profile download"*)  echo '{"type":"lpa","payload":{"code":-1,"message":"stub"}}' ;;
esac
exit 0
""",
    )

    env = dict(os.environ)
    env.update(
        {
            "PATH": f"{shim}:{os.environ.get('PATH', '')}",
            "SHIM": str(shim),
            "NADANADA_ROUTER": "root@192.0.2.1",
            "NADANADA_RELAY": str(relay),
            "NADANADA_CA_BUNDLE": str(ca),
            "NADANADA_EVIDIR": str(evidence),
            "NADANADA_GATES": str(GATES),
            "RELAY_SETTLE": "0",
        }
    )
    for k in ("NADANADA_SKIP_REPOWER", "WDM_DEV"):
        env.pop(k, None)

    class Runner:
        """Callable: run([code]) -> (CompletedProcess, stdout+stderr)."""

        shim_dir = shim
        evidence_dir = evidence

        def __call__(self, code="LPA:1$smdp.example$ABC123", timeout=60):
            r = subprocess.run(
                ["bash", str(PROVISION), code], env=env, capture_output=True, text=True, timeout=timeout
            )
            return r, r.stdout + r.stderr

    return Runner()


OK_PROFILE_LIST = '{"type":"lpa","payload":{"code":0,"message":"success","data":[]}}'
OK_NOTIFICATIONS = (
    '{"type":"lpa","payload":{"code":0,"message":"success",'
    '"data":[{"seqNumber":1,"iccid":"89000000000000000001"}]}}'
)
PROOF_LINE = "[gate] PASS  card ready again after 1s\n"


def _green_before_repower(run):
    (run.shim_dir / "profile-list.out").write_text(OK_PROFILE_LIST + "\n")
    (run.shim_dir / "notification-list.out").write_text(OK_NOTIFICATIONS + "\n")


def test_provisioner_gate0_is_not_satisfied_by_the_notification_list(provisioner):
    """The profile list failed, the notification list succeeded: that is a dead transport.

    Both transcripts used to share one file and the gate read "code":0 anywhere
    in it — "relay transport proven" on a path that could not list profiles.
    """
    (provisioner.shim_dir / "profile-list.out").write_text(
        '{"type":"lpa","payload":{"code":-1,"message":"euicc_init","data":"AT command timeout"}}\n'
    )
    (provisioner.shim_dir / "notification-list.out").write_text(OK_NOTIFICATIONS + "\n")
    r, out = provisioner()
    assert r.returncode != 0, out
    assert "relay transport check failed" in out
    assert "PHASE 4" not in out, "the run went past Gate 0 on a dead transport"
    assert "euicc_init" in (provisioner.evidence_dir / "profile-list-before.txt").read_text()


def test_provisioner_gate0_refuses_a_relay_that_printed_nothing(provisioner):
    (provisioner.shim_dir / "profile-list.out").write_text("[relay] ssh: connect to host: refused\n")
    r, out = provisioner()
    assert r.returncode != 0, out
    assert "did not return code:0" in out
    assert "PHASE 4" not in out


def test_provisioner_reads_the_imei_on_the_router_even_without_uqmi_on_the_host(provisioner):
    """`command -v uqmi` ran on the HOST and was always false: the primary path was dead."""
    _green_before_repower(provisioner)
    (provisioner.shim_dir / "imei.out").write_text('"123456789012345"\n')
    (provisioner.shim_dir / "repower.out").write_text(PROOF_LINE)
    assert not (provisioner.shim_dir / "uqmi").exists(), "the shim dir must not carry uqmi"
    r, out = provisioner()
    assert "PHASE 4b" in out, out
    ssh_calls = (provisioner.shim_dir / "ssh.args").read_text()
    assert "uqmi -t 8000" in ssh_calls and "--get-imei" in ssh_calls
    assert "IMEI: 123456789012345" in out, "the router-side IMEI never reached the download arguments"
    assert " -i 123456789012345" in (provisioner.shim_dir / "relay.args").read_text()
    assert "cold re-power OK" in out


def test_provisioner_repower_verdict_needs_the_proof_line(provisioner):
    """ssh exited 0 and printed nothing: not a re-power proof."""
    _green_before_repower(provisioner)
    (provisioner.shim_dir / "repower.out").write_text("")  # empty transcript, exit 0
    r, out = provisioner()
    assert r.returncode != 0, out
    assert "carries no 'card ready again' proof" in out
    assert "PHASE 5" not in out, "the code was spent after an unproven re-power"


def test_provisioner_refuses_a_failed_repower_before_the_paid_step(provisioner):
    _green_before_repower(provisioner)
    (provisioner.shim_dir / "repower.out").write_text(
        "[gate] FAIL  card still answers after power-off — not a real reset\n"
    )
    (provisioner.shim_dir / "repower.rc").write_text("1")
    r, out = provisioner()
    assert r.returncode != 0, out
    assert "do NOT spend the code" in out
    assert "not a real reset" in out, "the gate's reason must reach the operator"
    assert "PHASE 5" not in out
