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
6. THE ONE-READER LAW. ``uqmi`` next to a daemon on the same QMI control device
   does not "fail" — it takes the daemon's replies, and on 2026-12-04 that left
   an eUICC answering ``SW=6A81`` until the SIM slot was toggled (conwrt#970).
   The gates ran it unguarded.

No router, no network, no card: the gates script is driven through ``sh`` with
stub binaries on PATH and a fake ``/proc``, and the provisioner runs against a
fake router built from PATH shims.
"""

from __future__ import annotations

import os
import re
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


def _hold_qmi(gate_env, pid=4242, comm="uqmi", target=None) -> None:
    """A process that holds the QMI control device in the fake /proc.

    ``target`` defaults to the device itself; a test passes ``"<dev> (deleted)"``
    for the inode an orphaned probe holds after a modem re-enumeration.
    """
    env = gate_env[0]
    proc = Path(env["PROC_ROOT"])
    (proc / str(pid) / "fd").mkdir(parents=True)
    os.symlink(target or env["WDM_DEV"], proc / str(pid) / "fd" / "4")
    (proc / str(pid) / "comm").write_text(comm + "\n")


def _uqmi_ran(gate_env) -> bool:
    return gate_env[2]("uqmi.calls").exists()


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
printf 'APDU_DEBUG=[%s] ES10B=[%s]\\n' "${LPAC_APDU_DEBUG-unset}" "${LPAC_DEBUG_ES10B-unset}" >> "$STUB_DIR/lpac-debug.log"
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
    # on the set of args rather than the trailing one. Every call is logged:
    # a gate that must NOT run uqmi (the one-reader law) is proven by an empty
    # log, not by its output.
    # state.seq (one "RC|REPLY" per line) replays a different answer per call;
    # poweroff.rc / poweron.rc make that verb refuse.
    _write_stub(
        respond,
        "uqmi",
        """
printf '%s\\n' "$*" >> "$STUB_DIR/uqmi.calls"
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
    _write_stub(
        respond,
        "ldd",
        'cat "$STUB_DIR/ldd.out" 2>/dev/null\n[ -f "$STUB_DIR/ldd.rc" ] && exit "$(cat "$STUB_DIR/ldd.rc")"\nexit 0\n',
    )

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

    # stub ubus: `ubus list` answers from a file; no file = no wwand object
    _write_stub(respond, "ubus", '[ "$1" = list ] && cat "$STUB_DIR/ubus.list" 2>/dev/null\nexit 0\n')

    # a fake /proc for the holder scan: one process holding something that is
    # NOT the QMI device, so the scan works and finds nobody. A test that
    # needs a holder adds one with _hold_qmi().
    proc = tmp_path / "proc"
    (proc / "1" / "fd").mkdir(parents=True)
    os.symlink("/dev/console", proc / "1" / "fd" / "0")
    (proc / "1" / "comm").write_text("init\n")

    env = dict(os.environ)
    env.update(
        {
            "PATH": f"{respond}:{os.environ.get('PATH', '')}",
            "STUB_DIR": str(respond),
            "LPAC_HOME": str(home),
            "LPAC_BIN": str(respond / "lpac"),
            "WDM_DEV": "/dev/null",
            "PROC_ROOT": str(proc),
            "REPOWER_SECS": "0",
            "LPAC_SETTLE": "0",
            "TRUE_BIN": str(respond / "true-bin"),
            "GATE_DRIVER_LOADABLE": "1" if loadable else "0",
        }
    )
    # The diagnostic switches are the subject of gate_diagnostics: a developer's
    # shell that happens to carry them must not decide any test's verdict.
    for name in ("LPAC_APDU_DEBUG", "LPAC_DEBUG_ES10B"):
        env.pop(name, None)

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
    return subprocess.run(["sh", str(GATES), *args], env=env, capture_output=True, text=True, timeout=timeout)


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
    assert "grep -qE '\"code\":[[:space:]]*0'" in text, "code:0 is the property that proves the transport"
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


def test_the_profile_count_comes_from_the_JSON_line_wherever_it_sits(gate_env):
    """Two lines of the reply are kept, for a refusal's headline. A line the
    driver prints after the JSON used to be the one line the gate read: a FAIL
    on a healthy card. Now it is the second line kept, and the count is read
    from the JSON line, not from the last one."""
    env, set_out, _ = gate_env
    set_out(
        "profile.out",
        '{"type":"lpa","payload":{"code":0,"message":"success","data":[{"iccid":"89000000000000000001"},'
        '{"iccid":"89000000000000000002"}]}}\n[lpac] driver closed\n',
    )
    r = run_gate(env, "gate_card_readable")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "2 profile(s)" in r.stdout, r.stdout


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
        "Error loading shared library libatomic.so.1: No such file or directory (needed by driver_http_curl.so)\n",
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
    assert stub_file("chip.flaked").exists(), (
        "the flaky reply was never consumed: the read did not go through lpac_stable"
    )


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
    set_out("state.seq", ("0|" + READY + "\n") + "0|{}\n0|{}\n" + ("0|" + READY + "\n") * 40)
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
    set_out("state.seq", ("0|" + READY + "\n") + "0|{}\n0|{}\n")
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


def test_slot_identity_accepts_uqmi_pretty_printed_output(gate_env):
    """Real ``uqmi`` prints one field per line with tabs — not compact JSON.

    The gate stripped spaces only, so on a real unit the separator between the
    two fields was a newline, the pattern never matched, and it reported "did
    not answer the ISD-R AID with 9000" while printing ``"sw1": 144,
    "sw2": 0`` in the same message — its own evidence contradicting its verdict.
    The single-line fixture above hid this for the whole of the first live run.
    """
    env, set_out, _ = gate_env
    set_out(
        "open.out",
        '{\n\t"channel_id": 3,\n\t"sw1": 144,\n\t"sw2": 0\n}\n',
    )
    r = run_gate(env, "gate_slot_identity")
    assert r.returncode == 0, (
        "pretty-printed uqmi output (sw1 144 / sw2 0 = 9000) was rejected:\n"
        + r.stdout
    )
    assert "is the eUICC" in r.stdout


def test_slot_identity_closes_its_channel_before_it_fails(gate_env):
    """A FAIL must not leave the channel the gate has just opened behind.

    The ISD-R applet takes one logical channel. One left open makes every
    later session's SELECT of the applet answer 6999 until it is closed
    (2026-12-07: seven minutes of that on the production unit, after a
    false FAIL). Channel 2, because the gate closes channel 1 by design
    before it opens anything.
    """
    env, set_out, stub_file = gate_env
    set_out("open.out", '{"channel_id": 2, "sw1": 144, "sw2": 100}\n')
    r = run_gate(env, "gate_slot_identity")
    assert r.returncode != 0
    assert "did not answer the ISD-R AID" in r.stdout
    calls = stub_file("uqmi.calls").read_text()
    assert "--uim-channel-close" in calls and "--uim-channel-id=2" in calls, calls


READY_STATE = '{"card_slot": 1, "card_application_state": "ready"}\n'


def test_slot_identity_names_a_powered_off_card_for_what_it_is(gate_env):
    """#1137: a powered-off card answered the channel-open with 'Invalid
    arguments given', and the verdict pointed at the slot number — the
    gate's stated purpose is catching a WRONG slot, and this was not that.
    The measured off-answer of --uim-get-sim-state is {} (rc 0)."""
    env, set_out, _ = gate_env
    set_out("state.out", "{}\n")
    set_out("open.out", "Invalid arguments given\n")  # never reached
    r = run_gate(env, "gate_slot_identity")
    assert r.returncode != 0
    assert "powered off" in r.stdout
    # the wrong-slot verdict must not appear for a powered-off card
    assert "did not answer the ISD-R AID" not in r.stdout


def test_slot_identity_distinguishes_a_rejected_call_from_a_card_answer(gate_env):
    """#1137 ask 3: 'Invalid arguments given' from the channel-open is uqmi
    refusing the call, never 'the card did not answer' — the verdict must
    not point at the slot for it either."""
    env, set_out, _ = gate_env
    set_out("state.out", READY_STATE)  # the card is on
    set_out("open.out", "Invalid arguments given\n")
    r = run_gate(env, "gate_slot_identity")
    assert r.returncode != 0
    assert "was not made" in r.stdout
    assert "did not answer the ISD-R AID" not in r.stdout


def test_slot_identity_reads_the_state_before_opening_a_channel(gate_env):
    """#1137 ask 1: the state read precedes the channel-open (an operator
    reading the call log sees the power question asked before anything
    touches the card)."""
    env, set_out, stub_file = gate_env
    set_out("state.out", READY_STATE)
    set_out("open.out", ISDR_9000)
    r = run_gate(env, "gate_slot_identity")
    assert r.returncode == 0, r.stdout
    calls = stub_file("uqmi.calls").read_text()
    state_at = calls.index("--uim-get-sim-state")
    open_at = calls.index("--uim-channel-open")
    assert state_at < open_at, calls


def test_slot_identity_sends_only_the_forms_that_have_run_on_a_unit(gate_env):
    """#1137 ask 2 is deliberately NOT done here. The new state read is the
    exact measured form (no --uim-slot on it, as in the issue's measurement
    and the cold-repower probes), and the channel-open keeps the order that
    read 9000 on a real unit — the slot AFTER the verb, as in every other
    slot-carrying verb in the file. Whether the slot should come first is an
    unverified hypothesis about this uqmi build; changing a command sent to
    the modem on a guess is a new probe. A reorder needs a card-on unit."""
    env, set_out, stub_file = gate_env
    set_out("state.out", READY_STATE)
    set_out("open.out", ISDR_9000)
    r = run_gate(env, "gate_slot_identity")
    assert r.returncode == 0, r.stdout
    lines = stub_file("uqmi.calls").read_text().splitlines()
    state_lines = [ln for ln in lines if "--uim-get-sim-state" in ln]
    open_lines = [ln for ln in lines if "--uim-channel-open" in ln]
    assert len(state_lines) == 1 and len(open_lines) == 1, lines
    assert "--uim-slot" not in state_lines[0], state_lines[0]
    # the proven order: the open verb first, the slot after it
    assert open_lines[0].index("--uim-channel-open") < open_lines[0].index("--uim-slot"), open_lines[0]


def test_a_failed_state_read_does_not_read_as_powered_off(gate_env):
    """The #986 rule applies to the precheck too: a failed probe whose reply
    says {} is not a measurement. The gate proceeds to the channel-open,
    which is the proof."""
    env, set_out, _ = gate_env
    set_out("state.seq", "255|{}\n" * 4)  # failing reads, {} replies
    set_out("open.out", ISDR_9000)
    r = run_gate(env, "gate_slot_identity")
    assert r.returncode == 0, r.stdout
    assert "is the eUICC" in r.stdout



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
# class 6: the one-reader law (conwrt#970)
# --------------------------------------------------------------------------
def test_qmi_owners_reports_free_on_an_unmanaged_device(gate_env):
    """The scan works, finds a holder of something else, and says free."""
    env, _, _ = gate_env
    r = run_gate(env, "qmi_owners")
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout == "free\n"


def test_slot_identity_is_refused_while_another_process_holds_the_device(gate_env):
    """The stub would answer 9000 — the gate must not even ask.

    A second reader on the QMI control device takes the other one's replies.
    The refusal must name the holder, and uqmi must not run at all.
    """
    env, set_out, _ = gate_env
    _hold_qmi(gate_env, pid=4242, comm="uqmi")
    set_out("open.out", '{"channel_id": 1, "sw1": 144, "sw2": 0}\n')
    r = run_gate(env, "gate_slot_identity")
    assert r.returncode != 0
    assert "uqmi not run" in r.stdout and "held by another reader" in r.stdout
    assert "4242 uqmi" in r.stdout, "the refusal must name the holder"
    assert "did not answer the ISD-R AID" not in r.stdout, "a refusal must not read as a dead slot"
    assert not _uqmi_ran(gate_env), "uqmi ran on a device another process holds"


def test_a_deleted_device_inode_still_counts_as_a_holder(gate_env):
    """An orphaned probe holds "<dev> (deleted)" for days; it is a reader all the same.

    Found on the bench unit on 2026-12-04: a uqmi started five days earlier,
    without a timeout, still holding the pre-re-enumeration inode.
    """
    env, _, _ = gate_env
    _hold_qmi(gate_env, pid=3439, comm="uqmi", target=env["WDM_DEV"] + " (deleted)")
    r = run_gate(env, "gate_slot_identity")
    assert r.returncode != 0
    assert "3439 uqmi" in r.stdout
    assert not _uqmi_ran(gate_env)


def test_wwand_is_named_even_though_its_process_is_called_ucode(gate_env):
    """wwand is a ucode program: the scan reports "ucode", ubus says wwand."""
    env, set_out, _ = gate_env
    _hold_qmi(gate_env, pid=1708, comm="ucode")
    set_out("ubus.list", "network\nwwand\nlog\n")
    r = run_gate(env, "qmi_owners")
    assert r.returncode == 1
    assert r.stdout.splitlines()[0] == "held"
    assert "1708 ucode" in r.stdout
    assert "wwand" in r.stdout


def test_wwand_on_ubus_refuses_uqmi_even_with_the_device_closed(gate_env):
    """Between two opens wwand has no descriptor on the device — and reopens it."""
    env, set_out, _ = gate_env
    set_out("ubus.list", "wwand\n")
    set_out("open.out", '{"channel_id": 1, "sw1": 144, "sw2": 0}\n')
    r = run_gate(env, "gate_slot_identity")
    assert r.returncode != 0
    assert "wwand" in r.stdout
    assert not _uqmi_ran(gate_env)


def test_imei_gate_warns_and_does_not_run_uqmi_when_the_device_is_held(gate_env):
    """The IMEI is optional; the holder's replies are not the gate's to take."""
    env, set_out, _ = gate_env
    _hold_qmi(gate_env)
    set_out("imei.out", '"123456789012345"\n')
    r = run_gate(env, "gate_imei")
    assert r.returncode == 0, "a held device must not block a download that needs no IMEI"
    assert "WARN" in r.stdout and "PASS" not in r.stdout
    assert "4242 uqmi" in r.stdout, "the warning must name the holder, not read as 'no IMEI'"
    assert not _uqmi_ran(gate_env)


def test_cold_repower_is_refused_before_anything_is_powered_off(gate_env):
    """G3 starts with slot identity; a refusal there must leave the card as it is."""
    env, set_out, _ = gate_env
    _hold_qmi(gate_env)
    set_out("open.out", '{"channel_id": 1, "sw1": 144, "sw2": 0}\n')
    set_out("state.seq", ("0|" + READY + "\n") + "0|{}\n0|{}\n" + ("0|" + READY + "\n") * 40)
    r = run_gate(env, "gate_cold_repower", timeout=60)
    assert r.returncode != 0
    assert "held by another reader" in r.stdout
    assert "powering OFF" not in r.stdout and "RECOVER" not in r.stdout
    assert not _uqmi_ran(gate_env)


def test_a_blind_holder_scan_refuses_uqmi(gate_env):
    """/proc unreadable is "unknown", never "free" — the guard must fail closed."""
    env, _, _ = gate_env
    env["PROC_ROOT"] = str(Path(env["PROC_ROOT"]) / "does-not-exist")
    r = run_gate(env, "qmi_owners")
    assert r.returncode == 2
    assert r.stdout.splitlines()[0] == "unknown"
    r = run_gate(env, "gate_slot_identity")
    assert r.returncode != 0
    assert "is unknown" in r.stdout
    assert not _uqmi_ran(gate_env)


def test_no_uqmi_call_bypasses_the_guard():
    """The guard is only as good as its coverage: the wrapper is the one door.

    A function named ``uqmi`` shadows the binary for every later call in the
    script, so a bare ``command uqmi`` or an absolute path is the only way
    around it.
    """
    text = GATES.read_text()
    i = text.index("uqmi() {")
    wrapper = text[i : text.index("}", i)]
    assert "qmi_check FAIL" in wrapper, "the wrapper must consult the guard"
    assert 'command uqmi "$@"' in wrapper
    code = (ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    bypasses = [ln for ln in code if re.search(r"(command\s+uqmi|/uqmi\s)", ln)]
    assert bypasses == ['  command uqmi "$@"'], bypasses
    for gate in ("gate_imei", "gate_slot_identity"):
        body = text[text.index(gate + "() {") :]
        body = body[: body.index("\n}\n")]
        assert "qmi_check" in body, f"{gate} must check before its first uqmi call"


# --------------------------------------------------------------------------
# class 6b: the one-reader law, AT (conwrt#977)
# --------------------------------------------------------------------------
def _hold_at(gate_env, pid=1708, comm="ucode", target=None) -> None:
    """A process that holds the AT port in the fake /proc.

    wwand runs as "ucode"; ``comm="lpac"`` is a previous session left on the
    port. ``target`` defaults to the port itself.
    """
    env = gate_env[0]
    proc = Path(env["PROC_ROOT"])
    (proc / str(pid) / "fd").mkdir(parents=True)
    os.symlink(target or env.get("APDU_DEV", "/dev/ttyUSB2"), proc / str(pid) / "fd" / "4")
    (proc / str(pid) / "comm").write_text(comm + "\n")


def _lpac_ran(gate_env) -> bool:
    return gate_env[2]("driver-home.log").exists()


def test_at_owners_reports_free_when_nobody_holds_the_AT_port(gate_env):
    env, _, _ = gate_env
    r = run_gate(env, "at_owners")
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout == "free\n"


def test_the_daemon_on_the_AT_port_is_named_though_its_process_is_called_ucode(gate_env):
    """The bench unit on 2026-12-05: one "ucode" process held the port all day."""
    env, set_out, _ = gate_env
    _hold_at(gate_env, pid=1708, comm="ucode")
    set_out("ubus.list", "wwand\n")
    r = run_gate(env, "at_owners")
    assert r.returncode == 1
    assert r.stdout.splitlines()[0] == "held"
    assert "1708 ucode" in r.stdout


def test_the_AT_law_counts_the_descriptor_not_the_ubus_registration(gate_env):
    """A registered wwand with no descriptor on the AT port is not managing this
    modem: free for lpac, with a note in the answer. QMI differs on purpose
    (the daemon closes that device between requests) and must not change."""
    env, set_out, _ = gate_env
    set_out("ubus.list", "wwand\n")
    r = run_gate(env, "at_owners")
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.splitlines()[0] == "free"
    assert "wwand" in r.stdout and "no descriptor" in r.stdout
    r = run_gate(env, "qmi_owners")
    assert r.returncode == 1 and r.stdout.splitlines()[0] == "held"


def test_a_previous_lpac_left_on_the_port_is_a_holder(gate_env):
    """The kill -9 class: a session that died without releasing its port."""
    env, _, _ = gate_env
    _hold_at(gate_env, pid=5150, comm="lpac")
    r = run_gate(env, "gate_at_port")
    assert r.returncode != 0
    assert "5150 lpac" in r.stdout


def test_both_AT_refusals_name_the_window_command(gate_env):
    """ "Stop the holder, its restart armed first" is a recipe whose arming is
    left to whoever reads it. On a unit that runs wwand one command is that
    recipe: wwand-window.sh (open before the session, close after it). Both
    refusals name it, the gate's and the lpac wrapper's guard (2026-12-06)."""
    env, _, _ = gate_env
    _hold_at(gate_env)
    r = run_gate(env, "gate_at_port")
    assert r.returncode != 0
    assert "wwand-window.sh" in r.stdout and "open <tag> 480" in r.stdout, r.stdout
    assert "close <tag>" in r.stdout
    r = run_gate(env, "gate_transport")
    assert r.returncode != 0
    assert "wwand-window.sh" in r.stdout, r.stdout


def test_no_gate_cuts_the_AT_refusal_down_to_its_last_line(gate_env):
    """The refusal is two lines: who holds the port, then what to do about it.

    Every gate keeps the tail of lpac's reply. Two gates kept one line, which
    showed the law and lost the holder: "the AT port is held" with nobody named
    reads as no answer. Found 2026-12-06, when the way forward was added to the
    law's line and would have pushed the headline out of a third gate."""
    env, _, _ = gate_env
    _hold_at(gate_env)
    for gate in ("gate_transport", "gate_card_readable", "gate_notifications"):
        r = run_gate(env, gate)
        assert r.returncode != 0, gate
        assert "held by another reader: 1708 ucode" in r.stdout, (gate, r.stdout)
        assert "wwand-window.sh" in r.stdout, (gate, r.stdout)


def test_the_AT_refusal_is_two_lines_and_no_more(gate_env):
    """The window command shares the law's line: a line more is a line the
    gates' tail does not keep, and the headline goes first."""
    env, _, _ = gate_env
    _hold_at(gate_env)
    r = run_gate(env, "gate_transport")
    refusal = r.stdout[r.stdout.index("lpac not run") :]
    assert len(refusal.strip().splitlines()) == 2, r.stdout


def test_a_free_port_is_not_sold_a_window(gate_env):
    """The way is said with a refusal only: a PASS has nothing to sell."""
    env, _, _ = gate_env
    r = run_gate(env, "gate_at_port")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "wwand-window.sh" not in r.stdout


def test_every_gate_keeps_two_lines_of_a_refusal():
    """The class behind the test above: a gate to come keeps two lines as well."""
    text = GATES.read_text()
    kept = re.findall(r"lpac_stable lpac [a-z ]+ 2>&1 \| tail -(\d+)", text)
    assert len(kept) >= 3, kept
    assert all(int(n) >= 2 for n in kept), kept


def test_gate_at_port_passes_with_the_port_free(gate_env):
    env, _, _ = gate_env
    r = run_gate(env, "gate_at_port")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "PASS" in r.stdout and "only reader" in r.stdout


def test_a_blind_holder_scan_is_not_a_free_AT_port(gate_env):
    env, _, _ = gate_env
    env["PROC_ROOT"] = str(Path(env["PROC_ROOT"]) / "does-not-exist")
    r = run_gate(env, "gate_at_port")
    assert r.returncode != 0
    assert "FAIL" in r.stdout and "unknown" in r.stdout
    r = run_gate(env, "at_owners")
    assert r.returncode == 2 and r.stdout.splitlines()[0] == "unknown"


def test_no_card_read_runs_while_the_daemon_holds_the_AT_port(gate_env):
    """The stub would answer code:0 — the gate must not even ask.

    A read beside the daemon is a coin toss on every reply, so a PASS from one
    proves nothing. The refusal names the holder and does not read as a dead
    card.
    """
    env, set_out, _ = gate_env
    _hold_at(gate_env)
    set_out("chip.out", '{"type":"lpa","payload":{"code":0,"message":"success","data":{"eidValue":"0"}}}\n')
    r = run_gate(env, "gate_transport")
    assert r.returncode != 0
    assert "held by another reader" in r.stdout and "1708 ucode" in r.stdout
    assert "chip info code:0" not in r.stdout
    assert not _lpac_ran(gate_env), "lpac ran on a port another process holds"


def test_run_all_stops_at_the_AT_port_before_reading_the_card(gate_env):
    """A port someone else holds is a verdict of its own, before transport:
    "chip info failed" would send the operator hunting a dead card."""
    env, set_out, _ = gate_env
    _need_loadable_driver(env)
    _all_reads_green(set_out)
    _hold_at(gate_env)
    r = run_gate(env, "run_all")
    assert r.returncode != 0
    assert "AT port" in r.stdout and "1708 ucode" in r.stdout
    assert "READ GATES PASSED" not in r.stdout
    assert not _lpac_ran(gate_env)


def test_no_lpac_call_bypasses_the_guard():
    """The guard is only as good as its coverage: the wrapper is the one door."""
    text = GATES.read_text()
    i = text.index("\nlpac() {")
    wrapper = text[i : text.index("\n}\n", i)]
    assert "at_check FAIL" in wrapper, "the wrapper must consult the guard"
    assert text.count('"$LPAC_BIN" "$@"') == 1, "lpac is started in more than one place"
    code = (ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    bypasses = [ln for ln in code if re.search(r"(command\s+lpac|/bin/lpac\s)", ln)]
    assert bypasses == [], bypasses


# --------------------------------------------------------------------------
# the provisioner must actually run the pre-flight verdict before the paid step
# --------------------------------------------------------------------------
def test_provisioner_runs_g3_before_the_download():
    """The biggest omission: the original script had no cold re-power at all."""
    text = PROVISION.read_text()
    assert "PHASE 4b" in text, "the G3 phase is missing from the provisioner"
    assert "preflight" in text, "the provisioner must call the one gate surface"

    # and it must run BEFORE the download, not after
    i_repower = text.index("PHASE 4b")
    i_download = text.index("PHASE 5")
    assert i_repower < i_download, "G3 must precede the paid download"

    # the old bypass is GONE and must stay gone: NADANADA_SKIP_REPOWER let
    # the paid step run on an unproven load session, which is exactly what
    # the verdict exists to refuse (the #1355 fold removed it deliberately;
    # the header and Phase 4b comments record why — comments may name it,
    # code may not)
    code_text = "\n".join(
        ln for ln in text.splitlines() if not ln.lstrip().startswith("#")
    )
    assert "NADANADA_SKIP_REPOWER" not in code_text, (
        "NADANADA_SKIP_REPOWER must not come back: it bypassed the verdict"
    )


def test_provisioner_refuses_to_spend_without_a_clean_session():
    """If the verdict is not READY, the code must not be spent."""
    text = PROVISION.read_text()
    i = text.index("PHASE 4b")
    block = text[i : i + 3000]
    assert "die " in block, "a blocked verdict must die, not continue to the download"
    assert "do NOT spend the code" in block
    # the verdict line, not the exit status alone, is the gate
    assert "VERDICT: READY" in block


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

    # sleep and the relay both log to calls.log, so a test can assert ORDER
    # ("settle between the two Gate 0 reads"), not just "sleep was called"
    _write_stub(shim, "sleep", 'printf \'sleep %s\\n\' "$*" >> "$SHIM/calls.log"\nexit 0\n')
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
  *qmi_owners*)         cat > /dev/null; cat "$SHIM/owners.out" 2>/dev/null || echo free ;;
  *at_owners*)          cat > /dev/null; cat "$SHIM/at-owners.out" 2>/dev/null || echo free ;;
  *"ubus call wwand status"*) cat "$SHIM/ubus.out" 2>/dev/null ;;
  *"cat >"*)
    # the matching-ID staging: arrives over STDIN (never the command line);
    # the staged payload is kept so a test can prove the argv stayed clean.
    code="$(cat)"
    printf '%s' "$code" > "$SHIM/staged-code.txt"
    echo staged ;;
esac
exit 0
""",
    )
    # python3: the relay. relay.py propagates lpac/ssh's exit status (#961),
    # and the provisioner checks both exit status and transcript.
    # <stem>.seq (one transcript per line) answers a different transcript per
    # call; without it every call answers from <stem>.out. Optional <stem>.rc
    # sets the exit status for that command.
    _write_stub(
        shim,
        "python3",
        """
printf '%s\\n' "$*" >> "$SHIM/relay.args"
printf 'relay %s\\n' "$*" >> "$SHIM/calls.log"
answer() {
  if [ -f "$SHIM/$1.seq" ]; then
    n="$(cat "$SHIM/$1.n" 2>/dev/null || echo 1)"; echo $((n + 1)) > "$SHIM/$1.n"
    sed -n "${n}p" "$SHIM/$1.seq"
  else
    cat "$SHIM/$1.out" 2>/dev/null
  fi
}
rc_for() {
  [ ! -f "$SHIM/$1.rc" ] || exit "$(cat "$SHIM/$1.rc")"
}
case "$*" in
  # the gates script's preflight subcommand execs python3 with the esim
  # module; the shim stands in for collect+verdict together (the collector
  # and the verdict have their own suites). preflight.out is the verdict
  # transcript; the provisioner gates on BOTH the exit status and the
  # VERDICT: READY line.
  *esim/preflight.py*)
    printf 'preflight %s\\n' "$*" >> "$SHIM/calls.log"
    answer preflight; rc_for preflight ;;
  *"profile list"*)        answer profile-list; rc_for profile-list ;;
  *"notification list"*)   answer notification-list; rc_for notification-list ;;
  *"notification process"*) echo '{"type":"lpa","payload":{"code":0,"message":"success"}}'; rc_for notification-process ;;
  *"profile download"*)    if [ -f "$SHIM/download.seq" ] || [ -f "$SHIM/download.out" ]; then answer download; else echo '{"type":"lpa","payload":{"code":-1,"message":"stub"}}'; fi; rc_for download ;;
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
            # The provisioner requires both diagnostic switches (Phase 2c), as
            # the relay requires them to forward them. A test that needs one
            # OFF takes it away itself.
            "LPAC_APDU_DEBUG": "1",
            "LPAC_DEBUG_ES10B": "1",
        }
    )
    for k in ("NADANADA_SKIP_REPOWER", "WDM_DEV"):
        env.pop(k, None)

    class Runner:
        """Callable: run([code], env_extra={...}, env_unset=(...)) -> (CompletedProcess, stdout+stderr)."""

        shim_dir = shim
        evidence_dir = evidence

        def __call__(self, code="LPA:1$smdp.example$ABC123", timeout=60, env_extra=None, env_unset=()):
            run_env = dict(env)
            run_env.update(env_extra or {})
            for name in env_unset:
                run_env.pop(name, None)
            r = subprocess.run(
                ["bash", str(PROVISION), code], env=run_env, capture_output=True, text=True, timeout=timeout
            )
            return r, r.stdout + r.stderr

    return Runner()


OK_PROFILE_LIST = '{"type":"lpa","payload":{"code":0,"message":"success","data":[]}}'
OK_NOTIFICATIONS = (
    '{"type":"lpa","payload":{"code":0,"message":"success","data":[{"seqNumber":1,"iccid":"89000000000000000001"}]}}'
)
READY_VERDICT = (
    "[gate] PASS  cold_reset: state sequence matches\n"
    "[gate] PASS  bundle: binary runs, driver loads, no unresolved sonames\n"
    "VERDICT: READY — all gates pass; a download may be attempted.\n"
)
BLOCKED_VERDICT = (
    "[FAIL] cold_reset_evidence: no cold-reset evidence at /tmp/g3-evidence.json\n"
    "VERDICT: BLOCKED — do not spend an activation code.\n"
)


def _green_before_repower(run):
    """Everything a run needs to reach Phase 5: Gate 0 reads + the pre-flight verdict."""
    (run.shim_dir / "profile-list.out").write_text(OK_PROFILE_LIST + "\n")
    (run.shim_dir / "notification-list.out").write_text(OK_NOTIFICATIONS + "\n")
    (run.shim_dir / "preflight.out").write_text(READY_VERDICT)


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
    assert not (provisioner.shim_dir / "uqmi").exists(), "the shim dir must not carry uqmi"
    r, out = provisioner()
    assert "PHASE 4b" in out, out
    ssh_calls = (provisioner.shim_dir / "ssh.args").read_text()
    assert "uqmi -t 8000" in ssh_calls and "--get-imei" in ssh_calls
    assert "IMEI: 123456789012345" in out, "the router-side IMEI never reached the download arguments"
    assert " -i 123456789012345" in (provisioner.shim_dir / "relay.args").read_text()
    assert "pre-flight verdict READY" in out


def test_provisioner_verdict_needs_the_ready_line(provisioner):
    """The verdict subcommand exited 0 and printed nothing: not a READY."""
    _green_before_repower(provisioner)
    (provisioner.shim_dir / "preflight.out").write_text("")  # empty transcript, exit 0
    r, out = provisioner()
    assert r.returncode != 0, out
    assert "pre-flight verdict BLOCKED" in out
    assert "PHASE 5" not in out, "the code was spent after an unproven verdict"


def test_provisioner_refuses_a_blocked_verdict_before_the_paid_step(provisioner):
    _green_before_repower(provisioner)
    (provisioner.shim_dir / "preflight.out").write_text(BLOCKED_VERDICT)
    (provisioner.shim_dir / "preflight.rc").write_text("1")
    r, out = provisioner()
    assert r.returncode != 0, out
    assert "do NOT spend the code" in out
    assert "VERDICT: BLOCKED" in out, "the verdict's reason must reach the operator"
    assert "PHASE 5" not in out
    assert "profile download" not in (provisioner.shim_dir / "relay.args").read_text(), (
        "the download ran after a BLOCKED verdict"
    )


def test_provisioner_runs_the_verdict_between_the_imei_and_the_download(provisioner):
    """Gate-before-spend ordering (#1355): the verdict is the LAST thing before Phase 5."""
    _green_before_repower(provisioner)
    (provisioner.shim_dir / "imei.out").write_text('"123456789012345"\n')
    r, out = provisioner()
    assert "PHASE 5" in out, out  # the stub download fails; reaching it is the point
    calls = (provisioner.shim_dir / "calls.log").read_text().splitlines()
    verdict_lines = [i for i, c in enumerate(calls) if c.startswith("preflight ")]
    download_lines = [i for i, c in enumerate(calls) if "profile download" in c]
    assert verdict_lines, "the pre-flight verdict never ran"
    assert download_lines, "the download never ran"
    assert verdict_lines[0] < download_lines[0], "the verdict must precede the paid step"


def test_provisioner_the_matching_id_never_appears_in_an_argv(provisioner):
    """The credential that spends the order rides ssh's STDIN, not a command line.

    Before the fold the matching ID was a plain relay argument: visible in the
    host's ps, the unit's remote command line, and every transcript.
    """
    _green_before_repower(provisioner)
    r, out = provisioner()
    assert "PHASE 5" in out, out  # the stub download fails; reaching it is the point
    relay_args = (provisioner.shim_dir / "relay.args").read_text()
    ssh_args = (provisioner.shim_dir / "ssh.args").read_text()
    assert "ABC123" not in relay_args, "the matching ID reached the relay's argv"
    assert "ABC123" not in ssh_args, "the matching ID reached an ssh command line"
    assert "-m @@CODE@@" in relay_args, "the sentinel must name where the code goes"
    staged = (provisioner.shim_dir / "staged-code.txt").read_text()
    assert staged == "ABC123", "the matching ID must be staged over stdin exactly once"


def test_provisioner_refuses_to_spend_when_staging_fails(provisioner):
    """No staged file, no download: the sentinel would substitute nothing."""
    _green_before_repower(provisioner)
    ssh = provisioner.shim_dir / "ssh"
    ssh.write_text(
        "#!/bin/sh\n"
        'printf \'%s\\n\' "$*" >> "$SHIM/ssh.args"\n'
        'case "$*" in\n'
        '  *at_owners*) cat > /dev/null; echo free ;;\n'
        '  *qmi_owners*) cat > /dev/null; echo free ;;\n'
        '  *"cat >"*) cat > /dev/null; exit 255 ;;\n'
        'esac\n'
        "exit 0\n"
    )
    ssh.chmod(ssh.stat().st_mode | 0o111)
    r, out = provisioner()
    assert r.returncode != 0, out
    assert "refusing to spend the code" in out
    # the phase banner prints before the staging; the pin is that nothing was SPENT
    assert "profile download" not in (provisioner.shim_dir / "relay.args").read_text(), (
        "the download ran with no staged code"
    )


# --------------------------------------------------------------------------
# the one-reader law, in the provisioner (conwrt#970)
#
# The ssh stub would answer --get-imei and gate_cold_repower perfectly well.
# That is the point: on a unit where another reader holds the QMI device the
# provisioner must not ask.
# --------------------------------------------------------------------------
HELD = "held\n1708 ucode (ucode /usr/sbin/wwand )\nwwand (ubus object registered — it opens /dev/cdc-wdm0 itself)\n"


def _ssh_calls(run) -> str:
    """Every ssh invocation, one per line; "" when the run made none at all."""
    args = run.shim_dir / "ssh.args"
    return args.read_text() if args.exists() else ""


def test_provisioner_never_runs_uqmi_on_a_held_device(provisioner):
    _green_before_repower(provisioner)
    (provisioner.shim_dir / "owners.out").write_text(HELD)
    (provisioner.shim_dir / "imei.out").write_text('"123456789012345"\n')
    r, out = provisioner()
    assert r.returncode != 0, out
    assert "do NOT spend the code" in out
    assert "PHASE 5" not in out, "the code was spent where uqmi is forbidden"
    calls = _ssh_calls(provisioner)
    assert "qmi_owners" in calls
    assert "--get-imei" not in calls, "uqmi ran next to the daemon"
    assert "preflight" not in (provisioner.shim_dir / "calls.log").read_text(), (
        "the collector ran uqmi next to the daemon"
    )
    assert "1708 ucode" in out and "wwand" in out, "the operator must see who holds the device"
    assert "wwand-window.sh" in out, "the remedy must name the window command"
    assert (provisioner.evidence_dir / "qmi-owners.txt").read_text() == HELD


def test_provisioner_takes_the_imei_from_wwand_when_qmi_is_held(provisioner):
    """ubus is a socket: reading the IMEI there contends with nobody.

    The run still stops at Phase 4b — the collector needs uqmi and the device
    is held — but the IMEI path is proven on the way there: the operator who
    opens the window and re-runs gets -i from wwand, not a missing IMEI.
    """
    _green_before_repower(provisioner)
    (provisioner.shim_dir / "owners.out").write_text(HELD)
    (provisioner.shim_dir / "imei.out").write_text('"111111111111111"\n')  # must not be used
    (provisioner.shim_dir / "ubus.out").write_text('{"imei": "123456789012345", "state": "READY"}\n')
    r, out = provisioner()
    assert r.returncode != 0, out
    assert "PHASE 5" not in out, "the old NADANADA_SKIP_REPOWER bypass is gone: no spend on an unproven session"
    assert "--get-imei" not in _ssh_calls(provisioner)
    assert "IMEI: 123456789012345 (via wwand (ubus))" in out
    assert "profile download" not in (provisioner.shim_dir / "relay.args").read_text()


def test_provisioner_runs_without_the_imei_when_the_device_is_held_and_wwand_has_none(
    provisioner,
):
    """The IMEI is optional; its absence is a warning, and the held device —
    not the missing IMEI — is what stops the run (#970)."""
    _green_before_repower(provisioner)
    (provisioner.shim_dir / "owners.out").write_text(HELD)
    r, out = provisioner()
    assert r.returncode != 0, out
    assert "PHASE 5" not in out
    assert "the QMI device is held and wwand did not expose it" in out
    assert "profile download" not in (provisioner.shim_dir / "relay.args").read_text()


@pytest.mark.parametrize(
    "answer",
    [
        "",  # ssh failed: no answer at all
        "usage text of an older gates script\n",
        "unknown\nthe holder scan under /proc saw no file descriptors\n",
    ],
)
def test_provisioner_treats_anything_but_free_as_held(provisioner, answer):
    """Only an explicit `free` lets uqmi run: no answer, an old script, a blind scan — none do."""
    _green_before_repower(provisioner)
    (provisioner.shim_dir / "owners.out").write_text(answer)
    (provisioner.shim_dir / "imei.out").write_text('"123456789012345"\n')
    r, out = provisioner()
    assert r.returncode != 0, out
    assert "--get-imei" not in _ssh_calls(provisioner), out
    assert "PHASE 5" not in out, out


def test_provisioner_does_not_run_uqmi_without_the_gates_script(provisioner):
    """Without the gates script the holder scan cannot run, so nothing may run:
    since the AT-port check (conwrt#977) the run stops before its FIRST ssh
    call — it used to stop later, at the re-power, after the Gate 0 reads."""
    _green_before_repower(provisioner)
    (provisioner.shim_dir / "imei.out").write_text('"123456789012345"\n')
    r, out = provisioner(env_extra={"NADANADA_GATES": "/nonexistent/nr7101-esim-gates.sh"})
    assert r.returncode != 0, out
    assert "missing gates script" in out, "the reason must be the missing script, not a holder"
    assert "--get-imei" not in _ssh_calls(provisioner)
    assert _ssh_calls(provisioner) == "", "the run reached the router without the gates"
    assert not (provisioner.shim_dir / "relay.args").exists(), "a card read ran without the gates"


# --------------------------------------------------------------------------
# the AT-port check comes before the first card read (conwrt#977)
# --------------------------------------------------------------------------
def test_provisioner_refuses_to_spend_while_the_AT_port_is_held(provisioner):
    """Every card session in the provisioner goes through the modem's AT port,
    and a daemon on it takes whichever reply it reads first (4 of 8 sessions
    lost one on 2026-12-05). The run stops before the first card read, names
    the holder, and keeps the scan in the evidence."""
    _green_before_repower(provisioner)
    (provisioner.shim_dir / "at-owners.out").write_text("held\n1708 ucode (/usr/sbin/wwand)\n")
    r, out = provisioner()
    assert r.returncode != 0
    assert "ABORT" in out and "AT port" in out
    assert "1708 ucode" in out, "the refusal must name the holder"
    assert not (provisioner.shim_dir / "relay.args").exists(), "a card read ran on a port another process holds"
    assert "--get-imei" not in _ssh_calls(provisioner)
    assert (provisioner.evidence_dir / "at-owners.txt").read_text().splitlines()[0] == "held"


def test_provisioner_refuses_on_an_AT_port_it_could_not_inspect(provisioner):
    """An unreadable scan is "unknown", never "free": a blank answer too."""
    _green_before_repower(provisioner)
    (provisioner.shim_dir / "at-owners.out").write_text(
        "unknown\nthe holder scan under /proc saw no file descriptors\n"
    )
    r, out = provisioner()
    assert r.returncode != 0
    assert "ABORT" in out and "AT port" in out
    assert not (provisioner.shim_dir / "relay.args").exists()
    (provisioner.shim_dir / "at-owners.out").write_text("")  # an older gates script
    r, out = provisioner()
    assert r.returncode != 0, "an empty answer must not pass as free"
    assert not (provisioner.shim_dir / "relay.args").exists()


def test_provisioner_asks_who_holds_the_AT_port_and_goes_on_when_it_is_free(provisioner):
    """The positive control: the check costs one ssh call and stops nothing."""
    (provisioner.shim_dir / "profile-list.seq").write_text(
        "".join(line + "\n" for line in (OK_PROFILE_LIST, INSTALLED))
    )
    (provisioner.shim_dir / "notification-list.out").write_text(EMPTY_QUEUE + "\n")
    (provisioner.shim_dir / "preflight.out").write_text(READY_VERDICT)
    r, out = provisioner()
    assert r.returncode == 0, out
    assert "RESULT: SUCCESS" in out
    assert "at_owners" in _ssh_calls(provisioner)
    assert (provisioner.evidence_dir / "at-owners.txt").read_text() == "free\n"


# --------------------------------------------------------------------------
# the verdict path must survive its own answers (conwrt#971)
#
# Under `set -o pipefail` a `grep` that matches nothing fails its assignment,
# and the script died silently — no ABORT, no RESULT — on an empty queue, a
# drained queue, a fresh eUICC and a failed download.
# --------------------------------------------------------------------------
EMPTY_QUEUE = '{"type":"lpa","payload":{"code":0,"message":"success","data":[]}}'
INSTALLED = '{"type":"lpa","payload":{"code":0,"message":"success","data":[{"iccid":"89000000000000000001"}]}}'
AT_TIMEOUT = '{"type":"lpa","payload":{"code":-1,"message":"euicc_init","data":"AT command timeout (30000 ms)"}}'


def _reaches_the_paid_step(provisioner, notifications):
    (provisioner.shim_dir / "profile-list.out").write_text(OK_PROFILE_LIST + "\n")
    (provisioner.shim_dir / "notification-list.out").write_text(notifications)
    (provisioner.shim_dir / "preflight.out").write_text(READY_VERDICT)


def test_provisioner_reports_a_failed_install_instead_of_dying(provisioner):
    """Nothing installed, empty queue, fresh card: the failed-download shape."""
    _reaches_the_paid_step(provisioner, EMPTY_QUEUE + "\n")
    r, out = provisioner()
    assert "RESULT: failed" in out, out
    assert r.returncode != 0, "a failed install must not exit 0"
    assert "final_state: failed" in (provisioner.evidence_dir / "run.log").read_text()


def test_provisioner_survives_a_drained_queue(provisioner):
    """One PIR before, none after processing: zero remaining is the goal, not a crash."""
    (provisioner.shim_dir / "profile-list.out").write_text(OK_PROFILE_LIST + "\n")
    (provisioner.shim_dir / "notification-list.seq").write_text(
        "".join(line + "\n" for line in (OK_NOTIFICATIONS, OK_NOTIFICATIONS, EMPTY_QUEUE, EMPTY_QUEUE))
    )
    (provisioner.shim_dir / "preflight.out").write_text(READY_VERDICT)
    r, out = provisioner()
    assert "pending before: 1 | remaining after: 0" in out, out
    assert "RESULT:" in out, "the run died before its summary"


def test_provisioner_does_not_count_a_failed_read_as_zero_remaining(provisioner):
    """The list after processing failed: UNKNOWN, not "nothing left"."""
    (provisioner.shim_dir / "profile-list.out").write_text(OK_PROFILE_LIST + "\n")
    (provisioner.shim_dir / "notification-list.seq").write_text(
        "".join(line + "\n" for line in (OK_NOTIFICATIONS, OK_NOTIFICATIONS, AT_TIMEOUT, EMPTY_QUEUE))
    )
    (provisioner.shim_dir / "preflight.out").write_text(READY_VERDICT)
    r, out = provisioner()
    assert "remaining after: UNKNOWN" in out and "may still be pending" in out, out


def test_provisioner_reports_a_successful_first_install_on_a_fresh_card(provisioner):
    """No ICCID before, one after — the script used to die AFTER the paid step worked."""
    (provisioner.shim_dir / "profile-list.seq").write_text(
        "".join(line + "\n" for line in (OK_PROFILE_LIST, INSTALLED))
    )
    (provisioner.shim_dir / "notification-list.out").write_text(EMPTY_QUEUE + "\n")
    (provisioner.shim_dir / "preflight.out").write_text(READY_VERDICT)
    r, out = provisioner()
    assert "NEW PROFILE ON CARD: ICCID 89000000000000000001" in out, out
    assert "RESULT: SUCCESS" in out, out
    assert r.returncode == 0, out


def test_no_verdict_line_puts_a_bare_grep_in_a_command_substitution():
    """The pipefail class, pinned at the source: every `grep` in a `X="$(…)"` must tolerate no match."""
    text = PROVISION.read_text()
    bare = [ln for ln in text.splitlines() if '="$(' in ln and "| grep" in ln and "|| true" not in ln]
    assert bare == [], bare
    assert "set -euo pipefail" in text, "the helpers exist because of pipefail; keep both or neither"
    for helper in ("count_matches()", "match_lines()"):
        assert helper in text


def test_provisioner_refuses_to_spend_without_a_notification_baseline(provisioner):
    """The BEFORE list failed twice: no baseline, no spend (#971 E — hit live)."""
    (provisioner.shim_dir / "profile-list.out").write_text(OK_PROFILE_LIST + "\n")
    (provisioner.shim_dir / "notification-list.out").write_text(AT_TIMEOUT + "\n")
    r, out = provisioner()
    assert r.returncode != 0, out
    assert "no notification baseline" in out and "FIX THIS BEFORE SPENDING THE CODE" in out
    assert "PHASE 4" not in out, "the run reached the paid sequence with no baseline"
    assert (provisioner.evidence_dir / "notification-list-before.attempt1.txt").exists()


def test_provisioner_retries_the_notification_baseline_once(provisioner):
    (provisioner.shim_dir / "profile-list.out").write_text(OK_PROFILE_LIST + "\n")
    (provisioner.shim_dir / "notification-list.seq").write_text(
        "".join(line + "\n" for line in (AT_TIMEOUT, OK_NOTIFICATIONS, OK_NOTIFICATIONS, EMPTY_QUEUE, EMPTY_QUEUE))
    )
    (provisioner.shim_dir / "preflight.out").write_text(READY_VERDICT)
    r, out = provisioner()
    assert "one retry" in out, out
    relay_calls = (provisioner.shim_dir / "relay.args").read_text().splitlines()
    paid_step = next(i for i, line in enumerate(relay_calls) if "profile download" in line)
    assert sum("notification list" in line for line in relay_calls[:paid_step]) == 2, relay_calls


def test_provisioner_settles_between_the_gate0_reads(provisioner):
    """profile list -> settle -> notification list: back-to-back relay reads flake."""
    _reaches_the_paid_step(provisioner, EMPTY_QUEUE + "\n")
    r, out = provisioner()
    calls = (provisioner.shim_dir / "calls.log").read_text().splitlines()
    # "relay <path> -- <args>" and "sleep <secs>": keep the part after the "--"
    steps = [line.split(" -- ", 1)[-1] for line in calls]
    first_profile = steps.index("profile list")
    first_notification = next(i for i, step in enumerate(steps) if "notification list" in step)
    assert first_profile < first_notification, calls
    assert any(step.startswith("sleep") for step in steps[first_profile + 1 : first_notification]), calls


# --------------------------------------------------------------------------
# class 7: the diagnostic switches (the blind paid step)
#
# relay.py forwards LPAC_APDU_DEBUG and LPAC_DEBUG_ES10B to the unit's lpac only
# when they are set on ITS host, and without them the lpac trace carries no APDU
# lines. An activation code was lost that way: the driver was dead and nothing
# in the transcript showed it. No other gate failed. gate_diagnostics is the
# gate for exactly that, and it runs where the relay reads — the host — so it
# is not part of the unit-side run_all.
# --------------------------------------------------------------------------
RELAY = REPO / "tools" / "nadanada" / "esim-http-relay" / "relay.py"
SWITCHES = ("LPAC_APDU_DEBUG", "LPAC_DEBUG_ES10B")
DIAG_PASS = "[gate] PASS  diagnostics on: LPAC_APDU_DEBUG=1 LPAC_DEBUG_ES10B=1\n"
CHIP_OK = '{"type":"lpa","payload":{"code":0,"message":"success","data":{"eidValue":"0"}}}'


def _switches(env, **values):
    """Put both switches on; a keyword of None removes that variable, any other value sets it."""
    for name in SWITCHES:
        value = values.get(name, "1")
        if value is None:
            env.pop(name, None)
        else:
            env[name] = value


def _debug_seen(stub_file):
    """What the stub lpac was given for the two switches, one pair per call; "unset" = not at all."""
    log = stub_file("lpac-debug.log")
    return re.findall(r"APDU_DEBUG=\[(.*?)\] ES10B=\[(.*?)\]", log.read_text() if log.exists() else "")


def test_gate_diagnostics_passes_with_both_switches_set(gate_env):
    env, _, _ = gate_env
    _switches(env)
    r = run_gate(env, "gate_diagnostics")
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout == DIAG_PASS
    assert not _lpac_ran(gate_env) and not _uqmi_ran(gate_env), "the gate must call nothing"


@pytest.mark.parametrize("name", SWITCHES)
@pytest.mark.parametrize("value", [None, "", " ", "\t"], ids=["unset", "empty", "blank", "tab"])
def test_gate_diagnostics_fails_when_one_switch_is_missing_or_blank(gate_env, name, value):
    """Each switch alone decides the verdict. The FAIL line names it, says whether it is unset or blank, and does not name the one that is on."""
    env, _, _ = gate_env
    _switches(env, **{name: value})
    r = run_gate(env, "gate_diagnostics")
    assert r.returncode != 0, f"{name}={value!r} passed the gate"
    assert "FAIL" in r.stdout and "PASS" not in r.stdout
    how = "unset" if value is None else "blank"
    # The list of switches that are off: exactly the one under test, with its state.
    named = r.stdout.split("diagnostics off — ", 1)[1].split(" — ", 1)[0]
    assert named == f"{name} ({how})", r.stdout
    assert "no APDU lines" in r.stdout
    assert not _lpac_ran(gate_env) and not _uqmi_ran(gate_env), "the gate must call nothing"


def test_gate_diagnostics_names_every_switch_that_is_off(gate_env):
    env, _, _ = gate_env
    _switches(env, LPAC_APDU_DEBUG=None, LPAC_DEBUG_ES10B="")
    r = run_gate(env, "gate_diagnostics")
    assert r.returncode != 0
    assert "LPAC_APDU_DEBUG (unset), LPAC_DEBUG_ES10B (blank)" in r.stdout


def test_gate_diagnostics_shows_the_values_it_passed_with(gate_env):
    """The PASS line is the evidence of what the paid step will run with."""
    env, _, _ = gate_env
    env["LPAC_APDU_DEBUG"] = "2"
    env["LPAC_DEBUG_ES10B"] = "on"
    r = run_gate(env, "gate_diagnostics")
    assert r.returncode == 0
    assert "LPAC_APDU_DEBUG=2 LPAC_DEBUG_ES10B=on" in r.stdout


def test_gate_diagnostics_is_dispatched_by_name_and_documented():
    text = GATES.read_text()
    dispatch = text[text.index('\ncase "${1:-}" in') :]
    assert re.search(r"^\s+gate_diagnostics\)\s+gate_diagnostics\s*;;$", dispatch, re.M), "no dispatch entry"
    usage = text[text.index("cat <<'USAGE'") :]
    assert "gate_diagnostics" in usage
    assert "relay HOST" in usage, "the usage must say where the gate runs"


def test_run_all_does_not_run_the_diagnostics_gate_on_the_unit():
    """run_all is streamed to the unit, where the relay's host environment is invisible. There the gate would fail a good run, or pass on a login environment the relay never reads."""
    text = GATES.read_text()
    i = text.index("\nrun_all() {\n")
    body = text[i : text.index("\n}\n", i)]
    assert "gate_diagnostics" not in body


def test_the_gate_requires_switches_the_relay_actually_forwards():
    """The gate's PASS is a promise about the paid step: it holds only if relay.py forwards these two names."""
    text = RELAY.read_text()
    forwarded = re.search(r"PASSTHROUGH_ENV = \((.*?)\)", text, re.S)
    assert forwarded, "relay.py's PASSTHROUGH_ENV was not found"
    for name in SWITCHES:
        assert f'"{name}"' in forwarded.group(1)


def test_the_gates_card_reads_run_with_the_diagnostics_the_environment_has(gate_env):
    """The lpac wrapper hands both switches on as they are — one word each, whatever they contain."""
    env, set_out, stub_file = gate_env
    set_out("chip.out", CHIP_OK)
    _switches(env, LPAC_APDU_DEBUG="1", LPAC_DEBUG_ES10B="on and on")
    r = run_gate(env, "gate_transport")
    assert r.returncode == 0, r.stdout + r.stderr
    assert _debug_seen(stub_file) == [("1", "on and on")]


def test_the_gates_wrapper_never_invents_a_diagnostic_switch(gate_env):
    """An unset switch reaches lpac as not set at all, an empty one as the empty value it is — never as "on".

    A default of "on" in the wrapper would show APDU lines in a gates run while the paid step ran blind: the accident the gate exists to rule out.
    """
    env, set_out, stub_file = gate_env
    set_out("chip.out", CHIP_OK)
    _switches(env, LPAC_APDU_DEBUG=None, LPAC_DEBUG_ES10B=None)
    assert run_gate(env, "gate_transport").returncode == 0
    assert _debug_seen(stub_file) == [("unset", "unset")]
    # Set but empty: the wrapper still adds nothing. The empty value reaches lpac
    # only because a child inherits its parent's environment, exactly as it is.
    _switches(env, LPAC_APDU_DEBUG="", LPAC_DEBUG_ES10B="")
    assert run_gate(env, "gate_transport").returncode == 0
    assert _debug_seen(stub_file) == [("unset", "unset"), ("", "")]


def test_the_wrapper_carries_no_default_for_a_diagnostic_switch():
    text = GATES.read_text()
    i = text.index("\nlpac() {\n")
    wrapper = text[i : text.index("\n}\n", i)]
    for name in SWITCHES:
        assert name in wrapper
        assert re.search(name + r":-[^}]", wrapper) is None, f"{name} has a default in the lpac wrapper"


# --------------------------------------------------------------------------
# the provisioner: the diagnostic switches come before the first card read
# --------------------------------------------------------------------------
def _diag_file(run):
    return run.evidence_dir / "diagnostics.txt"


@pytest.mark.parametrize("name", SWITCHES)
@pytest.mark.parametrize("value", [None, "", " "], ids=["unset", "empty", "blank"])
def test_provisioner_stops_when_a_diagnostic_switch_is_missing_or_blank(provisioner, name, value):
    """Everything else in this rig would pass; the only thing off is the switch."""
    _green_before_repower(provisioner)
    if value is None:
        r, out = provisioner(env_unset=[name])
    else:
        r, out = provisioner(env_extra={name: value})
    assert r.returncode != 0, out
    how = "unset" if value is None else "blank"
    assert f"{name} ({how})" in out, "the gate's line must reach the operator"
    assert "do NOT spend the code" in out
    assert "PHASE 5" not in out
    assert not (provisioner.shim_dir / "relay.args").exists(), "a card read ran with the trace blind"
    assert "gate_cold_repower" not in _ssh_calls(provisioner), "the SIM slot was cycled for a run that could not spend"
    assert "FAIL" in _diag_file(provisioner).read_text()


def test_provisioner_runs_the_diagnostics_gate_before_the_first_card_read(provisioner):
    _reaches_the_paid_step(provisioner, EMPTY_QUEUE + "\n")
    r, out = provisioner()
    assert "RESULT:" in out, out
    run_log = (provisioner.evidence_dir / "run.log").read_text()
    i_diag = run_log.index("PHASE 2c")
    assert i_diag < run_log.index("PHASE 0/3"), "an lpac transcript was taken before the switches were proven"
    assert i_diag < run_log.index("PHASE 4b") < run_log.index("PHASE 5: profile download")
    assert _diag_file(provisioner).read_text() == DIAG_PASS
    assert "PHASE 2c: diagnostics on — [gate] PASS  diagnostics on: LPAC_APDU_DEBUG=1 LPAC_DEBUG_ES10B=1" in out


def test_provisioner_does_not_stream_the_diagnostics_gate_to_the_unit(provisioner):
    """Over ssh the gate would read the unit's login environment, not the one relay.py forwards from."""
    _reaches_the_paid_step(provisioner, EMPTY_QUEUE + "\n")
    r, out = provisioner()
    assert "PHASE 5" in out, out
    assert "gate_diagnostics" not in _ssh_calls(provisioner)


def test_the_diagnostics_gate_precedes_the_paid_step_in_the_source():
    """Structural pin: one call, after the AT-port refusal and before the re-power and the download."""
    text = PROVISION.read_text()
    call = 'sh "$GATES" gate_diagnostics'
    assert text.count(call) == 1
    i = text.index(call)
    assert text.index("sh -s -- at_owners") < i, "the AT-port refusal is the first thing the gates decide"
    assert i < text.index("PHASE 4b:") < text.index("PHASE 5:")


@pytest.mark.parametrize(
    "body",
    [
        "#!/bin/sh\necho 'usage: no such gate'\nexit 2\n",  # an older gates script
        "#!/bin/sh\nexit 0\n",  # status 0 and no verdict
        "#!/bin/sh\necho '[gate] FAIL  diagnostics off — LPAC_APDU_DEBUG (unset)'\nexit 0\n",  # status 0, a FAIL line
    ],
    ids=["older-script-usage-exit-2", "silent-exit-0", "fail-line-exit-0"],
)
def test_provisioner_refuses_a_gates_script_that_does_not_prove_the_switches(provisioner, tmp_path, body):
    _green_before_repower(provisioner)
    other = tmp_path / "other-gates.sh"
    other.write_text(body)
    r, out = provisioner(env_extra={"NADANADA_GATES": str(other)})
    assert r.returncode != 0, out
    assert "do NOT spend the code" in out
    assert "PHASE 5" not in out
    assert not (provisioner.shim_dir / "relay.args").exists()


# --------------------------------------------------------------------------
# the cold reset: a failed step inside it is NOT an observation
#
# Ported from PR #986's tests/test_reset_evidence.py — the part of that PR the
# review judged worth keeping. These CHARACTERISE gate_cold_repower as it
# stands: the gate's behaviour is not changed by this file's author, and every
# test below passes on the unchanged gate. They are here so a later edit cannot
# trade a failed step for a verdict: a step's exit status is authoritative, and
# only the measured answer counts — a plausible payload from a failed command,
# an empty reply or an error payload is no observation at all.
# --------------------------------------------------------------------------
ISDR_9000 = '{"channel_id": 1, "sw1": 144, "sw2": 0}\n'


def _perfect_cycle():
    """The stub takes the whole cycle perfectly: the card is PRESENT at the
    slot-identity state read, {} on the gone-probe, one {} retry on the
    ready-poll, then ready forever."""
    return ("0|" + READY + "\n") + "0|{}\n0|{}\n" + ("0|" + READY + "\n") * 40


@pytest.mark.parametrize("rc", [1, 255], ids=["rc-1", "rc-255-the-ssh-failure-status"])
def test_a_failed_probe_is_not_an_observation_even_when_its_reply_says_gone(gate_env, rc):
    """#986 test_failed_query_is_never_an_observation: a failed command made 'empty' look like 'measured'.

    This failed probe goes further and prints the no-card answer. The status decides: the card was not seen gone.
    """
    env, set_out, _ = gate_env
    set_out("open.out", ISDR_9000)
    set_out("state.seq", f"{rc}|{{}}\n" * 12)
    r = run_gate(env, "gate_cold_repower", timeout=60)
    assert r.returncode != 0, "a failed probe's {} was counted as the card being gone"
    assert "not a real reset" in r.stdout and f"rc={rc} reply={{}}" in r.stdout
    assert "card confirmed absent" not in r.stdout and "card ready again" not in r.stdout
    assert "RECOVER: power-on re-issued" in r.stdout, "the slot must not be left off behind a failed proof"


@pytest.mark.parametrize("reply", ["[]", "", '{"error":"timeout"}'], ids=["list", "empty-reply", "error-payload"])
def test_a_reply_that_is_not_the_no_card_answer_is_not_the_card_gone(gate_env, reply):
    """#986 test_non_dict_powered_off_payload_is_not_an_observation: status 0 proves nothing by itself; only the measured {} is the card gone."""
    env, set_out, _ = gate_env
    set_out("open.out", ISDR_9000)
    set_out("state.seq", f"0|{reply}\n" * 12)
    r = run_gate(env, "gate_cold_repower", timeout=60)
    assert r.returncode != 0, f"a probe answering {reply!r} was counted as the card being gone"
    assert "not a real reset" in r.stdout
    assert "RECOVER: power-on re-issued" in r.stdout


@pytest.mark.parametrize(
    "open_reply",
    [
        '{"channel_id": 1, "sw1": 144, "sw2": 100}\n',  # 9000 needs BOTH bytes
        '{"channel_id": 1, "sw1": 106, "sw2": 130}\n',  # 6A82: a plain SIM refuses the ISD-R AID
        '{"error":"timeout"}\n',  # status 0 and an error payload
        "\n",  # status 0 and no reply
    ],
    ids=["sw2-nonzero", "6a82", "error-payload", "no-reply"],
)
def test_a_failed_slot_identity_blocks_the_repower_however_well_the_card_would_answer(gate_env, open_reply):
    """#986 test_failed_baseline_blocks_even_with_perfect_payload and test_error_payload_at_baseline_blocks.

    The stub would take the whole cycle perfectly. The baseline did not prove an eUICC, so nothing is powered off.
    """
    env, set_out, stub_file = gate_env
    set_out("open.out", open_reply)
    set_out("state.seq", _perfect_cycle())
    r = run_gate(env, "gate_cold_repower", timeout=60)
    assert r.returncode != 0
    assert "did not answer the ISD-R AID" in r.stdout
    assert "powering OFF" not in r.stdout and "PASS" not in r.stdout
    assert "--uim-power-off" not in stub_file("uqmi.calls").read_text()


def test_a_refused_power_off_ends_the_cycle_with_no_further_claim(gate_env):
    """The failed step is not stepped over: no probe is taken after it, so nothing is 'confirmed absent'."""
    env, set_out, stub_file = gate_env
    set_out("open.out", ISDR_9000)
    set_out("state.seq", _perfect_cycle())
    set_out("poweroff.rc", "1")
    r = run_gate(env, "gate_cold_repower", timeout=60)
    assert r.returncode != 0
    assert "power-off refused" in r.stdout
    assert "card confirmed absent" not in r.stdout and "card ready again" not in r.stdout
    calls = stub_file("uqmi.calls").read_text()
    # The failed step is not stepped over: no probe AFTER the refused
    # power-off. The slot-identity state read legitimately precedes it
    # (#1137) — order is the invariant, not the whole log.
    poweroff_at = calls.index("--uim-power-off")
    after = calls[poweroff_at:]
    assert "--uim-get-sim-state" not in after and "--uim-power-on" not in after, calls


def test_a_refused_power_on_is_not_read_as_the_card_back(gate_env):
    """The stub would answer ready after the power-on. The power-on was refused: that step decides."""
    env, set_out, _ = gate_env
    set_out("open.out", ISDR_9000)
    set_out("state.seq", _perfect_cycle())
    set_out("poweron.rc", "1")
    r = run_gate(env, "gate_cold_repower", timeout=60)
    assert r.returncode != 0
    assert "POWERED OFF" in r.stdout and "--uim-power-on" in r.stdout
    assert "card ready again" not in r.stdout


@pytest.mark.parametrize(
    "tail",
    [
        "1|\n" * 40,  # every probe after the power-on FAILS
        '0|{"card_application_state":"absent"}\n' * 40,  # the card answers, and is not ready
    ],
    ids=["failed-probes", "present-not-ready"],
)
def test_a_failed_read_after_power_on_is_not_the_card_back(gate_env, tail):
    """The same rule on the other end of the cycle: only a measured ready is the card back."""
    env, set_out, _ = gate_env
    set_out("open.out", ISDR_9000)
    set_out("state.seq", ("0|" + READY + "\n") + "0|{}\n0|{}\n" + tail)
    r = run_gate(env, "gate_cold_repower", timeout=60)
    assert r.returncode != 0
    assert "did not return to ready" in r.stdout
    # slot identity's own PASS line is expected here; the cycle's verdict is not
    assert "card ready again" not in r.stdout


def test_provisioner_takes_the_verdict_status_over_a_ready_line(provisioner):
    """#986's rule, applied to the verdict: the status is authoritative. A
    transcript that carries VERDICT: READY from a call that FAILED is not a
    pass."""
    _green_before_repower(provisioner)
    (provisioner.shim_dir / "preflight.out").write_text(READY_VERDICT)
    (provisioner.shim_dir / "preflight.rc").write_text("255")
    r, out = provisioner()
    assert r.returncode != 0, "a failed verdict call with READY in its output was read as READY"
    assert "pre-flight verdict BLOCKED (rc=255)" in out and "do NOT spend the code" in out
    assert "PHASE 5" not in out


def test_provisioner_does_not_read_a_blocked_verdict_as_ready(provisioner):
    """The verdict's own FAIL line, with the exit status lost (0): not a READY."""
    _green_before_repower(provisioner)
    (provisioner.shim_dir / "preflight.out").write_text(
        "[FAIL] cold_reset: card not observed GONE after power-off\n"
        "VERDICT: BLOCKED — do not spend an activation code.\n"
    )
    (provisioner.shim_dir / "preflight.rc").write_text("0")
    r, out = provisioner()
    assert r.returncode != 0
    assert "pre-flight verdict BLOCKED" in out
    assert "do not spend an activation code" in out, "the verdict's reason must reach the operator"
    assert "PHASE 5" not in out


def test_provisioner_survives_nonzero_relay_exit_on_download_and_reaches_gate0_after(provisioner):
    """Under set -euo pipefail, a non-zero download exit from relay.py must not abort before Phase 7 Gate 0 AFTER (#961)."""
    _reaches_the_paid_step(provisioner, EMPTY_QUEUE + "\n")
    (provisioner.shim_dir / "download.rc").write_text("255")
    r, out = provisioner()
    assert r.returncode != 0
    assert "download finished rc=255" in out, out
    assert "PHASE 7: Gate 0 AFTER" in out, out
    assert "RESULT: failed" in out, out


def test_provisioner_retries_euicc_init_timeout_when_relay_exits_nonzero(provisioner):
    """When the download and its retry both exit non-zero on euicc_init AT timeout, both waits must be guarded (#961)."""
    _reaches_the_paid_step(provisioner, EMPTY_QUEUE + "\n")
    (provisioner.shim_dir / "download.out").write_text(AT_TIMEOUT + "\n")
    (provisioner.shim_dir / "download.rc").write_text("255")
    r, out = provisioner()
    assert r.returncode != 0
    assert "download finished rc=255" in out, out
    assert "retrying the download once" in out, out
    assert "retry finished rc=255" in out, out
    assert "PHASE 7: Gate 0 AFTER" in out, out
    assert "RESULT: failed" in out, out
    relay_calls = (provisioner.shim_dir / "relay.args").read_text().splitlines()
    assert sum("profile download" in line for line in relay_calls) == 2, relay_calls


def test_provisioner_gate0_before_rejects_nonzero_relay_exit(provisioner):
    """A non-zero relay exit on BEFORE profile list must stop Gate 0 BEFORE even if output looks benign (#961)."""
    _green_before_repower(provisioner)
    (provisioner.shim_dir / "profile-list.rc").write_text("255")
    r, out = provisioner()
    assert r.returncode != 0
    assert "relay exited 255 on profile list" in out, out
    assert "PHASE 4" not in out


def test_provisioner_count_notifications_rejects_nonzero_relay_exit(provisioner):
    """A non-zero relay exit on BEFORE notification list is a failed read, never a valid baseline (#961)."""
    _green_before_repower(provisioner)
    (provisioner.shim_dir / "notification-list.rc").write_text("255")
    r, out = provisioner()
    assert r.returncode != 0
    assert "no notification baseline" in out, out
    assert "PHASE 4" not in out
