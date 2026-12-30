"""Preflight-flash regression tests (#763 P3 — safety-critical diagnostic).

The script gates irreversible-write sessions; every FAIL class in it
maps to a real incident (session-4 recovery-window loss, device-2
brick). These tests pin each class: canned `sh()` outputs per command,
real tmp files for payload/rollback/heartbeat, and the run() contract
(rc 0 clean / rc 2 on any FAIL, RESULTS carrying the failing check).
"""
from __future__ import annotations

import importlib.util
import json
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "preflight_flash.py"


def load_module():
    spec = importlib.util.spec_from_file_location("preflight_flash", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def pf(monkeypatch):
    mod = load_module()
    mod.RESULTS.clear()
    canned: dict[str, str] = {}

    def fake_sh(cmd):
        for key, out in canned.items():
            if key in cmd:
                return out
        return ""

    monkeypatch.setattr(mod, "sh", fake_sh)
    return mod, canned


def _base_cfg(tmp_path: Path, payload: Path) -> dict:
    data = b"TRIGGER-IMAGE-BYTES" * 8
    payload.write_bytes(data)
    import hashlib
    return {
        "nic": "en9", "recovery_ip": "192.168.0.10",
        "device_ip": "192.168.0.1", "device_mac": "aa:bb:cc:dd:ee:01",
        "payload": {
            "path": str(payload), "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
            "expect_magic": {"offset": 0, "hex": "54524947", "what": "TRIG ascii"},
        },
        "rollback": {"path": str(payload),
                     "sha256": hashlib.sha256(data).hexdigest()},
        "serial": {"attached": True},
    }


def _green_sh(canned, cfg):
    """Canned outputs for a fully-PASS run."""
    nic, rip, dip = cfg["nic"], cfg["recovery_ip"], cfg["device_ip"]
    canned[f"ip link show {nic}"] = f"2: {nic}: <BROADCAST> state UP mode DEFAULT"
    canned["ip -4 addr show"] = (f"2: {nic}: <BROADCAST>\n"
                                 f"    inet {rip}/24 scope global {nic}\n")
    canned[f"ip route get {dip}"] = f"{dip} dev {nic} src {rip}"
    canned["ss -ulnp"] = ('udp UNCONN 0 0 0.0.0.0:69 '
                          'users:(("flashd",pid=4242,fd=4))')
    canned["/proc/"] = "python3 scripts/zte_blankdl_flashd.py --image x"
    canned["ufw status"] = "Status: inactive"
    canned["nft list ruleset"] = "3"  # udp dport 69 rules present
    canned[f"ethtool {nic}"] = "Speed: 1000Mb/s Link detected: yes"
    canned[f"ip neigh"] = (f"192.168.0.1 dev {nic} lladdr "
                           f"{_base_cfg_mac} REACHABLE")
    canned[f"ping -c1 -W2 -I {nic} {dip}"] = "alive"


_base_cfg_mac = "aa:bb:cc:dd:ee:01"


class TestCleanRun:
    def test_all_green_passes(self, pf, tmp_path, capsys):
        mod, canned = pf
        payload = tmp_path / "trigger.bin"
        cfg = _base_cfg(tmp_path, payload)
        _green_sh(canned, cfg)
        rc = mod.run(cfg, None)
        assert rc == 0
        out = capsys.readouterr().out
        assert "PASS — proceed" in out
        statuses = {r["check"]: r["status"] for r in mod.RESULTS}
        assert statuses["nic exists"] == "PASS"
        assert statuses["recovery IP unique + on campaign NIC"] == "PASS"
        assert statuses["payload sha256 pinned"] == "PASS"
        assert statuses["payload magic @0x0 (TRIG ascii)"] == "PASS"
        assert statuses["rollback artifact staged+hashed (pair the corrective)"] == "PASS"
        assert statuses["serial console attached"] == "PASS"


class TestFailureClasses:
    def test_nic_missing(self, pf, tmp_path):
        mod, canned = pf
        cfg = _base_cfg(tmp_path, tmp_path / "t.bin")
        # no canned ip link output -> nic "not present"
        rc = mod.run(cfg, None)
        assert rc == 2
        assert any(r["check"] == "nic exists" and r["status"] == "FAIL"
                   for r in mod.RESULTS)

    def test_duplicate_recovery_ip_two_interfaces(self, pf, tmp_path):
        mod, canned = pf
        cfg = _base_cfg(tmp_path, tmp_path / "t.bin")
        nic, rip = cfg["nic"], cfg["recovery_ip"]
        canned[f"ip link show {nic}"] = f"state UP"
        canned["ip -4 addr show"] = (
            f"2: {nic}: <BROADCAST>\n    inet {rip}/24 scope global {nic}\n"
            f"3: en10: <BROADCAST>\n    inet {rip}/24 scope global en10\n")
        rc = mod.run(cfg, None)
        assert rc == 2
        fail = next(r for r in mod.RESULTS
                    if r["check"] == "recovery IP unique + on campaign NIC")
        assert fail["status"] == "FAIL"
        assert "duplicate" in fail["detail"] or "en10" in fail["detail"]

    def test_foreign_fence_listener(self, pf, tmp_path):
        mod, canned = pf
        cfg = _base_cfg(tmp_path, tmp_path / "t.bin")
        _green_sh(canned, cfg)
        # ss shows a listener whose pid-cmdline is neither flashd nor tftp
        canned["ss -ulnp"] = ("udp UNCONN 0 0 0.0.0.0:69 0.0.0.0:* "
                              "users:((\"dnsmasq\",pid=4242,fd=4))")
        # and the pid's cmdline proves a foreign owner (not flashd/tftp)
        canned["/proc/"] = "/usr/sbin/dnsmasq --no-resolv"
        rc = mod.run(cfg, None)
        assert rc == 2
        fail = next(r for r in mod.RESULTS if "fence :69" in r["check"])
        assert fail["status"] == "FAIL"
        assert "foreign" in fail["detail"]

    def test_ufw_active_without_udp69_rule(self, pf, tmp_path):
        mod, canned = pf
        cfg = _base_cfg(tmp_path, tmp_path / "t.bin")
        _green_sh(canned, cfg)
        canned["ufw status"] = "Status: active"
        # the 69/udp rule grep must return nothing; the stub is
        # substring-keyed, so insert the SPECIFIC key first (it wins over
        # the generic 'ufw status' key for the rule-grep command only)
        reordered = {"grep -i '69/udp'": ""}
        reordered.update(canned)
        canned.clear()
        canned.update(reordered)
        rc = mod.run(cfg, None)
        assert rc == 2
        fail = next(r for r in mod.RESULTS
                    if "firewall allows udp/69" in r["check"])
        assert fail["status"] == "FAIL"
        assert "DROPPED" in fail["detail"]

    def test_payload_sha_mismatch(self, pf, tmp_path):
        mod, canned = pf
        cfg = _base_cfg(tmp_path, tmp_path / "t.bin")
        _green_sh(canned, cfg)
        cfg["payload"]["sha256"] = "0" * 64
        rc = mod.run(cfg, None)
        assert rc == 2
        assert any(r["check"] == "payload sha256 pinned" and r["status"] == "FAIL"
                   for r in mod.RESULTS)

    def test_zeros_are_not_triggers_magic_mismatch(self, pf, tmp_path):
        mod, canned = pf
        cfg = _base_cfg(tmp_path, tmp_path / "t.bin")
        _green_sh(canned, cfg)
        # all-zero payload with a magic expectation: the device-2 brick class
        payload = tmp_path / "zeros.bin"
        payload.write_bytes(b"\x00" * 64)
        cfg["payload"]["path"] = str(payload)
        cfg["payload"]["size"] = 64
        import hashlib
        cfg["payload"]["sha256"] = hashlib.sha256(b"\x00" * 64).hexdigest()
        rc = mod.run(cfg, None)
        assert rc == 2
        fail = next(r for r in mod.RESULTS if "magic" in r["check"])
        assert fail["status"] == "FAIL"
        assert "ZEROS/ERASED ARE NOT TRIGGERS" in fail["detail"]

    def test_missing_rollback_warns_rule5(self, pf, tmp_path):
        mod, canned = pf
        cfg = _base_cfg(tmp_path, tmp_path / "t.bin")
        _green_sh(canned, cfg)
        cfg.pop("rollback")
        rc = mod.run(cfg, None)
        assert rc == 0  # WARN, not FAIL
        warn = next(r for r in mod.RESULTS if "rollback artifact" in r["check"])
        assert warn["status"] == "WARN"
        assert "rule 5" in warn["detail"]

    def test_watcher_dead_fails(self, pf, tmp_path):
        mod, canned = pf
        cfg = _base_cfg(tmp_path, tmp_path / "t.bin")
        _green_sh(canned, cfg)
        wl = tmp_path / "watch.log"
        wl.write_text("tick\n")
        cfg["watch_log"] = str(wl)
        cfg["watch_proc"] = "my_watcher.py"
        # no pgrep output -> process dead
        rc = mod.run(cfg, None)
        assert rc == 2
        assert any(r["check"] == "watcher process alive" and r["status"] == "FAIL"
                   for r in mod.RESULTS)

    def test_serial_missing_fails_rule4(self, pf, tmp_path):
        mod, canned = pf
        cfg = _base_cfg(tmp_path, tmp_path / "t.bin")
        _green_sh(canned, cfg)
        cfg["serial"] = {}
        rc = mod.run(cfg, None)
        assert rc == 2
        fail = next(r for r in mod.RESULTS if "serial console" in r["check"])
        assert fail["status"] == "FAIL"
        assert "rule 4" in fail["detail"]

    def test_serial_waiver_warns(self, pf, tmp_path):
        mod, canned = pf
        cfg = _base_cfg(tmp_path, tmp_path / "t.bin")
        _green_sh(canned, cfg)
        cfg["serial"] = {"waiver_reason": "unit has no console port"}
        rc = mod.run(cfg, None)
        assert rc == 0
        assert any("WAIVED" in r["detail"] for r in mod.RESULTS)


def _http_cfg(tmp_path, payload):
    """A U-Boot recovery-page campaign: the unit serves, the host uploads."""
    cfg = _base_cfg(tmp_path, payload)
    cfg.update({"transport": "http-recovery", "server_ip": "192.168.0.1",
                "device_mac": "02:00:00:00:00:01", "fence": {"port": 69, "rrq_probe": True}})
    return cfg


def _http_green(canned, cfg):
    nic, rip, dip, srv = cfg["nic"], cfg["recovery_ip"], cfg["device_ip"], cfg["server_ip"]
    canned[f"ip link show {nic}"] = f"2: {nic}: <BROADCAST> state UP mode DEFAULT"
    canned["ip -4 addr show"] = f"2: {nic}: <BROADCAST>\n    inet {rip}/24 scope global {nic}\n"
    canned[f"ip route get {dip}"] = f"{dip} dev {nic} src 192.168.0.10"
    canned[f"ip route get {srv}"] = f"{srv} dev {nic} src {rip}"
    canned["ss -tn state established state syn-sent"] = ""
    # insertion order matters to the substring stub: the verbose key first
    canned["ufw status verbose"] = ("Status: active\n"
                                    "Default: deny (incoming), allow (outgoing), disabled (routed)")
    canned["ufw status"] = "Status: active"
    canned["ip neigh"] = ""


class TestHttpRecovery:
    """`transport: http-recovery`: the host is the client of a one-request
    U-Boot server. The fence checks are replaced by the failure classes this
    shape actually has (burned window, outbound policy, sibling route)."""

    def test_green_skips_fence_and_never_probes_rrq(self, pf, tmp_path):
        mod, canned = pf
        cfg = _http_cfg(tmp_path, tmp_path / "t.bin")
        _http_green(canned, cfg)
        rc = mod.run(cfg, None)
        assert rc == 0
        statuses = {r["check"]: r["status"] for r in mod.RESULTS}
        assert statuses["fence :69 listener present"] == "SKIP"
        assert statuses["recovery server routed via campaign NIC"] == "PASS"
        assert statuses["no open HTTP connection to the recovery server"] == "PASS"
        assert statuses["firewall allows the client's outbound TCP"] == "PASS"
        # rrq_probe is set in the config, but an HTTP campaign must never
        # send a TFTP probe at the unit
        assert not any("RRQ" in name for name in statuses)

    def test_open_connection_means_spent_window(self, pf, tmp_path):
        mod, canned = pf
        cfg = _http_cfg(tmp_path, tmp_path / "t.bin")
        _http_green(canned, cfg)
        canned["ss -tn state established state syn-sent"] = (
            "ESTAB 0 0 192.168.0.10:52314 192.168.0.1:80 users:((\"chrome\",pid=99,fd=3))")
        rc = mod.run(cfg, None)
        assert rc == 2
        fail = next(r for r in mod.RESULTS
                    if r["check"] == "no open HTTP connection to the recovery server")
        assert fail["status"] == "FAIL"
        assert "window is spent" in fail["detail"]

    def test_outgoing_denied_fails(self, pf, tmp_path):
        mod, canned = pf
        cfg = _http_cfg(tmp_path, tmp_path / "t.bin")
        _http_green(canned, cfg)
        canned["ufw status verbose"] = ("Status: active\n"
                                        "Default: deny (incoming), deny (outgoing), disabled (routed)")
        rc = mod.run(cfg, None)
        assert rc == 2
        fail = next(r for r in mod.RESULTS
                    if r["check"] == "firewall allows the client's outbound TCP")
        assert fail["status"] == "FAIL"

    def test_ufw_inactive_needs_no_inbound_rule(self, pf, tmp_path):
        mod, canned = pf
        cfg = _http_cfg(tmp_path, tmp_path / "t.bin")
        _http_green(canned, cfg)
        canned.pop("ufw status verbose")
        canned["ufw status"] = "Status: inactive"
        rc = mod.run(cfg, None)
        assert rc == 0
        assert any(r["check"] == "firewall allows the client's outbound TCP"
                   and "inactive" in r["detail"] for r in mod.RESULTS)

    def test_server_routed_via_sibling_iface_fails(self, pf, tmp_path):
        mod, canned = pf
        cfg = _http_cfg(tmp_path, tmp_path / "t.bin")
        _http_green(canned, cfg)
        canned[f"ip route get {cfg['server_ip']}"] = "192.168.0.1 dev en10 src 192.168.0.99"
        rc = mod.run(cfg, None)
        assert rc == 2
        fail = next(r for r in mod.RESULTS
                    if r["check"] == "recovery server routed via campaign NIC")
        assert fail["status"] == "FAIL"
        assert "en10" in fail["detail"]

    def test_unknown_transport_fails_closed(self, pf, tmp_path):
        mod, canned = pf
        cfg = _base_cfg(tmp_path, tmp_path / "t.bin")
        cfg["transport"] = "carrier-pigeon"
        rc = mod.run(cfg, None)
        assert rc == 2
        assert mod.RESULTS[0]["check"] == "transport"
        assert mod.RESULTS[0]["status"] == "FAIL"

    def test_fence_shape_is_unchanged_by_default(self, pf, tmp_path):
        """No `transport` key = the original tftp-fence checks, verbatim."""
        mod, canned = pf
        cfg = _base_cfg(tmp_path, tmp_path / "t.bin")
        _green_sh(canned, cfg)
        rc = mod.run(cfg, None)
        assert rc == 0
        statuses = {r["check"]: r["status"] for r in mod.RESULTS}
        assert statuses["fence :69 listener present"] == "PASS"
        assert "recovery server routed via campaign NIC" not in statuses
        assert "no open HTTP connection to the recovery server" not in statuses


class TestJsonMode:
    def test_json_cli_emits_checks_and_rc(self, pf, tmp_path):
        """The --json contract: quiet run, JSON with rc + every check."""
        import subprocess
        mod, canned = pf
        cfg = _base_cfg(tmp_path, tmp_path / "t.bin")
        _green_sh(canned, cfg)
        # serialize the green config but sabotage the payload hash so the
        # run FAILS deterministically without host state
        cfg["payload"]["sha256"] = "1" * 64
        cfg_path = tmp_path / "preflight.json"
        cfg_path.write_text(json.dumps(cfg))
        # The child reads the host's interfaces (`ip link show`, `ip -4 addr
        # show`, `ip route get`, `ip neigh`) and its ruleset (`nft list
        # ruleset`) and link (`ethtool`) with the real programs; the tier's
        # shims refuse those and fail this test on the line. It is about the
        # JSON contract, so the child gets stand-ins under tmp_path, first on
        # its PATH, that answer nothing (tests/host_guard.py).
        import os
        fake_bin = tmp_path / "bin"
        fake_bin.mkdir()
        for tool in ("ip", "nft", "ethtool"):
            (fake_bin / tool).write_text("#!/bin/sh\nexit 1\n")
            (fake_bin / tool).chmod(0o755)
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--config", str(cfg_path), "--json"],
            capture_output=True, text=True, timeout=60, cwd=str(REPO),
            env={**os.environ, "PATH": f"{fake_bin}{os.pathsep}{os.environ['PATH']}"})
        assert proc.returncode == 2
        payload = json.loads(proc.stdout)
        assert payload["rc"] == 2
        checks = {c["check"]: c["status"] for c in payload["checks"]}
        assert checks["payload sha256 pinned"] == "FAIL"
        assert checks["serial console attached"] == "PASS"


class TestRrqProbe:
    """`tftp -c get preflight-probe` drops whatever the fence serves under that
    name into the client's cwd — a 38 MB copy of a fence image was tracked that
    way. The probe runs from a scratch dir, and a plain tftpd's root gets the
    probe file only when it is missing."""

    def test_probe_downloads_into_a_scratch_dir_never_the_cwd(self, pf, tmp_path, monkeypatch):
        mod, _ = pf
        cfg = _base_cfg(tmp_path, tmp_path / "t.bin")
        cfg["fence"] = {"port": 69, "rrq_probe": True}
        monkeypatch.setattr(mod.shutil, "which", lambda name: "/usr/bin/tftp")
        monkeypatch.chdir(tmp_path)
        landing = {}

        def client_sh(cmd):
            # stand in for tftp-hpa: write the served bytes into the cwd the
            # command names, exactly as the real client would
            if "tftp" in cmd and cmd.startswith("cd "):
                landing["dir"] = Path(cmd.split("&&", 1)[0][3:].strip())
                (landing["dir"] / mod.PROBE_NAME).write_bytes(b"fence image")
                return "Received 12 bytes"
            return ""

        monkeypatch.setattr(mod, "sh", client_sh)
        mod.run(cfg, None)
        assert landing, "the probe did not run"
        assert landing["dir"] != tmp_path
        assert not (tmp_path / mod.PROBE_NAME).exists()
        assert not landing["dir"].exists(), "the scratch dir outlived the probe"

    def test_probe_file_is_generated_only_where_missing(self, pf, tmp_path):
        mod, _ = pf
        root = tmp_path / "tftp"
        root.mkdir()
        mod.ensure_probe_payload(str(root))
        probe = root / mod.PROBE_NAME
        assert probe.read_bytes() == b"\xff" * 512
        probe.write_bytes(b"operator-owned")
        mod.ensure_probe_payload(str(root))          # present: untouched
        mod.ensure_probe_payload("")                  # no root configured: no-op
        assert probe.read_bytes() == b"operator-owned"
        mod.ensure_probe_payload(str(tmp_path / "no-such-root"))
        assert mod.RESULTS[-1]["check"] == "probe file staged"
        assert mod.RESULTS[-1]["status"] == "WARN"   # unwritable: warn, never raise


class TestRustNostdParityGuard:
    """Pin the no_std parity guard's own self-test in the fast tier (#763:
    a guard that can drift out of the tested set guards nothing)."""

    def test_self_test_passes(self):
        import subprocess
        proc = subprocess.run(
            [sys.executable, str(REPO / "scripts" / "rust_nostd_parity.py"),
             "--self-test"],
            capture_output=True, text=True, timeout=120, cwd=str(REPO))
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "self-test PASS" in proc.stdout
