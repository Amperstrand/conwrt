"""#273: the recovery-upload gate accepts only the model's expected
status (+signature), never any non-000 HTTP code."""
import re
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent / "scripts"))

SCRIPT = (Path(__file__).resolve().parent.parent / "scripts" / "dut_recover.py").read_text()


def _watcher() -> str:
    m = re.search(r'WATCHER = r"""(.*?)"""', SCRIPT, re.S)
    assert m is not None
    return m.group(1)


def test_watcher_requires_expected_status_not_any_nonzero():
    w = _watcher()
    assert 'if [ "$code" = "$EXPECT" ]' in w, "the gate must compare against the expected status"
    # the any-non-000 arm may only remain as a LOGGING elif, never the
    # accept condition: the upload must be nested inside the expect gate
    assert 'elif [ -n "$code" ] && [ "$code" != "000" ]' in w, (
        "non-matching codes are logged-and-waited, not accepted")


def test_watcher_signature_check_and_wrong_status_wait():
    w = _watcher()
    assert "grep -q \"$SIGNATURE\"" in w, "signature gate present"
    assert "not the recovery page, waiting" in w
    assert "HTTP $code != $EXPECT - not the recovery server" in w


def test_watcher_upload_only_inside_passing_gate():
    w = _watcher()
    gate = w.find('if [ "$code" = "$EXPECT" ]')
    sig = w.find("grep -q")
    upload = w.find("-F \"$FIELD=@$IMG\"")
    assert 0 < gate < sig < upload, "upload must sit inside status+signature gates"


def test_interactive_path_uses_expected_status():
    assert "live == expect" in SCRIPT, (
        "the interactive gate must compare against the model's expected status")


def test_defaults_fill_when_model_has_no_probe_config():
    assert '.replace("__EXPECT__", str(r.get("probe_expect_status", 200)))' in SCRIPT
    assert '"probe_page_signature"' in SCRIPT


def test_adopt_ssh_uses_bench_opts_without_accept_new(monkeypatch, tmp_path):
    import dut_recover

    assert "StrictHostKeyChecking=accept-new" not in SCRIPT

    (tmp_path / "lab.yaml").write_text(
        "devices:\n  dut1:\n    model: dlink-covr-x1860-a1\n"
    )
    monkeypatch.setenv("CONWRT_LAB", str(tmp_path))

    calls: list[list[str]] = []

    def fake_run(cmd, timeout=60, check=True, quiet=False):
        calls.append(cmd)
        return ""

    def fake_ssh(rig, cmd, timeout=60, check=True):
        if "alias-ok" in cmd:
            return "alias-ok"
        if "dut-flash.log" in cmd:
            return "UPLOAD DONE"
        if "http_code" in cmd:
            return "200"
        return ""

    monkeypatch.setattr(dut_recover, "run", fake_run)
    monkeypatch.setattr(dut_recover, "ssh", fake_ssh)
    monkeypatch.setattr(dut_recover.time, "sleep", lambda _: None)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "dut_recover.py",
            "--from-lab", "dut1",
            "--rig", "root@rig.example",
            "--image", "fake.bin",
        ],
    )

    dut_recover.main()

    adopt_cmds = [c for c in calls if c[:2] == ["ssh", "-J"]]
    assert len(adopt_cmds) == 1
    argv = adopt_cmds[0]
    assert "StrictHostKeyChecking=no" in argv
    assert "UserKnownHostsFile=/dev/null" in argv
    assert "BatchMode=yes" in argv
    assert not any("accept-new" in a for a in argv)


def test_main_without_from_lab_does_not_fail_with_unbound_os(monkeypatch, capsys):
    import dut_recover

    calls: list[list[str]] = []

    def fake_run(cmd, timeout=60, check=True, quiet=False):
        calls.append(cmd)
        return ""

    def fake_ssh(rig, cmd, timeout=60, check=True):
        if "alias-ok" in cmd:
            return "alias-ok"
        if "dut-flash.log" in cmd:
            return "UPLOAD DONE"
        if "http_code" in cmd:
            return "200"
        return ""

    monkeypatch.setattr(dut_recover, "run", fake_run)
    monkeypatch.setattr(dut_recover, "ssh", fake_ssh)
    monkeypatch.setattr(dut_recover.time, "sleep", lambda _: None)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "dut_recover.py",
            "--model-id", "dlink-covr-x1860-a1",
            "--rig", "root@rig.example",
            "--image", "fake.bin",
        ],
    )

    dut_recover.main()

    out = capsys.readouterr().out
    assert "[1/6] model dlink-covr-x1860-a1:" in out
    assert "INVENTORY-LINE:" in out
    assert any(c[0] == "scp" and "fake.bin" in c for c in calls)
    assert any(c[0] == "ssh-keygen" and "-R" in c for c in calls)
    assert any(c[:2] == ["ssh", "-J"] for c in calls)
