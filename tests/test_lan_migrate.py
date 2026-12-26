"""Tests for `conwrt lan-migrate` (host-side orchestration, mocked)."""
from __future__ import annotations

import itertools
from types import SimpleNamespace
from unittest.mock import patch, MagicMock


from conwrt import cmd_lan_migrate as M
from model_loader import load_model


def _args(**kw):
    base = dict(model_id="dlink-covr-x1860-a1", ip="192.168.1.1",
                interface="en6", rollback_secs=60)
    base.update(kw)
    return SimpleNamespace(**base)


@patch("subprocess.run")
def test_the_lan_move_names_no_image_and_reads_no_listing(mock_run):
    """It needs the gateway and the subnet; the image is a read of the
    network, and offline it is a wait — once per invocation (#1448, review
    round 5). Nothing in the move resolves a firmware file or reads a
    listing of them; the release is still judged, as for every caller."""
    import profile.target as target

    mock_run.return_value = SimpleNamespace(returncode=0, stdout="10.89.4.1\n", stderr="")
    with patch.object(target, "firmware_image", side_effect=AssertionError("asked for an image")):
        assert M.cmd_lan_migrate(_args(ip="10.89.4.1")) == 0


@patch("subprocess.run")
def test_idempotent_when_already_on_target(mock_run):
    mock_run.return_value = SimpleNamespace(returncode=0, stdout="10.89.4.1\n", stderr="")
    rc = M.cmd_lan_migrate(_args(ip="10.89.4.1"))
    assert rc == 0


@patch.object(M, "_port_open")
@patch.object(M, "_ssh")
@patch.object(M, "_run")
def test_migrate_applies_verifies_and_cancels_rollback(mock_run, mock_ssh, mock_port):
    cur = SimpleNamespace(returncode=0, stdout="192.168.1.1\n", stderr="")
    mock_run.side_effect = [cur, SimpleNamespace(returncode=0, stdout="", stderr="")]
    mock_ssh.side_effect = [
        cur,
        SimpleNamespace(returncode=0, stdout="", stderr=""),
        SimpleNamespace(returncode=0, stdout="10.89.4.1\n", stderr=""),
        SimpleNamespace(returncode=0, stdout="", stderr=""),
    ]
    mock_port.return_value = True
    rc = M.cmd_lan_migrate(_args())
    assert rc == 0
    applied = mock_ssh.call_args_list[1].args[1]
    assert "network.lan.ipaddr='10.89.4.1'" in applied
    assert "lanrevert.sh" in applied
    assert "/tmp/lanrevert.cancel" in applied
    cancel = mock_ssh.call_args_list[2].args[1]
    assert "touch /tmp/lanrevert.cancel" in cancel


@patch.object(M, "time")
@patch.object(M, _port_open_name := "_port_open", return_value=False)
@patch.object(M, "_ssh")
@patch.object(M, "_run")
def test_migrate_rolls_back_when_new_ip_never_comes_up(mock_run, mock_ssh, mock_port, mock_time):
    mock_time.time.side_effect = itertools.count(start=1000, step=100)
    mock_time.sleep = MagicMock()
    cur = SimpleNamespace(returncode=0, stdout="192.168.1.1\n", stderr="")
    mock_run.side_effect = [cur, SimpleNamespace(returncode=0, stdout="", stderr=""),
                            SimpleNamespace(returncode=0, stdout="", stderr="")]
    mock_ssh.side_effect = [cur, SimpleNamespace(returncode=0, stdout="", stderr="")]
    rc = M.cmd_lan_migrate(_args(rollback_secs=10))
    assert rc == 1


@patch("conwrt.cmd_lan_migrate.load_model")
def test_migrate_fails_when_model_has_no_lan_subnet(mock_load):
    mock_load.return_value = {"id": "test", "openwrt": {"target": "ramips/mt7621", "version": "25.12.7", "profile": "test_profile"}, "lan_subnet": ""}
    rc = M.cmd_lan_migrate(_args())
    assert rc == 1


# --- a species still qualified below the minimum: --version is the door ----

AR150_LABEL = "glinet-gl-ar150 is qualified on OpenWrt 24, below the minimum supported release 25.12.7"


@patch.object(M, "_ssh")
@patch("conwrt.cmd_lan_migrate.load_model")
def test_a_species_on_its_own_line_is_refused_by_name_and_nothing_is_run(mock_load, mock_ssh, capsys):
    """lan-migrate used to have no --version, so the override was the only
    door for a species still qualified on 24. The refusal names the line, the
    image published for it, and --version as the first door."""
    mock_load.return_value = load_model("glinet-gl-ar150")
    rc = M.cmd_lan_migrate(_args(model_id="glinet-gl-ar150"))
    assert rc == 1 and not mock_ssh.called
    err = capsys.readouterr().err
    assert err.startswith(AR150_LABEL)
    assert "A 25.12.7 image is published for its profile (its openwrt.release pin)." in err
    assert "`--version 25.12.7` targets the species unqualified" in err
    assert "Requalification pending: see docs/UPGRADE-TO-25.12.md" in err


@patch.object(M, "_ssh")
@patch("conwrt.cmd_lan_migrate.load_model")
def test_version_names_what_the_unit_runs_and_is_the_door(mock_load, mock_ssh):
    mock_load.return_value = load_model("glinet-gl-ar150")
    mock_ssh.return_value = SimpleNamespace(returncode=0, stdout="192.168.1.1\n", stderr="")
    with patch.object(M, "_run", return_value=SimpleNamespace(returncode=0, stdout="10.96.58.1\n", stderr="")):
        rc = M.cmd_lan_migrate(_args(model_id="glinet-gl-ar150", ip="10.96.58.1", version="25.12.7"))
    assert rc == 0, "already on the target: the door let it through"


@patch("conwrt.cmd_lan_migrate.load_model")
def test_an_explicit_old_version_on_lan_migrate_is_the_generic_refusal(mock_load, capsys):
    mock_load.return_value = load_model("glinet-gl-ar150")
    rc = M.cmd_lan_migrate(_args(model_id="glinet-gl-ar150", version="25.12.6"))
    assert rc == 1
    assert capsys.readouterr().err.startswith(
        "OpenWrt 25.12.6 is below the minimum supported release 25.12.7")

